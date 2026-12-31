//! Encrypted state sync contract (`encrypted-sync-v1`), AEAD sealing,
//! `409 Conflict` CAS zombie-node fencing, and zero-data-loss rebase/merge.
//!
//! Uses only standard POSIX filesystem primitives and audited RustCrypto AEAD
//! (`ChaCha20-Poly1305`).

use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STD;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Nonce};
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;

use crate::sync::merge3::{MergeOutcome, merge_json_str, merge_lines};
use crate::sync::staging::atomic_write;
use crate::{Error, Result, sha256_hex};

/// Canonical schema version identifier for encrypted sync envelopes.
pub const ENCRYPTED_SYNC_SCHEMA_VERSION: &str = "encrypted-sync-v1";

/// HTTP status code returned on compare-and-swap fencing conflicts.
pub const HTTP_STATUS_CONFLICT: u16 = 409;

/// Required byte length of a ChaCha20-Poly1305 symmetric key (256-bit).
pub const SYNC_KEY_BYTES: usize = 32;

/// Required byte length of a ChaCha20-Poly1305 nonce (96-bit).
pub const SYNC_NONCE_BYTES: usize = 12;

/// Canonical encrypted sync envelope matching `schemas/encrypted-sync-v1.schema.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EncryptedSyncEnvelope {
    /// Must always be `"encrypted-sync-v1"`.
    pub schema_version: String,
    /// Logical sync namespace path (POSIX-safe segments, no `..` traversal).
    pub namespace: String,
    /// Identifier of the node that produced this envelope.
    pub node_id: String,
    /// Monotonic fencing epoch incremented on failover or partition recovery.
    pub epoch: u64,
    /// Monotonic revision number within the namespace (`>= 1`).
    pub revision: u64,
    /// Revision this envelope derives from (`0` for the initial write).
    pub parent_revision: u64,
    /// Symmetric key identifier used to seal this envelope.
    pub key_id: String,
    /// Standard base64-encoded 12-byte AEAD nonce.
    pub nonce: String,
    /// Standard base64-encoded AEAD ciphertext + 16-byte Poly1305 authentication tag.
    pub ciphertext: String,
    /// Lowercase hex SHA-256 digest of the plaintext payload.
    pub payload_sha256: String,
}

impl EncryptedSyncEnvelope {
    /// Compute the deterministic length-prefixed AAD bytes binding
    /// `(schema_version, namespace, node_id, epoch, revision, parent_revision, key_id)`.
    ///
    /// Length-prefixing prevents delimiter ambiguity or cross-field splicing attacks.
    #[must_use]
    pub fn canonical_aad(
        schema_version: &str,
        namespace: &str,
        node_id: &str,
        epoch: u64,
        revision: u64,
        parent_revision: u64,
        key_id: &str,
    ) -> Vec<u8> {
        let mut out = Vec::with_capacity(
            schema_version.len() + namespace.len() + node_id.len() + key_id.len() + 4 * 4 + 3 * 8,
        );
        push_lp(&mut out, schema_version.as_bytes());
        push_lp(&mut out, namespace.as_bytes());
        push_lp(&mut out, node_id.as_bytes());
        out.extend_from_slice(&epoch.to_be_bytes());
        out.extend_from_slice(&revision.to_be_bytes());
        out.extend_from_slice(&parent_revision.to_be_bytes());
        push_lp(&mut out, key_id.as_bytes());
        out
    }

    /// Return the canonical AAD bound to this envelope's metadata fields.
    #[must_use]
    pub fn aad(&self) -> Vec<u8> {
        Self::canonical_aad(
            &self.schema_version,
            &self.namespace,
            &self.node_id,
            self.epoch,
            self.revision,
            self.parent_revision,
            &self.key_id,
        )
    }

    /// Validate structural invariants on the envelope before crypto or storage operations.
    pub fn validate(&self) -> Result<()> {
        if self.schema_version != ENCRYPTED_SYNC_SCHEMA_VERSION {
            return Err(Error::Store(format!(
                "unsupported encrypted sync schema_version '{}' (expected '{ENCRYPTED_SYNC_SCHEMA_VERSION}')",
                self.schema_version
            )));
        }
        validate_namespace(&self.namespace)?;
        if self.node_id.trim().is_empty() {
            return Err(Error::Store("envelope node_id must not be empty".into()));
        }
        if self.key_id.trim().is_empty() {
            return Err(Error::Store("envelope key_id must not be empty".into()));
        }
        if self.revision == 0 {
            return Err(Error::Store("envelope revision must be >= 1".into()));
        }
        if self.parent_revision >= self.revision {
            return Err(Error::Store(format!(
                "envelope parent_revision ({}) must be strictly less than revision ({})",
                self.parent_revision, self.revision
            )));
        }
        if !is_valid_sha256_hex(&self.payload_sha256) {
            return Err(Error::Store(
                "envelope payload_sha256 must be 64 lowercase hex characters".into(),
            ));
        }
        let nonce_bytes = decode_base64("nonce", &self.nonce)?;
        if nonce_bytes.len() != SYNC_NONCE_BYTES {
            return Err(Error::Store(format!(
                "envelope nonce must decode to {SYNC_NONCE_BYTES} bytes, got {}",
                nonce_bytes.len()
            )));
        }
        let ct_bytes = decode_base64("ciphertext", &self.ciphertext)?;
        if ct_bytes.len() < 16 {
            return Err(Error::Store(
                "envelope ciphertext is shorter than the 16-byte authentication tag".into(),
            ));
        }
        Ok(())
    }
}

/// Symmetric key material held inside a [`SyncKeyring`].
#[derive(Clone)]
pub struct SyncKey {
    key_id: String,
    bytes: [u8; SYNC_KEY_BYTES],
}

impl std::fmt::Debug for SyncKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SyncKey")
            .field("key_id", &self.key_id)
            .field("bytes", &"<redacted>")
            .finish()
    }
}

impl SyncKey {
    /// Construct a new 256-bit [`SyncKey`] for `key_id`.
    pub fn new(key_id: impl Into<String>, bytes: [u8; SYNC_KEY_BYTES]) -> Result<Self> {
        let key_id = key_id.into();
        if key_id.trim().is_empty() {
            return Err(Error::Store("sync key_id must not be empty".into()));
        }
        Ok(Self { key_id, bytes })
    }

    /// Return the logical identifier of this key.
    #[must_use]
    pub fn key_id(&self) -> &str {
        &self.key_id
    }

    /// Return the raw 32-byte key material.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; SYNC_KEY_BYTES] {
        &self.bytes
    }
}

/// Collection of named symmetric keys supporting key rotation during decryption.
#[derive(Debug, Clone, Default)]
pub struct SyncKeyring {
    active_key_id: Option<String>,
    keys: BTreeMap<String, SyncKey>,
}

impl SyncKeyring {
    /// Create a keyring containing a single active key.
    #[must_use]
    pub fn with_active_key(key: SyncKey) -> Self {
        let id = key.key_id.clone();
        let mut keys = BTreeMap::new();
        keys.insert(id.clone(), key);
        Self {
            active_key_id: Some(id),
            keys,
        }
    }

    /// Insert a key into the keyring (optionally marking it active for new encryptions).
    pub fn insert(&mut self, key: SyncKey, make_active: bool) {
        let id = key.key_id.clone();
        self.keys.insert(id.clone(), key);
        if make_active || self.active_key_id.is_none() {
            self.active_key_id = Some(id);
        }
    }

    /// Return the active encryption key, if configured.
    pub fn active_key(&self) -> Result<&SyncKey> {
        let Some(id) = &self.active_key_id else {
            return Err(Error::Store(
                "sync keyring has no active encryption key".into(),
            ));
        };
        self.keys
            .get(id)
            .ok_or_else(|| Error::Store(format!("active sync key '{id}' not found in keyring")))
    }

    /// Look up a key by `key_id`.
    #[must_use]
    pub fn get(&self, key_id: &str) -> Option<&SyncKey> {
        self.keys.get(key_id)
    }
}

/// Metadata required to seal an [`EncryptedSyncEnvelope`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SealParams<'a> {
    pub namespace: &'a str,
    pub node_id: &'a str,
    pub epoch: u64,
    pub revision: u64,
    pub parent_revision: u64,
}

/// Seal `plaintext` using the keyring's active ChaCha20-Poly1305 key and a caller-supplied nonce.
pub fn seal_envelope_with_nonce(
    keyring: &SyncKeyring,
    params: &SealParams<'_>,
    plaintext: &[u8],
    nonce_bytes: [u8; SYNC_NONCE_BYTES],
) -> Result<EncryptedSyncEnvelope> {
    validate_namespace(params.namespace)?;
    if params.node_id.trim().is_empty() {
        return Err(Error::Store("envelope node_id must not be empty".into()));
    }
    if params.revision == 0 {
        return Err(Error::Store("envelope revision must be >= 1".into()));
    }
    if params.parent_revision >= params.revision {
        return Err(Error::Store(format!(
            "envelope parent_revision ({}) must be strictly less than revision ({})",
            params.parent_revision, params.revision
        )));
    }

    let key = keyring.active_key()?;
    let aad = EncryptedSyncEnvelope::canonical_aad(
        ENCRYPTED_SYNC_SCHEMA_VERSION,
        params.namespace,
        params.node_id,
        params.epoch,
        params.revision,
        params.parent_revision,
        key.key_id(),
    );

    let cipher = ChaCha20Poly1305::new(key.as_bytes().into());
    let nonce = Nonce::from_slice(&nonce_bytes);
    let ciphertext = cipher
        .encrypt(
            nonce,
            Payload {
                msg: plaintext,
                aad: &aad,
            },
        )
        .map_err(|_| Error::Store("AEAD encryption failed for encrypted sync envelope".into()))?;

    let envelope = EncryptedSyncEnvelope {
        schema_version: ENCRYPTED_SYNC_SCHEMA_VERSION.to_owned(),
        namespace: params.namespace.to_owned(),
        node_id: params.node_id.to_owned(),
        epoch: params.epoch,
        revision: params.revision,
        parent_revision: params.parent_revision,
        key_id: key.key_id().to_owned(),
        nonce: BASE64_STD.encode(nonce_bytes),
        ciphertext: BASE64_STD.encode(ciphertext),
        payload_sha256: sha256_hex(plaintext),
    };
    envelope.validate()?;
    Ok(envelope)
}

/// Seal `plaintext` using a fresh deterministic-safe random nonce derived from OS entropy.
pub fn seal_envelope(
    keyring: &SyncKeyring,
    params: &SealParams<'_>,
    plaintext: &[u8],
) -> Result<EncryptedSyncEnvelope> {
    let nonce = generate_nonce()?;
    seal_envelope_with_nonce(keyring, params, plaintext, nonce)
}

/// Decrypt and authenticate `envelope`, verifying AAD binding and plaintext SHA-256 digest.
///
/// Fails closed on any schema mismatch, missing key, invalid encoding, AEAD verification error,
/// cross-epoch/cross-namespace replay, or payload hash mismatch.
pub fn open_envelope(keyring: &SyncKeyring, envelope: &EncryptedSyncEnvelope) -> Result<Vec<u8>> {
    envelope.validate()?;

    let key = keyring.get(&envelope.key_id).ok_or_else(|| {
        Error::Store(format!(
            "unknown encryption key_id '{}' for namespace '{}'",
            envelope.key_id, envelope.namespace
        ))
    })?;

    let nonce_bytes = decode_base64("nonce", &envelope.nonce)?;
    let ciphertext = decode_base64("ciphertext", &envelope.ciphertext)?;
    let aad = envelope.aad();

    let cipher = ChaCha20Poly1305::new(key.as_bytes().into());
    let nonce = Nonce::from_slice(&nonce_bytes);
    let plaintext = cipher
        .decrypt(
            nonce,
            Payload {
                msg: &ciphertext,
                aad: &aad,
            },
        )
        .map_err(|_| {
            Error::Store(format!(
                "AEAD authentication failed for namespace '{}' epoch={} rev={}",
                envelope.namespace, envelope.epoch, envelope.revision
            ))
        })?;

    let computed_sha = sha256_hex(&plaintext);
    if !bool::from(
        computed_sha
            .as_bytes()
            .ct_eq(envelope.payload_sha256.as_bytes()),
    ) {
        return Err(Error::Store(format!(
            "payload_sha256 mismatch after decryption for namespace '{}' epoch={} rev={}",
            envelope.namespace, envelope.epoch, envelope.revision
        )));
    }

    Ok(plaintext)
}

/// Reason a compare-and-swap sync write was rejected with `409 Conflict`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CasConflictReason {
    /// Caller presented an epoch older than the store's active fencing epoch.
    StaleEpoch,
    /// Caller presented a revision older than the store's current head revision.
    StaleRevision,
    /// Caller's expected epoch/revision does not match the current head state.
    RevisionMismatch,
}

/// Structured `409 Conflict` payload returned when CAS fencing rejects a stale/zombie write.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CasConflict {
    /// Target sync namespace.
    pub namespace: String,
    /// Epoch expected by the caller.
    pub expected_epoch: u64,
    /// Revision expected by the caller.
    pub expected_revision: u64,
    /// Active fencing epoch currently held by the store.
    pub current_epoch: u64,
    /// Head revision currently committed in the store.
    pub current_revision: u64,
    /// Node ID that currently holds the active head/epoch.
    pub current_holder_node_id: String,
    /// Specific reason the CAS precondition failed.
    pub reason: CasConflictReason,
}

impl CasConflict {
    /// HTTP status code associated with a CAS fencing conflict (`409 Conflict`).
    #[must_use]
    pub const fn http_status(&self) -> u16 {
        HTTP_STATUS_CONFLICT
    }
}

impl std::fmt::Display for CasConflict {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "409 CAS conflict in namespace '{}' ({:?}): expected epoch={} rev={}, current epoch={} rev={} holder='{}'",
            self.namespace,
            self.reason,
            self.expected_epoch,
            self.expected_revision,
            self.current_epoch,
            self.current_revision,
            self.current_holder_node_id
        )
    }
}

/// Committed head metadata for a sync namespace.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SyncHead {
    pub namespace: String,
    pub epoch: u64,
    pub revision: u64,
    pub holder_node_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub payload_sha256: Option<String>,
}

/// Object-safe store abstraction supporting encrypted envelopes and `409 CAS` fencing.
pub trait CasSyncStore: Send + Sync {
    /// Read the current head metadata for `namespace`, or `None` if uninitialized.
    fn head(&self, namespace: &str) -> Result<Option<SyncHead>>;

    /// Fetch the current head [`EncryptedSyncEnvelope`] for `namespace`, if present.
    fn fetch_envelope(&self, namespace: &str) -> Result<Option<EncryptedSyncEnvelope>>;

    /// Atomically commit `envelope` only if the store's current `(epoch, revision)` matches
    /// `(expected_epoch, expected_revision)` and `envelope.epoch == expected_epoch` and
    /// `envelope.revision == expected_revision + 1` and `envelope.parent_revision == expected_revision`.
    ///
    /// Returns [`Error::CasConflict`] (HTTP `409 Conflict`) when a stale/zombie node attempts to
    /// write with an outdated epoch or revision.
    fn compare_and_swap(
        &self,
        envelope: &EncryptedSyncEnvelope,
        expected_epoch: u64,
        expected_revision: u64,
    ) -> Result<SyncHead>;

    /// Fence out any previous writer by advancing the namespace epoch to `expected_epoch + 1`
    /// under `new_holder_node_id` without discarding the committed revision/envelope.
    fn advance_epoch(
        &self,
        namespace: &str,
        new_holder_node_id: &str,
        expected_epoch: u64,
    ) -> Result<SyncHead>;
}

/// On-disk state persisted per namespace by [`LocalCasSyncStore`].
#[derive(Debug, Clone, Serialize, Deserialize)]
struct NamespaceRecord {
    head: SyncHead,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    envelope: Option<EncryptedSyncEnvelope>,
}

/// Standard POSIX filesystem implementation of [`CasSyncStore`].
///
/// Uses an advisory exclusive file lock (`File::lock`) plus an in-process mutex and
/// `NamedTempFile` atomic renames so concurrent threads and processes cannot corrupt head state.
#[derive(Debug)]
pub struct LocalCasSyncStore {
    root: PathBuf,
    in_process_lock: Mutex<()>,
}

impl LocalCasSyncStore {
    /// Create or open a [`LocalCasSyncStore`] rooted at `root`.
    pub fn new(root: impl Into<PathBuf>) -> Result<Self> {
        let root = root.into();
        fs::create_dir_all(&root).map_err(|source| Error::Io {
            path: root.clone(),
            source,
        })?;
        Ok(Self {
            root,
            in_process_lock: Mutex::new(()),
        })
    }

    /// Return the root directory path.
    #[must_use]
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Atomically read the namespace head and envelope under a single namespace lock,
    /// validating that the stored head and envelope match `namespace` and are mutually
    /// consistent (rejecting cross-namespace or stale-revision/payload replays).
    pub fn fetch_verified(
        &self,
        namespace: &str,
    ) -> Result<(Option<SyncHead>, Option<EncryptedSyncEnvelope>)> {
        self.with_locked_namespace(namespace, |ns_dir| {
            let Some(rec) = Self::read_record(ns_dir)? else {
                return Ok((None, None));
            };
            validate_head_and_envelope(namespace, &rec.head, rec.envelope.as_ref())?;
            Ok((Some(rec.head), rec.envelope))
        })
    }

    fn namespace_dir(&self, namespace: &str) -> Result<PathBuf> {
        validate_namespace(namespace)?;
        let mut dir = self.root.clone();
        for seg in namespace.split('/') {
            dir.push(seg);
        }
        Ok(dir)
    }

    fn with_locked_namespace<T>(
        &self,
        namespace: &str,
        f: impl FnOnce(&Path) -> Result<T>,
    ) -> Result<T> {
        let _mem_guard = self
            .in_process_lock
            .lock()
            .map_err(|_| Error::Store("LocalCasSyncStore mutex poisoned".into()))?;
        let ns_dir = self.namespace_dir(namespace)?;
        fs::create_dir_all(&ns_dir).map_err(|source| Error::Io {
            path: ns_dir.clone(),
            source,
        })?;
        let lock_path = ns_dir.join(".cas.lock");
        let lock_file = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .open(&lock_path)
            .map_err(|source| Error::Io {
                path: lock_path.clone(),
                source,
            })?;
        lock_file.lock().map_err(|source| Error::Io {
            path: lock_path.clone(),
            source,
        })?;
        let result = f(&ns_dir);
        let _ = lock_file.unlock();
        result
    }

    fn read_record(ns_dir: &Path) -> Result<Option<NamespaceRecord>> {
        let path = ns_dir.join("head.json");
        if !path.exists() {
            return Ok(None);
        }
        let bytes = fs::read(&path).map_err(|source| Error::Io {
            path: path.clone(),
            source,
        })?;
        let rec: NamespaceRecord = serde_json::from_slice(&bytes)?;
        Ok(Some(rec))
    }

    fn write_record(ns_dir: &Path, record: &NamespaceRecord) -> Result<()> {
        let path = ns_dir.join("head.json");
        let mut rendered = serde_json::to_vec_pretty(record)?;
        rendered.push(b'\n');
        atomic_write(&path, &rendered, Some(0o600))
    }

    fn archive_envelope(ns_dir: &Path, envelope: &EncryptedSyncEnvelope) -> Result<()> {
        let history_dir = ns_dir.join("history");
        let file = history_dir.join(format!("e{}-r{}.json", envelope.epoch, envelope.revision));
        let mut rendered = serde_json::to_vec_pretty(envelope)?;
        rendered.push(b'\n');
        atomic_write(&file, &rendered, Some(0o600))
    }
}

impl CasSyncStore for LocalCasSyncStore {
    fn head(&self, namespace: &str) -> Result<Option<SyncHead>> {
        self.with_locked_namespace(namespace, |ns_dir| {
            Ok(Self::read_record(ns_dir)?.map(|r| r.head))
        })
    }

    fn fetch_envelope(&self, namespace: &str) -> Result<Option<EncryptedSyncEnvelope>> {
        self.with_locked_namespace(namespace, |ns_dir| {
            Ok(Self::read_record(ns_dir)?.and_then(|r| r.envelope))
        })
    }

    fn compare_and_swap(
        &self,
        envelope: &EncryptedSyncEnvelope,
        expected_epoch: u64,
        expected_revision: u64,
    ) -> Result<SyncHead> {
        envelope.validate()?;
        self.with_locked_namespace(&envelope.namespace, |ns_dir| {
            let current = Self::read_record(ns_dir)?;
            let (cur_epoch, cur_rev, cur_holder) = match &current {
                Some(rec) => (
                    rec.head.epoch,
                    rec.head.revision,
                    rec.head.holder_node_id.clone(),
                ),
                None => (0, 0, "<uninitialized>".to_owned()),
            };

            if cur_epoch != expected_epoch {
                let reason = if expected_epoch < cur_epoch {
                    CasConflictReason::StaleEpoch
                } else {
                    CasConflictReason::RevisionMismatch
                };
                return Err(Error::CasConflict(CasConflict {
                    namespace: envelope.namespace.clone(),
                    expected_epoch,
                    expected_revision,
                    current_epoch: cur_epoch,
                    current_revision: cur_rev,
                    current_holder_node_id: cur_holder,
                    reason,
                }));
            }

            if cur_rev != expected_revision {
                let reason = if expected_revision < cur_rev {
                    CasConflictReason::StaleRevision
                } else {
                    CasConflictReason::RevisionMismatch
                };
                return Err(Error::CasConflict(CasConflict {
                    namespace: envelope.namespace.clone(),
                    expected_epoch,
                    expected_revision,
                    current_epoch: cur_epoch,
                    current_revision: cur_rev,
                    current_holder_node_id: cur_holder,
                    reason,
                }));
            }

            if envelope.epoch != expected_epoch {
                return Err(Error::CasConflict(CasConflict {
                    namespace: envelope.namespace.clone(),
                    expected_epoch,
                    expected_revision,
                    current_epoch: cur_epoch,
                    current_revision: cur_rev,
                    current_holder_node_id: cur_holder,
                    reason: if envelope.epoch < cur_epoch {
                        CasConflictReason::StaleEpoch
                    } else {
                        CasConflictReason::RevisionMismatch
                    },
                }));
            }

            if envelope.parent_revision != expected_revision
                || envelope.revision != expected_revision + 1
            {
                return Err(Error::CasConflict(CasConflict {
                    namespace: envelope.namespace.clone(),
                    expected_epoch,
                    expected_revision,
                    current_epoch: cur_epoch,
                    current_revision: cur_rev,
                    current_holder_node_id: cur_holder,
                    reason: CasConflictReason::RevisionMismatch,
                }));
            }

            let new_head = SyncHead {
                namespace: envelope.namespace.clone(),
                epoch: envelope.epoch,
                revision: envelope.revision,
                holder_node_id: envelope.node_id.clone(),
                payload_sha256: Some(envelope.payload_sha256.clone()),
            };
            let record = NamespaceRecord {
                head: new_head.clone(),
                envelope: Some(envelope.clone()),
            };
            Self::archive_envelope(ns_dir, envelope)?;
            Self::write_record(ns_dir, &record)?;
            Ok(new_head)
        })
    }

    fn advance_epoch(
        &self,
        namespace: &str,
        new_holder_node_id: &str,
        expected_epoch: u64,
    ) -> Result<SyncHead> {
        if new_holder_node_id.trim().is_empty() {
            return Err(Error::Store("new_holder_node_id must not be empty".into()));
        }
        self.with_locked_namespace(namespace, |ns_dir| {
            let current = Self::read_record(ns_dir)?;
            let (cur_epoch, cur_rev, cur_holder, existing_env, existing_sha) = match current {
                Some(rec) => (
                    rec.head.epoch,
                    rec.head.revision,
                    rec.head.holder_node_id,
                    rec.envelope,
                    rec.head.payload_sha256,
                ),
                None => (0, 0, "<uninitialized>".to_owned(), None, None),
            };

            if cur_epoch != expected_epoch {
                return Err(Error::CasConflict(CasConflict {
                    namespace: namespace.to_owned(),
                    expected_epoch,
                    expected_revision: cur_rev,
                    current_epoch: cur_epoch,
                    current_revision: cur_rev,
                    current_holder_node_id: cur_holder,
                    reason: if expected_epoch < cur_epoch {
                        CasConflictReason::StaleEpoch
                    } else {
                        CasConflictReason::RevisionMismatch
                    },
                }));
            }

            let new_head = SyncHead {
                namespace: namespace.to_owned(),
                epoch: cur_epoch + 1,
                revision: cur_rev,
                holder_node_id: new_holder_node_id.to_owned(),
                payload_sha256: existing_sha,
            };
            let record = NamespaceRecord {
                head: new_head.clone(),
                envelope: existing_env,
            };
            Self::write_record(ns_dir, &record)?;
            Ok(new_head)
        })
    }
}

/// Result of a deterministic 3-way rebase merge attempt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RebaseMergeResult {
    /// Local and remote mutations merged cleanly with zero data loss.
    Clean(Vec<u8>),
    /// Conflicting keys/hunks detected; caller must preserve both sides and resolve explicitly.
    Conflict {
        merged: Vec<u8>,
        conflict_paths: Vec<String>,
    },
}

/// Outcome of [`sync_with_rebase`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RebaseSyncOutcome {
    /// Encrypted envelope committed cleanly via CAS.
    Committed {
        head: SyncHead,
        payload: Vec<u8>,
        attempts: usize,
        rebased: bool,
    },
    /// A `409 CAS` conflict occurred whose fetched remote state conflicted with local edits.
    ///
    /// Neither remote head nor local mutations are dropped or overwritten.
    NeedsResolution {
        conflict: CasConflict,
        remote_head: SyncHead,
        remote_payload: Vec<u8>,
        local_payload: Vec<u8>,
        merged_payload: Vec<u8>,
        conflict_paths: Vec<String>,
    },
}

/// Built-in deterministic JSON 3-way merge adapter for [`sync_with_rebase`].
pub fn rebase_json_payload(base: &[u8], remote: &[u8], local: &[u8]) -> Result<RebaseMergeResult> {
    let base_str = std::str::from_utf8(base)
        .map_err(|err| Error::Store(format!("base payload is not valid UTF-8 JSON: {err}")))?;
    let remote_str = std::str::from_utf8(remote)
        .map_err(|err| Error::Store(format!("remote payload is not valid UTF-8 JSON: {err}")))?;
    let local_str = std::str::from_utf8(local)
        .map_err(|err| Error::Store(format!("local payload is not valid UTF-8 JSON: {err}")))?;
    let outcome = merge_json_str(base_str, remote_str, local_str)?;
    if outcome.is_clean() {
        Ok(RebaseMergeResult::Clean(outcome.merged.into_bytes()))
    } else {
        Ok(RebaseMergeResult::Conflict {
            merged: outcome.merged.into_bytes(),
            conflict_paths: outcome.conflict_paths,
        })
    }
}

/// Built-in deterministic line-based 3-way merge adapter for [`sync_with_rebase`].
pub fn rebase_lines_payload(base: &[u8], remote: &[u8], local: &[u8]) -> Result<RebaseMergeResult> {
    let base_str = std::str::from_utf8(base)
        .map_err(|err| Error::Store(format!("base payload is not valid UTF-8 text: {err}")))?;
    let remote_str = std::str::from_utf8(remote)
        .map_err(|err| Error::Store(format!("remote payload is not valid UTF-8 text: {err}")))?;
    let local_str = std::str::from_utf8(local)
        .map_err(|err| Error::Store(format!("local payload is not valid UTF-8 text: {err}")))?;
    match merge_lines(base_str, remote_str, local_str) {
        MergeOutcome::Clean(merged) => Ok(RebaseMergeResult::Clean(merged.into_bytes())),
        MergeOutcome::Conflict {
            merged,
            conflict_count,
        } => Ok(RebaseMergeResult::Conflict {
            merged: merged.into_bytes(),
            conflict_paths: (0..conflict_count).map(|i| format!("hunk:{i}")).collect(),
        }),
    }
}

/// Push `local_payload` using CAS fencing with deterministic zero-data-loss fetch-and-rebase.
///
/// On `409 Conflict`, fetches the remote head envelope, authenticates and decrypts it, runs
/// `merger(base, remote, local)`, and either retries CAS on a clean rebase or returns
/// [`RebaseSyncOutcome::NeedsResolution`] preserving all payloads without overwriting remote head.
#[allow(clippy::too_many_arguments)]
pub fn sync_with_rebase(
    store: &dyn CasSyncStore,
    keyring: &SyncKeyring,
    namespace: &str,
    node_id: &str,
    base_payload: &[u8],
    local_payload: &[u8],
    expected_epoch: u64,
    expected_revision: u64,
    max_retries: usize,
    merger: impl Fn(&[u8], &[u8], &[u8]) -> Result<RebaseMergeResult>,
) -> Result<RebaseSyncOutcome> {
    let mut cur_base = base_payload.to_vec();
    let mut cur_local = local_payload.to_vec();
    let mut cur_epoch = expected_epoch;
    let mut cur_rev = expected_revision;
    let mut rebased = false;

    for attempt in 1..=max_retries.saturating_add(1) {
        let envelope = seal_envelope(
            keyring,
            &SealParams {
                namespace,
                node_id,
                epoch: cur_epoch,
                revision: cur_rev + 1,
                parent_revision: cur_rev,
            },
            &cur_local,
        )?;

        match store.compare_and_swap(&envelope, cur_epoch, cur_rev) {
            Ok(head) => {
                return Ok(RebaseSyncOutcome::Committed {
                    head,
                    payload: cur_local,
                    attempts: attempt,
                    rebased,
                });
            }
            Err(Error::CasConflict(conflict)) => {
                validate_conflict_progress(namespace, cur_epoch, cur_rev, &conflict)?;

                if attempt > max_retries {
                    let remote_head = store.head(namespace)?.unwrap_or(SyncHead {
                        namespace: namespace.to_owned(),
                        epoch: conflict.current_epoch,
                        revision: conflict.current_revision,
                        holder_node_id: conflict.current_holder_node_id.clone(),
                        payload_sha256: None,
                    });
                    let remote_payload = match store.fetch_envelope(namespace)? {
                        Some(remote_env) => {
                            validate_fetched_envelope(
                                namespace,
                                cur_epoch,
                                cur_rev,
                                &conflict,
                                &remote_env,
                            )?;
                            open_envelope(keyring, &remote_env)?
                        }
                        None if conflict.current_revision == 0 => Vec::new(),
                        None => {
                            return Err(Error::Store(format!(
                                "CAS store reported revision {} for namespace '{namespace}' without a readable envelope",
                                conflict.current_revision
                            )));
                        }
                    };
                    return Ok(RebaseSyncOutcome::NeedsResolution {
                        conflict,
                        remote_head,
                        remote_payload,
                        local_payload: cur_local.clone(),
                        merged_payload: cur_local,
                        conflict_paths: vec!["<retry_budget_exhausted>".to_owned()],
                    });
                }

                let Some(remote_env) = store.fetch_envelope(namespace)? else {
                    if cur_rev != 0 || conflict.current_revision != 0 {
                        return Err(Error::Store(format!(
                            "CAS store missing envelope for namespace '{namespace}' at expected rev={cur_rev}, store rev={}",
                            conflict.current_revision
                        )));
                    }
                    // Epoch advanced before any envelope existed; adopt new epoch and retry.
                    cur_epoch = conflict.current_epoch;
                    cur_rev = 0;
                    rebased = true;
                    continue;
                };
                validate_fetched_envelope(namespace, cur_epoch, cur_rev, &conflict, &remote_env)?;
                let remote_payload = open_envelope(keyring, &remote_env)?;
                let next_epoch = conflict.current_epoch.max(remote_env.epoch);
                let next_rev = remote_env.revision;
                let remote_head = SyncHead {
                    namespace: remote_env.namespace.clone(),
                    epoch: next_epoch,
                    revision: next_rev,
                    holder_node_id: conflict.current_holder_node_id.clone(),
                    payload_sha256: Some(remote_env.payload_sha256.clone()),
                };

                match merger(&cur_base, &remote_payload, &cur_local)? {
                    RebaseMergeResult::Clean(merged) => {
                        cur_base = remote_payload;
                        cur_local = merged;
                        cur_epoch = next_epoch;
                        cur_rev = next_rev;
                        rebased = true;
                    }
                    RebaseMergeResult::Conflict {
                        merged,
                        conflict_paths,
                    } => {
                        return Ok(RebaseSyncOutcome::NeedsResolution {
                            conflict,
                            remote_head,
                            remote_payload,
                            local_payload: cur_local,
                            merged_payload: merged,
                            conflict_paths,
                        });
                    }
                }
            }
            Err(other) => return Err(other),
        }
    }

    Err(Error::Store(format!(
        "sync_with_rebase exhausted retries for namespace '{namespace}'"
    )))
}

/// Validate a logical sync namespace identifier.
pub fn validate_namespace(namespace: &str) -> Result<()> {
    if namespace.is_empty() || namespace.len() > 256 {
        return Err(Error::Store(
            "sync namespace must be between 1 and 256 bytes".into(),
        ));
    }
    if namespace.starts_with('/') || namespace.ends_with('/') {
        return Err(Error::Store(format!(
            "sync namespace '{namespace}' must not have leading or trailing '/'"
        )));
    }
    for seg in namespace.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." {
            return Err(Error::Store(format!(
                "sync namespace '{namespace}' contains invalid segment '{seg}'"
            )));
        }
        if !seg
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
        {
            return Err(Error::Store(format!(
                "sync namespace '{namespace}' contains disallowed characters in segment '{seg}'"
            )));
        }
    }
    Ok(())
}

fn push_lp(out: &mut Vec<u8>, bytes: &[u8]) {
    let len = bytes.len() as u32;
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(bytes);
}

fn decode_base64(field: &str, value: &str) -> Result<Vec<u8>> {
    BASE64_STD
        .decode(value)
        .map_err(|err| Error::Store(format!("invalid base64 in envelope field '{field}': {err}")))
}

fn is_valid_sha256_hex(input: &str) -> bool {
    input.len() == 64
        && input
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Validate that a `409 CAS` conflict represents strict forward progress by the store
/// relative to the caller's `(cur_epoch, cur_rev)`.
///
/// Fails closed if the store is behind the caller (which would otherwise risk rolling back
/// committed revisions or silently dropping local mutations) or if the namespace mismatches.
fn validate_conflict_progress(
    namespace: &str,
    cur_epoch: u64,
    cur_rev: u64,
    conflict: &CasConflict,
) -> Result<()> {
    if conflict.namespace != namespace {
        return Err(Error::Store(format!(
            "CAS conflict namespace mismatch: expected '{namespace}', got '{}'",
            conflict.namespace
        )));
    }
    if conflict.current_epoch < cur_epoch || conflict.current_revision < cur_rev {
        return Err(Error::Store(format!(
            "CAS store is behind caller for namespace '{namespace}': caller at epoch={cur_epoch} rev={cur_rev}, store at epoch={} rev={} (refusing to drop mutations or roll back state)",
            conflict.current_epoch, conflict.current_revision
        )));
    }
    if conflict.current_epoch == cur_epoch && conflict.current_revision == cur_rev {
        return Err(Error::Store(format!(
            "CAS store reported conflict for namespace '{namespace}' without advancing epoch={cur_epoch} rev={cur_rev}"
        )));
    }
    Ok(())
}

/// Enforce strict namespace match and monotone `(epoch, revision)` invariants on an envelope
/// fetched from the store during rebase, preventing cross-namespace or stale-envelope replay.
fn validate_fetched_envelope(
    namespace: &str,
    cur_epoch: u64,
    cur_rev: u64,
    conflict: &CasConflict,
    remote_env: &EncryptedSyncEnvelope,
) -> Result<()> {
    if remote_env.namespace != namespace {
        return Err(Error::Store(format!(
            "replayed envelope namespace mismatch during rebase: expected '{namespace}', got '{}'",
            remote_env.namespace
        )));
    }
    if remote_env.revision < cur_rev || remote_env.revision < conflict.current_revision {
        return Err(Error::Store(format!(
            "replayed envelope revision {} is behind expected rev={cur_rev} / conflict rev={} for namespace '{namespace}'",
            remote_env.revision, conflict.current_revision
        )));
    }
    // `advance_epoch` preserves the previously committed envelope without re-sealing it,
    // so after multiple failovers without an intervening write, `remote_env.epoch` can
    // legitimately be lower than `cur_epoch` when `remote_env.revision == cur_rev`.
    // At any strictly newer revision, the envelope must come from `>= cur_epoch`.
    if remote_env.revision > cur_rev && remote_env.epoch < cur_epoch {
        return Err(Error::Store(format!(
            "replayed envelope epoch {} is behind caller epoch {cur_epoch} at newer rev={} for namespace '{namespace}'",
            remote_env.epoch, remote_env.revision
        )));
    }
    Ok(())
}

/// Validate that a stored `(head, envelope)` pair read atomically for `namespace` is
/// self-consistent and not a cross-namespace or stale-revision replay.
fn validate_head_and_envelope(
    namespace: &str,
    head: &SyncHead,
    envelope: Option<&EncryptedSyncEnvelope>,
) -> Result<()> {
    if head.namespace != namespace {
        return Err(Error::Store(format!(
            "stored head namespace mismatch: expected '{namespace}', got '{}'",
            head.namespace
        )));
    }
    match envelope {
        Some(env) => {
            env.validate()?;
            if env.namespace != namespace {
                return Err(Error::Store(format!(
                    "replayed envelope namespace mismatch: expected '{namespace}', got '{}'",
                    env.namespace
                )));
            }
            if env.revision != head.revision {
                return Err(Error::Store(format!(
                    "replayed envelope revision {} does not match head revision {} for namespace '{namespace}'",
                    env.revision, head.revision
                )));
            }
            if env.epoch > head.epoch {
                return Err(Error::Store(format!(
                    "envelope epoch {} exceeds head epoch {} for namespace '{namespace}'",
                    env.epoch, head.epoch
                )));
            }
            match head.payload_sha256.as_deref() {
                Some(expected_sha) if expected_sha == env.payload_sha256 => {}
                Some(expected_sha) => {
                    return Err(Error::Store(format!(
                        "replayed envelope payload_sha256 '{}' does not match head '{}' for namespace '{namespace}'",
                        env.payload_sha256, expected_sha
                    )));
                }
                None => {
                    return Err(Error::Store(format!(
                        "stored head for namespace '{namespace}' is missing payload_sha256 for revision {}",
                        head.revision
                    )));
                }
            }
        }
        None if head.revision > 0 => {
            return Err(Error::Store(format!(
                "stored head for namespace '{namespace}' reports revision {} without an envelope",
                head.revision
            )));
        }
        None => {}
    }
    Ok(())
}

/// Generate a 96-bit nonce from the platform's cryptographic OS RNG (`OsRng` / `getrandom`)
/// on all platforms.
fn generate_nonce() -> Result<[u8; SYNC_NONCE_BYTES]> {
    use chacha20poly1305::aead::OsRng;
    use chacha20poly1305::aead::rand_core::RngCore as _;

    let mut nonce = [0u8; SYNC_NONCE_BYTES];
    OsRng.try_fill_bytes(&mut nonce).map_err(|err| {
        Error::Store(format!(
            "OS cryptographic RNG failed to generate AEAD nonce: {err}"
        ))
    })?;
    Ok(nonce)
}

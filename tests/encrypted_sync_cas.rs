use std::fs;
use std::path::PathBuf;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STD;
use serde_json::{Value, json};
use tempfile::tempdir;

use agent_dots::sync::{
    CasConflictReason, CasSyncStore, ENCRYPTED_SYNC_SCHEMA_VERSION, HTTP_STATUS_CONFLICT,
    LocalCasSyncStore, RebaseSyncOutcome, SYNC_KEY_BYTES, SYNC_NONCE_BYTES, SealParams, SyncKey,
    SyncKeyring, open_envelope, rebase_json_payload, rebase_lines_payload, seal_envelope,
    seal_envelope_with_nonce, sync_with_rebase,
};
use agent_dots::{DotsClient, Error, exit_code};

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn test_keyring(key_id: &str, seed: u8) -> SyncKeyring {
    let key = SyncKey::new(key_id, [seed; SYNC_KEY_BYTES])
        .unwrap_or_else(|err| panic!("failed to construct SyncKey: {err}"));
    SyncKeyring::with_active_key(key)
}

#[test]
fn encrypted_sync_schema_is_well_formed_draft_2020_12() {
    let schema_path = repo_root().join("schemas/encrypted-sync-v1.schema.json");
    let raw = fs::read_to_string(&schema_path)
        .unwrap_or_else(|err| panic!("failed to read {}: {err}", schema_path.display()));
    let schema: Value =
        serde_json::from_str(&raw).unwrap_or_else(|err| panic!("invalid JSON schema: {err}"));

    assert_eq!(
        schema.get("$schema").and_then(Value::as_str),
        Some("https://json-schema.org/draft/2020-12/schema")
    );
    assert_eq!(
        schema.get("$ref").and_then(Value::as_str),
        Some("#/$defs/EncryptedSyncEnvelope")
    );

    let defs = schema
        .get("$defs")
        .and_then(Value::as_object)
        .unwrap_or_else(|| panic!("schema missing $defs"));
    let env_props = defs["EncryptedSyncEnvelope"]
        .get("properties")
        .and_then(Value::as_object)
        .unwrap_or_else(|| panic!("EncryptedSyncEnvelope missing properties"));

    let keyring = test_keyring("k-schema-1", 0x11);
    let env = seal_envelope_with_nonce(
        &keyring,
        &SealParams {
            namespace: "team/default",
            node_id: "node-a",
            epoch: 0,
            revision: 1,
            parent_revision: 0,
        },
        br#"{"theme":"dark"}"#,
        [0x22; SYNC_NONCE_BYTES],
    )
    .unwrap_or_else(|err| panic!("seal failed: {err}"));

    let serialized =
        serde_json::to_value(&env).unwrap_or_else(|err| panic!("serialize failed: {err}"));
    let obj = serialized
        .as_object()
        .unwrap_or_else(|| panic!("envelope must serialize to JSON object"));

    for key in [
        "schema_version",
        "namespace",
        "node_id",
        "epoch",
        "revision",
        "parent_revision",
        "key_id",
        "nonce",
        "ciphertext",
        "payload_sha256",
    ] {
        assert!(env_props.contains_key(key), "schema missing field '{key}'");
        assert!(
            obj.contains_key(key),
            "serialized envelope missing field '{key}'"
        );
    }
    assert_eq!(obj["schema_version"], ENCRYPTED_SYNC_SCHEMA_VERSION);
    assert!(defs.contains_key("CasConflict"));
}

#[test]
fn encrypt_decrypt_roundtrip_and_aad_ciphertext_tamper_rejection() {
    let keyring = test_keyring("k-prod-1", 0x42);
    let wrong_keyring = test_keyring("k-prod-1", 0x43);
    let plaintext = br#"{"node":"hq0","settings":{"mode":"strict"}}"#;

    let env = seal_envelope(
        &keyring,
        &SealParams {
            namespace: "workspace/prod",
            node_id: "hq0",
            epoch: 2,
            revision: 5,
            parent_revision: 4,
        },
        plaintext,
    )
    .unwrap_or_else(|err| panic!("seal failed: {err}"));

    // Round-trip succeeds with matching keyring and untouched metadata.
    let decrypted =
        open_envelope(&keyring, &env).unwrap_or_else(|err| panic!("open failed: {err}"));
    assert_eq!(decrypted, plaintext);

    // Wrong key fails closed.
    assert!(open_envelope(&wrong_keyring, &env).is_err());

    // Tampered ciphertext byte fails closed.
    let mut ct = BASE64_STD
        .decode(&env.ciphertext)
        .unwrap_or_else(|err| panic!("decode ciphertext: {err}"));
    ct[0] ^= 0x01;
    let mut bad_ct = env.clone();
    bad_ct.ciphertext = BASE64_STD.encode(ct);
    assert!(open_envelope(&keyring, &bad_ct).is_err());

    // Tampered nonce fails closed.
    let mut nonce = BASE64_STD
        .decode(&env.nonce)
        .unwrap_or_else(|err| panic!("decode nonce: {err}"));
    nonce[0] ^= 0x80;
    let mut bad_nonce = env.clone();
    bad_nonce.nonce = BASE64_STD.encode(nonce);
    assert!(open_envelope(&keyring, &bad_nonce).is_err());

    // Cross-namespace replay fails closed (AAD mismatch).
    let mut bad_ns = env.clone();
    bad_ns.namespace = "workspace/other".to_owned();
    assert!(open_envelope(&keyring, &bad_ns).is_err());

    // Cross-epoch replay fails closed (AAD mismatch).
    let mut bad_epoch = env.clone();
    bad_epoch.epoch = env.epoch + 1;
    assert!(open_envelope(&keyring, &bad_epoch).is_err());

    // Cross-revision replay fails closed (AAD mismatch).
    let mut bad_rev = env.clone();
    bad_rev.revision = env.revision + 1;
    assert!(open_envelope(&keyring, &bad_rev).is_err());

    // key_id tampering fails closed.
    let mut bad_key_id = env.clone();
    bad_key_id.key_id = "k-other".to_owned();
    assert!(open_envelope(&keyring, &bad_key_id).is_err());

    // node_id tampering fails closed (AAD mismatch).
    let mut bad_node_id = env.clone();
    bad_node_id.node_id = "hq1-spoofed".to_owned();
    assert!(open_envelope(&keyring, &bad_node_id).is_err());

    // parent_revision tampering fails closed (still < revision so only AAD catches it).
    let mut bad_parent_rev = env.clone();
    bad_parent_rev.parent_revision = env.parent_revision - 1;
    assert!(open_envelope(&keyring, &bad_parent_rev).is_err());

    // schema_version tampering fails closed.
    let mut bad_schema = env.clone();
    bad_schema.schema_version = "encrypted-sync-v2".to_owned();
    assert!(open_envelope(&keyring, &bad_schema).is_err());

    // payload_sha256 tampering fails closed.
    let mut bad_sha = env;
    bad_sha.payload_sha256 = "0".repeat(64);
    assert!(open_envelope(&keyring, &bad_sha).is_err());
}

#[test]
fn two_healthy_nodes_sync_sequentially_cleanly() {
    let dir = tempdir().unwrap_or_else(|err| panic!("tempdir failed: {err}"));
    let node_a_store =
        LocalCasSyncStore::new(dir.path()).unwrap_or_else(|err| panic!("open store A: {err}"));
    let node_b_store =
        LocalCasSyncStore::new(dir.path()).unwrap_or_else(|err| panic!("open store B: {err}"));
    let keyring = test_keyring("k-cluster-1", 0x55);
    let ns = "ergon/config";

    let client = DotsClient::new();

    // Node A writes rev 1 (epoch 0).
    let env1 = client
        .encrypt_sync_envelope(
            &keyring,
            &SealParams {
                namespace: ns,
                node_id: "node-a",
                epoch: 0,
                revision: 1,
                parent_revision: 0,
            },
            br#"{"a":1}"#,
        )
        .unwrap_or_else(|err| panic!("encrypt env1: {err}"));
    let head1 = client
        .cas_push_encrypted(&node_a_store, &env1, 0, 0)
        .unwrap_or_else(|err| panic!("push env1: {err}"));
    assert_eq!(head1.epoch, 0);
    assert_eq!(head1.revision, 1);
    assert_eq!(head1.holder_node_id, "node-a");

    // Node B fetches head 1, decrypts it, and pushes rev 2 cleanly.
    let fetched = node_b_store
        .fetch_envelope(ns)
        .unwrap_or_else(|err| panic!("fetch env1: {err}"))
        .unwrap_or_else(|| panic!("expected envelope for rev 1"));
    assert_eq!(
        client
            .decrypt_sync_envelope(&keyring, &fetched)
            .unwrap_or_else(|err| panic!("decrypt env1: {err}")),
        br#"{"a":1}"#
    );

    let env2 = client
        .encrypt_sync_envelope(
            &keyring,
            &SealParams {
                namespace: ns,
                node_id: "node-b",
                epoch: 0,
                revision: 2,
                parent_revision: 1,
            },
            br#"{"a":1,"b":2}"#,
        )
        .unwrap_or_else(|err| panic!("encrypt env2: {err}"));
    let head2 = client
        .cas_push_encrypted(&node_b_store, &env2, 0, 1)
        .unwrap_or_else(|err| panic!("push env2: {err}"));
    assert_eq!(head2.epoch, 0);
    assert_eq!(head2.revision, 2);
    assert_eq!(head2.holder_node_id, "node-b");
}

#[test]
fn partitioned_zombie_node_gets_409_cas_without_corrupting_head() {
    let dir = tempdir().unwrap_or_else(|err| panic!("tempdir failed: {err}"));
    let store =
        LocalCasSyncStore::new(dir.path()).unwrap_or_else(|err| panic!("open store: {err}"));
    let keyring = test_keyring("k-chaos-07", 0x77);
    let ns = "chaos/e2e-07";

    // Initial write by node-a at epoch=0, rev=1.
    let env1 = seal_envelope(
        &keyring,
        &SealParams {
            namespace: ns,
            node_id: "node-a",
            epoch: 0,
            revision: 1,
            parent_revision: 0,
        },
        br#"{"holder":"node-a","step":1}"#,
    )
    .unwrap_or_else(|err| panic!("seal env1: {err}"));
    store
        .compare_and_swap(&env1, 0, 0)
        .unwrap_or_else(|err| panic!("push env1: {err}"));

    // node-a is partitioned! node-b takes over by advancing the fencing epoch to 1.
    let fenced_head = store
        .advance_epoch(ns, "node-b", 0)
        .unwrap_or_else(|err| panic!("advance_epoch: {err}"));
    assert_eq!(fenced_head.epoch, 1);
    assert_eq!(fenced_head.revision, 1);
    assert_eq!(fenced_head.holder_node_id, "node-b");

    // node-b advances state to epoch=1, rev=2.
    let env2 = seal_envelope(
        &keyring,
        &SealParams {
            namespace: ns,
            node_id: "node-b",
            epoch: 1,
            revision: 2,
            parent_revision: 1,
        },
        br#"{"holder":"node-b","step":2}"#,
    )
    .unwrap_or_else(|err| panic!("seal env2: {err}"));
    let head2 = store
        .compare_and_swap(&env2, 1, 1)
        .unwrap_or_else(|err| panic!("push env2: {err}"));
    assert_eq!(head2.epoch, 1);
    assert_eq!(head2.revision, 2);

    // Zombie node-a wakes up and tries to write with stale epoch=0, rev=1.
    let zombie_env = seal_envelope(
        &keyring,
        &SealParams {
            namespace: ns,
            node_id: "node-a",
            epoch: 0,
            revision: 2,
            parent_revision: 1,
        },
        br#"{"holder":"zombie-node-a","corrupt":true}"#,
    )
    .unwrap_or_else(|err| panic!("seal zombie: {err}"));

    let err = match store.compare_and_swap(&zombie_env, 0, 1) {
        Err(err) => err,
        Ok(head) => panic!("zombie write with stale epoch must fail with 409 CAS, got {head:?}"),
    };
    assert_eq!(err.exit_code(), exit_code::DRIFT_OR_CONFLICT);
    let conflict = err
        .as_cas_conflict()
        .unwrap_or_else(|| panic!("expected Error::CasConflict, got {err:?}"));
    assert_eq!(conflict.http_status(), HTTP_STATUS_CONFLICT);
    assert_eq!(conflict.reason, CasConflictReason::StaleEpoch);
    assert_eq!(conflict.current_epoch, 1);
    assert_eq!(conflict.current_revision, 2);
    assert_eq!(conflict.current_holder_node_id, "node-b");

    // Even if zombie knows epoch=1 but has stale rev=1, it still gets 409 StaleRevision.
    let zombie_stale_rev = seal_envelope(
        &keyring,
        &SealParams {
            namespace: ns,
            node_id: "node-a",
            epoch: 1,
            revision: 2,
            parent_revision: 1,
        },
        br#"{"holder":"zombie-node-a","stale_rev":true}"#,
    )
    .unwrap_or_else(|err| panic!("seal zombie stale rev: {err}"));
    let err_rev = match store.compare_and_swap(&zombie_stale_rev, 1, 1) {
        Err(err) => err,
        Ok(head) => panic!("zombie write with stale revision must fail with 409 CAS, got {head:?}"),
    };
    let conflict_rev = err_rev
        .as_cas_conflict()
        .unwrap_or_else(|| panic!("expected Error::CasConflict, got {err_rev:?}"));
    assert_eq!(conflict_rev.reason, CasConflictReason::StaleRevision);
    assert_eq!(conflict_rev.current_epoch, 1);
    assert_eq!(conflict_rev.current_revision, 2);
    assert_eq!(conflict_rev.current_holder_node_id, "node-b");

    // Verify head state is completely intact and uncorrupted.
    let intact = store
        .fetch_envelope(ns)
        .unwrap_or_else(|err| panic!("fetch intact: {err}"))
        .unwrap_or_else(|| panic!("expected intact envelope"));
    assert_eq!(intact.epoch, 1);
    assert_eq!(intact.revision, 2);
    assert_eq!(intact.node_id, "node-b");
    let intact_pt =
        open_envelope(&keyring, &intact).unwrap_or_else(|err| panic!("open intact: {err}"));
    assert_eq!(intact_pt, br#"{"holder":"node-b","step":2}"#);
}

#[test]
fn zero_data_loss_rebase_merges_disjoint_edits_after_409_cas() {
    let dir = tempdir().unwrap_or_else(|err| panic!("tempdir failed: {err}"));
    let store =
        LocalCasSyncStore::new(dir.path()).unwrap_or_else(|err| panic!("open store: {err}"));
    let keyring = test_keyring("k-rebase-1", 0x99);
    let ns = "workspace/rebase-clean";

    let base = br#"{"alpha":1,"beta":1,"gamma":1}"#;
    let remote = br#"{"alpha":1,"beta":2,"gamma":1}"#;
    let local = br#"{"alpha":1,"beta":1,"gamma":3}"#;

    // Seed base at rev 1 (epoch 0).
    let env1 = seal_envelope(
        &keyring,
        &SealParams {
            namespace: ns,
            node_id: "node-a",
            epoch: 0,
            revision: 1,
            parent_revision: 0,
        },
        base,
    )
    .unwrap_or_else(|err| panic!("seal base: {err}"));
    store
        .compare_and_swap(&env1, 0, 0)
        .unwrap_or_else(|err| panic!("push base: {err}"));

    // node-b advances epoch to 1 and commits remote edit at rev 2.
    store
        .advance_epoch(ns, "node-b", 0)
        .unwrap_or_else(|err| panic!("advance_epoch: {err}"));
    let env2 = seal_envelope(
        &keyring,
        &SealParams {
            namespace: ns,
            node_id: "node-b",
            epoch: 1,
            revision: 2,
            parent_revision: 1,
        },
        remote,
    )
    .unwrap_or_else(|err| panic!("seal remote: {err}"));
    store
        .compare_and_swap(&env2, 1, 1)
        .unwrap_or_else(|err| panic!("push remote: {err}"));

    // node-a wakes up with stale (epoch=0, rev=1) and disjoint local change `gamma: 3`.
    let outcome = sync_with_rebase(
        &store,
        &keyring,
        ns,
        "node-a",
        base,
        local,
        0,
        1,
        3,
        rebase_json_payload,
    )
    .unwrap_or_else(|err| panic!("sync_with_rebase failed: {err}"));

    match outcome {
        RebaseSyncOutcome::Committed {
            head,
            payload,
            attempts,
            rebased,
        } => {
            assert!(rebased);
            assert_eq!(attempts, 2);
            assert_eq!(head.epoch, 1);
            assert_eq!(head.revision, 3);
            let parsed: Value = serde_json::from_slice(&payload)
                .unwrap_or_else(|err| panic!("invalid merged JSON: {err}"));
            assert_eq!(parsed, json!({ "alpha": 1, "beta": 2, "gamma": 3 }));
        }
        other => panic!("expected Committed after clean rebase, got {other:?}"),
    }
}

#[test]
fn zero_data_loss_rebase_preserves_both_sides_on_true_conflict() {
    let dir = tempdir().unwrap_or_else(|err| panic!("tempdir failed: {err}"));
    let store =
        LocalCasSyncStore::new(dir.path()).unwrap_or_else(|err| panic!("open store: {err}"));
    let keyring = test_keyring("k-rebase-2", 0xAA);
    let ns = "workspace/rebase-conflict";

    let base = b"line1\nshared=0\nline3\n";
    let remote = b"line1\nshared=remote\nline3\n";
    let local = b"line1\nshared=local\nline3\n";

    let env1 = seal_envelope(
        &keyring,
        &SealParams {
            namespace: ns,
            node_id: "node-a",
            epoch: 0,
            revision: 1,
            parent_revision: 0,
        },
        base,
    )
    .unwrap_or_else(|err| panic!("seal base: {err}"));
    store
        .compare_and_swap(&env1, 0, 0)
        .unwrap_or_else(|err| panic!("push base: {err}"));

    let env2 = seal_envelope(
        &keyring,
        &SealParams {
            namespace: ns,
            node_id: "node-b",
            epoch: 0,
            revision: 2,
            parent_revision: 1,
        },
        remote,
    )
    .unwrap_or_else(|err| panic!("seal remote: {err}"));
    store
        .compare_and_swap(&env2, 0, 1)
        .unwrap_or_else(|err| panic!("push remote: {err}"));

    let outcome = sync_with_rebase(
        &store,
        &keyring,
        ns,
        "node-a",
        base,
        local,
        0,
        1,
        2,
        rebase_lines_payload,
    )
    .unwrap_or_else(|err| panic!("sync_with_rebase failed: {err}"));

    match outcome {
        RebaseSyncOutcome::NeedsResolution {
            conflict,
            remote_head,
            remote_payload,
            local_payload,
            merged_payload,
            conflict_paths,
        } => {
            assert_eq!(conflict.http_status(), HTTP_STATUS_CONFLICT);
            assert_eq!(remote_head.revision, 2);
            assert_eq!(remote_head.holder_node_id, "node-b");
            assert_eq!(remote_payload, remote);
            assert_eq!(local_payload, local);
            assert!(!conflict_paths.is_empty());
            let merged_str = String::from_utf8_lossy(&merged_payload);
            assert!(merged_str.contains("shared=local"));
            assert!(merged_str.contains("shared=remote"));
        }
        other => panic!("expected NeedsResolution on overlapping edit, got {other:?}"),
    }

    // Confirm remote head was NOT overwritten.
    let head = store
        .head(ns)
        .unwrap_or_else(|err| panic!("read head: {err}"))
        .unwrap_or_else(|| panic!("expected head"));
    assert_eq!(head.revision, 2);
    assert_eq!(head.holder_node_id, "node-b");
    let _ = Error::CasConflict;
}

#[test]
fn sync_with_rebase_fails_closed_when_store_is_behind_caller_zero_data_loss() {
    let dir = tempdir().unwrap_or_else(|err| panic!("tempdir failed: {err}"));
    let store =
        LocalCasSyncStore::new(dir.path()).unwrap_or_else(|err| panic!("open store: {err}"));
    let keyring = test_keyring("k-behind-1", 0xBB);
    let ns = "workspace/behind-caller";

    // Case A: Store is completely empty (epoch=0, rev=0), caller expects rev=1.
    let err_empty = sync_with_rebase(
        &store,
        &keyring,
        ns,
        "node-a",
        br#"{"k":1}"#,
        br#"{"k":1,"local":true}"#,
        0,
        1,
        3,
        rebase_json_payload,
    );
    assert!(
        err_empty.is_err(),
        "empty store behind caller rev=1 must fail closed, got {err_empty:?}"
    );
    assert!(
        store
            .head(ns)
            .unwrap_or_else(|err| panic!("head failed: {err}"))
            .is_none(),
        "empty store must remain untouched"
    );

    // Seed store at (epoch=0, rev=1).
    let env1 = seal_envelope(
        &keyring,
        &SealParams {
            namespace: ns,
            node_id: "node-a",
            epoch: 0,
            revision: 1,
            parent_revision: 0,
        },
        br#"{"a":1,"b":1}"#,
    )
    .unwrap_or_else(|err| panic!("seal env1: {err}"));
    store
        .compare_and_swap(&env1, 0, 0)
        .unwrap_or_else(|err| panic!("push env1: {err}"));

    // Case B: Store revision (1) is behind caller expected_revision (2).
    let err_behind_rev = sync_with_rebase(
        &store,
        &keyring,
        ns,
        "node-a",
        br#"{"a":1,"b":2}"#,
        br#"{"a":1,"b":2,"c":3}"#,
        0,
        2,
        3,
        rebase_json_payload,
    );
    assert!(
        err_behind_rev.is_err(),
        "store behind caller revision must fail closed, got {err_behind_rev:?}"
    );

    // Case C: Store epoch (0) is behind caller expected_epoch (2).
    let err_behind_epoch = sync_with_rebase(
        &store,
        &keyring,
        ns,
        "node-a",
        br#"{"a":1,"b":1}"#,
        br#"{"a":1,"b":1,"c":3}"#,
        2,
        1,
        3,
        rebase_json_payload,
    );
    assert!(
        err_behind_epoch.is_err(),
        "store behind caller epoch must fail closed, got {err_behind_epoch:?}"
    );

    // Verify store head and payload are completely untouched (zero data loss / no overwrite).
    let head = store
        .head(ns)
        .unwrap_or_else(|err| panic!("read head: {err}"))
        .unwrap_or_else(|| panic!("expected head"));
    assert_eq!(head.epoch, 0);
    assert_eq!(head.revision, 1);
    let intact = store
        .fetch_envelope(ns)
        .unwrap_or_else(|err| panic!("fetch envelope: {err}"))
        .unwrap_or_else(|| panic!("expected envelope"));
    let pt = open_envelope(&keyring, &intact).unwrap_or_else(|err| panic!("open intact: {err}"));
    assert_eq!(pt, br#"{"a":1,"b":1}"#);
}

struct ReplayingCasStore {
    conflict: agent_dots::sync::CasConflict,
    replayed_envelope: agent_dots::sync::EncryptedSyncEnvelope,
}

impl CasSyncStore for ReplayingCasStore {
    fn head(&self, _namespace: &str) -> agent_dots::Result<Option<agent_dots::sync::SyncHead>> {
        Ok(Some(agent_dots::sync::SyncHead {
            namespace: self.conflict.namespace.clone(),
            epoch: self.conflict.current_epoch,
            revision: self.conflict.current_revision,
            holder_node_id: self.conflict.current_holder_node_id.clone(),
            payload_sha256: Some(self.replayed_envelope.payload_sha256.clone()),
        }))
    }

    fn fetch_envelope(
        &self,
        _namespace: &str,
    ) -> agent_dots::Result<Option<agent_dots::sync::EncryptedSyncEnvelope>> {
        Ok(Some(self.replayed_envelope.clone()))
    }

    fn compare_and_swap(
        &self,
        _envelope: &agent_dots::sync::EncryptedSyncEnvelope,
        _expected_epoch: u64,
        _expected_revision: u64,
    ) -> agent_dots::Result<agent_dots::sync::SyncHead> {
        Err(Error::CasConflict(self.conflict.clone()))
    }

    fn advance_epoch(
        &self,
        _namespace: &str,
        _new_holder_node_id: &str,
        _expected_epoch: u64,
    ) -> agent_dots::Result<agent_dots::sync::SyncHead> {
        Err(Error::CasConflict(self.conflict.clone()))
    }
}

#[test]
fn sync_with_rebase_rejects_cross_namespace_and_stale_envelope_replay() {
    let keyring = test_keyring("k-replay-1", 0xCC);
    let ns = "workspace/target";

    // 1. Validly sealed envelope from a DIFFERENT namespace.
    let cross_ns_env = seal_envelope(
        &keyring,
        &SealParams {
            namespace: "workspace/other",
            node_id: "node-b",
            epoch: 1,
            revision: 2,
            parent_revision: 1,
        },
        br#"{"injected":true}"#,
    )
    .unwrap_or_else(|err| panic!("seal cross_ns: {err}"));
    let cross_ns_store = ReplayingCasStore {
        conflict: agent_dots::sync::CasConflict {
            namespace: ns.to_owned(),
            expected_epoch: 0,
            expected_revision: 1,
            current_epoch: 1,
            current_revision: 2,
            current_holder_node_id: "node-b".to_owned(),
            reason: CasConflictReason::StaleEpoch,
        },
        replayed_envelope: cross_ns_env,
    };
    let err_ns = sync_with_rebase(
        &cross_ns_store,
        &keyring,
        ns,
        "node-a",
        br#"{"a":1}"#,
        br#"{"a":1,"local":2}"#,
        0,
        1,
        2,
        rebase_json_payload,
    );
    assert!(
        err_ns.is_err(),
        "cross-namespace envelope replay during rebase must fail closed, got {err_ns:?}"
    );

    // 2. Replayed envelope with stale revision (< conflict.current_revision).
    let stale_rev_env = seal_envelope(
        &keyring,
        &SealParams {
            namespace: ns,
            node_id: "node-b",
            epoch: 1,
            revision: 1,
            parent_revision: 0,
        },
        br#"{"a":1}"#,
    )
    .unwrap_or_else(|err| panic!("seal stale_rev: {err}"));
    let stale_rev_store = ReplayingCasStore {
        conflict: agent_dots::sync::CasConflict {
            namespace: ns.to_owned(),
            expected_epoch: 0,
            expected_revision: 1,
            current_epoch: 1,
            current_revision: 2,
            current_holder_node_id: "node-b".to_owned(),
            reason: CasConflictReason::StaleRevision,
        },
        replayed_envelope: stale_rev_env,
    };
    let err_rev = sync_with_rebase(
        &stale_rev_store,
        &keyring,
        ns,
        "node-a",
        br#"{"a":1}"#,
        br#"{"a":1,"local":2}"#,
        0,
        1,
        2,
        rebase_json_payload,
    );
    assert!(
        err_rev.is_err(),
        "stale-revision envelope replay during rebase must fail closed, got {err_rev:?}"
    );

    // 3. Replayed envelope with stale epoch (< caller cur_epoch).
    let stale_epoch_env = seal_envelope(
        &keyring,
        &SealParams {
            namespace: ns,
            node_id: "node-b",
            epoch: 0,
            revision: 2,
            parent_revision: 1,
        },
        br#"{"a":1,"b":2}"#,
    )
    .unwrap_or_else(|err| panic!("seal stale_epoch: {err}"));
    let stale_epoch_store = ReplayingCasStore {
        conflict: agent_dots::sync::CasConflict {
            namespace: ns.to_owned(),
            expected_epoch: 1,
            expected_revision: 1,
            current_epoch: 2,
            current_revision: 2,
            current_holder_node_id: "node-b".to_owned(),
            reason: CasConflictReason::StaleEpoch,
        },
        replayed_envelope: stale_epoch_env,
    };
    let err_epoch = sync_with_rebase(
        &stale_epoch_store,
        &keyring,
        ns,
        "node-a",
        br#"{"a":1}"#,
        br#"{"a":1,"local":2}"#,
        1,
        1,
        2,
        rebase_json_payload,
    );
    assert!(
        err_epoch.is_err(),
        "stale-epoch envelope replay during rebase must fail closed, got {err_epoch:?}"
    );
}

#[test]
fn cli_encrypted_sync_push_advance_epoch_fetch_and_409_conflict() {
    use std::process::Command;

    let dir = tempdir().unwrap_or_else(|err| panic!("tempdir failed: {err}"));
    let store_dir = dir.path().join("cas-store");
    let key_file = dir.path().join("sync.key");
    let input_v1 = dir.path().join("v1.json");
    let input_v2 = dir.path().join("v2.json");
    let fetched_out = dir.path().join("fetched.json");

    fs::write(&key_file, "11".repeat(SYNC_KEY_BYTES))
        .unwrap_or_else(|err| panic!("write key file: {err}"));
    fs::write(&input_v1, br#"{"step":1,"holder":"node-a"}"#)
        .unwrap_or_else(|err| panic!("write v1: {err}"));
    fs::write(&input_v2, br#"{"step":2,"holder":"node-b"}"#)
        .unwrap_or_else(|err| panic!("write v2: {err}"));

    let bin = env!("CARGO_BIN_EXE_agent-dots");

    // 1. Push initial revision (epoch=0, rev=0 -> rev=1).
    let push1 = Command::new(bin)
        .args([
            "--json",
            "sync",
            "--store-dir",
            store_dir.to_str().unwrap_or(""),
            "push",
            "--namespace",
            "cli/e2e",
            "--node-id",
            "node-a",
            "--expected-epoch",
            "0",
            "--expected-revision",
            "0",
            "--input",
            input_v1.to_str().unwrap_or(""),
            "--key-id",
            "k-cli-1",
            "--key-file",
            key_file.to_str().unwrap_or(""),
        ])
        .output()
        .unwrap_or_else(|err| panic!("run cli push1: {err}"));
    assert!(
        push1.status.success(),
        "push1 failed: stderr={}",
        String::from_utf8_lossy(&push1.stderr)
    );
    let push1_json: Value = serde_json::from_slice(&push1.stdout)
        .unwrap_or_else(|err| panic!("parse push1 json: {err}"));
    assert_eq!(push1_json["status"], "committed");
    assert_eq!(push1_json["head"]["epoch"], 0);
    assert_eq!(push1_json["head"]["revision"], 1);

    // 2. Fence out node-a by advancing epoch to 1 under node-b.
    let fence = Command::new(bin)
        .args([
            "--json",
            "sync",
            "--store-dir",
            store_dir.to_str().unwrap_or(""),
            "advance-epoch",
            "--namespace",
            "cli/e2e",
            "--holder-node-id",
            "node-b",
            "--expected-epoch",
            "0",
        ])
        .output()
        .unwrap_or_else(|err| panic!("run cli advance-epoch: {err}"));
    assert!(
        fence.status.success(),
        "advance-epoch failed: stderr={}",
        String::from_utf8_lossy(&fence.stderr)
    );
    let fence_json: Value = serde_json::from_slice(&fence.stdout)
        .unwrap_or_else(|err| panic!("parse fence json: {err}"));
    assert_eq!(fence_json["head"]["epoch"], 1);
    assert_eq!(fence_json["head"]["holder_node_id"], "node-b");

    // 3. Stale zombie push from node-a with expected-epoch=0 fails with exit code 3 and 409 JSON.
    let zombie = Command::new(bin)
        .args([
            "--json",
            "sync",
            "--store-dir",
            store_dir.to_str().unwrap_or(""),
            "push",
            "--namespace",
            "cli/e2e",
            "--node-id",
            "node-a",
            "--expected-epoch",
            "0",
            "--expected-revision",
            "1",
            "--input",
            input_v2.to_str().unwrap_or(""),
            "--key-id",
            "k-cli-1",
            "--key-file",
            key_file.to_str().unwrap_or(""),
        ])
        .output()
        .unwrap_or_else(|err| panic!("run cli zombie push: {err}"));
    assert_eq!(
        zombie.status.code(),
        Some(i32::from(exit_code::DRIFT_OR_CONFLICT))
    );
    let zombie_err: Value = serde_json::from_slice(&zombie.stderr)
        .unwrap_or_else(|err| panic!("parse zombie stderr json: {err}"));
    assert_eq!(zombie_err["exit_code"], exit_code::DRIFT_OR_CONFLICT);
    assert_eq!(zombie_err["http_status"], HTTP_STATUS_CONFLICT);
    assert_eq!(zombie_err["cas_conflict"]["reason"], "stale_epoch");
    assert_eq!(zombie_err["cas_conflict"]["current_epoch"], 1);
    assert_eq!(
        zombie_err["cas_conflict"]["current_holder_node_id"],
        "node-b"
    );

    // 4. Fetch & decrypt proves rev 1 payload is intact.
    let fetch = Command::new(bin)
        .args([
            "sync",
            "--store-dir",
            store_dir.to_str().unwrap_or(""),
            "fetch",
            "--namespace",
            "cli/e2e",
            "--key-id",
            "k-cli-1",
            "--key-file",
            key_file.to_str().unwrap_or(""),
            "--out",
            fetched_out.to_str().unwrap_or(""),
        ])
        .output()
        .unwrap_or_else(|err| panic!("run cli fetch: {err}"));
    assert!(
        fetch.status.success(),
        "fetch failed: stderr={}",
        String::from_utf8_lossy(&fetch.stderr)
    );
    let decrypted = fs::read(&fetched_out).unwrap_or_else(|err| panic!("read fetched out: {err}"));
    assert_eq!(decrypted, br#"{"step":1,"holder":"node-a"}"#);
}

#[test]
fn mcp_http_dots_cas_sync_returns_409_conflict_and_jsonrpc_32009() {
    use std::io::{Read, Write};
    use std::net::{TcpListener, TcpStream};
    use std::sync::Arc;
    use std::thread;

    use agent_dots::mcp::{
        McpAclEffect, McpAclRule, McpRateLimitConfig, McpServer, McpServerConfig, McpTokenRecord,
        McpTrustZone, MemoryAuditSink,
    };
    use agent_dots::sha256_hex;
    use agent_dots::store::StoreStackConfig;

    let tmp = tempdir().unwrap_or_else(|err| panic!("tempdir failed: {err}"));
    let config_dir = tmp.path().join("config");
    let state_dir = tmp.path().join("state");
    let target_dir = tmp.path().join("target");
    fs::create_dir_all(&config_dir).unwrap_or_else(|err| panic!("mkdir config: {err}"));
    fs::create_dir_all(&state_dir).unwrap_or_else(|err| panic!("mkdir state: {err}"));
    fs::create_dir_all(&target_dir).unwrap_or_else(|err| panic!("mkdir target: {err}"));

    let listener = TcpListener::bind("127.0.0.1:0").unwrap_or_else(|err| panic!("bind: {err}"));
    let addr = listener
        .local_addr()
        .unwrap_or_else(|err| panic!("local_addr: {err}"));
    let host_header = addr.to_string();
    let token = "tok-cas-sync-test-99999";

    let config = McpServerConfig {
        allowed_hosts: vec![host_header.clone()],
        allowed_origins: Vec::new(),
        max_body_bytes: 1024 * 1024,
        max_concurrent_connections: 32,
        request_timeout_secs: 10,
        drain_timeout_secs: 5,
        rate_limit: McpRateLimitConfig {
            max_requests: 100,
            window_secs: 60,
        },
        auth_failure_rate_limit: McpRateLimitConfig {
            max_requests: 50,
            window_secs: 60,
        },
        tokens: vec![McpTokenRecord {
            token_sha256_hex: sha256_hex(token.as_bytes()),
            enabled: true,
            principal: agent_dots::McpPrincipal {
                token_id: "cas-worker-1".to_owned(),
                trust_zone: McpTrustZone::InClusterPod,
                org: "ergondev".to_owned(),
                workspace: "core".to_owned(),
                pod: Some("pod-cas".to_owned()),
                agent: "sync-agent".to_owned(),
            },
        }],
        acl_rules: vec![McpAclRule {
            id: "allow-cas-chaos".to_owned(),
            effect: McpAclEffect::Allow,
            trust_zones: vec!["in_cluster_pod".to_owned()],
            orgs: vec!["ergondev".to_owned()],
            workspaces: vec!["core".to_owned()],
            pods: vec!["pod-cas".to_owned()],
            agents: vec!["sync-agent".to_owned()],
            tools: vec!["dots_cas_sync".to_owned()],
            targets: vec!["namespace:chaos/*".to_owned()],
        }],
        stores: StoreStackConfig::default(),
        config_dir: Some(config_dir.clone()),
        overlay_dirs: Vec::new(),
        state_dir: Some(state_dir.clone()),
        target_dir: Some(target_dir.clone()),
        private_url_patterns: Vec::new(),
        allowed_secret_refs: Vec::new(),
        max_memory_bytes: 16_000,
        allow_topic_extended_cap: false,
    };

    let audit = MemoryAuditSink::new();
    let server = McpServer::new(
        config,
        config_dir,
        Vec::new(),
        state_dir,
        target_dir,
        Vec::new(),
        Arc::new(audit.clone()),
    )
    .unwrap_or_else(|err| panic!("create McpServer: {err}"));

    let server_bg = Arc::clone(&server);
    let handle = thread::spawn(move || {
        let _ = server_bg.serve_listener(listener);
    });

    let post_mcp = |payload: &Value| -> (u16, Value) {
        let body = serde_json::to_vec(payload).unwrap_or_default();
        let req = format!(
            "POST /mcp HTTP/1.1\r\nHost: {host_header}\r\nAuthorization: Bearer {token}\r\nContent-Type: application/json\r\nMCP-Protocol-Version: 2025-06-18\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        );
        let mut stream =
            TcpStream::connect(addr).unwrap_or_else(|err| panic!("connect mcp: {err}"));
        stream
            .write_all(req.as_bytes())
            .unwrap_or_else(|err| panic!("write headers: {err}"));
        stream
            .write_all(&body)
            .unwrap_or_else(|err| panic!("write body: {err}"));
        stream.flush().unwrap_or_else(|err| panic!("flush: {err}"));
        let mut raw = String::new();
        stream
            .read_to_string(&mut raw)
            .unwrap_or_else(|err| panic!("read response: {err}"));
        let (head, resp_body) = raw
            .split_once("\r\n\r\n")
            .unwrap_or_else(|| panic!("malformed HTTP response: {raw}"));
        let status: u16 = head
            .lines()
            .next()
            .and_then(|l| l.split_whitespace().nth(1))
            .and_then(|s| s.parse().ok())
            .unwrap_or(0);
        let parsed: Value = serde_json::from_str(resp_body).unwrap_or(Value::Null);
        (status, parsed)
    };

    let keyring = test_keyring("k-mcp-cas", 0xDD);
    let ns = "chaos/mcp-409";

    // 1. Push rev 1 at epoch 0 -> HTTP 200 OK.
    let env1 = seal_envelope(
        &keyring,
        &SealParams {
            namespace: ns,
            node_id: "node-a",
            epoch: 0,
            revision: 1,
            parent_revision: 0,
        },
        br#"{"owner":"node-a","v":1}"#,
    )
    .unwrap_or_else(|err| panic!("seal env1: {err}"));
    let (s1, r1) = post_mcp(&json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {
            "name": "dots_cas_sync",
            "arguments": {
                "action": "push",
                "namespace": ns,
                "envelope": env1,
                "expected_epoch": 0,
                "expected_revision": 0
            }
        }
    }));
    assert_eq!(s1, 200, "initial push should return 200, body={r1}");
    assert_eq!(r1["result"]["structuredContent"]["head"]["revision"], 1);

    // 2. Advance epoch to 1 under node-b -> HTTP 200 OK.
    let (s2, r2) = post_mcp(&json!({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "tools/call",
        "params": {
            "name": "dots_cas_sync",
            "arguments": {
                "action": "advance_epoch",
                "namespace": ns,
                "holder_node_id": "node-b",
                "expected_epoch": 0
            }
        }
    }));
    assert_eq!(s2, 200, "advance_epoch should return 200, body={r2}");
    assert_eq!(r2["result"]["structuredContent"]["head"]["epoch"], 1);

    // 3. Stale zombie push from node-a with epoch=0 -> HTTP 409 Conflict + JSON-RPC -32009.
    let zombie_env = seal_envelope(
        &keyring,
        &SealParams {
            namespace: ns,
            node_id: "node-a",
            epoch: 0,
            revision: 2,
            parent_revision: 1,
        },
        br#"{"owner":"zombie-node-a"}"#,
    )
    .unwrap_or_else(|err| panic!("seal zombie: {err}"));
    let (s3, r3) = post_mcp(&json!({
        "jsonrpc": "2.0",
        "id": 3,
        "method": "tools/call",
        "params": {
            "name": "dots_cas_sync",
            "arguments": {
                "action": "push",
                "namespace": ns,
                "envelope": zombie_env,
                "expected_epoch": 0,
                "expected_revision": 1
            }
        }
    }));
    assert_eq!(
        s3, HTTP_STATUS_CONFLICT,
        "stale push must return HTTP 409, body={r3}"
    );
    assert_eq!(r3["error"]["code"], -32009);
    assert_eq!(r3["error"]["data"]["namespace"], ns);
    assert_eq!(r3["error"]["data"]["reason"], "stale_epoch");
    assert_eq!(r3["error"]["data"]["current_epoch"], 1);
    assert_eq!(r3["error"]["data"]["current_revision"], 1);
    assert_eq!(r3["error"]["data"]["current_holder_node_id"], "node-b");

    // 4. Unauthorized namespace is rejected with HTTP 403 by 7-layer ACL.
    let (s4, r4) = post_mcp(&json!({
        "jsonrpc": "2.0",
        "id": 4,
        "method": "tools/call",
        "params": {
            "name": "dots_cas_sync",
            "arguments": {
                "action": "head",
                "namespace": "forbidden/ns"
            }
        }
    }));
    assert_eq!(s4, 403, "unauthorized namespace must return 403, body={r4}");

    // 5. Fetch confirms rev 1 payload is intact and decryptable.
    let (s5, r5) = post_mcp(&json!({
        "jsonrpc": "2.0",
        "id": 5,
        "method": "tools/call",
        "params": {
            "name": "dots_cas_sync",
            "arguments": {
                "action": "fetch",
                "namespace": ns
            }
        }
    }));
    assert_eq!(s5, 200, "fetch should return 200, body={r5}");
    let fetched_env: agent_dots::sync::EncryptedSyncEnvelope =
        serde_json::from_value(r5["result"]["structuredContent"]["envelope"].clone())
            .unwrap_or_else(|err| panic!("decode fetched envelope: {err}"));
    let decrypted = open_envelope(&keyring, &fetched_env)
        .unwrap_or_else(|err| panic!("decrypt fetched envelope: {err}"));
    assert_eq!(decrypted, br#"{"owner":"node-a","v":1}"#);

    // 6. Audit sink recorded the 409 cas_conflict decision.
    let records = audit.entries();
    assert!(
        records
            .iter()
            .any(|rec| rec.status_code == HTTP_STATUS_CONFLICT && rec.decision == "cas_conflict"),
        "expected audit record with status=409 decision=cas_conflict, got {records:?}"
    );

    server.begin_drain();
    let _ = handle.join();
}

#[test]
fn cli_sync_fetch_rejects_cross_namespace_and_stale_revision_replay() {
    use std::process::Command;

    let dir = tempdir().unwrap_or_else(|err| panic!("tempdir failed: {err}"));
    let store_dir = dir.path().join("cas-store");
    let key_file = dir.path().join("sync.key");
    let key_hex = "ab".repeat(32);
    std::fs::write(&key_file, &key_hex).unwrap_or_else(|err| panic!("write key: {err}"));
    let keyring = test_keyring("k-cli-replay", 0xAB);
    let store =
        LocalCasSyncStore::new(&store_dir).unwrap_or_else(|err| panic!("open store: {err}"));
    let bin = env!("CARGO_BIN_EXE_agent-dots");

    // Seed target namespace with revision 1 and revision 2.
    let target_ns = "workspace/target";
    let env1 = seal_envelope(
        &keyring,
        &SealParams {
            namespace: target_ns,
            node_id: "node-a",
            epoch: 0,
            revision: 1,
            parent_revision: 0,
        },
        br#"{"v":1}"#,
    )
    .unwrap_or_else(|err| panic!("seal env1: {err}"));
    store
        .compare_and_swap(&env1, 0, 0)
        .unwrap_or_else(|err| panic!("cas rev1: {err}"));
    let env2 = seal_envelope(
        &keyring,
        &SealParams {
            namespace: target_ns,
            node_id: "node-a",
            epoch: 0,
            revision: 2,
            parent_revision: 1,
        },
        br#"{"v":2}"#,
    )
    .unwrap_or_else(|err| panic!("seal env2: {err}"));
    store
        .compare_and_swap(&env2, 0, 1)
        .unwrap_or_else(|err| panic!("cas rev2: {err}"));

    let head_path = store_dir.join("workspace").join("target").join("head.json");
    let orig_bytes =
        std::fs::read(&head_path).unwrap_or_else(|err| panic!("read head.json: {err}"));
    let orig_json: serde_json::Value =
        serde_json::from_slice(&orig_bytes).unwrap_or_else(|err| panic!("parse head.json: {err}"));

    // 1. Tamper stored envelope with a validly sealed envelope from ANOTHER namespace.
    let other_env = seal_envelope(
        &keyring,
        &SealParams {
            namespace: "workspace/other",
            node_id: "node-b",
            epoch: 0,
            revision: 2,
            parent_revision: 1,
        },
        br#"{"injected":true}"#,
    )
    .unwrap_or_else(|err| panic!("seal other_env: {err}"));
    let mut cross_ns_record = orig_json.clone();
    cross_ns_record["envelope"] =
        serde_json::to_value(&other_env).unwrap_or_else(|err| panic!("to_value: {err}"));
    std::fs::write(
        &head_path,
        serde_json::to_vec_pretty(&cross_ns_record).unwrap_or_else(|err| panic!("encode: {err}")),
    )
    .unwrap_or_else(|err| panic!("write cross_ns head.json: {err}"));

    let out_cross = Command::new(bin)
        .args([
            "--json",
            "sync",
            "--store-dir",
            store_dir.to_str().unwrap_or_default(),
            "fetch",
            "--namespace",
            target_ns,
            "--key-id",
            "k-cli-replay",
            "--key-file",
            key_file.to_str().unwrap_or_default(),
        ])
        .output()
        .unwrap_or_else(|err| panic!("run fetch cross_ns: {err}"));
    assert!(
        !out_cross.status.success(),
        "CLI fetch must reject cross-namespace envelope replay, stdout={}",
        String::from_utf8_lossy(&out_cross.stdout)
    );

    // 2. Tamper stored envelope with an OLDER revision (rev 1) under a rev 2 head.
    let mut stale_rev_record = orig_json;
    stale_rev_record["envelope"] =
        serde_json::to_value(&env1).unwrap_or_else(|err| panic!("to_value env1: {err}"));
    std::fs::write(
        &head_path,
        serde_json::to_vec_pretty(&stale_rev_record).unwrap_or_else(|err| panic!("encode: {err}")),
    )
    .unwrap_or_else(|err| panic!("write stale_rev head.json: {err}"));

    let out_stale = Command::new(bin)
        .args([
            "--json",
            "sync",
            "--store-dir",
            store_dir.to_str().unwrap_or_default(),
            "fetch",
            "--namespace",
            target_ns,
            "--key-id",
            "k-cli-replay",
            "--key-file",
            key_file.to_str().unwrap_or_default(),
        ])
        .output()
        .unwrap_or_else(|err| panic!("run fetch stale_rev: {err}"));
    assert!(
        !out_stale.status.success(),
        "CLI fetch must reject stale-revision envelope replay under newer head, stdout={}",
        String::from_utf8_lossy(&out_stale.stdout)
    );
}

#[test]
fn sync_with_rebase_succeeds_after_two_failovers_without_intervening_write() {
    let dir = tempdir().unwrap_or_else(|err| panic!("tempdir failed: {err}"));
    let store =
        LocalCasSyncStore::new(dir.path().join("cas")).unwrap_or_else(|err| panic!("store: {err}"));
    let keyring = test_keyring("k-two-failovers", 0xDD);
    let ns = "workspace/failover";

    // Initial write at epoch=0, rev=1.
    let base = br#"{"a":1,"b":1}"#;
    let env1 = seal_envelope(
        &keyring,
        &SealParams {
            namespace: ns,
            node_id: "node-a",
            epoch: 0,
            revision: 1,
            parent_revision: 0,
        },
        base,
    )
    .unwrap_or_else(|err| panic!("seal env1: {err}"));
    store
        .compare_and_swap(&env1, 0, 0)
        .unwrap_or_else(|err| panic!("cas rev1: {err}"));

    // Two consecutive failovers (epoch 0 -> 1 -> 2) with NO intervening write.
    // The stored envelope remains at epoch=0, rev=1 while head is epoch=2, rev=1.
    let h1 = store
        .advance_epoch(ns, "node-b", 0)
        .unwrap_or_else(|err| panic!("advance 0->1: {err}"));
    assert_eq!((h1.epoch, h1.revision), (1, 1));
    let h2 = store
        .advance_epoch(ns, "node-c", 1)
        .unwrap_or_else(|err| panic!("advance 1->2: {err}"));
    assert_eq!((h2.epoch, h2.revision), (2, 1));

    // Caller believes epoch=1, rev=1 (behind head epoch=2, ahead of stored envelope epoch=0).
    // Rebase must adopt epoch=2 and commit rev=2 cleanly.
    let outcome = sync_with_rebase(
        &store,
        &keyring,
        ns,
        "node-c",
        base,
        br#"{"a":1,"b":1,"c":2}"#,
        1,
        1,
        3,
        rebase_json_payload,
    )
    .unwrap_or_else(|err| panic!("sync_with_rebase after two failovers: {err}"));

    match outcome {
        RebaseSyncOutcome::Committed {
            head,
            payload,
            rebased,
            ..
        } => {
            assert!(rebased, "should have rebased onto epoch 2");
            assert_eq!(head.epoch, 2);
            assert_eq!(head.revision, 2);
            let parsed: serde_json::Value =
                serde_json::from_slice(&payload).unwrap_or_else(|err| panic!("parse: {err}"));
            assert_eq!(parsed, serde_json::json!({"a": 1, "b": 1, "c": 2}));
        }
        other => panic!("expected Committed after two failovers, got {other:?}"),
    }
}

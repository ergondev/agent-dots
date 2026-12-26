//! Pure-Rust S3-compatible HTTP object store backend with AWS SigV4 signing.

use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::Sha256;

use crate::frontend::TrustZone;
use crate::secrets::{EnvSecretResolver, SECRET_SCHEME, SecretRef, SecretResolver};
use crate::sha256_hex;
use crate::sync::staging::atomic_write;
use crate::{Error, Result};

use super::{
    ConfigStore, StoreKind, StoreSyncResult, ensure_writable, rel_path_to_posix,
    resolve_within_root,
};

type HmacSha256 = Hmac<Sha256>;

/// Default connect timeout in seconds for S3 HTTP requests.
pub const DEFAULT_S3_CONNECT_TIMEOUT_SECS: u64 = 5;

/// Default read/write/overall timeout in seconds for S3 HTTP requests.
pub const DEFAULT_S3_TIMEOUT_SECS: u64 = 15;

/// Configuration for [`S3Store`].
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct S3StoreConfig {
    /// Unique store identifier.
    pub id: String,
    /// Base HTTP(S) endpoint URL (for example `http://127.0.0.1:9000` or `https://s3.amazonaws.com`).
    pub endpoint: String,
    /// Target bucket name.
    pub bucket: String,
    /// Optional object key prefix (leading/trailing `/` normalized automatically).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prefix: Option<String>,
    /// AWS signing region (defaults to `"us-east-1"`).
    #[serde(default = "default_region")]
    pub region: String,
    /// Optional access key (literal or `secret://env/<VAR>` reference).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub access_key: Option<String>,
    /// Optional secret key (literal or `secret://env/<VAR>` reference).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secret_key: Option<String>,
    /// Local directory cache for materialized objects.
    pub cache_dir: PathBuf,
    /// Whether writes and uploads are disallowed.
    #[serde(default)]
    pub read_only: bool,
    /// Trust zone assigned to manifests in this store.
    #[serde(default = "default_trust_zone")]
    pub trust_zone: TrustZone,
    /// Connect timeout in seconds for S3 HTTP operations (default 5s).
    #[serde(default = "default_s3_connect_timeout_secs")]
    pub connect_timeout_secs: u64,
    /// Read/write/overall timeout in seconds for S3 HTTP operations (default 15s).
    #[serde(default = "default_s3_timeout_secs")]
    pub timeout_secs: u64,
}

fn default_region() -> String {
    "us-east-1".to_owned()
}

const fn default_trust_zone() -> TrustZone {
    TrustZone::PodWritable
}

const fn default_s3_connect_timeout_secs() -> u64 {
    DEFAULT_S3_CONNECT_TIMEOUT_SECS
}

const fn default_s3_timeout_secs() -> u64 {
    DEFAULT_S3_TIMEOUT_SECS
}

/// [`ConfigStore`] backed by an S3-compatible HTTP object store.
#[derive(Debug)]
pub struct S3Store {
    config: S3StoreConfig,
    dirty: Mutex<BTreeSet<PathBuf>>,
    agent: ureq::Agent,
}

impl S3Store {
    /// Create a new [`S3Store`] from `config`.
    #[must_use]
    pub fn new(config: S3StoreConfig) -> Self {
        let connect_timeout = Duration::from_secs(config.connect_timeout_secs.max(1));
        let op_timeout = Duration::from_secs(config.timeout_secs.max(1));
        let agent = ureq::AgentBuilder::new()
            .timeout_connect(connect_timeout)
            .timeout_read(op_timeout)
            .timeout_write(op_timeout)
            .timeout(op_timeout)
            .build();
        Self {
            config,
            dirty: Mutex::new(BTreeSet::new()),
            agent,
        }
    }

    /// Return the store configuration.
    #[must_use]
    pub fn config(&self) -> &S3StoreConfig {
        &self.config
    }

    fn normalized_prefix(&self) -> String {
        self.config
            .prefix
            .as_deref()
            .unwrap_or("")
            .trim_matches('/')
            .to_owned()
    }

    fn resolve_credential(
        raw: Option<&str>,
        fallback_env: &str,
        label: &str,
        store_id: &str,
    ) -> Result<Option<String>> {
        match raw {
            Some(val) if val.starts_with(SECRET_SCHEME) => {
                let secret_ref = SecretRef::parse(val)?;
                if secret_ref.backend == "env" {
                    let resolved = EnvSecretResolver::new().resolve(&secret_ref)?;
                    Ok(Some(resolved))
                } else {
                    Err(Error::Store(format!(
                        "unsupported secret backend '{}' for S3 {label} in store '{store_id}' (supported: env)",
                        secret_ref.backend
                    )))
                }
            }
            Some(val) if !val.is_empty() => Ok(Some(val.to_owned())),
            _ => Ok(std::env::var(fallback_env).ok().filter(|s| !s.is_empty())),
        }
    }

    fn credentials(&self) -> Result<Option<(String, String)>> {
        let access = Self::resolve_credential(
            self.config.access_key.as_deref(),
            "AWS_ACCESS_KEY_ID",
            "access_key",
            &self.config.id,
        )?;
        let secret = Self::resolve_credential(
            self.config.secret_key.as_deref(),
            "AWS_SECRET_ACCESS_KEY",
            "secret_key",
            &self.config.id,
        )?;
        match (access, secret) {
            (Some(a), Some(s)) => Ok(Some((a, s))),
            (None, None) => Ok(None),
            _ => Err(Error::Store(format!(
                "S3 store '{}' has incomplete credentials (both access_key and secret_key are required)",
                self.config.id
            ))),
        }
    }

    fn endpoint_base(&self) -> &str {
        self.config.endpoint.trim_end_matches('/')
    }

    fn endpoint_host(&self) -> Result<String> {
        let base = self.endpoint_base();
        let after_scheme = base.split_once("://").map(|(_, rest)| rest).unwrap_or(base);
        let host = after_scheme.split('/').next().unwrap_or("").trim();
        if host.is_empty() {
            return Err(Error::Store(format!(
                "invalid S3 endpoint URL '{}' for store '{}'",
                self.config.endpoint, self.config.id
            )));
        }
        Ok(host.to_owned())
    }

    fn apply_sigv4(
        &self,
        req: ureq::Request,
        method: &str,
        canonical_uri: &str,
        query_params: &[(String, String)],
        payload: &[u8],
    ) -> Result<ureq::Request> {
        let payload_hash = sha256_hex(payload);
        let host = self.endpoint_host()?;
        let creds = self.credentials()?;

        let Some((access_key, secret_key)) = creds else {
            return Ok(req.set("x-amz-content-sha256", &payload_hash));
        };

        let (amz_date, date_stamp) = current_sigv4_timestamps()?;
        let canonical_query = build_canonical_query(query_params);

        let canonical_headers =
            format!("host:{host}\nx-amz-content-sha256:{payload_hash}\nx-amz-date:{amz_date}\n");
        let signed_headers = "host;x-amz-content-sha256;x-amz-date";

        let canonical_request = format!(
            "{method}\n{canonical_uri}\n{canonical_query}\n{canonical_headers}\n{signed_headers}\n{payload_hash}"
        );

        let credential_scope = format!("{date_stamp}/{}/s3/aws4_request", self.config.region);
        let string_to_sign = format!(
            "AWS4-HMAC-SHA256\n{amz_date}\n{credential_scope}\n{}",
            sha256_hex(canonical_request.as_bytes())
        );

        let signing_key = derive_sigv4_key(&secret_key, &date_stamp, &self.config.region, "s3")?;
        let signature = hmac_sha256_hex(&signing_key, string_to_sign.as_bytes())?;

        let authorization = format!(
            "AWS4-HMAC-SHA256 Credential={access_key}/{credential_scope}, SignedHeaders={signed_headers}, Signature={signature}"
        );

        Ok(req
            .set("host", &host)
            .set("x-amz-date", &amz_date)
            .set("x-amz-content-sha256", &payload_hash)
            .set("Authorization", &authorization))
    }

    fn list_objects(&self) -> Result<Vec<String>> {
        let prefix = self.normalized_prefix();
        let prefix_with_slash = if prefix.is_empty() {
            String::new()
        } else {
            format!("{prefix}/")
        };

        let canonical_uri = format!("/{}", encode_uri_segment(&self.config.bucket));
        let mut keys = Vec::new();
        let mut continuation: Option<String> = None;

        loop {
            let mut query_params = vec![("list-type".to_owned(), "2".to_owned())];
            if !prefix_with_slash.is_empty() {
                query_params.push(("prefix".to_owned(), prefix_with_slash.clone()));
            }
            if let Some(token) = &continuation {
                query_params.push(("continuation-token".to_owned(), token.clone()));
            }

            let canonical_query = build_canonical_query(&query_params);
            let url = format!("{}{canonical_uri}?{canonical_query}", self.endpoint_base());
            let req = self.agent.get(&url);
            let signed = self.apply_sigv4(req, "GET", &canonical_uri, &query_params, &[])?;

            let resp = signed.call().map_err(|err| {
                Error::Store(format!(
                    "S3 ListObjectsV2 failed for store '{}': {err}",
                    self.config.id
                ))
            })?;
            let body = resp.into_string().map_err(|err| {
                Error::Store(format!(
                    "failed to read S3 ListObjectsV2 body for store '{}': {err}",
                    self.config.id
                ))
            })?;

            keys.extend(extract_xml_tags(&body, "Key"));

            let is_truncated = extract_xml_tags(&body, "IsTruncated")
                .first()
                .is_some_and(|v| v.eq_ignore_ascii_case("true"));
            if is_truncated {
                continuation = extract_xml_tags(&body, "NextContinuationToken")
                    .into_iter()
                    .next();
                if continuation.is_none() {
                    break;
                }
            } else {
                break;
            }
        }

        Ok(keys)
    }

    fn get_object(&self, key: &str) -> Result<Vec<u8>> {
        let canonical_uri = format!(
            "/{}/{}",
            encode_uri_segment(&self.config.bucket),
            encode_uri_path(key)
        );
        let url = format!("{}{canonical_uri}", self.endpoint_base());
        let req = self.agent.get(&url);
        let signed = self.apply_sigv4(req, "GET", &canonical_uri, &[], &[])?;

        let resp = signed.call().map_err(|err| {
            Error::Store(format!(
                "S3 GET failed for '{key}' in store '{}': {err}",
                self.config.id
            ))
        })?;

        let mut bytes = Vec::new();
        resp.into_reader().read_to_end(&mut bytes).map_err(|err| {
            Error::Store(format!(
                "failed to read S3 GET body for '{key}' in store '{}': {err}",
                self.config.id
            ))
        })?;
        Ok(bytes)
    }

    fn put_object(&self, key: &str, payload: &[u8]) -> Result<()> {
        let canonical_uri = format!(
            "/{}/{}",
            encode_uri_segment(&self.config.bucket),
            encode_uri_path(key)
        );
        let url = format!("{}{canonical_uri}", self.endpoint_base());
        let req = self
            .agent
            .put(&url)
            .set("Content-Type", "application/octet-stream");
        let signed = self.apply_sigv4(req, "PUT", &canonical_uri, &[], payload)?;

        signed.send_bytes(payload).map_err(|err| {
            Error::Store(format!(
                "S3 PUT failed for '{key}' in store '{}': {err}",
                self.config.id
            ))
        })?;
        Ok(())
    }

    fn full_key_for_rel(&self, rel_path: &Path) -> Result<String> {
        let rel_posix = rel_path_to_posix(rel_path)?;
        let prefix = self.normalized_prefix();
        if prefix.is_empty() {
            Ok(rel_posix)
        } else {
            Ok(format!("{prefix}/{rel_posix}"))
        }
    }
}

impl ConfigStore for S3Store {
    fn id(&self) -> &str {
        &self.config.id
    }

    fn kind(&self) -> StoreKind {
        StoreKind::S3
    }

    fn read_only(&self) -> bool {
        self.config.read_only
    }

    fn trust_zone(&self) -> TrustZone {
        self.config.trust_zone
    }

    fn pull(&self) -> Result<PathBuf> {
        fs::create_dir_all(&self.config.cache_dir).map_err(|source| Error::Io {
            path: self.config.cache_dir.clone(),
            source,
        })?;

        let prefix = self.normalized_prefix();
        let prefix_with_slash = if prefix.is_empty() {
            String::new()
        } else {
            format!("{prefix}/")
        };

        let keys = self.list_objects()?;
        for key in keys {
            if key.is_empty() || key.ends_with('/') {
                continue;
            }
            let rel_str = if prefix_with_slash.is_empty() {
                key.as_str()
            } else {
                let Some(stripped) = key.strip_prefix(&prefix_with_slash) else {
                    continue;
                };
                stripped
            };
            if rel_str.is_empty() {
                continue;
            }

            let rel_path = Path::new(rel_str);
            let target = resolve_within_root(&self.config.cache_dir, rel_path)?;
            let bytes = self.get_object(&key)?;
            atomic_write(&target, &bytes, None)?;
        }

        Ok(self.config.cache_dir.clone())
    }

    fn write_file(&self, rel_path: &Path, content: &[u8]) -> Result<()> {
        ensure_writable(self)?;
        fs::create_dir_all(&self.config.cache_dir).map_err(|source| Error::Io {
            path: self.config.cache_dir.clone(),
            source,
        })?;

        let target = resolve_within_root(&self.config.cache_dir, rel_path)?;
        atomic_write(&target, content, None)?;

        let mut dirty = self.dirty.lock().map_err(|_| {
            Error::Store(format!(
                "S3 store '{}' dirty-set lock poisoned",
                self.config.id
            ))
        })?;
        dirty.insert(rel_path.to_path_buf());
        Ok(())
    }

    fn push(&self, _message: &str) -> Result<StoreSyncResult> {
        ensure_writable(self)?;

        let pending: Vec<PathBuf> = {
            let dirty = self.dirty.lock().map_err(|_| {
                Error::Store(format!(
                    "S3 store '{}' dirty-set lock poisoned",
                    self.config.id
                ))
            })?;
            dirty.iter().cloned().collect()
        };

        if pending.is_empty() {
            return Ok(StoreSyncResult {
                store_id: self.config.id.clone(),
                kind: StoreKind::S3,
                changed: false,
                files_synced: 0,
                revision: None,
                summary: format!("S3 store '{}' has no pending uploads", self.config.id),
            });
        }

        let mut uploaded = Vec::with_capacity(pending.len());
        for rel_path in &pending {
            let local_path = resolve_within_root(&self.config.cache_dir, rel_path)?;
            let payload = fs::read(&local_path).map_err(|source| Error::Io {
                path: local_path,
                source,
            })?;
            let key = self.full_key_for_rel(rel_path)?;
            self.put_object(&key, &payload)?;
            uploaded.push(rel_path.clone());
        }

        let count = uploaded.len();
        {
            let mut dirty = self.dirty.lock().map_err(|_| {
                Error::Store(format!(
                    "S3 store '{}' dirty-set lock poisoned",
                    self.config.id
                ))
            })?;
            for rel_path in &uploaded {
                dirty.remove(rel_path);
            }
        }

        Ok(StoreSyncResult {
            store_id: self.config.id.clone(),
            kind: StoreKind::S3,
            changed: true,
            files_synced: count,
            revision: None,
            summary: format!(
                "uploaded {count} object(s) to s3://{}/{}",
                self.config.bucket,
                self.normalized_prefix()
            ),
        })
    }
}

fn hmac_sha256(key: &[u8], data: &[u8]) -> Result<Vec<u8>> {
    let mut mac = HmacSha256::new_from_slice(key)
        .map_err(|err| Error::Store(format!("failed to initialize HMAC-SHA256: {err}")))?;
    mac.update(data);
    Ok(mac.finalize().into_bytes().to_vec())
}

fn hmac_sha256_hex(key: &[u8], data: &[u8]) -> Result<String> {
    let bytes = hmac_sha256(key, data)?;
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(out, "{b:02x}");
    }
    Ok(out)
}

fn derive_sigv4_key(
    secret_key: &str,
    date_stamp: &str,
    region: &str,
    service: &str,
) -> Result<Vec<u8>> {
    let k_secret = format!("AWS4{secret_key}");
    let k_date = hmac_sha256(k_secret.as_bytes(), date_stamp.as_bytes())?;
    let k_region = hmac_sha256(&k_date, region.as_bytes())?;
    let k_service = hmac_sha256(&k_region, service.as_bytes())?;
    hmac_sha256(&k_service, b"aws4_request")
}

/// Format the current UTC time as `(YYYYMMDDTHHMMSSZ, YYYYMMDD)` for AWS SigV4.
fn current_sigv4_timestamps() -> Result<(String, String)> {
    let dur = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|err| Error::Store(format!("system clock is before Unix epoch: {err}")))?;
    let secs = dur.as_secs();
    let days = (secs / 86_400) as i64;
    let secs_of_day = secs % 86_400;
    let hour = secs_of_day / 3_600;
    let minute = (secs_of_day % 3_600) / 60;
    let second = secs_of_day % 60;

    let (year, month, day) = civil_from_days(days);
    let date_stamp = format!("{year:04}{month:02}{day:02}");
    let amz_date = format!("{date_stamp}T{hour:02}{minute:02}{second:02}Z");
    Ok((amz_date, date_stamp))
}

/// Howard Hinnant's civil-from-days algorithm converting days since 1970-01-01 to `(year, month, day)`.
const fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    let year = if m <= 2 { y + 1 } else { y };
    (year, m, d)
}

fn encode_uri_segment(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for byte in input.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~') {
            out.push(byte as char);
        } else {
            let _ = write!(out, "%{byte:02X}");
        }
    }
    out
}

fn encode_uri_path(path: &str) -> String {
    path.split('/')
        .map(encode_uri_segment)
        .collect::<Vec<_>>()
        .join("/")
}

fn build_canonical_query(params: &[(String, String)]) -> String {
    let mut encoded: Vec<(String, String)> = params
        .iter()
        .map(|(k, v)| (encode_uri_segment(k), encode_uri_segment(v)))
        .collect();
    encoded.sort();
    encoded
        .into_iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join("&")
}

fn extract_xml_tags(xml: &str, tag: &str) -> Vec<String> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let mut results = Vec::new();
    let mut cursor = xml;
    while let Some(start_idx) = cursor.find(&open) {
        let after_open = &cursor[start_idx + open.len()..];
        let Some(end_idx) = after_open.find(&close) else {
            break;
        };
        results.push(unescape_xml(&after_open[..end_idx]));
        cursor = &after_open[end_idx + close.len()..];
    }
    results
}

fn unescape_xml(input: &str) -> String {
    input
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
        .replace("&amp;", "&")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn civil_from_days_matches_known_dates() {
        assert_eq!(civil_from_days(0), (1970, 1, 1));
        assert_eq!(civil_from_days(18_262), (2020, 1, 1));
        assert_eq!(civil_from_days(20_814), (2026, 12, 27));
    }

    #[test]
    fn xml_tag_extractor_unescapes_entities() {
        let xml = "<ListBucketResult><Contents><Key>a&amp;b/c.toml</Key></Contents><IsTruncated>false</IsTruncated></ListBucketResult>";
        assert_eq!(extract_xml_tags(xml, "Key"), vec!["a&b/c.toml"]);
        assert_eq!(extract_xml_tags(xml, "IsTruncated"), vec!["false"]);
    }
}

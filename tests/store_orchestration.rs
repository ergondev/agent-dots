use std::collections::BTreeMap;
use std::fs;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::Path;
use std::process::Command;
use std::sync::{Arc, Mutex};
use std::thread;

use agent_dots::Error;
use agent_dots::engine::{EvalContext, Resolver};
use agent_dots::frontend::{ScalarValue, TrustZone};
use agent_dots::store::{
    ConfigStore, GitAuthor, GitRepoStore, GitStoreConfig, LocalFsStore, S3Store, S3StoreConfig,
    StoreKind, StoreOrchestrator, StoreStackConfig,
};
use tempfile::TempDir;

type TestResult<T = ()> = std::result::Result<T, Box<dyn std::error::Error>>;

fn run_git(cwd: &Path, args: &[&str]) -> TestResult {
    let output = Command::new("git").current_dir(cwd).args(args).output()?;
    assert!(
        output.status.success(),
        "git {:?} failed:\nstdout: {}\nstderr: {}",
        args,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    Ok(())
}

#[test]
fn local_fs_store_orchestrator_feeds_resolver_resolve_dirs() -> TestResult {
    let temp = TempDir::new()?;
    let base_dir = temp.path().join("base");
    let overlay_dir = temp.path().join("overlay");
    fs::create_dir_all(&base_dir)?;
    fs::create_dir_all(&overlay_dir)?;

    let base_store = LocalFsStore::new("base", &base_dir, false, TrustZone::HostTrusted);
    let overlay_store = LocalFsStore::new("overlay", &overlay_dir, false, TrustZone::PodWritable);

    let orchestrator = StoreOrchestrator::new(vec![Box::new(base_store), Box::new(overlay_store)]);

    let base_manifest = r#"
schema_version = 1
id = "base"

[meta]
trust_zone = "host-trusted"

[settings.theme]
value = "light"

[settings.font_size]
value = 12
"#;
    let overlay_manifest = r#"
schema_version = 1
id = "workstation"
extends = ["base"]

[meta]
trust_zone = "pod-writable"

[settings.theme]
value = "dark"
"#;

    orchestrator.write_to_layer(
        "base",
        Path::new("nodes/base.toml"),
        base_manifest.as_bytes(),
    )?;
    orchestrator.write_to_layer(
        "overlay",
        Path::new("nodes/workstation.toml"),
        overlay_manifest.as_bytes(),
    )?;

    let pulled_dirs = orchestrator.pull_all()?;
    assert_eq!(pulled_dirs.len(), 2);

    let resolver = Resolver::new();
    let resolved = resolver.resolve_dirs(
        &pulled_dirs[0],
        &pulled_dirs[1..],
        "workstation",
        &EvalContext::default(),
    )?;

    assert_eq!(
        resolved.settings.get("theme"),
        Some(&ScalarValue::String("dark".to_owned()))
    );
    assert_eq!(
        resolved.settings.get("font_size"),
        Some(&ScalarValue::Int(12))
    );

    let sync_results = orchestrator.sync_all("noop")?;
    assert_eq!(sync_results.len(), 2);
    assert!(
        sync_results
            .iter()
            .all(|r| !r.changed && r.kind == StoreKind::LocalFs)
    );
    Ok(())
}

#[test]
fn git_repo_store_round_trip_with_local_bare_repo() -> TestResult {
    let temp = TempDir::new()?;
    let bare_repo = temp.path().join("remote.git");
    let seed_clone = temp.path().join("seed");
    let cache_a = temp.path().join("cache-a");
    let cache_b = temp.path().join("cache-b");

    fs::create_dir_all(&bare_repo)?;
    run_git(&bare_repo, &["init", "--bare", "-b", "main"])?;

    let bare_str = bare_repo.to_string_lossy().into_owned();
    let seed_str = seed_clone.to_string_lossy().into_owned();
    run_git(temp.path(), &["clone", &bare_str, &seed_str])?;
    run_git(&seed_clone, &["checkout", "-B", "main"])?;
    run_git(&seed_clone, &["config", "user.name", "Test User"])?;
    run_git(&seed_clone, &["config", "user.email", "test@example.com"])?;
    fs::write(
        seed_clone.join("base.toml"),
        "schema_version = 1\nid = \"base\"\n[settings]\na = 1\n",
    )?;
    run_git(&seed_clone, &["add", "base.toml"])?;
    run_git(&seed_clone, &["commit", "-m", "initial manifest"])?;
    run_git(&seed_clone, &["push", "-u", "origin", "main"])?;

    let store_a = GitRepoStore::new(GitStoreConfig {
        id: "team-git".to_owned(),
        remote: bare_str.clone(),
        branch: "main".to_owned(),
        cache_dir: cache_a.clone(),
        read_only: false,
        trust_zone: TrustZone::RepoTracked,
        shallow: false,
        author: Some(GitAuthor {
            name: "Agent Dots Test".to_owned(),
            email: "agent-dots@example.com".to_owned(),
        }),
        timeout_secs: 60,
    });

    let orchestrator = StoreOrchestrator::new(vec![Box::new(store_a)]);
    let dirs = orchestrator.pull_all()?;
    assert_eq!(dirs, vec![cache_a.clone()]);
    assert!(cache_a.join("base.toml").exists());

    let new_manifest = "schema_version = 1\nid = \"pushed\"\nextends = [\"base\"]\n";
    orchestrator.write_to_layer(
        "team-git",
        Path::new("pushed.toml"),
        new_manifest.as_bytes(),
    )?;

    let sync = orchestrator.sync_all("feat: add pushed manifest")?;
    assert_eq!(sync.len(), 1);
    assert!(sync[0].changed);
    assert_eq!(sync[0].files_synced, 1);
    assert!(sync[0].revision.is_some());

    // Second push with no changes should report changed = false.
    let sync_noop = orchestrator.sync_all("noop")?;
    assert!(!sync_noop[0].changed);

    // Second independent clone sees the pushed manifest.
    let store_b = GitRepoStore::new(GitStoreConfig {
        id: "team-git-reader".to_owned(),
        remote: bare_str,
        branch: "main".to_owned(),
        cache_dir: cache_b,
        read_only: true,
        trust_zone: TrustZone::RepoTracked,
        shallow: false,
        author: None,
        timeout_secs: 60,
    });
    let dir_b = store_b.pull()?;
    assert_eq!(fs::read_to_string(dir_b.join("pushed.toml"))?, new_manifest);
    Ok(())
}

#[derive(Default)]
struct MockS3State {
    objects: BTreeMap<String, Vec<u8>>,
    saw_list: bool,
    saw_get: bool,
    saw_put: bool,
    auth_headers: Vec<String>,
}

fn spawn_mock_s3(
    initial: BTreeMap<String, Vec<u8>>,
) -> TestResult<(String, Arc<Mutex<MockS3State>>, thread::JoinHandle<()>)> {
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let addr = listener.local_addr()?;
    let state = Arc::new(Mutex::new(MockS3State {
        objects: initial,
        ..Default::default()
    }));
    let state_clone = Arc::clone(&state);

    let handle = thread::spawn(move || {
        // Serve a bounded number of requests for deterministic test termination.
        for _ in 0..8 {
            let Ok((mut stream, _)) = listener.accept() else {
                break;
            };
            let _ = stream.set_read_timeout(Some(std::time::Duration::from_secs(2)));

            let mut buf = Vec::new();
            let mut chunk = [0_u8; 4096];
            let header_end = loop {
                match stream.read(&mut chunk) {
                    Ok(0) | Err(_) => break None,
                    Ok(n) => {
                        buf.extend_from_slice(&chunk[..n]);
                        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                            break Some(pos + 4);
                        }
                    }
                }
            };
            let Some(header_end) = header_end else {
                continue;
            };

            let header_text = String::from_utf8_lossy(&buf[..header_end]).into_owned();
            let mut lines = header_text.lines();
            let Some(request_line) = lines.next() else {
                continue;
            };
            let mut parts = request_line.split_whitespace();
            let method = parts.next().unwrap_or("");
            let target = parts.next().unwrap_or("/");

            let mut content_length = 0usize;
            let mut auth_header = None;
            for line in lines {
                if let Some((k, v)) = line.split_once(':') {
                    let key_lower = k.trim().to_ascii_lowercase();
                    if key_lower == "content-length" {
                        content_length = v.trim().parse::<usize>().unwrap_or(0);
                    } else if key_lower == "authorization" {
                        auth_header = Some(v.trim().to_owned());
                    }
                }
            }

            let mut body = buf[header_end..].to_vec();
            while body.len() < content_length {
                match stream.read(&mut chunk) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => body.extend_from_slice(&chunk[..n]),
                }
            }
            body.truncate(content_length);

            let (path, query) = match target.split_once('?') {
                Some((p, q)) => (p, Some(q)),
                None => (target, None),
            };

            let (status, content_type, resp_body) = {
                let Ok(mut st) = state_clone.lock() else {
                    break;
                };
                if let Some(auth) = auth_header {
                    st.auth_headers.push(auth);
                }

                if method == "GET" && query.is_some_and(|q| q.contains("list-type=2")) {
                    st.saw_list = true;
                    let mut xml =
                        String::from("<ListBucketResult><IsTruncated>false</IsTruncated>");
                    for key in st.objects.keys() {
                        xml.push_str("<Contents><Key>");
                        xml.push_str(key);
                        xml.push_str("</Key></Contents>");
                    }
                    xml.push_str("</ListBucketResult>");
                    ("200 OK", "application/xml", xml.into_bytes())
                } else if method == "GET" {
                    st.saw_get = true;
                    let key = path
                        .trim_start_matches('/')
                        .split_once('/')
                        .map(|(_, k)| k)
                        .unwrap_or("");
                    if let Some(data) = st.objects.get(key) {
                        ("200 OK", "application/octet-stream", data.clone())
                    } else {
                        ("404 Not Found", "text/plain", b"not found".to_vec())
                    }
                } else if method == "PUT" {
                    st.saw_put = true;
                    let key = path
                        .trim_start_matches('/')
                        .split_once('/')
                        .map(|(_, k)| k)
                        .unwrap_or("");
                    st.objects.insert(key.to_owned(), body);
                    ("200 OK", "text/plain", Vec::new())
                } else {
                    ("400 Bad Request", "text/plain", b"bad request".to_vec())
                }
            };

            let response = format!(
                "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                resp_body.len()
            );
            let _ = stream.write_all(response.as_bytes());
            let _ = stream.write_all(&resp_body);
            let _ = stream.flush();
        }
    });

    Ok((format!("http://{addr}"), state, handle))
}

#[test]
fn s3_store_round_trip_with_mock_server_and_sigv4() -> TestResult {
    let mut initial = BTreeMap::new();
    initial.insert(
        "configs/base.toml".to_owned(),
        b"schema_version = 1\nid = \"s3-base\"\n".to_vec(),
    );
    let (endpoint, state, _server) = spawn_mock_s3(initial)?;

    let temp = TempDir::new()?;
    let cache_dir = temp.path().join("s3-cache");

    let store = S3Store::new(S3StoreConfig {
        id: "team-s3".to_owned(),
        endpoint,
        bucket: "agent-dots".to_owned(),
        prefix: Some("configs".to_owned()),
        region: "us-east-1".to_owned(),
        access_key: Some("TESTACCESSKEY".to_owned()),
        secret_key: Some("TESTSECRETKEY".to_owned()),
        cache_dir: cache_dir.clone(),
        read_only: false,
        trust_zone: TrustZone::PodWritable,
        connect_timeout_secs: 5,
        timeout_secs: 15,
    });

    let pulled = store.pull()?;
    assert_eq!(pulled, cache_dir);
    assert_eq!(
        fs::read_to_string(cache_dir.join("base.toml"))?,
        "schema_version = 1\nid = \"s3-base\"\n"
    );

    let updated = b"schema_version = 1\nid = \"s3-overlay\"\n";
    store.write_file(Path::new("nested/overlay.toml"), updated)?;

    let result = store.push("upload overlay")?;
    assert!(result.changed);
    assert_eq!(result.files_synced, 1);

    let st = state
        .lock()
        .map_err(|_| Error::Store("mock state poisoned".into()))?;
    assert!(st.saw_list, "expected ListObjectsV2 request");
    assert!(st.saw_get, "expected GET object request");
    assert!(st.saw_put, "expected PUT object request");
    assert!(
        !st.auth_headers.is_empty()
            && st
                .auth_headers
                .iter()
                .all(|h| h.starts_with("AWS4-HMAC-SHA256 Credential=TESTACCESSKEY/")),
        "expected SigV4 Authorization headers, got: {:?}",
        st.auth_headers
    );
    assert_eq!(
        st.objects.get("configs/nested/overlay.toml"),
        Some(&updated.to_vec())
    );
    Ok(())
}

#[test]
fn write_to_layer_rejects_secrets_read_only_and_traversal() -> TestResult {
    let temp = TempDir::new()?;
    let ro_dir = temp.path().join("ro");
    let rw_dir = temp.path().join("rw");
    fs::create_dir_all(&ro_dir)?;
    fs::create_dir_all(&rw_dir)?;

    let orchestrator = StoreOrchestrator::new(vec![
        Box::new(LocalFsStore::new(
            "ro",
            &ro_dir,
            true,
            TrustZone::RepoTracked,
        )),
        Box::new(LocalFsStore::new(
            "rw",
            &rw_dir,
            false,
            TrustZone::HostTrusted,
        )),
    ]);

    // Read-only rejection.
    let ro_res = orchestrator.write_to_layer(
        "ro",
        Path::new("a.toml"),
        b"schema_version = 1\nid = \"a\"\n",
    );
    assert!(matches!(ro_res, Err(Error::Store(_))));

    // Secret-leak rejection.
    let leaky =
        b"schema_version = 1\nid = \"leak\"\n[settings]\ntoken = \"ghp_1234567890abcdef\"\n";
    let leak_res = orchestrator.write_to_layer("rw", Path::new("leak.toml"), leaky);
    assert!(matches!(leak_res, Err(Error::LintFailure(_))));

    // Path traversal rejection.
    let trav_res = orchestrator.write_to_layer("rw", Path::new("../escape.toml"), b"x");
    assert!(matches!(trav_res, Err(Error::Store(_))));

    // Unknown store rejection.
    let missing_res = orchestrator.write_to_layer("missing", Path::new("a.toml"), b"x");
    assert!(matches!(missing_res, Err(Error::Store(_))));
    Ok(())
}

#[test]
fn store_stack_config_parses_toml_yaml_and_json() -> TestResult {
    let toml_cfg = r#"
[[stores]]
kind = "local_fs"
id = "local-base"
path = "/tmp/base"
read_only = true
trust_zone = "host-trusted"

[[stores]]
kind = "git"
id = "team"
remote = "https://github.com/example/dots.git"
branch = "main"
cache_dir = "/tmp/cache/team"
"#;
    let parsed_toml = StoreStackConfig::from_toml_str(toml_cfg)?;
    assert_eq!(parsed_toml.stores.len(), 2);

    let yaml_cfg = r#"
stores:
  - kind: s3
    id: bucket-overlay
    endpoint: https://s3.example.com
    bucket: dots
    prefix: env/dev
    cache_dir: /tmp/cache/s3
"#;
    let parsed_yaml = StoreStackConfig::from_yaml_str(yaml_cfg)?;
    assert_eq!(parsed_yaml.stores.len(), 1);

    let json_cfg = r#"{
  "stores": [
    {
      "kind": "local_fs",
      "id": "only",
      "path": "/tmp/only"
    }
  ]
}"#;
    let parsed_json = StoreStackConfig::from_json_str(json_cfg)?;
    let orch = StoreOrchestrator::from_config(parsed_json)?;
    assert_eq!(orch.stores().len(), 1);
    Ok(())
}

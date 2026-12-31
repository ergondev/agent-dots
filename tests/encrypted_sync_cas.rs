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

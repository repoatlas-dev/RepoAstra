use atlas_core::CancellationToken;
use atlas_core::maintenance::ai_storage::{
    AiStorageScanConfig, HuggingFacePaths, VscdbCompactOptions, build_vhdx_compact_scripts,
    compact_state_vscdb_safe, compact_state_vscdb_with_options, discover_wsl_and_docker_vhdx,
    inspect_state_vscdb_readonly, scan_ai_storage_with_paths, scan_browser_gemini_nano,
    scan_cline_roo_shadow_git, scan_huggingface, scan_lmstudio, scan_ollama_root,
};
use atlas_core::maintenance::receipt::{
    ReceiptCategoryInput, ReceiptInput, build_redacted_receipt, verify_receipt_privacy,
};
use rusqlite::{Connection, params};
use std::collections::BTreeMap;
use std::fs::{self, File};
use std::path::Path;

fn write_bytes(path: &Path, data: &[u8]) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    fs::write(path, data).unwrap();
}

#[test]
fn ollama_corrupt_manifest_triggers_fail_closed() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();

    let valid_digest = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    let unref_digest = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

    // One valid manifest
    let valid_manifest = root
        .join("manifests")
        .join("registry.ollama.ai")
        .join("library")
        .join("llama3")
        .join("8b");
    write_bytes(
        &valid_manifest,
        format!(
            r#"{{"schemaVersion":2,"config":{{"digest":"sha256:{valid_digest}"}},"layers":[]}}"#
        )
        .as_bytes(),
    );

    // One CORRUPT manifest (truncated invalid JSON) -> MUST trigger Fail-Closed!
    let corrupt_manifest = root
        .join("manifests")
        .join("registry.ollama.ai")
        .join("library")
        .join("broken")
        .join("latest");
    write_bytes(&corrupt_manifest, b"{ \"schemaVersion\": 2, \"layers\": [");

    // Blobs: 1 referenced, 1 unreferenced (MUST NOT be flagged orphan!), 1 partial (STILL safe!)
    write_bytes(&root.join("blobs").join(format!("sha256-{valid_digest}")), &vec![1u8; 4096]);
    write_bytes(&root.join("blobs").join(format!("sha256-{unref_digest}")), &vec![2u8; 8192]);
    write_bytes(
        &root
            .join("blobs")
            .join("sha256-cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc-partial"),
        &vec![3u8; 2048],
    );

    let audit = scan_ollama_root(root, "test_env", &CancellationToken::new());
    assert!(!audit.dag_complete, "corrupt manifest MUST force dag_complete = false");
    assert_eq!(audit.corrupt_manifests.len(), 1);
    assert!(
        audit.orphan_blobs.is_empty(),
        "Fail-Closed MUST disable automatic orphan blob tagging"
    );
    assert_eq!(audit.orphan_bytes, 0);
    assert_eq!(audit.partial_blobs.len(), 1);
    assert_eq!(audit.partial_blobs[0].tier, "safe");
    assert_eq!(audit.partial_bytes, audit.partial_blobs[0].bytes);
    assert!(
        audit
            .warnings
            .iter()
            .any(|w| w.code == "ollama_manifest_corrupt_fail_closed")
    );
}

#[test]
fn ollama_complete_dag_detects_orphans_partials_and_shared_layers() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();

    let shared_tpl = "1111111111111111111111111111111111111111111111111111111111111111";
    let model_a_wt = "2222222222222222222222222222222222222222222222222222222222222222";
    let model_b_wt = "3333333333333333333333333333333333333333333333333333333333333333";
    let orphan_hex = "4444444444444444444444444444444444444444444444444444444444444444";

    write_bytes(
        &root.join("manifests/registry.ollama.ai/library/qwen2.5/7b"),
        format!(
            r#"{{"schemaVersion":2,"config":{{"digest":"sha256:{shared_tpl}"}},"layers":[{{"digest":"sha256:{model_a_wt}"}}]}}"#
        )
        .as_bytes(),
    );
    write_bytes(
        &root.join("manifests/registry.ollama.ai/library/qwen2.5/14b"),
        format!(
            r#"{{"schemaVersion":2,"config":{{"digest":"sha256:{shared_tpl}"}},"layers":[{{"digest":"sha256:{model_b_wt}"}}]}}"#
        )
        .as_bytes(),
    );

    write_bytes(&root.join("blobs").join(format!("sha256-{shared_tpl}")), &vec![1u8; 4096]);
    write_bytes(&root.join("blobs").join(format!("sha256-{model_a_wt}")), &vec![2u8; 16384]);
    write_bytes(&root.join("blobs").join(format!("sha256-{model_b_wt}")), &vec![3u8; 32768]);
    write_bytes(&root.join("blobs").join(format!("sha256-{orphan_hex}")), &vec![4u8; 12288]);

    let unlocked_partial = root
        .join("blobs")
        .join("sha256-5555555555555555555555555555555555555555555555555555555555555555-partial-0");
    write_bytes(&unlocked_partial, &vec![5u8; 8192]);

    let locked_partial = root
        .join("blobs")
        .join("sha256-6666666666666666666666666666666666666666666666666666666666666666-partial-1");
    write_bytes(&locked_partial, &vec![6u8; 8192]);
    // Keep a live open handle on `locked_partial` to simulate an active `ollama pull`.
    let _active_pull_guard = File::open(&locked_partial).unwrap();

    let audit = scan_ollama_root(root, "OLLAMA_MODELS", &CancellationToken::new());
    assert!(audit.dag_complete);
    assert!(audit.corrupt_manifests.is_empty());
    assert_eq!(audit.models.len(), 2);
    assert_eq!(audit.orphan_blobs.len(), 1);
    assert_eq!(audit.orphan_blobs[0].name, format!("sha256-{orphan_hex}"));
    assert_eq!(audit.orphan_blobs[0].tier, "safe");
    assert!(audit.orphan_bytes >= 12288);

    // Partial blobs: 1 unlocked (safe) + 1 locked (advisory, excluded from reclaimable partial_bytes)
    assert_eq!(audit.partial_blobs.len(), 2);
    let unlocked = audit
        .partial_blobs
        .iter()
        .find(|p| p.name.contains("partial-0"))
        .unwrap();
    let locked = audit
        .partial_blobs
        .iter()
        .find(|p| p.name.contains("partial-1"))
        .unwrap();
    assert!(!unlocked.is_locked);
    assert_eq!(unlocked.tier, "safe");
    assert!(locked.is_locked);
    assert_eq!(locked.tier, "advisory");
    assert_eq!(audit.partial_bytes, unlocked.bytes);

    // Shared vs exclusive accounting
    let m14 = audit.models.iter().find(|m| m.name == "qwen2.5:14b").unwrap();
    let m7 = audit.models.iter().find(|m| m.name == "qwen2.5:7b").unwrap();
    assert_eq!(m14.shared_layer_count, 1);
    assert_eq!(m7.shared_layer_count, 1);
    assert!(m14.exclusive_bytes >= 32768);
    assert!(m7.exclusive_bytes >= 16384);
    assert!(m14.shared_bytes >= 4096);
    assert!(audit.shared_layer_bytes >= 4096);
}

#[test]
fn huggingface_detects_incomplete_xet_and_win32_symlink_degradation() {
    let dir = tempfile::tempdir().unwrap();
    let hub = dir.path().join("hub");
    let xet = dir.path().join("xet");

    let repo = hub.join("models--Qwen--Qwen2.5-7B-Instruct");
    let payload: Vec<u8> = (0..65536).map(|i| (i % 251) as u8).collect();
    let blob_path = repo.join("blobs").join("deadbeef0123456789abcdef");
    write_bytes(&blob_path, &payload);

    // 1. Degraded physical copy (distinct NTFS FileId, NumberOfLinks == 1, NOT a symlink!)
    let degraded_snap = repo.join("snapshots").join("rev1").join("model.safetensors");
    write_bytes(&degraded_snap, &payload);

    // 2. Healthy NTFS hardlink (same FileId, NumberOfLinks == 2) -> MUST NOT be counted as bloat!
    let hardlinked_snap = repo.join("snapshots").join("rev2").join("model.safetensors");
    fs::create_dir_all(hardlinked_snap.parent().unwrap()).unwrap();
    fs::hard_link(&blob_path, &hardlinked_snap).unwrap();

    // 3. Interrupted download `*.incomplete`
    write_bytes(&repo.join("blobs").join("partial123.incomplete"), &vec![9u8; 16384]);

    // 4. `hf_xet` cache (`chunk_cache` safe + `shard-cache` review)
    write_bytes(&xet.join("chunk_cache").join("chunk0.bin"), &vec![7u8; 8192]);
    write_bytes(&xet.join("env0").join("shard-cache").join("s0.bin"), &vec![8u8; 16384]);

    let paths = HuggingFacePaths {
        home: Some(dir.path().to_path_buf()),
        hub: Some(hub),
        xet: Some(xet),
        datasets: None,
    };

    let audit = scan_huggingface(&paths, &CancellationToken::new()).expect("hf audit present");
    assert!(
        audit.symlink_degradation_detected,
        "must detect Windows 2x physical copy degradation via Win32 File ID"
    );
    assert_eq!(
        audit.symlink_degradation_file_count, 1,
        "only the physical copy should be counted, NOT the hardlink"
    );
    assert!(audit.symlink_degradation_bloat_bytes >= payload.len() as u64);
    assert_eq!(audit.incomplete_files.len(), 1);
    assert!(audit.incomplete_bytes >= 16384);
    assert!(audit.xet_chunk_cache_bytes >= 8192);
    assert!(audit.xet_bytes >= 24576);
    assert!(
        audit
            .warnings
            .iter()
            .any(|w| w.code == "hf_windows_symlink_degradation")
    );
}

#[test]
fn lmstudio_protects_backends_and_detects_multi_quant_and_partials() {
    let dir = tempfile::tempdir().unwrap();
    let models = dir.path().join("models");
    let backends = dir.path().join("extensions").join("backends");

    let repo = models.join("lmstudio-community").join("DeepSeek-R1-GGUF");
    write_bytes(&repo.join("DeepSeek-R1-Q4_K_M.gguf"), &vec![1u8; 16384]);
    write_bytes(&repo.join("DeepSeek-R1-Q8_0.gguf"), &vec![2u8; 32768]);
    write_bytes(&repo.join("DeepSeek-R1-IQ4_XS.gguf.partial"), &vec![3u8; 4096]);
    // Protected CUDA backend binary — MUST NOT appear as cleanable!
    write_bytes(&backends.join("win-llama-cuda12").join("cublas64.dll"), &vec![4u8; 65536]);

    let audit = scan_lmstudio(&[models], &[backends], &CancellationToken::new())
        .expect("lmstudio audit present");
    assert_eq!(audit.model_groups.len(), 1);
    assert!(audit.model_groups[0].multi_quant_duplicate);
    assert_eq!(audit.partial_files.len(), 1);
    assert!(audit.partial_bytes >= 4096);
    assert!(audit.protected_backends_bytes >= 65536);
    // Protected backends size MUST NOT be included in reclaimable_bytes!
    assert_eq!(audit.reclaimable_bytes, audit.partial_bytes);
    assert!(
        audit
            .warnings
            .iter()
            .any(|w| w.code == "lmstudio_backends_protected")
    );
}

#[test]
fn aux_caches_detect_gemini_nano_and_cline_roo_shadow_git() {
    let dir = tempfile::tempdir().unwrap();
    let local = dir.path().join("Local");
    let roaming = dir.path().join("Roaming");

    write_bytes(
        &local.join("Google/Chrome/User Data/OptimizationGuideOnDeviceModel/2025.1/weights.bin"),
        &vec![1u8; 32768],
    );
    write_bytes(
        &roaming.join("Code/User/globalStorage/saoudrizwan.claude-dev/tasks/1700001/checkpoints/.git/objects/pack/p.pack"),
        &vec![2u8; 24576],
    );
    write_bytes(
        &roaming.join("Cursor/User/globalStorage/rooveterinaryinc.roo-cline/tasks/1700002/checkpoints/snap.bin"),
        &vec![3u8; 16384],
    );

    let cancel = CancellationToken::new();
    let nano = scan_browser_gemini_nano(Some(&local), &cancel);
    assert_eq!(nano.len(), 1);
    assert_eq!(nano[0].kind, "chrome_gemini_nano");
    assert_eq!(nano[0].tier, "review");
    assert!(!nano[0].default_checked);
    assert!(nano[0].bytes >= 32768);

    let shadow = scan_cline_roo_shadow_git(Some(&roaming), &cancel);
    assert_eq!(shadow.len(), 2);
    assert!(shadow.iter().all(|s| s.tier == "review" && !s.default_checked));
    assert!(shadow.iter().any(|s| s.kind == "cline_shadow_git"));
    assert!(shadow.iter().any(|s| s.kind == "roo_shadow_git"));
}

/// Build a realistic Cursor-style `state.vscdb` with a massive SQLite freelist
/// and return the exact expected rows in `cursorDiskKV` and `ItemTable`.
fn create_bloated_vscdb_fixture(
    db_path: &Path,
) -> (BTreeMap<String, String>, BTreeMap<String, String>) {
    let mut conn = Connection::open(db_path).unwrap();
    conn.execute_batch(
        "PRAGMA page_size = 4096;
         PRAGMA journal_mode = WAL;
         CREATE TABLE cursorDiskKV (key TEXT PRIMARY KEY, value TEXT);
         CREATE TABLE ItemTable (key TEXT PRIMARY KEY, value TEXT);",
    )
    .unwrap();

    let mut expected_cursor = BTreeMap::new();
    let mut expected_item = BTreeMap::new();

    {
        let tx = conn.transaction().unwrap();
        // Insert 30 real persistent Cursor rows + 20 real ItemTable rows
        for i in 0..30 {
            let key = if i % 3 == 0 {
                format!("composerData:conv-{i:03}")
            } else if i % 3 == 1 {
                format!("bubbleId:conv-{i:03}:msg-{i}")
            } else {
                format!("checkpointId:conv-{i:03}")
            };
            let val = format!("important-user-chat-payload-{i}-{}", "X".repeat(256));
            tx.execute(
                "INSERT INTO cursorDiskKV (key, value) VALUES (?1, ?2)",
                params![&key, &val],
            )
            .unwrap();
            expected_cursor.insert(key, val);
        }
        for i in 0..20 {
            let key = format!("aiService.prompts.{i:02}");
            let val = format!("saved-prompt-state-{i}-{}", "Y".repeat(128));
            tx.execute(
                "INSERT INTO ItemTable (key, value) VALUES (?1, ?2)",
                params![&key, &val],
            )
            .unwrap();
            expected_item.insert(key, val);
        }

        // Insert ~3.5 MB of temporary bloat rows then delete ONLY those bloat rows
        // (simulating months of Cursor KV churn that leaves huge SQLite freelist dead space!)
        let big_chunk = "B".repeat(8192);
        for i in 0..450 {
            tx.execute(
                "INSERT INTO cursorDiskKV (key, value) VALUES (?1, ?2)",
                params![format!("tempBloat:{i:04}"), &big_chunk],
            )
            .unwrap();
        }
        tx.commit().unwrap();
    }

    conn.execute("DELETE FROM cursorDiskKV WHERE key LIKE 'tempBloat:%'", [])
        .unwrap();
    // Checkpoint WAL into main DB file so the freelist lives right inside state.vscdb.
    let _: (i64, i64, i64) = conn
        .query_row("PRAGMA wal_checkpoint(TRUNCATE);", [], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?))
        })
        .unwrap();

    drop(conn);
    (expected_cursor, expected_item)
}

#[test]
fn vscdb_readonly_inspect_and_lossless_vacuum_into_shrinks_and_preserves_100pct_rows() {
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("state.vscdb");
    let backup_path = dir.path().join("state.vscdb.backup");

    let (expected_cursor, expected_item) = create_bloated_vscdb_fixture(&db_path);
    write_bytes(&backup_path, &vec![5u8; 65536]);

    // 1. Read-only anatomy inspection
    let audit = inspect_state_vscdb_readonly("Cursor", &db_path, &CancellationToken::new())
        .expect("readonly inspect succeeds");
    assert!(audit.freelist_count > 500, "fixture must have large freelist");
    assert_eq!(audit.freelist_bytes, audit.freelist_count * audit.page_size);
    assert!(audit.freelist_bytes > 2_000_000);
    assert_eq!(audit.backup_bytes, 65536);
    assert!(audit.backup_path.is_some());
    assert!(
        audit
            .top_kv_prefixes
            .iter()
            .any(|p| p.table_name == "cursorDiskKV" && p.prefix == "composerData"),
        "must report cursorDiskKV / composerData prefix stats"
    );

    // 2. Execute 4-gate lossless `compact_state_vscdb_safe`
    let outcome = compact_state_vscdb_safe(&db_path, None).expect("compact succeeds");
    assert!(outcome.ok);
    assert!(outcome.gates.cloud_ok);
    assert!(outcome.gates.lock_free_ok);
    assert!(outcome.gates.disk_space_ok);
    assert!(outcome.gates.backup_and_verify_ok);
    assert!(outcome.integrity_check_ok);
    assert!(outcome.backup_verified);
    assert_eq!(outcome.verified_table_count, 2);
    assert_eq!(outcome.verified_total_rows, 50);
    assert!(
        outcome.after_bytes < outcome.before_bytes / 4,
        "compacted DB ({}) must shrink dramatically from bloated size ({})",
        outcome.after_bytes,
        outcome.before_bytes
    );
    assert!(outcome.freed_bytes > 2_000_000);
    assert!(
        outcome
            .rollback_path
            .as_deref()
            .is_some_and(|p| Path::new(p).is_file()),
        "rollback snapshot must exist for instant safety recovery"
    );

    // 3. Re-open compacted DB and verify 0 freelist, integrity_check == ok, and 100% EXACT row data!
    let verify = Connection::open(&db_path).unwrap();
    let ic: String = verify
        .query_row("PRAGMA integrity_check;", [], |r| r.get(0))
        .unwrap();
    assert_eq!(ic, "ok");
    let fl: i64 = verify
        .query_row("PRAGMA freelist_count;", [], |r| r.get(0))
        .unwrap();
    assert_eq!(fl, 0, "compacted DB must have zero freelist pages");

    let actual_cursor: BTreeMap<String, String> = {
        let mut stmt = verify
            .prepare("SELECT key, value FROM cursorDiskKV")
            .unwrap();
        stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
            .unwrap()
            .collect::<Result<BTreeMap<_, _>, _>>()
            .unwrap()
    };
    let actual_item: BTreeMap<String, String> = {
        let mut stmt = verify.prepare("SELECT key, value FROM ItemTable").unwrap();
        stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
            .unwrap()
            .collect::<Result<BTreeMap<_, _>, _>>()
            .unwrap()
    };
    assert_eq!(actual_cursor, expected_cursor, "100% of cursorDiskKV rows MUST match byte-for-byte");
    assert_eq!(actual_item, expected_item, "100% of ItemTable rows MUST match byte-for-byte");
}

#[test]
fn vscdb_compact_supports_custom_temp_staging_dir() {
    let db_dir = tempfile::tempdir().unwrap();
    let staging_dir = tempfile::tempdir().unwrap();
    let db_path = db_dir.path().join("state.vscdb");
    let (expected_cursor, _) = create_bloated_vscdb_fixture(&db_path);

    let outcome = compact_state_vscdb_safe(&db_path, Some(staging_dir.path()))
        .expect("compact with custom temp staging dir succeeds");
    assert!(outcome.ok);
    assert_eq!(
        outcome.staging_dir,
        staging_dir.path().to_string_lossy().as_ref()
    );
    assert!(outcome.after_bytes < outcome.before_bytes / 4);

    let verify = Connection::open(&db_path).unwrap();
    let cnt: i64 = verify
        .query_row("SELECT COUNT(*) FROM cursorDiskKV", [], |r| r.get(0))
        .unwrap();
    assert_eq!(cnt as usize, expected_cursor.len());
}

#[test]
fn vscdb_compact_gate2_blocks_when_file_locked() {
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("state.vscdb");
    let _ = create_bloated_vscdb_fixture(&db_path);
    let size_before = fs::metadata(&db_path).unwrap().len();

    // Hold a live open file handle to simulate a running editor holding `state.vscdb`.
    let _lock_holder = File::open(&db_path).unwrap();

    let err = compact_state_vscdb_safe(&db_path, None)
        .expect_err("Gate 2 MUST refuse compaction when file has an active lock");
    let msg = err.to_string();
    assert!(
        msg.contains("Gate 2") || msg.contains("locked") || msg.contains("进程锁定"),
        "unexpected error: {msg}"
    );
    assert_eq!(
        fs::metadata(&db_path).unwrap().len(),
        size_before,
        "locked DB must remain completely untouched"
    );
}

#[test]
fn vscdb_compact_gate3_blocks_when_disk_space_insufficient() {
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("state.vscdb");
    let _ = create_bloated_vscdb_fixture(&db_path);
    let size_before = fs::metadata(&db_path).unwrap().len();

    let opts = VscdbCompactOptions {
        move_rollback_to_recycle_bin: false,
        required_space_multiplier: 1.35,
        // Impossibly huge headroom forces Gate 3 deterministically without filling real disk.
        min_extra_free_bytes: u64::MAX / 2,
    };
    let err = compact_state_vscdb_with_options(&db_path, None, &opts)
        .expect_err("Gate 3 MUST refuse compaction when free disk space is insufficient");
    let msg = err.to_string();
    assert!(
        msg.contains("Gate 3") || msg.contains("insufficient free space"),
        "unexpected error: {msg}"
    );
    assert_eq!(fs::metadata(&db_path).unwrap().len(), size_before);
}

#[test]
fn vhdx_scripts_cover_home_and_pro_and_never_emit_allow_unsafe() {
    let wsl_path = Path::new(r"C:\Users\Dev\AppData\Local\Packages\Ubuntu\LocalState\ext4.vhdx");
    let (home, pro) = build_vhdx_compact_scripts(wsl_path, false);

    assert!(home.contains("wsl --shutdown"));
    assert!(home.contains("diskpart"));
    assert!(home.contains("attach vdisk readonly"));
    assert!(home.contains("compact vdisk"));
    assert!(home.contains("detach vdisk"));
    assert!(pro.contains("wsl --shutdown"));
    assert!(pro.contains("Optimize-VHD"));
    assert!(!home.contains("--allow-unsafe"));
    assert!(!pro.contains("--allow-unsafe"));
    assert!(!home.contains("--set-sparse"));
    assert!(!pro.contains("--set-sparse"));

    let docker_path = Path::new(r"C:\Users\Dev\AppData\Local\Docker\wsl\disk\docker_data.vhdx");
    let (d_home, d_pro) = build_vhdx_compact_scripts(docker_path, true);
    assert!(d_home.contains("docker system prune"));
    assert!(d_pro.contains("docker system prune"));
    assert!(!d_home.contains("--allow-unsafe"));
    assert!(!d_pro.contains("--allow-unsafe"));
}

#[test]
fn receipt_hardcoded_redaction_zero_privacy_leak_and_five_lines() {
    let user_profile = std::env::var("USERPROFILE").unwrap_or_else(|_| r"C:\Users\zhangsan_corp".into());
    let input = ReceiptInput {
        locale: Some("zh-CN".to_string()),
        reclaimed_bytes: 52_183_852_646, // ~48.60 GB
        zombies_killed: 4,
        zombie_ram_freed_bytes: 3_006_477_107, // ~2.80 GB
        projects_count: 42,
        top_categories: vec![
            ReceiptCategoryInput {
                name: format!(r"{user_profile}\work\ProjectApollo\target"),
                bytes: 23_729_694_310,
            },
            ReceiptCategoryInput {
                name: r"C:\Users\zhangsan_corp\AppData\Roaming\Cursor\User\globalStorage\state.vscdb".to_string(),
                bytes: 15_354_508_083,
            },
            ReceiptCategoryInput {
                name: r"D:\Confidential\TopSecretMergerRepo\sk-live-secret999888777".to_string(),
                bytes: 13_099_650_253,
            },
            ReceiptCategoryInput {
                name: r"\\fileserver\private-share\ollama-blobs".to_string(),
                bytes: 2_147_483_648,
            },
        ],
        elapsed_ms: 7600,
        entries_scanned: Some(2_050_000),
        // Attempt PII injection via app_version — MUST be rejected by sanitizer!
        app_version: Some(r"v0.2.0 C:\Users\zhangsan_corp".to_string()),
    };

    let receipt = build_redacted_receipt(&input);
    assert!(receipt.redaction_verified);
    assert_eq!(receipt.app_version, "v0.2.0");
    assert_eq!(receipt.text_zh.lines().count(), 5, "text_zh must be strictly 5 lines:\n{}", receipt.text_zh);
    assert_eq!(receipt.text_en.lines().count(), 5, "text_en must be strictly 5 lines:\n{}", receipt.text_en);
    assert_eq!(receipt.top_categories.len(), 3);
    assert!(receipt.metrics.len() >= 4);

    let forbidden = [
        "zhangsan_corp",
        "ProjectApollo",
        "TopSecretMergerRepo",
        "Confidential",
        "fileserver",
        "private-share",
        "sk-live-secret999888777",
        user_profile.as_str(),
    ];

    verify_receipt_privacy(&receipt, &forbidden)
        .expect("receipt MUST have zero privacy leaks across all fields");

    let serialized_json = serde_json::to_string(&receipt).unwrap();
    let json_lower = serialized_json.to_ascii_lowercase();
    for secret in forbidden {
        assert!(
            !json_lower.contains(&secret.to_ascii_lowercase()),
            "serialized RedactedReceipt JSON leaked forbidden token '{secret}': {serialized_json}"
        );
    }
}

#[test]
fn receipt_privacy_verifier_catches_tampered_leak() {
    let mut receipt = build_redacted_receipt(&ReceiptInput {
        reclaimed_bytes: 10 * 1024 * 1024 * 1024,
        zombies_killed: 2,
        projects_count: 10,
        elapsed_ms: 1200,
        ..Default::default()
    });
    assert!(verify_receipt_privacy(&receipt, &[]).is_ok());

    receipt
        .text_en
        .push_str(r" leaked C:\Users\alice_secret\my_repo sk-1234567890abcdef");
    let errs = verify_receipt_privacy(&receipt, &["alice_secret"])
        .expect_err("privacy verifier MUST catch injected paths, secrets, and usernames");
    assert!(errs.iter().any(|e| e.contains("windows_drive_path")));
    assert!(errs.iter().any(|e| e.contains("secret_sk_token")));
    assert!(errs.iter().any(|e| e.contains("leaked_extra_sensitive_token")));
    // Verify raw secret is NEVER echoed into error diagnostics (AIS-P1-21)!
    assert!(errs.iter().all(|e| !e.contains("alice_secret")));
}

#[test]
fn audit_r1_ollama_v2_nested_manifest_vhdx_ps_injection_and_receipt_unicode_guards() {
    // 1. AIS-P0-7: Ollama `manifests-v2` triggers Fail-Closed!
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let d1 = "1111111111111111111111111111111111111111111111111111111111111111";
    write_bytes(&root.join("manifests-v2").join("v2-model"), b"{}");
    fs::create_dir_all(root.join("manifests")).unwrap();
    write_bytes(&root.join("blobs").join(format!("sha256-{d1}")), &vec![1u8; 4096]);
    let audit = scan_ollama_root(root, "test", &CancellationToken::new());
    assert!(!audit.dag_complete, "manifests-v2 MUST force fail-closed");
    assert!(audit.orphan_blobs.is_empty());

    // 2. AIS-P0-15: PowerShell VHDX scripts MUST use verbatim single-quoted literals (zero `$()` expansion)!
    let tricky = Path::new(r"C:\Demo\$(1+2)\o'malley\ext4.vhdx");
    let (home, pro) = build_vhdx_compact_scripts(tricky, false);
    assert!(home.contains("@'\n"), "Home script must use non-expanding single-quoted here-string");
    assert!(!home.contains("@\"\n"));
    assert!(pro.contains("o''malley"), "Pro script must escape single quotes cleanly");
    assert!(pro.contains("$vhdxPath = '"), "Pro script must bind path via single-quoted literal");

    // 3. AIS-P0-16 & AIS-P1-19 & AIS-P1-20: strict SemVer app_version, u128 overflow safety, UTF-8 char boundary!
    let rec = build_redacted_receipt(&ReceiptInput {
        locale: Some("zh-CN".to_string()),
        reclaimed_bytes: u64::MAX,
        zombies_killed: 1,
        projects_count: 1,
        top_categories: vec![
            ReceiptCategoryInput { name: "ollama".into(), bytes: u64::MAX },
            ReceiptCategoryInput { name: "huggingface".into(), bytes: u64::MAX },
            ReceiptCategoryInput { name: "cargo".into(), bytes: u64::MAX },
        ],
        elapsed_ms: 100,
        app_version: Some("my-private-repo".into()),
        ..Default::default()
    });
    assert_eq!(rec.app_version, "v0.2.0", "non-semver app_version must fallback to package version");
    assert!(verify_receipt_privacy(&rec, &["中文身份词", "my-private-repo"]).is_ok());

    // 4. AIS-P1-1: Core compact_state_vscdb_safe rejects non-`state.vscdb` filename directly!
    let bad = dir.path().join("other.db");
    fs::write(&bad, b"").unwrap();
    assert!(compact_state_vscdb_safe(&bad, None).is_err());
}

#[test]
fn scan_ai_storage_with_paths_end_to_end_bilingual_fields() {
    let dir = tempfile::tempdir().unwrap();
    let ollama = dir.path().join("ollama");
    let d1 = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    write_bytes(
        &ollama.join("manifests/registry.ollama.ai/library/phi4/latest"),
        format!(r#"{{"schemaVersion":2,"config":{{"digest":"sha256:{d1}"}},"layers":[]}}"#)
            .as_bytes(),
    );
    write_bytes(&ollama.join("blobs").join(format!("sha256-{d1}")), &vec![1u8; 4096]);
    write_bytes(
        &ollama
            .join("blobs")
            .join("sha256-9999999999999999999999999999999999999999999999999999999999999999-partial"),
        &vec![2u8; 4096],
    );

    let db_path = dir.path().join("Cursor/User/globalStorage/state.vscdb");
    fs::create_dir_all(db_path.parent().unwrap()).unwrap();
    let _ = create_bloated_vscdb_fixture(&db_path);

    let cfg = AiStorageScanConfig {
        ollama_root: Some(ollama),
        huggingface_paths: Some(HuggingFacePaths::default()),
        lmstudio_model_roots: Some(Vec::new()),
        lmstudio_backends_roots: Some(Vec::new()),
        local_appdata: Some(dir.path().join("Local")),
        roaming_appdata: Some(dir.path().join("Roaming")),
        vscdb_targets: Some(vec![("Cursor".to_string(), db_path)]),
        include_wsl_registry: false,
    };

    let snap = scan_ai_storage_with_paths(&cfg, &CancellationToken::new());
    assert!(snap.ollama.is_some());
    assert_eq!(snap.vscdb_audits.len(), 1);
    assert!(snap.items.len() >= 2);
    assert!(snap.safe_reclaimable_bytes > 2_000_000);

    for item in &snap.items {
        assert!(!item.id.is_empty());
        assert!(!item.kind.is_empty());
        assert!(!item.label_en.is_empty());
        assert!(!item.label_zh.is_empty());
        assert!(!item.summary_en.is_empty());
        assert!(!item.summary_zh.is_empty());
        assert!(!item.tier.is_empty());
    }
}

#[test]
fn ollama_missing_manifests_and_empty_schema_both_fail_closed() {
    // Case A: blobs exist with NO manifests/ directory -> Fail-Closed!
    let dir_a = tempfile::tempdir().unwrap();
    write_bytes(
        &dir_a.path().join("blobs/sha256-1234567890abcdef1234567890abcdef"),
        &vec![1u8; 4096],
    );
    let audit_a = scan_ollama_root(dir_a.path(), "test_a", &CancellationToken::new());
    assert!(!audit_a.dag_complete);
    assert!(audit_a.orphan_blobs.is_empty());
    assert_eq!(audit_a.orphan_bytes, 0);

    // Case B: valid JSON object with unknown schema (0 digests) -> Fail-Closed!
    let dir_b = tempfile::tempdir().unwrap();
    write_bytes(
        &dir_b.path().join("manifests/registry.ollama.ai/library/future/v9"),
        br#"{"schemaVersion": 99, "unknownField": true}"#,
    );
    write_bytes(
        &dir_b.path().join("blobs/sha256-abcdef1234567890abcdef1234567890"),
        &vec![2u8; 4096],
    );
    let audit_b = scan_ollama_root(dir_b.path(), "test_b", &CancellationToken::new());
    assert!(!audit_b.dag_complete);
    assert_eq!(audit_b.corrupt_manifests.len(), 1);
    assert!(audit_b.orphan_blobs.is_empty());
}

#[test]
fn vscdb_compact_handles_paths_with_spaces_and_single_quotes() {
    let dir = tempfile::tempdir().unwrap();
    let tricky_dir = dir.path().join("Dev's Cursor Profile");
    fs::create_dir_all(&tricky_dir).unwrap();
    let db_path = tricky_dir.join("state.vscdb");
    let (expected_cursor, expected_item) = create_bloated_vscdb_fixture(&db_path);

    let outcome = compact_state_vscdb_safe(&db_path, None)
        .expect("VACUUM INTO bound parameter must safely handle quotes and spaces");
    assert!(outcome.ok);
    assert!(outcome.integrity_check_ok);
    assert_eq!(
        outcome.verified_total_rows as usize,
        expected_cursor.len() + expected_item.len()
    );
    assert!(outcome.after_bytes < outcome.before_bytes / 4);
}

#[test]
fn wsl_and_docker_vhdx_discovery_and_receipt_camelcase_ipc_compat() {
    let dir = tempfile::tempdir().unwrap();
    let fake_local = dir.path().join("LocalAppData");
    let fake_docker_vhdx = fake_local.join("Docker/wsl/disk/docker_data.vhdx");
    write_bytes(&fake_docker_vhdx, &vec![0xABu8; 16384]);

    let found = discover_wsl_and_docker_vhdx(Some(&fake_local));
    let docker_entry = found
        .iter()
        .find(|v| v.vhdx_path.to_ascii_lowercase().ends_with("docker_data.vhdx"))
        .expect("must discover fake docker_data.vhdx read-only");
    assert_eq!(docker_entry.tier, "advisory");
    assert_eq!(docker_entry.reclaimable_bytes, 0);
    assert!(docker_entry.bytes >= 16384);
    assert!(docker_entry.script_windows_home.contains("diskpart"));
    assert!(docker_entry.script_windows_pro.contains("Optimize-VHD"));
    assert!(!docker_entry.script_windows_home.contains("--allow-unsafe"));
    assert!(!docker_entry.script_windows_pro.contains("--allow-unsafe"));

    // Verify camelCase JSON deserialization matches frontend IPC contract seamlessly
    let ipc_json = r#"{
        "locale": "en-US",
        "reclaimedBytes": 10737418240,
        "zombiesKilled": 3,
        "projectsCount": 18,
        "topCategories": [{"name": "ollama", "bytes": 6442450944}],
        "elapsedMs": 450
    }"#;
    let parsed: ReceiptInput = serde_json::from_str(ipc_json).expect("camelCase IPC JSON parses");
    let receipt = build_redacted_receipt(&parsed);
    assert!(receipt.redaction_verified);
    assert_eq!(receipt.reclaimed_bytes, 10_737_418_240);
    assert_eq!(receipt.zombies_killed, 3);
    assert_eq!(receipt.projects_count, 18);
    assert_eq!(receipt.elapsed_ms, 450);
    assert_eq!(receipt.text_en.lines().count(), 5);
    assert_eq!(receipt.text_zh.lines().count(), 5);
}

#[test]
fn audit_r2_deep_clean_reverify_ollama_blobs_and_receipt_keys() {
    use atlas_core::maintenance::deep_clean::{DeepCleanItem, execute_deep_clean_items};

    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("atlas.sqlite");
    let ollama_root = dir.path().join("ollama_models");

    let live_hex = "a".repeat(64);
    let orphan_hex = "b".repeat(64);
    let manifest_json = format!(
        r#"{{"schemaVersion":2,"config":{{"digest":"sha256:{live_hex}"}},"layers":[]}}"#
    );
    write_bytes(
        &ollama_root.join("manifests/registry.ollama.ai/library/demo/latest"),
        manifest_json.as_bytes(),
    );
    let live_blob = ollama_root.join("blobs").join(format!("sha256-{live_hex}"));
    let orphan_blob = ollama_root.join("blobs").join(format!("sha256-{orphan_hex}"));
    write_bytes(&live_blob, &vec![1u8; 4096]);
    write_bytes(&orphan_blob, &vec![2u8; 4096]);

    let make_item = |id: &str, path: &Path, action_kind: &str| DeepCleanItem {
        id: id.to_string(),
        category: "ai_care".to_string(),
        group: "Ollama".to_string(),
        title: "Ollama test".to_string(),
        path: path.to_string_lossy().into_owned(),
        bytes: 4096,
        file_count: 1,
        capped: false,
        tier: "safe".to_string(),
        default_checked: true,
        action_kind: action_kind.to_string(),
        reason: "test".to_string(),
        risk_note: None,
        last_modified_s: 0,
        stale_days: 0,
        is_stale_highlight: false,
        whitelisted: false,
    };

    // 1. Live manifest-referenced blob MUST be blocked by live Ollama DAG re-verification even with
    //    real UI payload (`ollama-orphan:0`, `delete_path`), spoofed ID, dot-dot path, or custom root wipe!
    let dotdot_live_blob = ollama_root
        .join("blobs")
        .join("..")
        .join("blobs")
        .join(format!("sha256-{live_hex}"));
    let blocked_items = vec![
        make_item("ollama-orphan:0", &live_blob, "delete_path"),
        make_item("spoofed-id", &live_blob, "delete_path"),
        make_item(
            "wholesale-blobs",
            &ollama_root.join("blobs"),
            "delete_dir_contents",
        ),
        make_item("dotdot-live", &dotdot_live_blob, "delete_path"),
        make_item("custom-ollama-root", &ollama_root, "delete_dir_contents"),
        make_item(
            "custom-ollama-manifests",
            &ollama_root.join("manifests"),
            "delete_path",
        ),
    ];
    let outcomes =
        execute_deep_clean_items(&db_path, &blocked_items, true, &CancellationToken::new());
    assert_eq!(outcomes.len(), 6);
    assert!(outcomes.iter().all(|o| !o.ok), "expected all 6 blocked: {outcomes:?}");
    assert!(
        outcomes[0].message.contains("安全复核拦截"),
        "expected live Ollama DAG reverify block, got: {}",
        outcomes[0].message
    );
    assert!(
        outcomes[1].message.contains("安全复核拦截"),
        "expected spoofed-id Ollama DAG reverify block, got: {}",
        outcomes[1].message
    );
    assert!(
        outcomes[2].message.contains("禁止整目录清空 Ollama blobs"),
        "expected wholesale blobs dir block, got: {}",
        outcomes[2].message
    );
    assert!(
        outcomes[3].message.contains("安全复核拦截"),
        "expected dotdot live blob block, got: {}",
        outcomes[3].message
    );
    assert!(
        outcomes[4].message.contains("禁止整目录清空 Ollama blobs"),
        "expected custom ollama root block, got: {}",
        outcomes[4].message
    );
    assert!(
        outcomes[5].message.contains("安全复核拦截"),
        "expected custom ollama manifests dir block, got: {}",
        outcomes[5].message
    );
    assert!(live_blob.is_file(), "live Ollama blob must NEVER be deleted");

    // 2. Genuine DAG-verified orphan blob with real UI payload (`ollama-orphan:0`, `delete_path`) succeeds!
    let ok_outcomes = execute_deep_clean_items(
        &db_path,
        &[make_item("ollama-orphan:0", &orphan_blob, "delete_path")],
        true,
        &CancellationToken::new(),
    );
    assert_eq!(ok_outcomes.len(), 1);
    assert!(ok_outcomes[0].ok, "verified orphan should clean: {:?}", ok_outcomes[0]);
    assert!(!orphan_blob.exists());

    // 3. Receipt allowlist recognizes frontend session keys `ai_storage` and `project_caches`.
    let (k1, en1, _) = atlas_core::maintenance::receipt::sanitize_category_label("ai_storage");
    let (k2, en2, _) = atlas_core::maintenance::receipt::sanitize_category_label("project_caches");
    assert_eq!(k1, "vscdb_cursor");
    assert!(en1.contains("AI Storage"));
    assert_eq!(k2, "project_caches");
    assert_eq!(en2, "Project Build Caches");
}

#[test]
fn audit_r3_recursive_ollama_parent_manifest_protection_and_vscdb_cjk_path_and_concurrent_lock() {
    use atlas_core::maintenance::deep_clean::{DeepCleanItem, execute_deep_clean_items};

    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("atlas.sqlite");

    // 1. P0-02: Recursive delete of an ANCESTOR directory containing an Ollama models root,
    //    AND direct delete of a manifest file/subdir inside `manifests/` MUST be blocked!
    let wrapper_dir = dir.path().join("wrapper_parent");
    let ollama_root = wrapper_dir.join("custom_ollama");
    let live_hex = "c".repeat(64);
    let manifest_file = ollama_root.join("manifests/registry.ollama.ai/library/demo/latest");
    write_bytes(
        &manifest_file,
        format!(r#"{{"schemaVersion":2,"config":{{"digest":"sha256:{live_hex}"}},"layers":[]}}"#)
            .as_bytes(),
    );
    let live_blob = ollama_root.join("blobs").join(format!("sha256-{live_hex}"));
    write_bytes(&live_blob, &vec![7u8; 4096]);

    let make_item = |id: &str, path: &Path, action_kind: &str| DeepCleanItem {
        id: id.to_string(),
        category: "ai_care".to_string(),
        group: "Test".to_string(),
        title: "Test".to_string(),
        path: path.to_string_lossy().into_owned(),
        bytes: 4096,
        file_count: 1,
        capped: false,
        tier: "safe".to_string(),
        default_checked: true,
        action_kind: action_kind.to_string(),
        reason: "test".to_string(),
        risk_note: None,
        last_modified_s: 0,
        stale_days: 0,
        is_stale_highlight: false,
        whitelisted: false,
    };

    let blocked = vec![
        make_item("parent-contents", &wrapper_dir, "delete_dir_contents"),
        make_item("parent-dir", &wrapper_dir, "delete_path"),
        make_item(
            "manifest-subdir",
            &ollama_root.join("manifests/registry.ollama.ai"),
            "delete_path",
        ),
        make_item("manifest-file", &manifest_file, "delete_path"),
        // P1-12: WSL UNC path MUST be rejected lexically with zero FS wakeup!
        make_item("wsl-unc", Path::new(r"\\wsl.localhost\Ubuntu\tmp\foo"), "delete_path"),
    ];
    let outcomes = execute_deep_clean_items(&db_path, &blocked, true, &CancellationToken::new());
    assert_eq!(outcomes.len(), 5);
    assert!(
        outcomes.iter().all(|o| !o.ok),
        "all recursive Ollama & WSL UNC items must fail closed: {outcomes:?}"
    );
    assert!(manifest_file.is_file(), "manifest file must stay intact");
    assert!(live_blob.is_file(), "live blob inside wrapper ancestor must stay intact");

    // 2. P1-10: CJK-prefixed relative path to compact_state_vscdb_safe MUST return Err, NOT panic!
    let cjk_rel = Path::new("中文/state.vscdb");
    assert!(compact_state_vscdb_safe(cjk_rel, None).is_err());

    // 3. P0-01: Concurrent writer holding a write handle on state.vscdb MUST be blocked by
    //    Gate 2 / write-exclusion handle and preserve updated KV content without overwriting!
    let db_dir = dir.path().join("vscdb_concurrent");
    std::fs::create_dir_all(&db_dir).unwrap();
    let vscdb = db_dir.join("state.vscdb");
    {
        let conn = Connection::open(&vscdb).unwrap();
        conn.execute("CREATE TABLE ItemTable (key TEXT PRIMARY KEY, value TEXT)", [])
            .unwrap();
        conn.execute(
            "INSERT INTO ItemTable VALUES ('k1', 'v1_initial'), ('k2', 'v2_initial')",
            [],
        )
        .unwrap();
    }
    // Hold an open writer handle (simulating concurrent IDE write) -> compaction MUST refuse!
    let writer_handle = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(&vscdb)
        .unwrap();
    let blocked_res = compact_state_vscdb_safe(&vscdb, None);
    assert!(
        blocked_res.is_err(),
        "compaction must fail closed when a concurrent writer handle is open"
    );
    drop(writer_handle);
    // Verify original data remained intact!
    {
        let conn = Connection::open(&vscdb).unwrap();
        let val: String = conn
            .query_row("SELECT value FROM ItemTable WHERE key = 'k1'", [], |r| r.get(0))
            .unwrap();
        assert_eq!(val, "v1_initial");
    }
}

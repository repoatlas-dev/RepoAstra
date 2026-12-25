use atlas_core::model::{ProjectFilter, ScanScope};
use atlas_core::plan::executor::ExecFaultHook;
use atlas_core::plan::{ActionKind, DigestFormat, PlanPolicy};
use atlas_core::platform::CrossProcessQuota;
use atlas_core::sniff::resolver::SourceOverrides;
use atlas_core::{AtlasEngine, CancellationToken};
use rusqlite::Connection;
use std::path::Path;
use std::process::Command;
use tempfile::TempDir;

const ATLAS_BIN: &str = env!("CARGO_BIN_EXE_atlas");

fn git(cwd: &Path, args: &[&str]) {
    let status = Command::new("git")
        .current_dir(cwd)
        .args(args)
        .env("GIT_AUTHOR_NAME", "Atlas CLI Test")
        .env("GIT_AUTHOR_EMAIL", "atlas@test.local")
        .env("GIT_COMMITTER_NAME", "Atlas CLI Test")
        .env("GIT_COMMITTER_EMAIL", "atlas@test.local")
        .status()
        .expect("spawn git");
    assert!(status.success(), "git {:?} failed", args);
}

fn init_repo(dir: &Path) {
    std::fs::create_dir_all(dir).unwrap();
    git(dir, &["init", "-b", "main"]);
    std::fs::write(dir.join("README.md"), "# CLI test\n").unwrap();
    git(dir, &["add", "."]);
    git(dir, &["commit", "-m", "init"]);
}

/// P1-8 & P2-10: Read-only CLI commands never create/WAL/mutate foreign DBs and emit strict JSON errors.
#[test]
fn cli_readonly_refuses_foreign_db_without_mutation() {
    let tmp = TempDir::new().unwrap();
    let foreign = tmp.path().join("not_atlas.sqlite");
    {
        let conn = Connection::open(&foreign).unwrap();
        conn.execute_batch("CREATE TABLE other(x INT); INSERT INTO other VALUES(42);")
            .unwrap();
    }
    let before = std::fs::read(&foreign).unwrap();

    let out = Command::new(ATLAS_BIN)
        .args(["--db", foreign.to_str().unwrap(), "--json", "list"])
        .output()
        .expect("run atlas list");
    assert_eq!(out.status.code(), Some(1));
    let v: serde_json::Value =
        serde_json::from_slice(&out.stdout).expect("stdout must be valid JSON on error");
    assert_eq!(v["ok"], serde_json::json!(false));
    assert_eq!(std::fs::read(&foreign).unwrap(), before);
    assert!(!tmp.path().join("not_atlas.sqlite-wal").exists());
}

/// P2-10: CLI argument parse failure with `--json` exits with code 2 and valid JSON on stdout.
#[test]
fn cli_json_usage_error_exits_2_with_valid_json() {
    let out = Command::new(ATLAS_BIN)
        .args(["--json", "list", "--no-such-flag"])
        .output()
        .expect("run atlas with bad flag");
    assert_eq!(out.status.code(), Some(2));
    let v: serde_json::Value =
        serde_json::from_slice(&out.stdout).expect("stdout must be valid JSON on usage error");
    assert_eq!(v["ok"], serde_json::json!(false));
    assert_eq!(v["code"], serde_json::json!("usage_error"));
}

/// True cross-process CAS triage race: two `atlas triage` processes racing on `--expected-rev 0`.
/// Exactly ONE must exit 0 (`updated`) and ONE must exit 3 (`conflict`, distinct from clap exit 2!).
#[test]
fn cli_cross_process_cas_triage_race_and_exit_3() {
    let tmp = TempDir::new().unwrap();
    let repo = tmp.path().join("race_repo");
    init_repo(&repo);
    let db = tmp.path().join("atlas.sqlite");

    let scan = Command::new(ATLAS_BIN)
        .args([
            "--db",
            db.to_str().unwrap(),
            "--json",
            "scan",
            "--no-agy",
            "--no-codex",
            "--no-claude",
            "--root",
            repo.to_str().unwrap(),
        ])
        .output()
        .expect("run scan");
    assert_eq!(scan.status.code(), Some(0));

    let list = Command::new(ATLAS_BIN)
        .args(["--db", db.to_str().unwrap(), "--json", "list"])
        .output()
        .expect("run list");
    assert_eq!(list.status.code(), Some(0));
    let list_json: serde_json::Value = serde_json::from_slice(&list.stdout).unwrap();
    let pid = list_json["rows"][0]["id"].as_str().unwrap().to_string();

    // Spawn two competing OS child processes simultaneously!
    let c1 = Command::new(ATLAS_BIN)
        .args([
            "--db",
            db.to_str().unwrap(),
            "--json",
            "triage",
            &pid,
            "--expected-rev",
            "0",
            "--bucket",
            "2",
        ])
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("spawn child 1");
    let c2 = Command::new(ATLAS_BIN)
        .args([
            "--db",
            db.to_str().unwrap(),
            "--json",
            "triage",
            &pid,
            "--expected-rev",
            "0",
            "--bucket",
            "3",
        ])
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("spawn child 2");

    let o1 = c1.wait_with_output().unwrap();
    let o2 = c2.wait_with_output().unwrap();
    let mut codes = vec![o1.status.code().unwrap(), o2.status.code().unwrap()];
    codes.sort();
    assert_eq!(
        codes,
        vec![0, 3],
        "expected exactly one winner (0) and one CAS conflict (3), got {:?}\nc1={}\nc2={}",
        codes,
        String::from_utf8_lossy(&o1.stdout),
        String::from_utf8_lossy(&o2.stdout)
    );

    let j1: serde_json::Value = serde_json::from_slice(&o1.stdout).unwrap();
    let j2: serde_json::Value = serde_json::from_slice(&o2.stdout).unwrap();
    let mut statuses = vec![
        j1["status"].as_str().unwrap().to_string(),
        j2["status"].as_str().unwrap().to_string(),
    ];
    statuses.sort();
    assert_eq!(statuses, vec!["conflict", "updated"]);
}

/// True cross-process P1-1 test: parent process holds `RunOwnershipLock` on a pending run while
/// a REAL second OS process (`atlas --json reconcile`) runs and MUST skip the active run!
#[tokio::test]
async fn cli_cross_process_reconcile_skips_active_run_lock() {
    let tmp = TempDir::new().unwrap();
    let repo = tmp.path().join("app");
    init_repo(&repo);
    let out_dir = tmp.path().join("exports");
    std::fs::create_dir_all(&out_dir).unwrap();
    let db = tmp.path().join("atlas.sqlite");

    let engine = AtlasEngine::open(Some(db.clone())).unwrap();
    engine
        .scan(
            ScanScope {
                include_agy: false,
                include_codex: false,
                include_claude: false,
                include_disk: true,
                extra_roots: vec![repo.to_string_lossy().to_string()],
            },
            SourceOverrides::default(),
            CancellationToken::new(),
        )
        .await
        .unwrap();
    let pid = engine
        .list_projects(&ProjectFilter::default())
        .unwrap()
        .rows[0]
        .id
        .clone();
    let plan = engine
        .create_plan(
            ActionKind::ExportZip,
            &[pid],
            PlanPolicy::default(),
            Some(&out_dir),
            CancellationToken::new(),
        )
        .await
        .unwrap();
    let _ = engine
        .execute_plan_with_fault_hook(
            &plan.plan_id,
            CancellationToken::new(),
            ExecFaultHook::CrashBeforePublish,
        )
        .await;
    let run_id = engine
        .get_plan(&plan.plan_id)
        .unwrap()
        .run
        .unwrap()
        .id;

    // Hold the Win32 LockFileEx run ownership lock in THIS process!
    let quota = CrossProcessQuota::for_db_path(&db);
    let _lock = quota
        .try_acquire_run_lock(&run_id)
        .unwrap()
        .expect("acquire cross-process run lock");

    // Spawn a separate OS process running `atlas reconcile`!
    let out = Command::new(ATLAS_BIN)
        .args(["--db", db.to_str().unwrap(), "--json", "reconcile"])
        .output()
        .expect("run child atlas reconcile");
    assert_eq!(out.status.code(), Some(0));
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(v["runs_skipped_active"], serde_json::json!(1));
    assert_eq!(v["runs_reconciled"], serde_json::json!(0));
}

/// P2-10: Failed `atlas --json exec <plan_id>` exits non-zero (1) while STILL emitting full JSON receipt on stdout!
#[tokio::test]
async fn cli_exec_failure_exits_1_and_emits_receipt_json() {
    let tmp = TempDir::new().unwrap();
    let repo = tmp.path().join("app");
    init_repo(&repo);
    let out_dir = tmp.path().join("exports");
    std::fs::create_dir_all(&out_dir).unwrap();
    let db = tmp.path().join("atlas.sqlite");

    let engine = AtlasEngine::open(Some(db.clone())).unwrap();
    engine
        .scan(
            ScanScope {
                include_agy: false,
                include_codex: false,
                include_claude: false,
                include_disk: true,
                extra_roots: vec![repo.to_string_lossy().to_string()],
            },
            SourceOverrides::default(),
            CancellationToken::new(),
        )
        .await
        .unwrap();
    let pid = engine
        .list_projects(&ProjectFilter::default())
        .unwrap()
        .rows[0]
        .id
        .clone();
    let plan = engine
        .create_plan(
            ActionKind::ExportDigest,
            &[pid.clone()],
            PlanPolicy {
                digest_format: DigestFormat::Markdown,
                ..Default::default()
            },
            Some(&out_dir),
            CancellationToken::new(),
        )
        .await
        .unwrap();

    // 1. Pre-existing destination triggers upfront no-overwrite refusal -> exit 1 + JSON error + file intact!
    let short_plan = &plan.plan_id[..8];
    let existing = out_dir.join(format!("atlas-digest-{short_plan}.md"));
    std::fs::write(&existing, "DO_NOT_OVERWRITE").unwrap();

    let out = Command::new(ATLAS_BIN)
        .args(["--db", db.to_str().unwrap(), "--json", "exec", &plan.plan_id])
        .output()
        .expect("run atlas exec");
    assert_eq!(out.status.code(), Some(1));
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(v["ok"], serde_json::json!(false));
    assert_eq!(std::fs::read_to_string(&existing).unwrap(), "DO_NOT_OVERWRITE");

    // 2. Item-level execution failure (`ActionExecutionResult { state: "failed" }`) -> MUST STILL
    //    exit 1 AND emit the full `ActionExecutionResult` receipt JSON on stdout!
    //    Create an ExportBundle plan locked to `main`'s OID, then advance `main` before exec!
    let bundle_plan = engine
        .create_plan(
            ActionKind::ExportBundle,
            &[pid],
            PlanPolicy::default(),
            Some(&out_dir),
            CancellationToken::new(),
        )
        .await
        .unwrap();
    std::fs::write(repo.join("drift.txt"), "oid drift\n").unwrap();
    git(&repo, &["add", "."]);
    git(&repo, &["commit", "-m", "advance main after plan"]);

    let out2 = Command::new(ATLAS_BIN)
        .args(["--db", db.to_str().unwrap(), "--json", "exec", &bundle_plan.plan_id])
        .output()
        .expect("run atlas exec bundle");
    assert_eq!(
        out2.status.code(),
        Some(1),
        "failed ActionExecutionResult MUST return non-zero exit code 1"
    );
    let v2: serde_json::Value = serde_json::from_slice(&out2.stdout)
        .expect("failed exec MUST still emit ActionExecutionResult JSON on stdout");
    assert_eq!(
        v2["state"],
        serde_json::json!("failed"),
        "unexpected stdout JSON: {v2}"
    );
    assert_eq!(v2["items_failed"], serde_json::json!(1));
}

/// v0.2.0 Release Gate: `--json zombies`, `--json ai-storage`, and `--json receipt` smoke tests,
/// strict `state.vscdb` filename guard, and zero-privacy-leak verification.
#[test]
fn cli_v02_zombies_ai_storage_and_receipt_smoke_and_zero_privacy_leak() {
    // 1. `--json zombies` (default dry-run read-only scan)
    let z_out = Command::new(ATLAS_BIN)
        .args(["--json", "zombies"])
        .output()
        .expect("run atlas --json zombies");
    assert_eq!(
        z_out.status.code(),
        Some(0),
        "zombies dry-run failed: {}",
        String::from_utf8_lossy(&z_out.stderr)
    );
    let z_json: serde_json::Value =
        serde_json::from_slice(&z_out.stdout).expect("zombies stdout must be valid JSON");
    assert!(z_json["scanned_at_s"].is_i64());
    assert!(z_json["scan_duration_ms"].is_u64());
    assert!(z_json["confirmed_count"].is_u64());
    assert!(z_json["review_count"].is_u64());
    assert!(z_json["observe_count"].is_u64());
    assert!(z_json["items"].is_array());

    // 2. `--json ai-storage` (default dry-run read-only audit)
    let ai_out = Command::new(ATLAS_BIN)
        .args(["--json", "ai-storage"])
        .output()
        .expect("run atlas --json ai-storage");
    assert_eq!(
        ai_out.status.code(),
        Some(0),
        "ai-storage dry-run failed: {}",
        String::from_utf8_lossy(&ai_out.stderr)
    );
    let ai_json: serde_json::Value =
        serde_json::from_slice(&ai_out.stdout).expect("ai-storage stdout must be valid JSON");
    assert!(ai_json["scanned_at_s"].is_i64());
    assert!(ai_json["total_bytes"].is_u64());
    assert!(ai_json["safe_reclaimable_bytes"].is_u64());
    assert!(ai_json["vhdx_total_bytes"].is_u64());
    assert!(ai_json["items"].is_array());
    assert!(ai_json["wsl_vhdx"].is_array());

    // 2b. `--compact-vscdb` MUST reject non-`state.vscdb` filenames with exit 1 + valid JSON error.
    let bad_vscdb = Command::new(ATLAS_BIN)
        .args([
            "--json",
            "ai-storage",
            "--compact-vscdb",
            r"C:\Temp\not_state.sqlite",
        ])
        .output()
        .expect("run atlas ai-storage bad compact target");
    assert_eq!(bad_vscdb.status.code(), Some(1));
    let bad_v: serde_json::Value =
        serde_json::from_slice(&bad_vscdb.stdout).expect("error stdout must be valid JSON");
    assert_eq!(bad_v["ok"], serde_json::json!(false));

    // 3. `--json receipt` (both `--lang en` and `--locale zh` alias + zero privacy leak check)
    let r_en = Command::new(ATLAS_BIN)
        .args([
            "--json",
            "receipt",
            "--lang",
            "en",
            "--reclaimed-bytes",
            "5368709120",
            "--zombies",
            "3",
            "--projects",
            "12",
        ])
        .output()
        .expect("run atlas --json receipt en");
    assert_eq!(
        r_en.status.code(),
        Some(0),
        "receipt en failed: {}",
        String::from_utf8_lossy(&r_en.stderr)
    );
    let r_en_str = String::from_utf8(r_en.stdout).expect("valid utf8");
    let r_en_json: serde_json::Value =
        serde_json::from_str(&r_en_str).expect("receipt en stdout must be valid JSON");
    assert_eq!(r_en_json["locale"], serde_json::json!("en-US"));
    assert_eq!(r_en_json["reclaimed_bytes"], serde_json::json!(5368709120u64));
    assert_eq!(r_en_json["zombies_killed"], serde_json::json!(3));
    assert_eq!(r_en_json["projects_count"], serde_json::json!(12));
    assert_eq!(r_en_json["redaction_verified"], serde_json::json!(true));
    assert_eq!(
        r_en_json["text_en"].as_str().unwrap().lines().count(),
        5,
        "English receipt must be strictly 5 lines"
    );
    assert_eq!(
        r_en_json["text_zh"].as_str().unwrap().lines().count(),
        5,
        "Chinese receipt must be strictly 5 lines"
    );

    // Zero privacy leak assertions on full JSON output
    let lower_out = r_en_str.to_ascii_lowercase();
    assert!(!lower_out.contains(r"c:\users\"));
    assert!(!lower_out.contains("/users/"));
    assert!(!lower_out.contains("/home/"));
    if let Ok(profile) = std::env::var("USERPROFILE")
        && !profile.trim().is_empty()
    {
        assert!(
            !lower_out.contains(&profile.to_ascii_lowercase()),
            "receipt JSON leaked USERPROFILE"
        );
    }

    // Verify `--locale zh` alias also succeeds cleanly.
    let r_zh = Command::new(ATLAS_BIN)
        .args([
            "--json",
            "receipt",
            "--locale",
            "zh",
            "--reclaimed-bytes",
            "2147483648",
            "--zombies",
            "1",
            "--projects",
            "7",
        ])
        .output()
        .expect("run atlas --json receipt zh");
    assert_eq!(r_zh.status.code(), Some(0));
    let r_zh_json: serde_json::Value =
        serde_json::from_slice(&r_zh.stdout).expect("receipt zh stdout must be valid JSON");
    assert_eq!(r_zh_json["locale"], serde_json::json!("zh-CN"));
    assert_eq!(r_zh_json["redaction_verified"], serde_json::json!(true));
}

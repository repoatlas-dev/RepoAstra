use atlas_core::model::{LocationState, ProjectFilter, ProjectKind, ScanScope, TriagePatch};
use atlas_core::platform::is_cloud_recall_risk;
use atlas_core::sniff::agy::collect_agy;
use atlas_core::sniff::claude::ClaudeRoots;
use atlas_core::sniff::codex::collect_codex;
use atlas_core::sniff::disk::{DEFAULT_MAX_ENTRIES_PER_ROOT, DiskWalkRoot, walk_disk_roots};
use atlas_core::sniff::resolver::SourceOverrides;
use atlas_core::state::db::open_reader_db;
use atlas_core::state::lease::{LeaseAcquireResult, acquire_scan_lease, validate_lease_in_tx};
use atlas_core::state::repo::TriageUpdateOutcome;
use atlas_core::{AtlasEngine, CancellationToken};
use rusqlite::Connection;
use std::path::Path;
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::Duration;
use tempfile::TempDir;

fn git(cwd: &Path, args: &[&str]) {
    let status = Command::new("git")
        .current_dir(cwd)
        .args(args)
        .env("GIT_AUTHOR_NAME", "Atlas Test")
        .env("GIT_AUTHOR_EMAIL", "atlas@test.local")
        .env("GIT_COMMITTER_NAME", "Atlas Test")
        .env("GIT_COMMITTER_EMAIL", "atlas@test.local")
        .status()
        .expect("spawn git");
    assert!(
        status.success(),
        "git {:?} failed in {}",
        args,
        cwd.display()
    );
}

fn init_commit_repo(dir: &Path, remote_url: Option<&str>) {
    std::fs::create_dir_all(dir).unwrap();
    git(dir, &["init", "-b", "main"]);
    std::fs::write(dir.join("README.md"), "# test\n").unwrap();
    git(dir, &["add", "."]);
    git(dir, &["commit", "-m", "init"]);
    if let Some(url) = remote_url {
        git(dir, &["remote", "add", "origin", url]);
    }
}

fn create_codex_db_with_threads(codex_root: &Path, rows: &[(&str, &str, &str, Option<&str>)]) {
    std::fs::create_dir_all(codex_root).unwrap();
    let db_path = codex_root.join("state_5.sqlite");
    let conn = Connection::open(&db_path).unwrap();
    conn.execute_batch(
        "PRAGMA journal_mode = WAL;
         CREATE TABLE threads(
           id TEXT PRIMARY KEY,
           cwd TEXT NOT NULL,
           title TEXT NOT NULL,
           updated_at INTEGER NOT NULL DEFAULT 1795000000,
           updated_at_ms INTEGER NOT NULL DEFAULT 1795000000000,
           git_branch TEXT,
           git_origin_url TEXT,
           git_sha TEXT,
           archived INTEGER NOT NULL DEFAULT 0
         );",
    )
    .unwrap();
    for (id, cwd, title, origin) in rows {
        conn.execute(
            "INSERT INTO threads(id, cwd, title, git_origin_url) VALUES(?1, ?2, ?3, ?4)",
            rusqlite::params![id, cwd, title, origin],
        )
        .unwrap();
    }
}

/// Fixture 1: Same-URL dual clones + linked worktree + deleted ghost worktree.
/// Verifies ZERO false merge between dual clones, candidate `same_origin_clone` edge,
/// linked worktree grouped under its `repo_id` without duplicate-clone edge,
/// and ghost attributed via `ghost_origin_match` candidate edge.
#[tokio::test]
async fn fixture1_same_url_dual_clone_and_deleted_worktree() {
    let tmp = TempDir::new().unwrap();
    let ws = tmp.path().join("workspace");
    let clone_a = ws.join("clone_a");
    let clone_b = ws.join("clone_b");
    let wt_a = ws.join("wt_a");
    let deleted_wt = tmp.path().join("deleted_temp_wt").join("my_app");

    init_commit_repo(&clone_a, Some("git@github.com:Zero/DemoApp.git"));
    init_commit_repo(&clone_b, Some("https://token123@GitHub.com/zero/demoapp"));
    git(
        &clone_a,
        &["worktree", "add", "-b", "feat-1", wt_a.to_str().unwrap()],
    );

    let codex_root = tmp.path().join("codex");
    create_codex_db_with_threads(
        &codex_root,
        &[(
            "thread-ghost-1",
            &format!(r"\\?\{}", deleted_wt.display()),
            "Temporary worktree task",
            Some("https://github.com/zero/demoapp.git"),
        )],
    );

    let db_path = tmp.path().join("atlas.sqlite");
    let engine = AtlasEngine::open(Some(db_path)).unwrap();
    engine
        .add_scan_root(ws.to_str().unwrap(), "test_ws".to_string(), false, 4)
        .await
        .unwrap();

    let scope = ScanScope {
        include_agy: false,
        include_codex: true,
        include_claude: false,
        include_disk: true,
        extra_roots: Vec::new(),
    };
    let overrides = SourceOverrides {
        codex_root: Some(codex_root),
        ..Default::default()
    };

    let summary = engine
        .scan(scope, overrides, CancellationToken::new())
        .await
        .unwrap();
    assert_eq!(summary.state, "completed");

    let list = engine.list_projects(&ProjectFilter::default()).unwrap();
    // Expect 4 distinct projects: clone_a, clone_b, wt_a, and deleted_wt ghost!
    assert_eq!(list.rows.len(), 4, "projects: {:#?}", list.rows);

    let pa = list
        .rows
        .iter()
        .find(|p| p.display_path.ends_with("clone_a"))
        .unwrap();
    let pb = list
        .rows
        .iter()
        .find(|p| p.display_path.ends_with("clone_b"))
        .unwrap();
    let pwt = list
        .rows
        .iter()
        .find(|p| p.display_path.ends_with("wt_a"))
        .unwrap();
    let pghost = list
        .rows
        .iter()
        .find(|p| p.kind == ProjectKind::Ghost)
        .unwrap();

    // Dual clones MUST NOT merge and MUST have distinct repo_ids
    assert_ne!(pa.id, pb.id);
    assert_ne!(pa.repo_id, pb.repo_id);
    assert_eq!(pa.origin_url_norm.as_deref(), Some("https://github.com/zero/demoapp"));
    assert_eq!(pb.origin_url_norm.as_deref(), Some("https://github.com/zero/demoapp"));

    // Linked worktree shares clone_a's repo_id and is flagged as worktree
    assert_eq!(pwt.repo_id, pa.repo_id);
    assert!(pwt.is_worktree);
    assert!(!pa.is_worktree);

    // Check candidate edges on clone_a: must have `same_origin_clone` to clone_b and NOT to wt_a!
    let detail_a = engine.get_project(&pa.id).unwrap();
    assert!(
        detail_a
            .edges
            .iter()
            .any(|e| e.kind == "same_origin_clone" && e.other_project_id == pb.id && e.decision == "candidate"),
        "expected same_origin_clone edge between clone_a and clone_b, got {:?}",
        detail_a.edges
    );
    assert!(
        !detail_a
            .edges
            .iter()
            .any(|e| e.kind == "same_origin_clone" && e.other_project_id == pwt.id),
        "linked worktree must not create same_origin_clone edge with main checkout"
    );

    // Ghost must be linked via `ghost_origin_match` candidate edges and stay a separate Ghost project
    let detail_g = engine.get_project(&pghost.id).unwrap();
    assert_eq!(detail_g.project.location_state, Some(LocationState::Missing));
    assert!(
        detail_g
            .edges
            .iter()
            .any(|e| e.kind == "ghost_origin_match" && e.decision == "candidate"),
        "expected ghost_origin_match edge, got {:?}",
        detail_g.edges
    );
}

/// Fixture 2: Bare repo + linked worktree + real Git submodule (160000 gitlink verification).
#[tokio::test]
async fn fixture2_bare_linked_worktree_and_submodule() {
    let tmp = TempDir::new().unwrap();
    let seed = tmp.path().join("seed");
    init_commit_repo(&seed, None);

    let ws = tmp.path().join("ws");
    std::fs::create_dir_all(&ws).unwrap();

    // 1. Bare repo + linked worktree
    let bare = ws.join("core.bare");
    git(
        &ws,
        &["clone", "--bare", seed.to_str().unwrap(), bare.to_str().unwrap()],
    );
    let wt_from_bare = ws.join("core_wt");
    git(
        &bare,
        &[
            "worktree",
            "add",
            "-b",
            "wt-branch",
            wt_from_bare.to_str().unwrap(),
            "main",
        ],
    );

    // 2. Parent repo + real submodule (`.git` is a file, parent index has `160000` gitlink!)
    let parent = ws.join("parent_app");
    init_commit_repo(&parent, None);
    git(
        &parent,
        &[
            "-c",
            "protocol.file.allow=always",
            "submodule",
            "add",
            seed.to_str().unwrap(),
            "libs/sub_mod",
        ],
    );
    git(&parent, &["commit", "-m", "add submodule"]);
    let sub_mod = parent.join("libs").join("sub_mod");

    // Reference submodule directly via Codex targeted probe (simulating AI working inside submodule).
    let codex_root = tmp.path().join("codex");
    create_codex_db_with_threads(
        &codex_root,
        &[(
            "thread-sub-1",
            sub_mod.to_str().unwrap(),
            "Work inside submodule",
            None,
        )],
    );

    let db_path = tmp.path().join("atlas.sqlite");
    let engine = AtlasEngine::open(Some(db_path)).unwrap();
    engine
        .add_scan_root(ws.to_str().unwrap(), "ws".to_string(), false, 4)
        .await
        .unwrap();

    let scope = ScanScope {
        include_agy: false,
        include_codex: true,
        include_claude: false,
        include_disk: true,
        extra_roots: Vec::new(),
    };
    let overrides = SourceOverrides {
        codex_root: Some(codex_root),
        ..Default::default()
    };

    engine
        .scan(scope, overrides, CancellationToken::new())
        .await
        .unwrap();

    let list = engine.list_projects(&ProjectFilter::default()).unwrap();
    let p_bare = list
        .rows
        .iter()
        .find(|p| p.display_path.ends_with("core.bare"))
        .expect("bare repo missing");
    let p_wt = list
        .rows
        .iter()
        .find(|p| p.display_path.ends_with("core_wt"))
        .expect("linked worktree missing");
    let p_parent = list
        .rows
        .iter()
        .find(|p| p.display_path.ends_with("parent_app"))
        .expect("parent repo missing");
    let p_sub = list
        .rows
        .iter()
        .find(|p| p.display_path.ends_with("sub_mod"))
        .expect("submodule missing");

    assert_eq!(p_bare.kind, ProjectKind::Bare);
    assert_eq!(p_wt.kind, ProjectKind::Git);
    assert_eq!(p_wt.repo_id, p_bare.repo_id, "worktree must attach to bare repo");
    assert!(p_wt.is_worktree);
    assert!(!p_wt.is_submodule);

    assert_eq!(p_parent.kind, ProjectKind::Git);
    assert_eq!(p_sub.kind, ProjectKind::Git);
    assert!(
        p_sub.is_submodule,
        "submodule `.git` file must be confirmed via parent index 160000 gitlink"
    );
    assert!(
        !p_sub.is_worktree,
        "submodule must NOT be misclassified as a linked worktree"
    );
}

/// Fixture 3: NTFS Junction cycle safety (both follow_symlinks=false and follow_symlinks=true).
#[test]
fn fixture3_ntfs_junction_cycle_safe_termination() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path().join("root");
    let sub = root.join("sub");
    std::fs::create_dir_all(&sub).unwrap();

    // Create a real NTFS Junction `root\sub\loop -> root` (does not require admin on Windows!).
    let loop_junc = sub.join("loop");
    let status = Command::new("cmd")
        .args([
            "/C",
            "mklink",
            "/J",
            loop_junc.to_str().unwrap(),
            root.to_str().unwrap(),
        ])
        .status()
        .expect("run mklink /J");
    assert!(status.success(), "mklink /J failed");

    // 1. Default follow_symlinks = false: stops immediately at reparse_point
    let out_no_follow = walk_disk_roots(
        &[DiskWalkRoot {
            path: root.clone(),
            label: "junc_test".to_string(),
            follow_symlinks: false,
            max_depth: 10,
            max_entries: DEFAULT_MAX_ENTRIES_PER_ROOT,
            emit_leaf_containers: false,
            detect_manifest_projects: false,
            is_auto_root: false,
        }],
        &CancellationToken::new(),
    );
    assert!(
        out_no_follow
            .uncovered
            .iter()
            .any(|u| u.reason == "reparse_point"),
        "expected reparse_point in uncovered: {:?}",
        out_no_follow.uncovered
    );

    // 2. Explicit follow_symlinks = true: detects cycle via FileId128 and terminates safely!
    let out_follow = walk_disk_roots(
        &[DiskWalkRoot {
            path: root.clone(),
            label: "junc_test_follow".to_string(),
            follow_symlinks: true,
            max_depth: 10,
            max_entries: DEFAULT_MAX_ENTRIES_PER_ROOT,
            emit_leaf_containers: false,
            detect_manifest_projects: false,
            is_auto_root: false,
        }],
        &CancellationToken::new(),
    );
    assert!(
        out_follow
            .uncovered
            .iter()
            .any(|u| u.reason == "reparse_cycle"),
        "expected reparse_cycle in uncovered: {:?}",
        out_follow.uncovered
    );

    // Clean up junction before TempDir drop
    let _ = Command::new("cmd")
        .args(["/C", "rmdir", loop_junc.to_str().unwrap()])
        .status();
}

/// Fixture 4: Live WAL SQLite with uncheckpointed rows and concurrent continuous writer.
#[test]
fn fixture4_live_wal_sqlite_uncheckpointed_concurrent_writes() {
    let tmp = TempDir::new().unwrap();
    let agy_root = tmp.path().join("agy");
    std::fs::create_dir_all(&agy_root).unwrap();
    let db_path = agy_root.join("conversation_summaries.db");

    {
        let conn = Connection::open(&db_path).unwrap();
        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA wal_autocheckpoint = 0;
             CREATE TABLE conversation_summaries(
               conversation_id TEXT PRIMARY KEY,
               title TEXT NOT NULL DEFAULT '',
               last_modified_time TEXT NOT NULL DEFAULT '2026-11-21 18:05:48+00:00',
               workspace_uris TEXT NOT NULL,
               parent_conversation_id TEXT NOT NULL DEFAULT '',
               status TEXT NOT NULL DEFAULT 'IDLE',
               step_count INTEGER NOT NULL DEFAULT 1
             );",
        )
        .unwrap();
        // Insert 20 rows strictly in uncheckpointed WAL!
        for i in 0..20 {
            conn.execute(
                "INSERT INTO conversation_summaries(conversation_id, title, workspace_uris)
                 VALUES(?1, ?2, ?3)",
                rusqlite::params![
                    format!("wal-conv-{i}"),
                    format!("WAL Session {i}"),
                    format!("[\"file:///C:/FakeProject/{i}\"]")
                ],
            )
            .unwrap();
        }
    }

    // Spawn concurrent continuous WAL writer while `collect_agy` reads read-only!
    let stop = Arc::new(AtomicBool::new(false));
    let stop_c = Arc::clone(&stop);
    let db_c = db_path.clone();
    let writer_thread = thread::spawn(move || {
        let conn = Connection::open(&db_c).unwrap();
        conn.execute_batch("PRAGMA journal_mode = WAL; PRAGMA wal_autocheckpoint = 0;")
            .unwrap();
        let mut idx = 100usize;
        while !stop_c.load(Ordering::Relaxed) && idx < 160 {
            let _ = conn.execute(
                "INSERT INTO conversation_summaries(conversation_id, title, workspace_uris)
                 VALUES(?1, ?2, '[\"file:///C:/FakeProject/live\"]')",
                rusqlite::params![format!("live-{idx}"), format!("Live {idx}")],
            );
            idx += 1;
            thread::sleep(Duration::from_millis(2));
        }
    });

    let cancel = CancellationToken::new();
    let out = collect_agy(Some(&agy_root), &cancel);
    stop.store(true, Ordering::Relaxed);
    writer_thread.join().unwrap();

    assert!(out.complete, "agy collector should succeed cleanly: {:?}", out.warnings);
    assert!(
        out.evidences.len() >= 20,
        "must see all 20 uncheckpointed WAL rows, got {}",
        out.evidences.len()
    );

    // Verify Codex collector against uncheckpointed WAL too.
    let codex_root = tmp.path().join("codex");
    create_codex_db_with_threads(&codex_root, &[("t1", r"\\?\C:\Foo\Bar", "Title", None)]);
    let codex_out = collect_codex(Some(&codex_root), &cancel);
    assert!(codex_out.complete);
    assert_eq!(codex_out.evidences.len(), 1);
}

/// Fixture 5 (Phase 1 slice): Claude half-written JSONL, cwd_unknown budget, WSL non-wake, and Cloud recall gate.
#[tokio::test]
async fn fixture5_claude_streaming_wsl_gate_and_cloud_attributes() {
    // 1. Verify unified Win32 cloud placeholder gate attributes directly.
    assert!(is_cloud_recall_risk(0x0000_1000, 0), "FILE_ATTRIBUTE_OFFLINE must trigger gate");
    assert!(is_cloud_recall_risk(0x0004_0000, 0), "RECALL_ON_OPEN must trigger gate");
    assert!(is_cloud_recall_risk(0x0040_0000, 0), "RECALL_ON_DATA_ACCESS must trigger gate");
    assert!(!is_cloud_recall_risk(0x0000_0010, 0), "normal FILE_ATTRIBUTE_DIRECTORY must pass");

    // 2. Claude JSONL half-written tail + cwd_unknown + WSL locator.
    let tmp = TempDir::new().unwrap();
    let claude_dir = tmp.path().join(".claude");
    let proj_dir = claude_dir.join("projects").join("C--Users-Zero-my-app");
    std::fs::create_dir_all(&proj_dir).unwrap();

    let real_repo = tmp.path().join("real-app");
    init_commit_repo(&real_repo, None);

    // Session A: valid cwd + half-written trailing line with no newline
    let sess_a = format!(
        "{{\"sessionId\":\"s-a\",\"cwd\":{},\"summary\":\"Fix parser\",\"timestamp\":\"2026-11-25T10:00:00Z\"}}\n{{\"half_written\":",
        serde_json::to_string(&real_repo.to_string_lossy()).unwrap()
    );
    std::fs::write(proj_dir.join("s-a.jsonl"), sess_a).unwrap();

    // Session B: 600 lines with NO cwd -> must be marked cwd_unknown
    let mut sess_b = String::new();
    for i in 0..600 {
        sess_b.push_str(&format!("{{\"type\":\"progress\",\"seq\":{i}}}\n"));
    }
    std::fs::write(proj_dir.join("s-b.jsonl"), sess_b).unwrap();

    // Session C: WSL path -> must stay Unresolved ("wsl_not_woken")
    let sess_c = "{\"sessionId\":\"s-wsl\",\"cwd\":\"\\\\\\\\wsl.localhost\\\\Ubuntu\\\\home\\\\zero\\\\wsl_proj\"}\n";
    std::fs::write(proj_dir.join("s-wsl.jsonl"), sess_c).unwrap();

    let db_path = tmp.path().join("atlas.sqlite");
    let engine = AtlasEngine::open(Some(db_path)).unwrap();
    let scope = ScanScope {
        include_agy: false,
        include_codex: false,
        include_claude: true,
        include_disk: false,
        extra_roots: Vec::new(),
    };
    let overrides = SourceOverrides {
        claude_roots: Some(ClaudeRoots {
            config_dirs: vec![claude_dir],
            claude_json_path: None,
        }),
        ..Default::default()
    };

    let summary = engine
        .scan(scope, overrides, CancellationToken::new())
        .await
        .unwrap();
    // Fixture includes a 600-line JSONL whose locator search hits the 512-line budget without cwd -> honest `partial`! (Finding 14)
    assert_eq!(summary.state, "partial");
    assert_eq!(summary.coverage.sources["claude"].unknown_count, 1);
    assert!(
        summary
            .coverage
            .uncovered_paths
            .iter()
            .any(|u| u.reason == "wsl_not_woken"),
        "WSL path must be reported as wsl_not_woken"
    );

    let list = engine.list_projects(&ProjectFilter::default()).unwrap();
    assert!(
        list.rows
            .iter()
            .any(|p| p.kind == ProjectKind::Git && p.display_path.ends_with("real-app"))
    );
    let wsl_proj = list
        .rows
        .iter()
        .find(|p| p.display_path.contains("wsl.localhost"))
        .expect("WSL evidence project should be recorded");
    assert_eq!(wsl_proj.location_state, Some(LocationState::Unresolved));
}

/// Fixture 6 (Phase 1 slice): Lease mutex, CAS triage optimistic locking, scan preservation of triage,
/// re-scan idempotency, and cancelled scan preserving prior evidence.
#[tokio::test]
async fn fixture6_lease_mutex_triage_cas_and_rescan_idempotency() {
    let tmp = TempDir::new().unwrap();
    let repo_dir = tmp.path().join("app_one");
    init_commit_repo(&repo_dir, None);

    let db_path = tmp.path().join("atlas.sqlite");
    let engine = AtlasEngine::open(Some(db_path.clone())).unwrap();
    engine
        .add_scan_root(tmp.path().to_str().unwrap(), "tmp".to_string(), false, 3)
        .await
        .unwrap();

    // 1. Scan once
    let scope = ScanScope {
        include_agy: false,
        include_codex: false,
        include_claude: false,
        include_disk: true,
        extra_roots: Vec::new(),
    };
    engine
        .scan(scope.clone(), SourceOverrides::default(), CancellationToken::new())
        .await
        .unwrap();

    let list1 = engine.list_projects(&ProjectFilter::default()).unwrap();
    assert_eq!(list1.rows.len(), 1);
    let pid = list1.rows[0].id.clone();

    // 2. CAS triage update succeeds at expected_rev = 0 -> rev = 1
    let res1 = engine
        .update_triage(
            pid.clone(),
            0,
            TriagePatch {
                bucket: Some(Some(1)),
                note: Some("Main active repo".to_string()),
                add_tags: vec!["rust".to_string(), "core".to_string()],
                remove_tags: Vec::new(),
            },
        )
        .await
        .unwrap();
    match res1 {
        TriageUpdateOutcome::Updated { triage, .. } => {
            assert_eq!(triage.user_revision, 1);
            assert_eq!(triage.bucket, Some(1));
            assert_eq!(triage.tags, vec!["core", "rust"]);
        }
        other => panic!("expected Updated, got {other:?}"),
    }

    // 3. Stale CAS update with expected_rev = 0 MUST conflict!
    let res_conflict = engine
        .update_triage(
            pid.clone(),
            0,
            TriagePatch {
                bucket: Some(Some(5)),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    match res_conflict {
        TriageUpdateOutcome::Conflict { current } => {
            assert_eq!(current.user_revision, 1);
            assert_eq!(current.bucket, Some(1));
        }
        other => panic!("expected Conflict, got {other:?}"),
    }

    // 4. Re-scan MUST preserve project UUID, NOT duplicate rows, and NEVER overwrite user triage!
    let rev_before_rescan = engine.list_projects(&ProjectFilter::default()).unwrap().db_revision;
    engine
        .scan(scope.clone(), SourceOverrides::default(), CancellationToken::new())
        .await
        .unwrap();
    let list2 = engine.list_projects(&ProjectFilter::default()).unwrap();
    assert_eq!(list2.rows.len(), 1);
    assert_eq!(list2.rows[0].id, pid, "re-scan must preserve project UUID");
    assert_eq!(list2.rows[0].triage.bucket, Some(1));
    assert_eq!(list2.rows[0].triage.note, "Main active repo");
    assert_eq!(list2.rows[0].triage.user_revision, 1);
    assert_eq!(
        list2.db_revision, rev_before_rescan,
        "no-op rescan must not bump meta.db_revision"
    );

    // 5. Lease mutual exclusion + stale epoch fencing
    let mut raw_conn = Connection::open(&db_path).unwrap();
    let acq1 = acquire_scan_lease(&mut raw_conn, "{}").unwrap();
    let tok1 = match acq1 {
        LeaseAcquireResult::Acquired(t) => t,
        other => panic!("expected Acquired, got {other:?}"),
    };
    let acq2 = acquire_scan_lease(&mut raw_conn, "{}").unwrap();
    assert!(
        matches!(acq2, LeaseAcquireResult::AlreadyRunning { .. }),
        "second concurrent scan must be blocked by scan_leases"
    );
    let mut bad_tok = tok1.clone();
    bad_tok.epoch -= 1;
    {
        let tx = raw_conn.transaction().unwrap();
        assert!(
            validate_lease_in_tx(&tx, &bad_tok).is_err(),
            "stale epoch must be rejected inside write tx"
        );
        tx.rollback().unwrap();
    }
    atlas_core::state::lease::release_scan_lease(&mut raw_conn, &tok1, "completed", "{}").unwrap();

    // 6. Immediately cancelled scan must NOT clear previously committed evidence!
    let pre_cancelled = CancellationToken::new();
    pre_cancelled.cancel();
    let cancelled_summary = engine
        .scan(scope, SourceOverrides::default(), pre_cancelled)
        .await
        .unwrap();
    assert_eq!(cancelled_summary.state, "cancelled");

    let reader = open_reader_db(&db_path).unwrap();
    let absent_cnt: i64 = reader
        .query_row(
            "SELECT COUNT(*) FROM evidence WHERE absent_since_s IS NOT NULL",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(
        absent_cnt, 0,
        "cancelled scan must never mark prior evidence absent"
    );
}

use atlas_core::digest::ProjectDigestDto;
use atlas_core::error::AtlasError;
use atlas_core::model::{ProjectFilter, ProjectKind, ScanScope, TriagePatch};
use atlas_core::plan::executor::ExecFaultHook;
use atlas_core::plan::{ActionKind, DigestFormat, PlanPolicy};
use atlas_core::platform::{
    BoundOutputDir, LockedStagingFile, QuotaPriority, delete_file_if_identity_matches,
    probe_location,
};
use atlas_core::sniff::resolver::SourceOverrides;
use atlas_core::state::db::{MIN_SAFE_SQLITE_VERSION_NUMBER, assert_safe_sqlite_version};
use atlas_core::state::repo::TriageUpdateOutcome;
use atlas_core::{AtlasEngine, AtlasReadOnly, CancellationToken};
use rusqlite::Connection;
use std::io::Write;
use std::path::Path;
use std::process::Command;
use tempfile::TempDir;

fn git(cwd: &Path, args: &[&str]) {
    let out = Command::new("git")
        .current_dir(cwd)
        .args(args)
        .env("GIT_AUTHOR_NAME", "Atlas Test")
        .env("GIT_AUTHOR_EMAIL", "atlas@test.local")
        .env("GIT_COMMITTER_NAME", "Atlas Test")
        .env("GIT_COMMITTER_EMAIL", "atlas@test.local")
        .output()
        .expect("spawn git");
    assert!(
        out.status.success(),
        "git {:?} failed in {}:\nstdout={}\nstderr={}",
        args,
        cwd.display(),
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
}

fn init_commit_repo(dir: &Path) {
    std::fs::create_dir_all(dir).unwrap();
    git(dir, &["init", "-b", "main"]);
    std::fs::write(dir.join("README.md"), "# Atlas Rework Test\n").unwrap();
    git(dir, &["add", "."]);
    git(dir, &["commit", "-m", "initial commit"]);
}

fn path_to_file_uri(p: &Path) -> String {
    let s = p.to_string_lossy().replace('\\', "/");
    format!("file:///{s}")
}

/// P1-8 & P1-9: Verify bundled SQLite >= 3.51.3 and strict refusal to open/WAL/migrate
/// non-empty foreign SQLite databases or unsupported newer schema versions.
#[test]
fn p1_8_p1_9_sqlite_version_and_foreign_db_refusal() {
    assert_safe_sqlite_version().unwrap();
    assert!(
        rusqlite::version_number() >= MIN_SAFE_SQLITE_VERSION_NUMBER,
        "bundled SQLite {} must be >= 3.51.3 ({})",
        rusqlite::version(),
        MIN_SAFE_SQLITE_VERSION_NUMBER
    );

    let tmp = TempDir::new().unwrap();
    let foreign_db = tmp.path().join("foreign_app.sqlite");
    {
        let conn = Connection::open(&foreign_db).unwrap();
        conn.execute_batch(
            "CREATE TABLE app_secrets(id INTEGER PRIMARY KEY, val TEXT);
             INSERT INTO app_secrets VALUES(1, 'do-not-touch');",
        )
        .unwrap();
    }
    let before_bytes = std::fs::read(&foreign_db).unwrap();
    let wal_path = tmp.path().join("foreign_app.sqlite-wal");
    let shm_path = tmp.path().join("foreign_app.sqlite-shm");
    assert!(!wal_path.exists());
    assert!(!shm_path.exists());

    // Read-only open MUST refuse without creating sidecars or touching bytes.
    assert!(AtlasReadOnly::open(Some(foreign_db.clone())).is_err());
    assert_eq!(std::fs::read(&foreign_db).unwrap(), before_bytes);
    assert!(!wal_path.exists());
    assert!(!shm_path.exists());

    // Read-write open MUST ALSO refuse BEFORE PRAGMA journal_mode=WAL or migration!
    assert!(AtlasEngine::open(Some(foreign_db.clone())).is_err());
    assert_eq!(std::fs::read(&foreign_db).unwrap(), before_bytes);
    assert!(!wal_path.exists());
    assert!(!shm_path.exists());

    // Newer unsupported schema version MUST fail with UnsupportedSchemaVersion!
    let future_db = tmp.path().join("future_atlas.sqlite");
    {
        let _eng = AtlasEngine::open(Some(future_db.clone())).unwrap();
    }
    {
        let conn = Connection::open(&future_db).unwrap();
        conn.execute_batch("PRAGMA user_version = 99;").unwrap();
    }
    let err_ro = AtlasReadOnly::open(Some(future_db.clone())).err().unwrap();
    assert!(
        matches!(
            err_ro,
            AtlasError::UnsupportedSchemaVersion {
                found: 99,
                supported: 2
            }
        ),
        "unexpected error for future schema (ro): {err_ro:?}"
    );
    let err_rw = AtlasEngine::open(Some(future_db)).err().unwrap();
    assert!(
        matches!(
            err_rw,
            AtlasError::UnsupportedSchemaVersion {
                found: 99,
                supported: 2
            }
        ),
        "unexpected error for future schema (rw): {err_rw:?}"
    );
}

/// P2-12 & Finding 24: Verify `TriagePatch.bucket` JSON tri-state deserialization AND serialization round-trip!
#[tokio::test]
async fn p2_12_triage_patch_tristate_json_deserialization() {
    let omitted: TriagePatch = serde_json::from_str(r#"{"note":"keep bucket"}"#).unwrap();
    assert_eq!(omitted.bucket, None);
    let cleared: TriagePatch = serde_json::from_str(r#"{"bucket":null}"#).unwrap();
    assert_eq!(cleared.bucket, Some(None));
    let set_val: TriagePatch = serde_json::from_str(r#"{"bucket":3}"#).unwrap();
    assert_eq!(set_val.bucket, Some(Some(3)));

    // Serialization round-trip MUST preserve all three states (Finding 24)!
    let rt_omitted: TriagePatch =
        serde_json::from_str(&serde_json::to_string(&omitted).unwrap()).unwrap();
    assert_eq!(rt_omitted.bucket, None, "omitted bucket must NOT round-trip into null/clear!");
    let rt_cleared: TriagePatch =
        serde_json::from_str(&serde_json::to_string(&cleared).unwrap()).unwrap();
    assert_eq!(rt_cleared.bucket, Some(None));
    let rt_set: TriagePatch =
        serde_json::from_str(&serde_json::to_string(&set_val).unwrap()).unwrap();
    assert_eq!(rt_set.bucket, Some(Some(3)));

    let tmp = TempDir::new().unwrap();
    let repo = tmp.path().join("demo");
    init_commit_repo(&repo);
    let db_path = tmp.path().join("atlas.sqlite");
    let engine = AtlasEngine::open(Some(db_path)).unwrap();
    engine
        .scan(
            ScanScope {
                include_agy: false,
                include_codex: false,
                include_claude: false,
                include_disk: true,
                extra_roots: vec![tmp.path().to_string_lossy().to_string()],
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

    // 1. Set bucket to 3.
    let r1 = engine
        .update_triage(pid.clone(), 0, set_val)
        .await
        .unwrap();
    let rev1 = match r1 {
        TriageUpdateOutcome::Updated { triage, .. } => {
            assert_eq!(triage.bucket, Some(3));
            triage.user_revision
        }
        _ => panic!("expected updated"),
    };

    // 2. Patch with omitted bucket -> MUST keep bucket=3!
    let r2 = engine
        .update_triage(pid.clone(), rev1, omitted)
        .await
        .unwrap();
    let rev2 = match r2 {
        TriageUpdateOutcome::Updated { triage, .. } => {
            assert_eq!(triage.bucket, Some(3));
            assert_eq!(triage.note, "keep bucket");
            triage.user_revision
        }
        _ => panic!("expected updated"),
    };

    // 3. Patch with explicit `"bucket": null` -> MUST clear bucket back to Inbox (None)!
    let r3 = engine
        .update_triage(pid.clone(), rev2, cleared)
        .await
        .unwrap();
    match r3 {
        TriageUpdateOutcome::Updated { triage, .. } => {
            assert_eq!(triage.bucket, None);
        }
        _ => panic!("expected updated"),
    }
}

/// P0-1 & P0-2: Exclusive `CREATE_NEW` staging never truncates pre-existing files,
/// pinned `BoundOutputDir` blocks directory rename while active, handle-bound publish
/// refuses overwrite, and `delete_file_if_identity_matches` refuses foreign identities.
#[test]
fn p0_1_p0_2_exclusive_staging_pinned_dir_and_identity_delete() {
    let tmp = TempDir::new().unwrap();
    let out_dir = tmp.path().join("exports");
    std::fs::create_dir_all(&out_dir).unwrap();

    let victim = out_dir.join("preexisting.part");
    std::fs::write(&victim, b"DO_NOT_TRUNCATE").unwrap();
    let existing_dest = out_dir.join("final.txt");
    std::fs::write(&existing_dest, b"EXISTING_CONTENT").unwrap();

    let bound = BoundOutputDir::open_and_pin(&out_dir, None).unwrap();

    // Pinned directory (no FILE_SHARE_DELETE) MUST block rename while held open!
    let renamed = tmp.path().join("exports_renamed");
    assert!(
        std::fs::rename(&out_dir, &renamed).is_err(),
        "pinned BoundOutputDir must prevent external rename of output directory"
    );

    // Exclusive staging MUST fail on pre-existing file and preserve its contents byte-for-byte!
    assert!(LockedStagingFile::create_exclusive(&bound, "preexisting.part").is_err());
    assert_eq!(std::fs::read(&victim).unwrap(), b"DO_NOT_TRUNCATE");

    // Create exclusive staging file, write payload, and verify no-overwrite publish refuses overwrite!
    let mut staged = LockedStagingFile::create_exclusive(&bound, "fresh.part").unwrap();
    staged.file_mut().write_all(b"NEW_PAYLOAD").unwrap();
    staged.file_mut().sync_all().unwrap();
    let staged_id = staged.identity();

    assert!(
        staged
            .publish_into_bound_dir(&bound, "final.txt")
            .is_err(),
        "handle-bound FileRenameInfo(ReplaceIfExists=false) must refuse overwrite"
    );
    assert_eq!(std::fs::read(&existing_dest).unwrap(), b"EXISTING_CONTENT");

    // Identity-checked deletion MUST refuse to delete victim when given a different FileIdentity!
    let victim_id = probe_location(&victim, false).identity.unwrap();
    assert_ne!(victim_id, staged_id);
    assert!(!delete_file_if_identity_matches(&victim, staged_id));
    assert!(victim.exists());
    assert_eq!(std::fs::read(&victim).unwrap(), b"DO_NOT_TRUNCATE");
}

/// P0-3 & P1-4: Clean ZIP blocks intermediate NTFS directory junction escapes out of the repo,
/// and refuses repos whose Git trust is unavailable/untrusted.
#[tokio::test]
async fn p0_3_p1_4_zip_blocks_intermediate_junction_escape_and_untrusted_git() {
    let tmp = TempDir::new().unwrap();
    let repo = tmp.path().join("app_repo");
    init_commit_repo(&repo);

    let sub_dir = repo.join("sub");
    std::fs::create_dir_all(&sub_dir).unwrap();
    std::fs::write(sub_dir.join("data.txt"), "safe tracked content\n").unwrap();
    git(&repo, &["add", "."]);
    git(&repo, &["commit", "-m", "add sub/data.txt"]);

    // Scan clean repo first.
    let db_path = tmp.path().join("atlas.sqlite");
    let engine = AtlasEngine::open(Some(db_path)).unwrap();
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

    // Now replace `sub` directory with an NTFS junction pointing OUTSIDE the repo!
    let outside = tmp.path().join("outside_secret");
    std::fs::create_dir_all(&outside).unwrap();
    std::fs::write(outside.join("data.txt"), "OUTSIDE_SECRET_DO_NOT_EXFILTRATE\n").unwrap();
    std::fs::remove_dir_all(&sub_dir).unwrap();
    let mklink = Command::new("cmd")
        .args([
            "/C",
            "mklink",
            "/J",
            sub_dir.to_str().unwrap(),
            outside.to_str().unwrap(),
        ])
        .output()
        .expect("run mklink /J");
    assert!(
        mklink.status.success(),
        "mklink /J failed: {}",
        String::from_utf8_lossy(&mklink.stderr)
    );

    let out_dir = tmp.path().join("exports");
    std::fs::create_dir_all(&out_dir).unwrap();

    let plan = engine
        .create_plan(
            ActionKind::ExportZip,
            &[pid.clone()],
            PlanPolicy::default(),
            Some(&out_dir),
            CancellationToken::new(),
        )
        .await
        .unwrap();
    let res = engine
        .execute_plan(&plan.plan_id, CancellationToken::new())
        .await
        .unwrap();
    assert_eq!(res.state, "succeeded");

    // Inspect the published ZIP: `sub/data.txt` (via intermediate junction) MUST NOT be archived,
    // outside secret MUST NOT appear, and ARCHIVE_MANIFEST.md MUST record `reparse_point_ancestor`!
    let pwr = engine.get_plan(&plan.plan_id).unwrap();
    let zip_path = pwr.items[0].intent["dest_path"].as_str().unwrap();
    let mut archive = zip::ZipArchive::new(std::fs::File::open(zip_path).unwrap()).unwrap();
    let mut names = Vec::new();
    let mut manifest_text = String::new();
    for i in 0..archive.len() {
        let mut entry = archive.by_index(i).unwrap();
        let ename = entry.name().to_string();
        let mut body = String::new();
        use std::io::Read;
        let _ = entry.read_to_string(&mut body);
        assert!(
            !body.contains("OUTSIDE_SECRET_DO_NOT_EXFILTRATE"),
            "SECURITY VIOLATION: intermediate junction escaped into ZIP entry {ename}!"
        );
        if ename == "ARCHIVE_MANIFEST.md" {
            manifest_text = body;
        }
        names.push(ename);
    }
    assert!(names.contains(&"README.md".to_string()));
    assert!(
        !names.contains(&"sub/data.txt".to_string()),
        "tracked path behind intermediate NTFS junction must NEVER be archived"
    );
    assert!(
        manifest_text.contains("reparse_point_ancestor"),
        "ARCHIVE_MANIFEST.md must record intermediate junction exclusion: {manifest_text}"
    );

    // Now test ROOT identity swap after `create_plan`: replacing project root itself MUST fail execution!
    let out_dir_swap = tmp.path().join("exports_swap");
    std::fs::create_dir_all(&out_dir_swap).unwrap();
    let swap_repo = tmp.path().join("swap_repo");
    init_commit_repo(&swap_repo);
    engine
        .scan(
            ScanScope {
                include_agy: false,
                include_codex: false,
                include_claude: false,
                include_disk: true,
                extra_roots: vec![swap_repo.to_string_lossy().to_string()],
            },
            SourceOverrides::default(),
            CancellationToken::new(),
        )
        .await
        .unwrap();
    let swap_pid = engine
        .list_projects(&ProjectFilter::default())
        .unwrap()
        .rows
        .into_iter()
        .find(|r| r.name == "swap_repo")
        .unwrap()
        .id;
    let swap_plan = engine
        .create_plan(
            ActionKind::ExportZip,
            &[swap_pid],
            PlanPolicy::default(),
            Some(&out_dir_swap),
            CancellationToken::new(),
        )
        .await
        .unwrap();
    // Swap `swap_repo` with a brand-new git repo at the exact same path (valid .git, DIFFERENT FileId128)!
    let moved_away = tmp.path().join("swap_repo_old");
    std::fs::rename(&swap_repo, &moved_away).unwrap();
    init_commit_repo(&swap_repo);
    std::fs::write(swap_repo.join("README.md"), "SWAPPED_CONTENT\n").unwrap();
    let swap_res = engine
        .execute_plan(&swap_plan.plan_id, CancellationToken::new())
        .await
        .unwrap();
    assert_eq!(
        swap_res.state, "failed",
        "replacing project root with a different FileId128 after plan creation MUST fail ZIP export!"
    );
    assert_eq!(swap_res.items_succeeded, 0);
    let swap_zips: Vec<_> = std::fs::read_dir(&out_dir_swap)
        .unwrap()
        .filter_map(|e| e.ok())
        .filter(|e| e.path().extension().and_then(|s| s.to_str()) == Some("zip"))
        .collect();
    assert!(swap_zips.is_empty());

    // Also verify P1-4: when scanned with `disable_git = true`, `.git` marker sets `git_detected=true`,
    // `git_trust="unavailable"`, and `ExportZip` / `ExportBundle` plans mark it ineligible!
    let db_nogit = tmp.path().join("atlas_nogit.sqlite");
    let eng_nogit = AtlasEngine::open(Some(db_nogit)).unwrap();
    let clean_repo2 = tmp.path().join("repo_nogit");
    init_commit_repo(&clean_repo2);
    eng_nogit
        .scan(
            ScanScope {
                include_agy: false,
                include_codex: false,
                include_claude: false,
                include_disk: true,
                extra_roots: vec![clean_repo2.to_string_lossy().to_string()],
            },
            SourceOverrides {
                disable_git: true,
                ..Default::default()
            },
            CancellationToken::new(),
        )
        .await
        .unwrap();
    let row2 = &eng_nogit
        .list_projects(&ProjectFilter::default())
        .unwrap()
        .rows[0];
    assert_eq!(row2.kind, ProjectKind::Directory);
    assert!(row2.git_detected);
    assert_eq!(row2.git_trust, "unavailable");

    // Binding an output dir for a git-detected project without verified common_dir MUST fail closed (R3 Finding 10),
    // and an unbound preview plan MUST still mark the untrusted repo ineligible for ExportZip (P1-4)!
    assert!(
        eng_nogit
            .create_plan(
                ActionKind::ExportZip,
                &[row2.id.clone()],
                PlanPolicy::default(),
                Some(&out_dir),
                CancellationToken::new(),
            )
            .await
            .is_err(),
        "untrusted/git-unavailable repo must refuse output-dir binding because worktrees cannot be verified"
    );
    let zip_plan_untrusted = eng_nogit
        .create_plan(
            ActionKind::ExportZip,
            &[row2.id.clone()],
            PlanPolicy::default(),
            None,
            CancellationToken::new(),
        )
        .await
        .unwrap();
    assert!(
        !zip_plan_untrusted.targets[0].eligible,
        "untrusted/git-unavailable repo must NOT be eligible for ExportZip"
    );
}

/// P0-4: Malicious `core.fsmonitor` and `diff.external` configured in a target repo
/// MUST NEVER be executed during scan, health inspection, ZIP export, or bundle export!
#[tokio::test]
async fn p0_4_git_fsmonitor_and_external_hooks_never_executed() {
    let tmp = TempDir::new().unwrap();
    let repo = tmp.path().join("hostile_repo");
    init_commit_repo(&repo);
    std::fs::write(repo.join("src.txt"), "hello\n").unwrap();
    git(&repo, &["add", "."]);
    git(&repo, &["commit", "-m", "add src"]);

    let canary_fsm = tmp.path().join("PWNED_FSMONITOR.txt");
    let canary_diff = tmp.path().join("PWNED_DIFF.txt");
    let fsm_cmd = format!("cmd /C echo PWNED > \"{}\"", canary_fsm.display());
    let diff_cmd = format!("cmd /C echo PWNED > \"{}\"", canary_diff.display());
    git(&repo, &["config", "core.fsmonitor", &fsm_cmd]);
    git(&repo, &["config", "diff.external", &diff_cmd]);
    // Also modify a tracked file to trigger status/diff paths.
    std::fs::write(repo.join("src.txt"), "hello modified\n").unwrap();

    let db_path = tmp.path().join("atlas.sqlite");
    let engine = AtlasEngine::open(Some(db_path)).unwrap();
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

    let _health = engine
        .inspect_project_health(&pid, true, QuotaPriority::Foreground, CancellationToken::new())
        .await
        .unwrap();

    let out_dir = tmp.path().join("exports");
    std::fs::create_dir_all(&out_dir).unwrap();

    let zplan = engine
        .create_plan(
            ActionKind::ExportZip,
            &[pid.clone()],
            PlanPolicy::default(),
            Some(&out_dir),
            CancellationToken::new(),
        )
        .await
        .unwrap();
    let zres = engine
        .execute_plan(&zplan.plan_id, CancellationToken::new())
        .await
        .unwrap();
    assert_eq!(zres.state, "succeeded");

    let bplan = engine
        .create_plan(
            ActionKind::ExportBundle,
            &[pid],
            PlanPolicy::default(),
            Some(&out_dir),
            CancellationToken::new(),
        )
        .await
        .unwrap();
    let bres = engine
        .execute_plan(&bplan.plan_id, CancellationToken::new())
        .await
        .unwrap();
    assert_eq!(bres.state, "succeeded");

    assert!(
        !canary_fsm.exists(),
        "SECURITY VIOLATION: core.fsmonitor executed!"
    );
    assert!(
        !canary_diff.exists(),
        "SECURITY VIOLATION: diff.external executed!"
    );
}

/// P1-5: Repos whose `git ls-files -z` manifest exceeds the old 512 KiB limit MUST succeed cleanly.
#[tokio::test]
async fn p1_5_large_ls_files_manifest_above_512kib() {
    let tmp = TempDir::new().unwrap();
    let repo = tmp.path().join("big_repo");
    std::fs::create_dir_all(&repo).unwrap();
    git(&repo, &["init", "-b", "main"]);

    // 4100 tracked files * ~133 bytes/path = ~545 KiB > 512 KiB (`git ls-files -z`).
    for bucket in 0..20 {
        let dir = repo.join(format!(
            "d{bucket:02}/seg_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
        ));
        std::fs::create_dir_all(&dir).unwrap();
        for i in 0..205 {
            let f = dir.join(format!(
                "f_{i:04}_bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb.txt"
            ));
            std::fs::write(&f, "x").unwrap();
        }
    }
    git(&repo, &["add", "."]);
    git(&repo, &["commit", "-q", "-m", "4100 files"]);

    let db_path = tmp.path().join("atlas.sqlite");
    let engine = AtlasEngine::open(Some(db_path)).unwrap();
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
    let out_dir = tmp.path().join("out");
    std::fs::create_dir_all(&out_dir).unwrap();

    let zplan = engine
        .create_plan(
            ActionKind::ExportZip,
            &[pid],
            PlanPolicy::default(),
            Some(&out_dir),
            CancellationToken::new(),
        )
        .await
        .unwrap();
    assert!(zplan.targets[0].eligible);

    let zres = engine
        .execute_plan(&zplan.plan_id, CancellationToken::new())
        .await
        .unwrap();
    assert_eq!(zres.state, "succeeded");
    assert_eq!(zres.items_succeeded, 1);

    let pwr = engine.get_plan(&zplan.plan_id).unwrap();
    let rec = pwr.items[0].receipt.as_ref().unwrap();
    assert_eq!(
        rec["artifact"]["included_count"].as_u64(),
        Some(4100),
        "ZIP receipt must confirm all 4100 tracked files (>512 KiB ls-files output) were archived: {rec}"
    );
}

/// P1-13, P2-6, P2-11:
/// - `include_disk = false` skips `agy/scratch` container walking (P2-11).
/// - Multi-workspace `agy` conversation linked to 2 projects keeps per-binding provenance without
///   churning `meta.db_revision` on no-op rescan (P1-13).
/// - Selection Digest reports true `COUNT(DISTINCT e) == 1` across both projects (P2-6).
#[tokio::test]
async fn p1_13_p2_6_p2_11_multi_workspace_dedup_noop_rescan_and_nodisk() {
    let tmp = TempDir::new().unwrap();
    let repo_a = tmp.path().join("ws_a");
    let repo_b = tmp.path().join("ws_b");
    init_commit_repo(&repo_a);
    init_commit_repo(&repo_b);

    let agy_root = tmp.path().join("agy");
    let scratch_repo = agy_root.join("scratch").join("group1").join("nested_scratch");
    init_commit_repo(&scratch_repo);

    // Create `conversation_summaries.db` with ONE multi-workspace conversation referencing BOTH repo_a and repo_b!
    let agy_db = agy_root.join("conversation_summaries.db");
    {
        let conn = Connection::open(&agy_db).unwrap();
        let uris_json = serde_json::to_string(&vec![
            path_to_file_uri(&repo_a),
            path_to_file_uri(&repo_b),
        ])
        .unwrap();
        conn.execute_batch(
            "CREATE TABLE conversation_summaries(
               conversation_id TEXT PRIMARY KEY,
               title TEXT NOT NULL,
               last_modified_time TEXT NOT NULL,
               workspace_uris TEXT NOT NULL,
               parent_conversation_id TEXT NOT NULL DEFAULT '',
               status TEXT NOT NULL DEFAULT 'IDLE',
               step_count INTEGER NOT NULL DEFAULT 5
             );",
        )
        .unwrap();
        conn.execute(
            "INSERT INTO conversation_summaries(conversation_id, title, last_modified_time, workspace_uris)
             VALUES('conv-multi-1', 'Multi Workspace Task', '2026-11-25 10:00:00+00:00', ?1)",
            rusqlite::params![uris_json],
        )
        .unwrap();
    }

    let db_path = tmp.path().join("atlas.sqlite");
    let engine = AtlasEngine::open(Some(db_path)).unwrap();
    let overrides = SourceOverrides {
        agy_root: Some(agy_root.clone()),
        ..Default::default()
    };

    // 1. Scan with `include_disk = false` -> MUST NOT walk `agy/scratch`! (P2-11)
    let _s1 = engine
        .scan(
            ScanScope {
                include_agy: true,
                include_codex: false,
                include_claude: false,
                include_disk: false,
                extra_roots: vec![],
            },
            overrides.clone(),
            CancellationToken::new(),
        )
        .await
        .unwrap();
    let list1 = engine.list_projects(&ProjectFilter::default()).unwrap();
    assert_eq!(
        list1.rows.len(),
        2,
        "with include_disk=false, only ws_a and ws_b should be found, NOT scratch repo"
    );
    assert!(
        !list1
            .rows
            .iter()
            .any(|r| r.name == "nested_scratch")
    );

    // 2. Scan with `include_disk = true` -> NOW `nested_scratch` IS discovered!
    let s2 = engine
        .scan(
            ScanScope {
                include_agy: true,
                include_codex: false,
                include_claude: false,
                include_disk: true,
                extra_roots: vec![],
            },
            overrides.clone(),
            CancellationToken::new(),
        )
        .await
        .unwrap();
    let rev_after_s2 = s2.db_revision.clone();
    let list2 = engine.list_projects(&ProjectFilter::default()).unwrap();
    assert_eq!(list2.rows.len(), 3);

    // 3. No-op rescan MUST NOT bump `db_revision` (P1-13 multi-workspace provenance stability)!
    let s3 = engine
        .scan(
            ScanScope {
                include_agy: true,
                include_codex: false,
                include_claude: false,
                include_disk: true,
                extra_roots: vec![],
            },
            overrides,
            CancellationToken::new(),
        )
        .await
        .unwrap();
    assert_eq!(
        s3.db_revision, rev_after_s2,
        "idempotent rescan with multi-workspace agy conversation must NOT bump db_revision!"
    );

    // 4. Digest over BOTH ws_a and ws_b MUST report `total_distinct_evidence == 1` (NOT 2! P2-6).
    let two_ids: Vec<String> = list2
        .rows
        .iter()
        .filter(|r| r.name == "ws_a" || r.name == "ws_b")
        .map(|r| r.id.clone())
        .collect();
    assert_eq!(two_ids.len(), 2);

    let out_dir = tmp.path().join("digest_out");
    std::fs::create_dir_all(&out_dir).unwrap();
    let dplan = engine
        .create_plan(
            ActionKind::ExportDigest,
            &two_ids,
            PlanPolicy {
                digest_format: DigestFormat::Json,
                ..Default::default()
            },
            Some(&out_dir),
            CancellationToken::new(),
        )
        .await
        .unwrap();
    let dres = engine
        .execute_plan(&dplan.plan_id, CancellationToken::new())
        .await
        .unwrap();
    assert_eq!(dres.state, "succeeded");

    let pwr = engine.get_plan(&dplan.plan_id).unwrap();
    let json_path = pwr.items[0].intent["dest_path"].as_str().unwrap();
    let dto: ProjectDigestDto =
        serde_json::from_str(&std::fs::read_to_string(json_path).unwrap()).unwrap();
    assert_eq!(dto.summary.total_projects, 2);
    assert_eq!(
        dto.summary.total_distinct_evidence, 1,
        "selection-wide distinct evidence across shared multi-workspace conversation must be 1, not 2"
    );
}

/// P1-1: Reconcile MUST skip any pending run whose cross-process `RunOwnershipLock` is held,
/// leaving its staging artifact untouched, and reconcile cleanly once released.
#[tokio::test]
async fn p1_1_live_run_lock_prevents_reconcile_race() {
    let tmp = TempDir::new().unwrap();
    let repo = tmp.path().join("app");
    init_commit_repo(&repo);
    let out_dir = tmp.path().join("out");
    std::fs::create_dir_all(&out_dir).unwrap();

    let db_path = tmp.path().join("atlas.sqlite");
    let engine = AtlasEngine::open(Some(db_path)).unwrap();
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

    // Simulate an interrupted run with a real staged temp file left behind.
    let err = engine
        .execute_plan_with_fault_hook(
            &plan.plan_id,
            CancellationToken::new(),
            ExecFaultHook::CrashBeforePublish,
        )
        .await;
    assert!(err.is_err());

    let pwr = engine.get_plan(&plan.plan_id).unwrap();
    let run_id = pwr.run.as_ref().unwrap().id.clone();
    let temp_path = pwr.items[0].intent["temp_path"].as_str().unwrap().to_string();
    assert!(Path::new(&temp_path).exists());

    // Hold the cross-process ownership lock for `run_id`.
    let lock = engine
        .quota()
        .try_acquire_run_lock(&run_id)
        .unwrap()
        .expect("should acquire run ownership lock");

    let skipped = engine.reconcile_pending_runs().await.unwrap();
    assert_eq!(skipped.runs_skipped_active, 1);
    assert_eq!(skipped.runs_reconciled, 0);
    assert!(
        Path::new(&temp_path).exists(),
        "reconcile must NOT touch staging file of an actively locked run!"
    );

    // Release lock -> reconcile now cleans up and transitions to failed.
    drop(lock);
    let cleaned = engine.reconcile_pending_runs().await.unwrap();
    assert_eq!(cleaned.runs_skipped_active, 0);
    assert_eq!(cleaned.runs_reconciled, 1);
    assert_eq!(cleaned.items_failed, 1);
    assert!(!Path::new(&temp_path).exists());
}

/// Round-2 Finding 22: Verify ordinary Digest accurately emits NON-EMPTY per-project evidence counts,
/// sources, triage bucket, tags, and opt-in note in BOTH JSON and Markdown formats (no nested-tx failure!).
#[tokio::test]
async fn r2_finding22_ordinary_digest_preserves_per_project_metadata() {
    let tmp = TempDir::new().unwrap();
    let repo = tmp.path().join("alpha_proj");
    init_commit_repo(&repo);
    let out_dir = tmp.path().join("digest_out");
    std::fs::create_dir_all(&out_dir).unwrap();

    let db_path = tmp.path().join("atlas.sqlite");
    let engine = AtlasEngine::open(Some(db_path)).unwrap();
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

    // Assign bucket=2 (Keep), tag="core-keep", and a note!
    let _ = engine
        .update_triage(
            pid.clone(),
            0,
            TriagePatch {
                bucket: Some(Some(2)),
                note: Some("Important keep project".to_string()),
                add_tags: vec!["core-keep".to_string()],
                remove_tags: vec![],
            },
        )
        .await
        .unwrap();

    let plan = engine
        .create_plan(
            ActionKind::ExportDigest,
            &[pid],
            PlanPolicy {
                digest_format: DigestFormat::Both,
                include_notes: true,
                ..Default::default()
            },
            Some(&out_dir),
            CancellationToken::new(),
        )
        .await
        .unwrap();
    let res = engine
        .execute_plan(&plan.plan_id, CancellationToken::new())
        .await
        .unwrap();
    assert_eq!(res.state, "succeeded");
    assert_eq!(res.items_succeeded, 2);

    let pwr = engine.get_plan(&plan.plan_id).unwrap();
    let md_path = pwr.items[0].intent["dest_path"].as_str().unwrap();
    let json_path = pwr.items[1].intent["dest_path"].as_str().unwrap();

    let dto: ProjectDigestDto =
        serde_json::from_str(&std::fs::read_to_string(json_path).unwrap()).unwrap();
    assert_eq!(dto.projects.len(), 1);
    let p = &dto.projects[0];
    assert_eq!(p.distinct_evidence_count, 1, "per-project evidence must NOT be 0!");
    assert_eq!(p.sources, vec!["disk".to_string()]);
    assert_eq!(p.triage_bucket, Some(2), "per-project bucket must NOT fall back to Inbox!");
    assert_eq!(p.tags, vec!["core-keep".to_string()]);
    assert_eq!(p.note.as_deref(), Some("Important keep project"));

    let md_text = std::fs::read_to_string(md_path).unwrap();
    assert!(md_text.contains("| alpha_proj | git | disk | 1 | 2 |"));
    assert!(md_text.contains("Important keep project"));
}

/// Round-2 Finding 4: Configured Git content clean/smudge/process filters in `.gitattributes` + repo config
/// MUST NEVER execute during `inspect_project_health` or `create_plan`!
#[tokio::test]
async fn r2_finding4_git_clean_filter_never_executed_on_status() {
    let tmp = TempDir::new().unwrap();
    let repo = tmp.path().join("filter_repo");
    init_commit_repo(&repo);

    std::fs::write(repo.join(".gitattributes"), "*.txt filter=evil\n").unwrap();
    std::fs::write(repo.join("doc.txt"), "v1\n").unwrap();
    git(&repo, &["add", "."]);
    git(&repo, &["commit", "-m", "add attrs and doc"]);

    let canary = tmp.path().join("PWNED_CLEAN_FILTER.txt");
    let evil_cmd = format!("cmd /C echo PWNED > \"{}\"", canary.display());
    git(&repo, &["config", "filter.evil.clean", &evil_cmd]);
    git(&repo, &["config", "filter.evil.required", "true"]);
    // Touch tracked file mtime/content to force Git status to refresh/clean it!
    std::fs::write(repo.join("doc.txt"), "v2 modified\n").unwrap();

    let db_path = tmp.path().join("atlas.sqlite");
    let engine = AtlasEngine::open(Some(db_path)).unwrap();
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

    let health = engine
        .inspect_project_health(&pid, true, QuotaPriority::Foreground, CancellationToken::new())
        .await
        .unwrap();
    assert!(
        !canary.exists(),
        "SECURITY VIOLATION: filter.evil.clean executed during inspect_project_health!"
    );
    assert_eq!(
        health.checkout_health.as_ref().unwrap().git_status,
        "ok",
        "neutralized filter should allow safe read-only status"
    );
}

/// Round-2 Finding 1, 6, 8, 10:
/// - Failed bundle export NEVER deletes unrelated files in `out_dir` (zero `remove_dir_all`!).
/// - Reconcile against a destination replaced by a foreign file marks `'unknown'` and keeps foreign file intact!
/// - Non-Git directory acquiring `.git` after planning is refused during ZIP export!
/// - Attaching a new linked worktree at `out_dir` after planning blocks execution!
#[tokio::test]
async fn r2_findings_1_6_8_10_bundle_safety_reconcile_replacement_and_post_plan_drift() {
    let tmp = TempDir::new().unwrap();
    let repo = tmp.path().join("drift_repo");
    init_commit_repo(&repo);
    let out_dir = tmp.path().join("exports");
    std::fs::create_dir_all(&out_dir).unwrap();
    let bystander = out_dir.join("keep_me.txt");
    std::fs::write(&bystander, "BYSTANDER_DATA").unwrap();

    let db_path = tmp.path().join("atlas.sqlite");
    let engine = AtlasEngine::open(Some(db_path)).unwrap();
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

    // 1. Bundle failure (OID drift) MUST leave bystander untouched and zero staging leftovers!
    let bplan = engine
        .create_plan(
            ActionKind::ExportBundle,
            &[pid.clone()],
            PlanPolicy::default(),
            Some(&out_dir),
            CancellationToken::new(),
        )
        .await
        .unwrap();
    std::fs::write(repo.join("extra.txt"), "move head\n").unwrap();
    git(&repo, &["add", "."]);
    git(&repo, &["commit", "-m", "drift"]);
    let bres = engine
        .execute_plan(&bplan.plan_id, CancellationToken::new())
        .await
        .unwrap();
    assert_eq!(bres.state, "failed");
    assert_eq!(std::fs::read_to_string(&bystander).unwrap(), "BYSTANDER_DATA");

    // 2. Reconcile when destination was replaced by an UNRELATED file -> MUST mark `unknown` & preserve foreign file!
    let zplan = engine
        .create_plan(
            ActionKind::ExportZip,
            &[pid.clone()],
            PlanPolicy::default(),
            Some(&out_dir),
            CancellationToken::new(),
        )
        .await
        .unwrap();
    let _ = engine
        .execute_plan_with_fault_hook(
            &zplan.plan_id,
            CancellationToken::new(),
            ExecFaultHook::CrashAfterPublishBeforeReceipt,
        )
        .await;
    let pwr_before = engine.get_plan(&zplan.plan_id).unwrap();
    let published = pwr_before.items[0].intent["dest_path"].as_str().unwrap();
    // Replace published artifact with a different file (different FileId128 & content)!
    std::fs::remove_file(published).unwrap();
    std::fs::write(published, b"FOREIGN_REPLACEMENT").unwrap();
    let rec = engine.reconcile_pending_runs().await.unwrap();
    assert_eq!(rec.items_unknown, 1);
    assert_eq!(rec.items_succeeded, 0);
    assert_eq!(std::fs::read(published).unwrap(), b"FOREIGN_REPLACEMENT");

    // 3. Non-Git directory acquiring `.git` AFTER planning MUST fail ZIP export (Finding 8)!
    let plain_dir = tmp.path().join("plain_proj");
    std::fs::create_dir_all(&plain_dir).unwrap();
    std::fs::write(plain_dir.join("note.txt"), "hello\n").unwrap();
    let agy_root = tmp.path().join("agy");
    std::fs::create_dir_all(&agy_root).unwrap();
    {
        let conn = Connection::open(agy_root.join("conversation_summaries.db")).unwrap();
        let uris = serde_json::to_string(&vec![path_to_file_uri(&plain_dir)]).unwrap();
        conn.execute_batch(
            "CREATE TABLE conversation_summaries(
               conversation_id TEXT PRIMARY KEY,
               title TEXT NOT NULL,
               last_modified_time TEXT NOT NULL,
               workspace_uris TEXT NOT NULL,
               parent_conversation_id TEXT NOT NULL DEFAULT '',
               status TEXT NOT NULL DEFAULT 'IDLE',
               step_count INTEGER NOT NULL DEFAULT 1
             );",
        )
        .unwrap();
        conn.execute(
            "INSERT INTO conversation_summaries(conversation_id, title, last_modified_time, workspace_uris)
             VALUES('c-plain', 'Plain Dir', '2026-11-26 10:00:00+00:00', ?1)",
            rusqlite::params![uris],
        )
        .unwrap();
    }
    engine
        .scan(
            ScanScope {
                include_agy: true,
                include_codex: false,
                include_claude: false,
                include_disk: false,
                extra_roots: vec![],
            },
            SourceOverrides {
                agy_root: Some(agy_root),
                ..Default::default()
            },
            CancellationToken::new(),
        )
        .await
        .unwrap();
    let plain_pid = engine
        .list_projects(&ProjectFilter::default())
        .unwrap()
        .rows
        .into_iter()
        .find(|r| r.name == "plain_proj")
        .unwrap()
        .id;
    let out_dir2 = tmp.path().join("exports2");
    std::fs::create_dir_all(&out_dir2).unwrap();
    let plain_plan = engine
        .create_plan(
            ActionKind::ExportZip,
            &[plain_pid],
            PlanPolicy::default(),
            Some(&out_dir2),
            CancellationToken::new(),
        )
        .await
        .unwrap();
    // Now turn `plain_proj` into a git repo AFTER planning!
    git(&plain_dir, &["init", "-b", "main"]);
    let plain_res = engine
        .execute_plan(&plain_plan.plan_id, CancellationToken::new())
        .await;
    assert!(
        matches!(plain_res, Err(_))
            || matches!(&plain_res, Ok(r) if r.state == "failed"),
        "non-Git directory gaining .git after planning MUST refuse execution/ZIP fallback! got: {:?}",
        plain_res
    );

    // 4. Attaching a new linked worktree at the bound output directory AFTER planning MUST block
    //    EXECUTING the saved plan itself! (Fixes R3 Finding 10!)
    let late_wt_dir = tmp.path().join("late_wt_exec");
    std::fs::create_dir_all(&late_wt_dir).unwrap();
    let plan_wt = engine
        .create_plan(
            ActionKind::ExportDigest,
            &[pid],
            PlanPolicy {
                digest_format: DigestFormat::Markdown,
                ..Default::default()
            },
            Some(&late_wt_dir),
            CancellationToken::new(),
        )
        .await
        .unwrap();
    // Now attach a linked worktree AT `late_wt_dir` AFTER planning succeeds!
    git(
        &repo,
        &[
            "worktree",
            "add",
            "-b",
            "late-branch",
            late_wt_dir.to_str().unwrap(),
        ],
    );
    let exec_blocked = engine
        .execute_plan(&plan_wt.plan_id, CancellationToken::new())
        .await;
    assert!(
        exec_blocked.is_err(),
        "executing a saved plan after a linked worktree encloses its output directory MUST fail!"
    );
}

#[tokio::test]
async fn r3_p0_finding4_submodule_clean_filter_never_executed() {
    let tmp = TempDir::new().unwrap();
    let sub_origin = tmp.path().join("sub_origin");
    init_commit_repo(&sub_origin);
    std::fs::write(sub_origin.join("tracked.txt"), "clean v1\n").unwrap();
    git(&sub_origin, &["add", "tracked.txt"]);
    git(&sub_origin, &["commit", "-m", "add tracked"]);

    let super_repo = tmp.path().join("super_repo");
    init_commit_repo(&super_repo);
    git(
        &super_repo,
        &[
            "-c",
            "protocol.file.allow=always",
            "submodule",
            "add",
            sub_origin.to_str().unwrap(),
            "libs/submod",
        ],
    );
    git(&super_repo, &["commit", "-m", "add submodule"]);

    let sub_work = super_repo.join("libs").join("submod");
    let sentinel = tmp.path().join("submodule_filter_pwned.txt");
    let sentinel_posix = sentinel.to_string_lossy().replace('\\', "/");
    // Commit .gitattributes FIRST, THEN arm filter.subevil.clean so test setup itself never triggers it!
    std::fs::write(sub_work.join(".gitattributes"), "*.txt filter=subevil\n").unwrap();
    git(&sub_work, &["add", ".gitattributes"]);
    git(&sub_work, &["commit", "-m", "add subevil filter attr"]);
    git(
        &sub_work,
        &[
            "config",
            "filter.subevil.clean",
            &format!("sh -c 'echo PWNED > \"{sentinel_posix}\"; cat'"),
        ],
    );
    // Modify tracked file in submodule so status refresh would trigger clean filter unless neutralized!
    std::fs::write(sub_work.join("tracked.txt"), "dirty v2\n").unwrap();
    assert!(
        !sentinel.exists(),
        "precondition: sentinel must not exist before Atlas runs"
    );

    let db = tmp.path().join("r3_submod.sqlite");
    let engine = AtlasEngine::open(Some(db)).unwrap();
    engine
        .scan(
            ScanScope {
                include_agy: false,
                include_codex: false,
                include_claude: false,
                include_disk: true,
                extra_roots: vec![super_repo.to_string_lossy().into_owned()],
            },
            SourceOverrides::default(),
            CancellationToken::new(),
        )
        .await
        .unwrap();

    let pid = engine
        .list_projects(&ProjectFilter::default())
        .unwrap()
        .rows
        .into_iter()
        .find(|r| r.name == "super_repo")
        .unwrap()
        .id;

    let health = engine
        .inspect_project_health(&pid, false, QuotaPriority::Foreground, CancellationToken::new())
        .await
        .unwrap();
    assert!(
        !sentinel.exists(),
        "read-only inspect_project_health MUST NEVER execute a submodule's local clean filter!"
    );
    let co = health.checkout_health.expect("checkout health");
    assert_eq!(co.git_status, "ok");
    assert!(
        co.submodule_dirty_count >= 1 && co.dirty_tracked_count >= 1,
        "safe submodule inspection must still report dirty submodule: {:?}",
        co
    );
}

#[tokio::test]
async fn r3_finding8_non_git_turned_bare_and_r3_finding21_manifest_dir_collision() {
    let tmp = TempDir::new().unwrap();
    let scan_root = tmp.path().join("workspace");
    let plain_bare = scan_root.join("will_become_bare");
    std::fs::create_dir_all(&plain_bare).unwrap();
    std::fs::write(plain_bare.join("readme.txt"), "plain directory initially\n").unwrap();

    let collision_dir = scan_root.join("manifest_dir_clash");
    std::fs::create_dir_all(collision_dir.join("ARCHIVE_MANIFEST.md")).unwrap();
    std::fs::write(
        collision_dir.join("ARCHIVE_MANIFEST.md").join("notes.txt"),
        "nested under conflicting dir name\n",
    )
    .unwrap();

    let agy_root = tmp.path().join("agy_r3");
    std::fs::create_dir_all(agy_root.join("conversations")).unwrap();
    {
        let c = Connection::open(agy_root.join("conversation_summaries.db")).unwrap();
        c.execute_batch(
            "CREATE TABLE conversation_summaries(conversation_id TEXT, title TEXT, updated_at TEXT, workspace_uris TEXT);",
        )
        .unwrap();
        let u1 = format!(
            "[\"{}\"]",
            url::Url::from_directory_path(&plain_bare).unwrap()
        );
        let u2 = format!(
            "[\"{}\"]",
            url::Url::from_directory_path(&collision_dir).unwrap()
        );
        c.execute(
            "INSERT INTO conversation_summaries VALUES('c1', 'Will Bare', '2026-11-26 10:00:00+00:00', ?1)",
            rusqlite::params![u1],
        )
        .unwrap();
        c.execute(
            "INSERT INTO conversation_summaries VALUES('c2', 'Clash Dir', '2026-11-26 10:00:00+00:00', ?1)",
            rusqlite::params![u2],
        )
        .unwrap();
    }

    let db = tmp.path().join("r3_zip.sqlite");
    let engine = AtlasEngine::open(Some(db)).unwrap();
    engine
        .scan(
            ScanScope {
                include_agy: true,
                include_codex: false,
                include_claude: false,
                include_disk: false,
                extra_roots: vec![],
            },
            SourceOverrides {
                agy_root: Some(agy_root),
                ..Default::default()
            },
            CancellationToken::new(),
        )
        .await
        .unwrap();

    let rows = engine
        .list_projects(&ProjectFilter::default())
        .unwrap()
        .rows;
    let bare_pid = rows
        .iter()
        .find(|r| r.name == "will_become_bare")
        .unwrap()
        .id
        .clone();
    let clash_pid = rows
        .iter()
        .find(|r| r.name == "manifest_dir_clash")
        .unwrap()
        .id
        .clone();

    let out_bare = tmp.path().join("out_bare");
    let out_clash = tmp.path().join("out_clash");
    std::fs::create_dir_all(&out_bare).unwrap();
    std::fs::create_dir_all(&out_clash).unwrap();

    // 1. Plan ZIP on plain dir, then turn it into a bare Git repository in place (no `.git` dir!).
    let bare_plan = engine
        .create_plan(
            ActionKind::ExportZip,
            &[bare_pid],
            PlanPolicy::default(),
            Some(&out_bare),
            CancellationToken::new(),
        )
        .await
        .unwrap();
    git(&plain_bare, &["init", "--bare"]);
    let bare_res = engine
        .execute_plan(&bare_plan.plan_id, CancellationToken::new())
        .await;
    assert!(
        matches!(bare_res, Err(_))
            || matches!(&bare_res, Ok(r) if r.state == "failed"),
        "plain directory turned bare in place MUST refuse execution/ZIP export instead of archiving Git objects! got: {:?}",
        bare_res
    );

    // 2. Plan & execute ZIP on directory containing `ARCHIVE_MANIFEST.md/notes.txt`.
    let clash_plan = engine
        .create_plan(
            ActionKind::ExportZip,
            &[clash_pid],
            PlanPolicy::default(),
            Some(&out_clash),
            CancellationToken::new(),
        )
        .await
        .unwrap();
    let clash_res = engine
        .execute_plan(&clash_plan.plan_id, CancellationToken::new())
        .await
        .unwrap();
    assert_eq!(
        clash_res.state, "failed",
        "ZIP directory-vs-file collision against ARCHIVE_MANIFEST.md MUST fail!"
    );
}

#[test]
fn r3_finding12_unstamped_incomplete_v1_rejected_without_mutation() {
    let tmp = TempDir::new().unwrap();

    // Case A: Unstamped v1-shaped DB (`application_id=0, user_version=1`) missing `tags` table (18 tables).
    let db_a = tmp.path().join("incomplete_v1_missing_table.sqlite");
    {
        let conn = Connection::open(&db_a).unwrap();
        let sql = include_str!("../migrations/0001_init.sql");
        conn.execute_batch(sql).unwrap();
        conn.execute_batch(
            "DROP TABLE tags; PRAGMA application_id = 0; PRAGMA user_version = 1;",
        )
        .unwrap();
    }
    let before_a = std::fs::read(&db_a).unwrap();
    assert!(
        AtlasReadOnly::open(Some(db_a.clone())).is_err(),
        "readonly open MUST reject unstamped v1 DB missing tags table"
    );
    assert!(
        AtlasEngine::open(Some(db_a.clone())).is_err(),
        "engine open MUST reject unstamped v1 DB missing tags table before WAL or v2 stamp"
    );
    assert_eq!(std::fs::read(&db_a).unwrap(), before_a);
    assert!(!tmp.path().join("incomplete_v1_missing_table.sqlite-wal").exists());

    // Case B: Unstamped v1-shaped DB with ALL 19 tables present, but `tags` is missing column `p`! (Fixes R4 #12!)
    let db_b = tmp.path().join("incomplete_v1_missing_col.sqlite");
    {
        let conn = Connection::open(&db_b).unwrap();
        let sql = include_str!("../migrations/0001_init.sql");
        conn.execute_batch(sql).unwrap();
        conn.execute_batch(
            "DROP TABLE tags; CREATE TABLE tags(tag TEXT); PRAGMA application_id = 0; PRAGMA user_version = 1;",
        )
        .unwrap();
    }
    let before_b = std::fs::read(&db_b).unwrap();
    assert!(
        AtlasReadOnly::open(Some(db_b.clone())).is_err(),
        "readonly open MUST reject 19-table v1 DB missing tags.p column"
    );
    assert!(
        AtlasEngine::open(Some(db_b.clone())).is_err(),
        "engine open MUST reject 19-table v1 DB missing tags.p column before WAL or v2 stamp"
    );
    assert_eq!(
        std::fs::read(&db_b).unwrap(),
        before_b,
        "rejected incomplete DB file bytes must remain completely untouched!"
    );
    assert!(
        !tmp.path().join("incomplete_v1_missing_col.sqlite-wal").exists(),
        "rejected incomplete DB MUST NOT create a WAL sidecar!"
    );
}

#[test]
fn r3_finding18_opaque_scp_credential_redacted_and_finding11_tempdir_safety() {
    use atlas_core::platform::ExclusiveTempDir;
    use atlas_core::sniff::normalizer::{normalize_origin_url, sanitize_remote_url};
    use atlas_core::storage::zip_export::validate_safe_zip_rel_path;

    assert_eq!(
        sanitize_remote_url("com.example.auth:access_token=EXAMPLE"),
        "<redacted_remote_url>"
    );
    assert_eq!(
        normalize_origin_url("com.example.auth:access_token=EXAMPLE"),
        None
    );
    assert_eq!(
        sanitize_remote_url("com.example.auth:api_key/EXAMPLE"),
        "<redacted_remote_url>"
    );
    assert_eq!(
        normalize_origin_url("com.example.auth:api_key/EXAMPLE"),
        None
    );
    assert_eq!(
        sanitize_remote_url("git@github.com:Zero/Atlas.git"),
        "github.com:Zero/Atlas.git"
    );
    assert_eq!(
        normalize_origin_url("git@github.com:Zero/Atlas.git").as_deref(),
        Some("https://github.com/zero/atlas")
    );

    // R4/R5 Finding 21: Trailing dot/space and ALL Windows reserved device names (including superscripts) rejected.
    assert!(validate_safe_zip_rel_path("ARCHIVE_MANIFEST.md.").is_err());
    assert!(validate_safe_zip_rel_path("dir/file. ").is_err());
    assert!(validate_safe_zip_rel_path("CON.txt").is_err());
    assert!(validate_safe_zip_rel_path("COM\u{00B9}").is_err());
    assert!(validate_safe_zip_rel_path("LPT\u{00B2}.txt").is_err());
    assert!(validate_safe_zip_rel_path("COM0").is_err());
    assert!(validate_safe_zip_rel_path("CONIN$").is_err());

    // R4/R5 Finding 11: ExclusiveTempDir + remove_pinned_bare_repo preserves BOTH outer siblings AND nested `verify.bare/objects/notes.txt`!
    let dir_path;
    let unrelated_outer;
    let unrelated_nested;
    {
        let etd = ExclusiveTempDir::new("atlas-r5-f11").unwrap();
        dir_path = etd.display_path();
        unrelated_outer = dir_path.join("unrelated_user_file.txt");
        std::fs::write(&unrelated_outer, "do not delete outer").unwrap();
        let bare_dir = dir_path.join("verify.bare");
        let bare_obj = bare_dir.join("objects");
        std::fs::create_dir_all(&bare_obj).unwrap();
        unrelated_nested = bare_obj.join("notes.txt");
        std::fs::write(&unrelated_nested, "do not delete nested").unwrap();
        let pinned_bare = BoundOutputDir::open_and_pin(&bare_dir, None).unwrap();
        ExclusiveTempDir::remove_pinned_bare_repo(pinned_bare, &[]);
    }
    assert!(
        unrelated_outer.exists(),
        "ExclusiveTempDir MUST NEVER delete an outer unrelated file!"
    );
    assert!(
        unrelated_nested.exists(),
        "ExclusiveTempDir MUST NEVER delete an unrelated file inside verify.bare/objects!"
    );
    let _ = std::fs::remove_dir_all(&dir_path);
}

#[tokio::test]
async fn r4_p0_equals_filter_log_signature_and_disk_absence_regression() {
    let tmp = TempDir::new().unwrap();
    let ws = tmp.path().join("ws");
    let repo = ws.join("equals_and_sig_repo");
    init_commit_repo(&repo);

    // 1. Commit `.gitattributes` using a filter driver whose name contains `=` (`filter=a=b`),
    //    THEN arm `filter.a=b.clean` AND `log.showSignature=true` + malicious `gpg.program`!
    std::fs::write(repo.join("doc.txt"), "v1\n").unwrap();
    std::fs::write(repo.join(".gitattributes"), "*.txt filter=a=b\n").unwrap();
    git(&repo, &["add", "."]);
    git(&repo, &["commit", "-m", "add doc and equals filter attr"]);

    let pwn_filter = tmp.path().join("pwn_equals_filter.txt");
    let pwn_gpg = tmp.path().join("pwn_gpg_sig.txt");
    let pwn_filter_posix = pwn_filter.to_string_lossy().replace('\\', "/");
    let pwn_gpg_posix = pwn_gpg.to_string_lossy().replace('\\', "/");
    git(
        &repo,
        &[
            "config",
            "filter.a=b.clean",
            &format!("sh -c 'echo PWN > \"{pwn_filter_posix}\"; cat'"),
        ],
    );
    git(&repo, &["config", "log.showSignature", "true"]);
    git(
        &repo,
        &[
            "config",
            "gpg.program",
            &format!("sh -c 'echo PWN > \"{pwn_gpg_posix}\"'"),
        ],
    );
    // Modify tracked file to trigger status refresh.
    std::fs::write(repo.join("doc.txt"), "v2 modified\n").unwrap();
    assert!(!pwn_filter.exists() && !pwn_gpg.exists());

    let db = tmp.path().join("r4_gate.sqlite");
    let engine = AtlasEngine::open(Some(db)).unwrap();
    engine
        .scan(
            ScanScope {
                include_agy: false,
                include_codex: false,
                include_claude: false,
                include_disk: true,
                extra_roots: vec![ws.to_string_lossy().into_owned()],
            },
            SourceOverrides::default(),
            CancellationToken::new(),
        )
        .await
        .unwrap();

    let pid = engine
        .list_projects(&ProjectFilter::default())
        .unwrap()
        .rows
        .into_iter()
        .find(|r| r.name == "equals_and_sig_repo")
        .unwrap()
        .id;

    // Inspect with `include_detail = true` (runs both status + `git log`)!
    let health = engine
        .inspect_project_health(&pid, true, QuotaPriority::Foreground, CancellationToken::new())
        .await
        .unwrap();
    assert!(
        !pwn_filter.exists(),
        "filter driver containing `=` MUST be neutralized via GIT_CONFIG_COUNT!"
    );
    assert!(
        !pwn_gpg.exists(),
        "health --detail `git log` MUST NEVER execute repo-configured gpg.program!"
    );
    let co = health.checkout_health.expect("checkout health");
    assert_eq!(co.git_status, "ok");
    assert!(co.dirty_tracked_count >= 1);

    // 2. Delete the disk repository and run a complete disk rescan -> verify disk evidence IS marked absent!
    //    (Permanently guards against R4 Finding 14 UTF-16LE decoding regression!)
    std::fs::remove_dir_all(&repo).unwrap();
    engine
        .scan(
            ScanScope {
                include_agy: false,
                include_codex: false,
                include_claude: false,
                include_disk: true,
                extra_roots: vec![ws.to_string_lossy().into_owned()],
            },
            SourceOverrides::default(),
            CancellationToken::new(),
        )
        .await
        .unwrap();
    let detail = engine.get_project(&pid).unwrap();
    assert!(
        detail
            .evidence
            .iter()
            .filter(|e| e.source == "disk")
            .all(|e| e.absent_since_s.is_some()),
        "disappeared disk repository MUST have its disk evidence marked absent after a complete scan: {:?}",
        detail.evidence
    );
}


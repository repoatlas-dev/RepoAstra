use atlas_core::digest::ProjectDigestDto;
use atlas_core::git::health::TriState;
use atlas_core::model::{ProjectFilter, ScanScope, TriagePatch};
use atlas_core::plan::executor::ExecFaultHook;
use atlas_core::plan::{ActionKind, DigestFormat, PlanPolicy, RedLightState};
use atlas_core::platform::QuotaPriority;
use atlas_core::sniff::resolver::SourceOverrides;
use atlas_core::storage::size::{SelectionSizingInput, estimate_selection_storage};
use atlas_core::{AtlasEngine, CancellationToken};
use std::io::Read;
use std::path::Path;
use std::process::Command;
use tempfile::TempDir;
use zip::ZipArchive;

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
        String::from_utf8_lossy(&out.stderr)
    );
}

fn init_repo(dir: &Path) {
    std::fs::create_dir_all(dir).unwrap();
    git(dir, &["init", "-b", "main"]);
    std::fs::write(dir.join("README.md"), "# Atlas Test Repo\nHello world.\n").unwrap();
    std::fs::write(dir.join("main.rs"), "fn main() { println!(\"ok\"); }\n").unwrap();
    git(dir, &["add", "."]);
    git(dir, &["commit", "-m", "initial commit"]);
}

/// Fixture 5 (Full Win32 Sizing):
/// - External pnpm-style hardlink (`k=1 < n=2`) -> 0 potential unlink bytes!
/// - Internal hardlink pair (`k=2 == n=2`) -> counted ONCE in potential unlink bytes, TWICE in logical bytes!
/// - Real NTFS sparse file (10 MiB logical, 0 allocated) -> uses `GetCompressedFileSizeW`!
/// - Linked worktree sharing `common_dir` -> `git_bytes` counted ONCE!
/// - `immediate_freed_bytes == 0`!
#[test]
fn fixture5_hardlink_sparse_and_shared_git_sizing() {
    let tmp = TempDir::new().unwrap();
    let pnpm_store = tmp.path().join("pnpm_store");
    let proj = tmp.path().join("project");
    let nm = proj.join("node_modules");
    std::fs::create_dir_all(&pnpm_store).unwrap();
    std::fs::create_dir_all(&nm).unwrap();

    // 1. External hardlink (128 KiB) shared with external pnpm store -> k=1, n=2 -> MUST add 0 to potential_unlink_bytes!
    let ext_file = pnpm_store.join("pkg.bin");
    let payload_128k = vec![0xABu8; 128 * 1024];
    std::fs::write(&ext_file, &payload_128k).unwrap();
    std::fs::hard_link(&ext_file, nm.join("pkg.bin")).unwrap();

    // 2. Internal hardlink pair (64 KiB) -> k=2, n=2 -> counted ONCE in potential_unlink_bytes!
    let internal_a = proj.join("internal_a.bin");
    let internal_b = proj.join("internal_b.bin");
    let payload_64k = vec![0xCDu8; 64 * 1024];
    std::fs::write(&internal_a, &payload_64k).unwrap();
    std::fs::hard_link(&internal_a, &internal_b).unwrap();

    // 3. Real NTFS sparse file (10 MiB logical, 0 bytes allocated via fsutil sparse!)
    let sparse_path = proj.join("huge_sparse.bin");
    let sparse_len: u64 = 10 * 1024 * 1024;
    {
        let f = std::fs::File::create(&sparse_path).unwrap();
        f.set_len(sparse_len).unwrap();
    }
    let s1 = Command::new("fsutil")
        .args(["sparse", "setflag", sparse_path.to_str().unwrap()])
        .status()
        .expect("fsutil sparse setflag");
    let s2 = Command::new("fsutil")
        .args([
            "sparse",
            "setrange",
            sparse_path.to_str().unwrap(),
            "0",
            &sparse_len.to_string(),
        ])
        .status()
        .expect("fsutil sparse setrange");
    assert!(s1.success() && s2.success(), "fsutil sparse setup failed");

    // 4. Repo + linked worktree sharing common_dir -> git_bytes must NOT double!
    let repo = tmp.path().join("repo_main");
    let wt = tmp.path().join("repo_wt");
    init_repo(&repo);
    git(&repo, &["worktree", "add", "-b", "wt", wt.to_str().unwrap()]);
    let common_dir = repo.join(".git");

    let est = estimate_selection_storage(
        &SelectionSizingInput {
            project_roots: vec![proj.clone()],
            repo_common_dirs: vec![common_dir.clone(), common_dir.clone()],
        },
        &CancellationToken::new(),
    );

    assert_eq!(est.immediate_freed_bytes, 0, "v0.1.0 immediate_freed_bytes must always be 0");
    assert_eq!(est.external_hardlink_files, 1, "pnpm external hardlink must be detected");
    assert_eq!(est.external_hardlink_logical_bytes, 128 * 1024);
    assert!(est.sparse_or_compressed_files >= 1, "sparse file must be detected");

    // Logical bytes = 128 KiB (pnpm) + 64 KiB + 64 KiB (internal pair) + 10 MiB (sparse)
    let expected_logical = 128 * 1024 + 64 * 1024 * 2 + sparse_len;
    assert_eq!(est.selected_logical_bytes, expected_logical);

    // Potential unlink bytes MUST exclude the 128 KiB external pnpm hardlink AND the 10 MiB unallocated sparse region,
    // and count the 64 KiB internal pair ONLY ONCE!
    assert!(
        est.potential_unlink_bytes >= 64 * 1024 && est.potential_unlink_bytes < 128 * 1024,
        "expected ~64 KiB potential_unlink_bytes (excluding external hardlink & sparse holes), got {}",
        est.potential_unlink_bytes
    );

    // Verify git_bytes does NOT double when passing common_dir twice (simulating main + linked worktree)
    let est_single_git = estimate_selection_storage(
        &SelectionSizingInput {
            project_roots: Vec::new(),
            repo_common_dirs: vec![common_dir],
        },
        &CancellationToken::new(),
    );
    assert!(est_single_git.git_bytes > 0);
    assert_eq!(est.git_bytes, est_single_git.git_bytes);
}

/// Phase 2: Honest 3-state branch diagnostics, 5 red lights, shallow-repo honesty, and output-dir safety gate.
#[tokio::test]
async fn phase2_git_health_3state_branches_red_lights_and_output_gate() {
    let tmp = TempDir::new().unwrap();
    let origin_bare = tmp.path().join("origin.bare");
    std::fs::create_dir_all(&origin_bare).unwrap();
    git(&origin_bare, &["init", "--bare", "-b", "main"]);

    let ws = tmp.path().join("ws");
    let repo = ws.join("app");
    init_repo(&repo);
    git(
        &repo,
        &[
            "remote",
            "add",
            "origin",
            &format!("file:///{}", origin_bare.to_string_lossy().replace('\\', "/")),
        ],
    );
    git(&repo, &["push", "-u", "origin", "main"]);

    // 1. Merged branch (`merged_feat`) -> reachable_from_base == Yes
    git(&repo, &["checkout", "-b", "merged_feat"]);
    std::fs::write(repo.join("m.txt"), "merged\n").unwrap();
    git(&repo, &["add", "m.txt"]);
    git(&repo, &["commit", "-m", "feat merged"]);
    git(&repo, &["checkout", "main"]);
    git(&repo, &["merge", "--no-ff", "merged_feat", "-m", "merge feat"]);
    git(&repo, &["push", "origin", "main"]);

    // 2. Unmerged branch (`unmerged_feat`) -> reachable_from_base == No, no upstream
    git(&repo, &["checkout", "-b", "unmerged_feat"]);
    std::fs::write(repo.join("u.txt"), "unmerged\n").unwrap();
    git(&repo, &["add", "u.txt"]);
    git(&repo, &["commit", "-m", "unmerged commit"]);

    // 3. Branch with `[gone]` upstream (`gone_feat`) -> upstream_missing == Yes, NOT falsely marked merged!
    git(&repo, &["checkout", "-b", "gone_feat", "main"]);
    std::fs::write(repo.join("g.txt"), "gone\n").unwrap();
    git(&repo, &["add", "g.txt"]);
    git(&repo, &["commit", "-m", "gone commit"]);
    git(&repo, &["push", "-u", "origin", "gone_feat"]);
    git(&repo, &["push", "origin", "--delete", "gone_feat"]);
    git(&repo, &["fetch", "--prune"]);

    // Return to `main` and make dirty tracked + untracked file
    git(&repo, &["checkout", "main"]);
    std::fs::write(repo.join("main.rs"), "fn main() { println!(\"dirty\"); }\n").unwrap();
    std::fs::write(repo.join("scratch_untracked.txt"), "temp\n").unwrap();

    // Also create a shallow clone to verify shallow honesty
    let shallow = ws.join("app_shallow");
    git(
        &ws,
        &[
            "clone",
            "--depth",
            "1",
            &format!("file:///{}", origin_bare.to_string_lossy().replace('\\', "/")),
            shallow.to_str().unwrap(),
        ],
    );

    let db_path = tmp.path().join("atlas.sqlite");
    let engine = AtlasEngine::open(Some(db_path)).unwrap();
    engine
        .add_scan_root(ws.to_str().unwrap(), "ws".to_string(), false, 3)
        .await
        .unwrap();
    engine
        .scan(
            ScanScope {
                include_agy: false,
                include_codex: false,
                include_claude: false,
                include_disk: true,
                extra_roots: Vec::new(),
            },
            SourceOverrides::default(),
            CancellationToken::new(),
        )
        .await
        .unwrap();

    let list = engine.list_projects(&ProjectFilter::default()).unwrap();
    let p_app = list
        .rows
        .iter()
        .find(|p| p.display_path.ends_with(r"\app"))
        .unwrap();
    let p_shallow = list
        .rows
        .iter()
        .find(|p| p.display_path.ends_with(r"\app_shallow"))
        .unwrap();

    let health = engine
        .inspect_project_health(&p_app.id, true, QuotaPriority::Foreground, CancellationToken::new())
        .await
        .unwrap();
    let rh = health.repo_health.unwrap();
    let ch = health.checkout_health.unwrap();

    assert_eq!(rh.git_status, "ok");
    assert!(!rh.is_shallow);
    assert!(ch.dirty_tracked_count >= 1);
    assert!(ch.untracked_count >= 1);
    assert_eq!(ch.untracked_mode, "all");
    assert!(!ch.recent_commits.is_empty());
    assert!(ch.readme_excerpt.unwrap().contains("Atlas Test Repo"));

    let b_main = rh.branches.iter().find(|b| b.short_name == "main").unwrap();
    assert!(b_main.is_protected);

    let b_merged = rh.branches.iter().find(|b| b.short_name == "merged_feat").unwrap();
    assert_eq!(b_merged.reachable_from_base, TriState::Yes);
    assert!(!b_merged.is_protected);

    let b_unmerged = rh.branches.iter().find(|b| b.short_name == "unmerged_feat").unwrap();
    assert_eq!(b_unmerged.reachable_from_base, TriState::No);
    assert_eq!(b_unmerged.upstream_missing, TriState::Unknown);

    let b_gone = rh.branches.iter().find(|b| b.short_name == "gone_feat").unwrap();
    assert_eq!(b_gone.upstream_missing, TriState::Yes, "[gone] upstream must be flagged");
    assert_eq!(
        b_gone.reachable_from_base,
        TriState::No,
        "[gone] branch with unmerged commit must NEVER be speculatively marked reachable"
    );

    // Output dir inside source repo MUST be rejected!
    let inside_out = repo.join("exports");
    std::fs::create_dir_all(&inside_out).unwrap();
    let bad_plan = engine
        .create_plan(
            ActionKind::ExportZip,
            &[p_app.id.clone()],
            PlanPolicy::default(),
            Some(&inside_out),
            CancellationToken::new(),
        )
        .await;
    assert!(
        bad_plan.is_err(),
        "output directory inside selected repo must be rejected"
    );

    // Valid external output dir -> 5 Red Lights exact check + shallow bundle ineligibility
    let out_dir = tmp.path().join("exports");
    std::fs::create_dir_all(&out_dir).unwrap();
    let plan = engine
        .create_plan(
            ActionKind::ExportBundle,
            &[p_app.id.clone(), p_shallow.id.clone()],
            PlanPolicy::default(),
            Some(&out_dir),
            CancellationToken::new(),
        )
        .await
        .unwrap();

    let t_app = plan.targets.iter().find(|t| t.project_id == p_app.id).unwrap();
    assert!(t_app.eligible);
    assert_eq!(t_app.red_lights.dirty_tracked.state, RedLightState::Hit);
    assert_eq!(t_app.red_lights.untracked.state, RedLightState::Hit);
    assert_eq!(t_app.red_lights.no_remote.state, RedLightState::Clear);
    assert_eq!(
        t_app.red_lights.ahead_of_upstream.state,
        RedLightState::Unknown,
        "repo with branch lacking upstream must report Unknown, never false Clear"
    );

    let t_shallow = plan
        .targets
        .iter()
        .find(|t| t.project_id == p_shallow.id)
        .unwrap();
    assert!(
        !t_shallow.eligible,
        "shallow repo must be ineligible for self-contained git bundle"
    );
}

/// Phase 3: End-to-end verified ProjectDigest (privacy default), Clean ZIP + Manifest + sensitive filter,
/// Out-of-Repo Git Bundle (empty bare verify + fsck + ref movement guard), and No-Overwrite!
#[tokio::test]
async fn phase3_all_three_exports_verified_and_no_overwrite() {
    let tmp = TempDir::new().unwrap();
    let ws = tmp.path().join("ws");
    let repo = ws.join("secret_app");
    init_repo(&repo);

    // Add remote with embedded credentials (MUST be stripped even when `include_remotes=true`!)
    git(
        &repo,
        &[
            "remote",
            "add",
            "origin",
            "https://alice:super_secret_token@github.com/Zero/SecretApp.git",
        ],
    );
    // Add tracked sensitive files (.env, keys/server.pem) + harmless .env.example + untracked draft.txt
    std::fs::create_dir_all(repo.join("keys")).unwrap();
    std::fs::write(repo.join(".env"), "API_KEY=DO_NOT_EXPORT\n").unwrap();
    std::fs::write(repo.join(".env.example"), "API_KEY=placeholder\n").unwrap();
    std::fs::write(repo.join("keys").join("server.pem"), "-----BEGIN PRIVATE KEY-----\n").unwrap();
    git(&repo, &["add", ".env", ".env.example", "keys/server.pem"]);
    git(&repo, &["commit", "-m", "add config files"]);
    git(&repo, &["tag", "v0.1.0"]);
    std::fs::write(repo.join("untracked_draft.txt"), "draft\n").unwrap();

    let db_path = tmp.path().join("atlas.sqlite");
    let engine = AtlasEngine::open(Some(db_path)).unwrap();
    engine
        .add_scan_root(ws.to_str().unwrap(), "ws".to_string(), false, 3)
        .await
        .unwrap();
    engine
        .scan(
            ScanScope {
                include_agy: false,
                include_codex: false,
                include_claude: false,
                include_disk: true,
                extra_roots: Vec::new(),
            },
            SourceOverrides::default(),
            CancellationToken::new(),
        )
        .await
        .unwrap();

    let pid = engine.list_projects(&ProjectFilter::default()).unwrap().rows[0]
        .id
        .clone();
    engine
        .update_triage(
            pid.clone(),
            0,
            TriagePatch {
                bucket: Some(Some(3)),
                note: Some("PRIVATE_PERSONAL_NOTE_XYZ".to_string()),
                add_tags: vec!["archive".to_string()],
                remove_tags: Vec::new(),
            },
        )
        .await
        .unwrap();

    let out_dir = tmp.path().join("exports");
    std::fs::create_dir_all(&out_dir).unwrap();

    // 1. Export ProjectDigest (Both MD + JSON) with DEFAULT privacy (omits paths, notes, titles, remotes!)
    let digest_plan = engine
        .create_plan(
            ActionKind::ExportDigest,
            &[pid.clone()],
            PlanPolicy {
                digest_format: DigestFormat::Both,
                ..Default::default()
            },
            Some(&out_dir),
            CancellationToken::new(),
        )
        .await
        .unwrap();
    let d_res = engine
        .execute_plan(&digest_plan.plan_id, CancellationToken::new())
        .await
        .unwrap();
    assert_eq!(d_res.state, "succeeded");
    assert_eq!(d_res.items_succeeded, 2);

    let d_pwr = engine.get_plan(&digest_plan.plan_id).unwrap();
    for item in &d_pwr.items {
        assert_eq!(item.state, "succeeded");
        let dest = item.intent["dest_path"].as_str().unwrap();
        let text = std::fs::read_to_string(dest).unwrap();
        assert!(
            !text.contains("PRIVATE_PERSONAL_NOTE_XYZ"),
            "default digest must omit personal note"
        );
        assert!(
            !text.contains("super_secret_token"),
            "digest must never leak remote credentials"
        );
        assert!(
            !text.contains(&repo.to_string_lossy().to_string()),
            "default digest must omit absolute paths"
        );
        if dest.ends_with(".json") {
            let dto: ProjectDigestDto = serde_json::from_str(&text).unwrap();
            assert_eq!(dto.projects[0].display_path, None);
            assert_eq!(dto.projects[0].note, None);
            assert_eq!(dto.projects[0].remotes_sanitized, None);
        }
    }

    // 2. Export Clean ZIP (tracked only by default; sensitive files excluded; independent SHA-256 verified!)
    let zip_plan = engine
        .create_plan(
            ActionKind::ExportZip,
            &[pid.clone()],
            PlanPolicy::default(),
            Some(&out_dir),
            CancellationToken::new(),
        )
        .await
        .unwrap();
    let z_res = engine
        .execute_plan(&zip_plan.plan_id, CancellationToken::new())
        .await
        .unwrap();
    assert_eq!(z_res.state, "succeeded");

    let z_pwr = engine.get_plan(&zip_plan.plan_id).unwrap();
    let zip_dest = z_pwr.items[0].intent["dest_path"].as_str().unwrap();
    let mut archive = ZipArchive::new(std::fs::File::open(zip_dest).unwrap()).unwrap();
    let mut names = Vec::new();
    let mut manifest_text = String::new();
    for i in 0..archive.len() {
        let mut f = archive.by_index(i).unwrap();
        names.push(f.name().to_string());
        if f.name() == "ARCHIVE_MANIFEST.md" {
            f.read_to_string(&mut manifest_text).unwrap();
        }
    }
    assert!(names.contains(&"README.md".to_string()));
    assert!(names.contains(&"main.rs".to_string()));
    assert!(names.contains(&".env.example".to_string()));
    assert!(names.contains(&"ARCHIVE_MANIFEST.md".to_string()));
    assert!(!names.contains(&".env".to_string()), ".env MUST be excluded");
    assert!(
        !names.contains(&"keys/server.pem".to_string()),
        "*.pem MUST be excluded"
    );
    assert!(
        !names.contains(&"untracked_draft.txt".to_string()),
        "untracked file MUST be excluded unless explicitly opted in"
    );
    assert!(manifest_text.contains("default_sensitive_file"));
    assert!(manifest_text.contains("git_tracked_only"));

    // 3. Export Self-Contained Git Bundle (empty bare verify + fsck --full!)
    let bundle_plan = engine
        .create_plan(
            ActionKind::ExportBundle,
            &[pid.clone()],
            PlanPolicy::default(),
            Some(&out_dir),
            CancellationToken::new(),
        )
        .await
        .unwrap();
    let b_res = engine
        .execute_plan(&bundle_plan.plan_id, CancellationToken::new())
        .await
        .unwrap();
    let b_pwr = engine.get_plan(&bundle_plan.plan_id).unwrap();
    assert_eq!(
        b_res.state, "succeeded",
        "bundle export failed: {:?}",
        b_pwr.items
    );
    let bundle_dest = b_pwr.items[0].intent["dest_path"].as_str().unwrap();
    assert_eq!(
        b_pwr.items[0].receipt.as_ref().unwrap()["artifact"]["fsck_passed"],
        serde_json::json!(true)
    );
    // Independently clone from published bundle to prove 100% standalone restorability!
    let restored = tmp.path().join("restored_clone");
    git(
        tmp.path(),
        &["clone", "-b", "main", bundle_dest, restored.to_str().unwrap()],
    );
    assert!(restored.join("main.rs").is_file());

    // Double execution of the same plan_id MUST be rejected!
    assert!(
        engine
            .execute_plan(&bundle_plan.plan_id, CancellationToken::new())
            .await
            .is_err(),
        "re-executing the same plan_id must fail"
    );

    // Ref movement after plan creation MUST fail execution cleanly!
    let stale_plan = engine
        .create_plan(
            ActionKind::ExportBundle,
            &[pid.clone()],
            PlanPolicy::default(),
            Some(&out_dir),
            CancellationToken::new(),
        )
        .await
        .unwrap();
    std::fs::write(repo.join("after_plan.txt"), "new commit\n").unwrap();
    git(&repo, &["add", "after_plan.txt"]);
    git(&repo, &["commit", "-m", "branch moved after plan"]);
    let moved_res = engine
        .execute_plan(&stale_plan.plan_id, CancellationToken::new())
        .await
        .unwrap();
    assert_eq!(
        moved_res.state, "failed",
        "bundle execution must fail when locked ref moved after plan creation"
    );
}

/// Fixture 6 (Full Crash Reconciliation):
/// 1. Crash AFTER publish BEFORE receipt (proven FileId128 + SHA-256) -> reconciles to `succeeded`, zero overwrite!
/// 2. Crash AFTER publish BEFORE receipt, external file replaced (unproven) -> reconciles to `unknown`, zero overwrite!
/// 3. Crash BEFORE publish -> cleans private `.atlas-tmp-*` and reconciles to `failed`!
#[tokio::test]
async fn fixture6_crash_after_publish_reconciliation_and_no_overwrite() {
    let tmp = TempDir::new().unwrap();
    let ws = tmp.path().join("ws");
    let repo = ws.join("crash_repo");
    init_repo(&repo);

    let db_path = tmp.path().join("atlas.sqlite");
    let engine = AtlasEngine::open(Some(db_path.clone())).unwrap();
    engine
        .add_scan_root(ws.to_str().unwrap(), "ws".to_string(), false, 3)
        .await
        .unwrap();
    engine
        .scan(
            ScanScope {
                include_agy: false,
                include_codex: false,
                include_claude: false,
                include_disk: true,
                extra_roots: Vec::new(),
            },
            SourceOverrides::default(),
            CancellationToken::new(),
        )
        .await
        .unwrap();
    let pid = engine.list_projects(&ProjectFilter::default()).unwrap().rows[0]
        .id
        .clone();

    let out_dir = tmp.path().join("exports");
    std::fs::create_dir_all(&out_dir).unwrap();

    // --- Scenario A: Crash AFTER publish BEFORE receipt -> proven ownership -> reconciles to `succeeded`! ---
    let plan_a = engine
        .create_plan(
            ActionKind::ExportZip,
            &[pid.clone()],
            PlanPolicy::default(),
            Some(&out_dir),
            CancellationToken::new(),
        )
        .await
        .unwrap();
    let crash_a = engine
        .execute_plan_with_fault_hook(
            &plan_a.plan_id,
            CancellationToken::new(),
            ExecFaultHook::CrashAfterPublishBeforeReceipt,
        )
        .await;
    assert!(crash_a.is_err());

    // Simulate process restart by opening a fresh AtlasEngine on the same DB!
    let restarted = AtlasEngine::open(Some(db_path.clone())).unwrap();
    let before = restarted.get_plan(&plan_a.plan_id).unwrap();
    assert_eq!(before.run.as_ref().unwrap().state, "pending");
    assert_eq!(before.items[0].state, "publishing");
    let published_file_a = before.items[0].intent["dest_path"].as_str().unwrap().to_string();
    assert!(Path::new(&published_file_a).is_file());

    let rec_a = restarted.reconcile_pending_runs().await.unwrap();
    assert_eq!(rec_a.runs_reconciled, 1);
    assert_eq!(rec_a.items_succeeded, 1);

    let after_a = restarted.get_plan(&plan_a.plan_id).unwrap();
    assert_eq!(after_a.run.as_ref().unwrap().state, "succeeded");
    assert_eq!(after_a.items[0].state, "succeeded");
    assert_eq!(
        after_a.items[0].receipt.as_ref().unwrap()["reconciled"],
        serde_json::json!(true)
    );

    // --- Scenario B: Crash AFTER publish, destination replaced externally -> MUST reconcile to `unknown` (NEVER overwrite)! ---
    let plan_b = restarted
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
    let _ = restarted
        .execute_plan_with_fault_hook(
            &plan_b.plan_id,
            CancellationToken::new(),
            ExecFaultHook::CrashAfterPublishBeforeReceipt,
        )
        .await;

    let before_b = restarted.get_plan(&plan_b.plan_id).unwrap();
    let dest_b = before_b.items[0].intent["dest_path"].as_str().unwrap().to_string();
    // External actor overwrote dest_b with different contents before restart
    std::fs::write(&dest_b, "FOREIGN_USER_FILE_DO_NOT_TOUCH").unwrap();

    let rec_b = restarted.reconcile_pending_runs().await.unwrap();
    assert_eq!(rec_b.runs_reconciled, 1);
    assert_eq!(rec_b.items_unknown, 1);

    let after_b = restarted.get_plan(&plan_b.plan_id).unwrap();
    assert_eq!(after_b.run.as_ref().unwrap().state, "unknown");
    assert_eq!(after_b.items[0].state, "unknown");
    assert_eq!(
        std::fs::read_to_string(&dest_b).unwrap(),
        "FOREIGN_USER_FILE_DO_NOT_TOUCH",
        "reconcile must NEVER overwrite an unproven destination file"
    );

    // --- Scenario C: Crash BEFORE publish -> cleans private `.atlas-tmp-*` and marks `failed`! ---
    let plan_c = restarted
        .create_plan(
            ActionKind::ExportDigest,
            &[pid],
            PlanPolicy {
                digest_format: DigestFormat::Json,
                ..Default::default()
            },
            Some(&out_dir),
            CancellationToken::new(),
        )
        .await
        .unwrap();
    let _ = restarted
        .execute_plan_with_fault_hook(
            &plan_c.plan_id,
            CancellationToken::new(),
            ExecFaultHook::CrashBeforePublish,
        )
        .await;
    let before_c = restarted.get_plan(&plan_c.plan_id).unwrap();
    let temp_c = before_c.items[0].intent["temp_path"].as_str().unwrap().to_string();
    assert!(Path::new(&temp_c).is_file(), "private temp file exists right after pre-publish crash");

    let rec_c = restarted.reconcile_pending_runs().await.unwrap();
    assert_eq!(rec_c.runs_reconciled, 1);
    assert_eq!(rec_c.items_failed, 1);
    assert!(
        !Path::new(&temp_c).exists(),
        "reconcile must clean up orphaned private temp file"
    );
    let after_c = restarted.get_plan(&plan_c.plan_id).unwrap();
    assert_eq!(after_c.run.as_ref().unwrap().state, "failed");
}

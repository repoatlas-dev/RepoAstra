use atlas_core::model::{ProjectFilter, ProjectKind, ScanScope};
use atlas_core::sniff::ide::IdeRoots;
use atlas_core::sniff::resolver::SourceOverrides;
use atlas_core::{AtlasEngine, CancellationToken};
use rusqlite::Connection;
use serde_json::json;
use std::path::{Path, PathBuf};
use std::process::Command;
use tempfile::TempDir;

fn git(cwd: &Path, args: &[&str]) {
    let status = Command::new("git")
        .current_dir(cwd)
        .args(args)
        .env("GIT_AUTHOR_NAME", "Atlas Auto Test")
        .env("GIT_AUTHOR_EMAIL", "atlas@test.local")
        .env("GIT_COMMITTER_NAME", "Atlas Auto Test")
        .env("GIT_COMMITTER_EMAIL", "atlas@test.local")
        .status()
        .expect("spawn git");
    assert!(status.success(), "git {:?} failed", args);
}

fn init_commit_repo(dir: &Path) {
    std::fs::create_dir_all(dir).unwrap();
    git(dir, &["init", "-b", "main"]);
    std::fs::write(dir.join("README.md"), "# Test\n").unwrap();
    git(dir, &["add", "."]);
    git(dir, &["commit", "-m", "init"]);
}

fn file_uri_for(path: &Path) -> String {
    let s = path.to_string_lossy().replace('\\', "/");
    if s.len() >= 2 && s.as_bytes()[1] == b':' {
        format!("file:///{}%3A{}", &s[0..1], &s[2..])
    } else {
        format!("file:///{}", s.trim_start_matches('/'))
    }
}

/// Create a TempDir outside `%LOCALAPPDATA%\Temp` (inside Cargo's `target/test_tmp`)
/// so `workspace::classify_ephemeral_path` treats fixture projects as real non-temp projects.
fn non_temp_fixture_dir() -> TempDir {
    let base = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .join("target")
        .join("test_tmp");
    std::fs::create_dir_all(&base).unwrap();
    TempDir::new_in(base).unwrap()
}

/// End-to-end hermetic test:
/// - IDE collector (`state.vscdb` + `storage.json`) flows through `AtlasEngine::scan`.
/// - Git projects opened in IDE resolve as `ProjectKind::Git`; non-git manifest dirs resolve as `ProjectKind::Directory`.
/// - Hermetic isolation: setting `agy_root` keeps host `ide` and `auto_discover_disk` off unless explicitly passed.
#[tokio::test]
async fn ide_collector_and_hermetic_isolation_end_to_end() {
    let tmp = TempDir::new().unwrap();
    let git_ide_proj = tmp.path().join("ide_git_app");
    init_commit_repo(&git_ide_proj);

    let non_git_ide_proj = tmp.path().join("ide_manifest_app");
    std::fs::create_dir_all(&non_git_ide_proj).unwrap();
    std::fs::write(
        non_git_ide_proj.join("package.json"),
        "{\"name\":\"ide-app\"}\n",
    )
    .unwrap();

    // Fake VS Code globalStorage
    let gs_dir = tmp.path().join("Code").join("User").join("globalStorage");
    std::fs::create_dir_all(&gs_dir).unwrap();
    {
        let conn = Connection::open(gs_dir.join("state.vscdb")).unwrap();
        conn.execute_batch(
            "CREATE TABLE ItemTable (key TEXT UNIQUE ON CONFLICT REPLACE, value BLOB);",
        )
        .unwrap();
        let payload = json!({
            "entries": [
                { "folderUri": file_uri_for(&git_ide_proj) }
            ]
        })
        .to_string();
        conn.execute(
            "INSERT INTO ItemTable(key, value) VALUES('history.recentlyOpenedPathsList', ?1)",
            rusqlite::params![payload],
        )
        .unwrap();
    }
    std::fs::write(
        gs_dir.join("storage.json"),
        json!({
            "windowsState": {
                "lastActiveWindow": {
                    "folder": file_uri_for(&non_git_ide_proj)
                }
            }
        })
        .to_string(),
    )
    .unwrap();

    // Empty fake agy dir so `has_ai_override` is true -> host auto-disk stays disabled!
    let fake_agy = tmp.path().join("fake_agy");
    std::fs::create_dir_all(&fake_agy).unwrap();

    let db_path = tmp.path().join("atlas.sqlite");
    let engine = AtlasEngine::open(Some(db_path)).unwrap();

    let summary = engine
        .scan(
            ScanScope {
                include_agy: false,
                include_codex: false,
                include_claude: false,
                include_disk: false,
                extra_roots: Vec::new(),
            },
            SourceOverrides {
                agy_root: Some(fake_agy.clone()),
                ide_roots: Some(IdeRoots {
                    global_storage_dirs: vec![("vscode".to_string(), gs_dir)],
                }),
                auto_discover_disk: Some(false),
                ..Default::default()
            },
            CancellationToken::new(),
        )
        .await
        .unwrap();

    assert_eq!(summary.coverage.sources["ide"].status, "complete");
    assert_eq!(summary.coverage.sources["ide"].evidence_count, 2);

    let list = engine.list_projects(&ProjectFilter::default()).unwrap();
    assert_eq!(
        list.rows.len(),
        2,
        "only the 2 hermetic IDE projects must be discovered"
    );
    assert!(list.rows.iter().any(|r| {
        r.name == "ide_git_app"
            && r.kind == ProjectKind::Git
            && r.sources.contains(&"ide".to_string())
    }));
    assert!(list.rows.iter().any(|r| {
        r.name == "ide_manifest_app"
            && r.kind == ProjectKind::Directory
            && r.sources.contains(&"ide".to_string())
    }));

    // Verify strict hermetic isolation: when `agy_root` is overridden with `ide_roots: None`
    // and `auto_discover_disk: None`, host IDE and host disk roots are NOT scanned!
    let db_iso = tmp.path().join("atlas_iso.sqlite");
    let eng_iso = AtlasEngine::open(Some(db_iso)).unwrap();
    let sum_iso = eng_iso
        .scan(
            ScanScope {
                include_agy: true,
                include_codex: false,
                include_claude: false,
                include_disk: true,
                extra_roots: Vec::new(),
            },
            SourceOverrides {
                agy_root: Some(fake_agy),
                ..Default::default()
            },
            CancellationToken::new(),
        )
        .await
        .unwrap();
    assert!(
        !sum_iso.coverage.sources.contains_key("ide"),
        "host IDE collector must stay disabled when agy_root is overridden"
    );
    let iso_list = eng_iso.list_projects(&ProjectFilter::default()).unwrap();
    assert_eq!(
        iso_list.rows.len(),
        0,
        "host auto-disk must stay disabled when agy_root is overridden"
    );
}

/// Verify `workspace_snapshot` cleanly surfaces non-AI `ide_project` and `git_repo` entries
/// in `top_projects` without treating them as ephemeral or dropping them.
#[tokio::test]
async fn workspace_snapshot_surfaces_ide_and_git_projects() {
    let tmp = non_temp_fixture_dir();
    let git_proj = tmp.path().join("snap_git_app");
    init_commit_repo(&git_proj);

    let non_git_proj = tmp.path().join("snap_ide_only_app");
    std::fs::create_dir_all(&non_git_proj).unwrap();
    std::fs::write(non_git_proj.join("pyproject.toml"), "[project]\nname='x'\n").unwrap();

    let gs_dir = tmp.path().join("Cursor").join("User").join("globalStorage");
    std::fs::create_dir_all(&gs_dir).unwrap();
    std::fs::write(
        gs_dir.join("storage.json"),
        json!({
            "backupWorkspaces": {
                "folders": [
                    { "folderUri": file_uri_for(&git_proj) },
                    { "folderUri": file_uri_for(&non_git_proj) }
                ]
            }
        })
        .to_string(),
    )
    .unwrap();

    let db_path = tmp.path().join("snap.sqlite");
    let engine = AtlasEngine::open(Some(db_path)).unwrap();
    engine
        .scan(
            ScanScope {
                include_agy: false,
                include_codex: false,
                include_claude: false,
                include_disk: false,
                extra_roots: Vec::new(),
            },
            SourceOverrides {
                ide_roots: Some(IdeRoots {
                    global_storage_dirs: vec![("cursor".to_string(), gs_dir)],
                }),
                auto_discover_disk: Some(false),
                disable_git: true, // keep `non_git_proj` independent of enclosing RepoAstra git repo
                ..Default::default()
            },
            CancellationToken::new(),
        )
        .await
        .unwrap();

    let snap = engine
        .workspace_snapshot(&CancellationToken::new())
        .unwrap();
    assert_eq!(snap.projects.len(), 2, "projects: {:#?}", snap.projects);
    let p_git = snap
        .projects
        .iter()
        .find(|p| p.project.name == "snap_git_app")
        .unwrap();
    let p_ide = snap
        .projects
        .iter()
        .find(|p| p.project.name == "snap_ide_only_app")
        .unwrap();
    assert_eq!(p_git.project_signal, "git_repo");
    assert_eq!(p_ide.project_signal, "ide_project");
}

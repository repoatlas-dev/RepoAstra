use atlas_core::model::{ProjectFilter, ProjectKind, ScanScope, TriageBucket, TriagePatch};
use atlas_core::plan::{ActionKind, DigestFormat, PlanPolicy};
use atlas_core::platform::QuotaPriority;
use atlas_core::sniff::resolver::SourceOverrides;
use atlas_core::state::repo::TriageUpdateOutcome;
use atlas_core::{AtlasEngine, AtlasReadOnly, CancellationToken};
use clap::{Parser, Subcommand, ValueEnum};
use serde_json::json;
use std::path::PathBuf;

/// Distinct CLI exit codes:
/// - `0`: success
/// - `1`: runtime / validation / execution failure (note: `exec` still emits its full receipt on stdout)
/// - `2`: CLI argument / usage parse error
/// - `3`: optimistic CAS revision conflict on `triage`
const EXIT_OK: i32 = 0;
const EXIT_ERROR: i32 = 1;
const EXIT_USAGE: i32 = 2;
const EXIT_CAS_CONFLICT: i32 = 3;

#[derive(Debug, Parser)]
#[command(
    name = "atlas",
    version,
    about = "RepoAstra AI project tree discovery, diagnostics, and non-destructive export CLI"
)]
struct Cli {
    /// Override SQLite database path (defaults to %LOCALAPPDATA%\Atlas\atlas.sqlite).
    #[arg(long, global = true)]
    db: Option<PathBuf>,

    /// Emit strict machine-readable JSON on stdout (logs always go to stderr).
    #[arg(long, global = true)]
    json: bool,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Run a multi-source read-only scan (agy, codex, claude, ide, disk) and resolve the project tree.
    Scan {
        #[arg(long)]
        no_agy: bool,
        #[arg(long)]
        no_codex: bool,
        #[arg(long)]
        no_claude: bool,
        #[arg(long)]
        no_disk: bool,
        /// Disable automatic discovery of well-known & inferred local project roots.
        #[arg(long)]
        no_auto_disk: bool,
        #[arg(long = "root")]
        extra_roots: Vec<String>,
    },
    /// List discovered projects from SQLite (strictly read-only).
    List {
        #[arg(long, value_enum)]
        kind: Option<KindArg>,
        #[arg(long)]
        source: Option<String>,
        /// Filter by triage bucket (1..=6) or "inbox".
        #[arg(long)]
        bucket: Option<String>,
        #[arg(long)]
        search: Option<String>,
        #[arg(long)]
        limit: Option<usize>,
        #[arg(long)]
        offset: Option<usize>,
    },
    /// Show full provenance, edges, repo/checkout facts, and unknowns for a project (strictly read-only).
    Show { project_id: String },
    /// Run on-demand Git health & honest 3-state branch diagnostics for a project (strictly read-only).
    Health {
        project_id: String,
        /// Include recent 5 commits, exact untracked list (`--untracked-files=all`), and cloud-gated README excerpt.
        #[arg(long)]
        detail: bool,
    },
    /// Estimate selection-level logical, hardlink-adjusted unlink, git, and unknown bytes (strictly read-only).
    Size {
        #[arg(required = true)]
        project_ids: Vec<String>,
    },
    /// Manage persisted disk scan roots.
    Roots {
        #[command(subcommand)]
        action: RootsCmd,
    },
    /// Update a project's triage bucket, note, or tags with CAS revision check.
    Triage {
        project_id: String,
        #[arg(long)]
        expected_rev: i64,
        /// Bucket 1..=6, or 0 to clear back to Inbox.
        #[arg(long)]
        bucket: Option<i64>,
        #[arg(long)]
        note: Option<String>,
        #[arg(long = "add-tag")]
        add_tags: Vec<String>,
        #[arg(long = "remove-tag")]
        remove_tags: Vec<String>,
    },
    /// Create, inspect, and list immutable 5-red-light ActionPlans.
    Plan {
        #[command(subcommand)]
        action: PlanCmd,
    },
    /// Execute a persisted immutable ActionPlan strictly by plan_id (no-overwrite + verified).
    Exec { plan_id: String },
    /// Reconcile any interrupted pending action runs after an unexpected crash.
    Reconcile,
    /// Scan (dry-run by default) or clean AI Care, global dev caches, system junk, and installers.
    Clean {
        /// Optional category filter: ai_care | dev_caches | system_junk | installers
        #[arg(long)]
        category: Option<String>,
        /// Execute cleanup of safe default-checked items (default is read-only --dry-run preview).
        #[arg(long)]
        apply: bool,
        /// Permanently delete instead of moving to Windows Recycle Bin (only valid with --apply).
        #[arg(long)]
        permanent: bool,
    },
    /// Analyze disk space usage of a directory or drive root (Zero-UAC fast scan by default).
    Analyze {
        /// Directory or drive root to analyze (defaults to USERPROFILE).
        path: Option<String>,
    },
    /// Show live Windows CPU, memory, disk, network, top processes, and listening dev ports.
    Status,
    /// List installed Windows apps or scan leftovers for a specific app name.
    Apps {
        /// Optional substring to search installed apps or scan leftovers for the first match.
        #[arg(long)]
        search: Option<String>,
        /// Scan AppData/ProgramData/StartMenu leftovers for the matched app (read-only).
        #[arg(long)]
        leftovers: bool,
    },
    /// Inspect safe Windows maintenance tasks & startup items, or execute one safe task.
    Optimize {
        /// Execute a specific safe task ID: flush_dns | rebuild_icon_thumb_cache | empty_recycle_bin | clean_broken_shortcuts
        #[arg(long)]
        run: Option<String>,
    },
    /// Manage user Whitelist entries (paths permanently skipped by all cleanup modules).
    Whitelist {
        #[command(subcommand)]
        action: WhitelistCmd,
    },
}

#[derive(Debug, Subcommand)]
enum WhitelistCmd {
    List,
    Add {
        path: String,
        #[arg(long, default_value = "")]
        label: String,
    },
    Remove {
        path: String,
    },
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum KindArg {
    Git,
    Bare,
    Directory,
    Ghost,
}

impl From<KindArg> for ProjectKind {
    fn from(k: KindArg) -> Self {
        match k {
            KindArg::Git => ProjectKind::Git,
            KindArg::Bare => ProjectKind::Bare,
            KindArg::Directory => ProjectKind::Directory,
            KindArg::Ghost => ProjectKind::Ghost,
        }
    }
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum PlanKindArg {
    ExportDigest,
    ExportZip,
    ExportBundle,
}

impl From<PlanKindArg> for ActionKind {
    fn from(k: PlanKindArg) -> Self {
        match k {
            PlanKindArg::ExportDigest => ActionKind::ExportDigest,
            PlanKindArg::ExportZip => ActionKind::ExportZip,
            PlanKindArg::ExportBundle => ActionKind::ExportBundle,
        }
    }
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum DigestFormatArg {
    Markdown,
    Json,
    Both,
}

impl From<DigestFormatArg> for DigestFormat {
    fn from(f: DigestFormatArg) -> Self {
        match f {
            DigestFormatArg::Markdown => DigestFormat::Markdown,
            DigestFormatArg::Json => DigestFormat::Json,
            DigestFormatArg::Both => DigestFormat::Both,
        }
    }
}

#[derive(Debug, Subcommand)]
enum RootsCmd {
    List,
    Add {
        path: String,
        #[arg(long, default_value = "")]
        label: String,
        #[arg(long)]
        follow_symlinks: bool,
        #[arg(long, default_value_t = 5)]
        max_depth: i64,
    },
    Remove {
        id: i64,
    },
}

#[derive(Debug, Subcommand)]
enum PlanCmd {
    /// Create an immutable 5-red-light ActionPlan for one or more project IDs.
    Create {
        #[arg(long, value_enum)]
        kind: PlanKindArg,
        /// Verified output directory outside all selected source trees and repos.
        #[arg(long = "out")]
        output_dir: Option<PathBuf>,
        #[arg(long, value_enum, default_value = "markdown")]
        digest_format: DigestFormatArg,
        #[arg(long)]
        include_paths: bool,
        #[arg(long)]
        include_titles: bool,
        #[arg(long)]
        include_notes: bool,
        #[arg(long)]
        include_remotes: bool,
        #[arg(long)]
        summary: Option<String>,
        #[arg(long)]
        include_untracked: bool,
        #[arg(long = "allow-sensitive")]
        allow_sensitive: Vec<String>,
        #[arg(long = "ref")]
        selected_refs: Vec<String>,
        #[arg(required = true)]
        project_ids: Vec<String>,
    },
    /// Inspect a persisted plan together with its execution run and per-item receipts (strictly read-only).
    Get { plan_id: String },
    /// List recent persisted plans (strictly read-only).
    List {
        #[arg(long)]
        project: Option<String>,
        #[arg(long, default_value_t = 50)]
        limit: usize,
    },
}

fn raw_args_request_json() -> bool {
    std::env::args_os()
        .skip(1)
        .any(|a| a == "--json")
}

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("warn")),
        )
        .init();

    let cli = match Cli::try_parse() {
        Ok(c) => c,
        Err(err) => {
            if err.exit_code() == 0 {
                // --help / --version
                err.exit();
            }
            if raw_args_request_json() {
                let payload = json!({
                    "ok": false,
                    "code": "usage_error",
                    "error": err.to_string().trim(),
                });
                println!("{}", serde_json::to_string_pretty(&payload).unwrap());
                std::process::exit(EXIT_USAGE);
            }
            err.exit();
        }
    };
    let json_mode = cli.json;

    let exit_code = match run(cli).await {
        Ok(code) => code,
        Err(err) => {
            if json_mode {
                let payload = json!({
                    "ok": false,
                    "code": "error",
                    "error": err.to_string(),
                });
                println!("{}", serde_json::to_string_pretty(&payload).unwrap());
            } else {
                eprintln!("error: {err}");
            }
            EXIT_ERROR
        }
    };
    if exit_code != EXIT_OK {
        std::process::exit(exit_code);
    }
}

fn ctrl_c_token() -> CancellationToken {
    let cancel = CancellationToken::new();
    let c = cancel.clone();
    tokio::spawn(async move {
        if tokio::signal::ctrl_c().await.is_ok() {
            eprintln!("Ctrl-C received; cancelling cleanly...");
            c.cancel();
        }
    });
    cancel
}

async fn run(cli: Cli) -> atlas_core::error::Result<i32> {
    match cli.command {
        // Strictly read-only commands: NEVER open DbWriter, NEVER create/WAL/migrate DBs! (Fixes P1-8)
        Commands::List {
            kind,
            source,
            bucket,
            search,
            limit,
            offset,
        } => {
            let ro = AtlasReadOnly::open(cli.db)?;
            let bucket_filter = match bucket.as_deref() {
                None => None,
                Some("inbox") | Some("0") => Some(None),
                Some(n) => {
                    let v: i64 = n.parse().map_err(|_| {
                        atlas_core::error::AtlasError::InvalidArgument(format!(
                            "invalid bucket filter '{n}': use 1..=6 or 'inbox'"
                        ))
                    })?;
                    Some(Some(v))
                }
            };
            let filter = ProjectFilter {
                kind: kind.map(Into::into),
                source,
                bucket: bucket_filter,
                search,
                limit,
                offset,
            };
            let resp = ro.list_projects(&filter)?;
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&resp)?);
            } else {
                println!(
                    "Projects: {} (showing {}, db_revision={})",
                    resp.total,
                    resp.rows.len(),
                    resp.db_revision
                );
                for r in &resp.rows {
                    let b_str = r
                        .triage
                        .bucket
                        .and_then(TriageBucket::from_i64)
                        .map(|b| format!("{}:{}", b.as_i64(), b.label()))
                        .unwrap_or_else(|| "Inbox".to_string());
                    let wt = if r.is_submodule {
                        " [submodule]"
                    } else if r.is_worktree {
                        " [worktree]"
                    } else {
                        ""
                    };
                    let short_id = &r.id[..r.id.len().min(8)];
                    println!(
                        "  {} | {:9} | {:14} | ev={:<3} | [{}] | {}{}",
                        short_id,
                        r.kind.as_str(),
                        b_str,
                        r.distinct_evidence_count,
                        r.sources.join(","),
                        r.display_path,
                        wt
                    );
                }
            }
            Ok(EXIT_OK)
        }
        Commands::Show { project_id } => {
            let ro = AtlasReadOnly::open(cli.db)?;
            let detail = ro.get_project(&project_id)?;
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&detail)?);
            } else {
                println!(
                    "Project: {} ({}) [{}]",
                    detail.project.name,
                    detail.project.id,
                    detail.project.kind.as_str()
                );
                println!("  Path: {}", detail.project.display_path);
                println!("  Sources: {}", detail.project.sources.join(", "));
                println!(
                    "  Evidence: {} distinct | Candidate edges: {}",
                    detail.evidence.len(),
                    detail.edges.len()
                );
                if !detail.unknowns.is_empty() {
                    println!("  Unknowns: {}", detail.unknowns.join(", "));
                }
                for ed in &detail.edges {
                    println!(
                        "  Edge [{} / {}] -> {} ({})",
                        ed.kind, ed.decision, ed.other_project_name, ed.other_display_path
                    );
                }
            }
            Ok(EXIT_OK)
        }
        Commands::Health { project_id, detail } => {
            let ro = AtlasReadOnly::open(cli.db)?;
            let health = ro
                .inspect_project_health(
                    &project_id,
                    detail,
                    QuotaPriority::Foreground,
                    ctrl_c_token(),
                )
                .await?;
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&health)?);
            } else {
                println!("Health for {}", health.project_id);
                if let Some(rh) = &health.repo_health {
                    println!(
                        "  Repo: status={} shallow={} format={} base={:?} remotes={} worktrees={} branches={}",
                        rh.git_status,
                        rh.is_shallow,
                        rh.object_format,
                        rh.base_ref,
                        rh.remotes.len(),
                        rh.active_worktree_count,
                        rh.branches.len()
                    );
                    for br in &rh.branches {
                        println!(
                            "    branch {:24} protected={:<5} reachable={:?} upstream_gone={:?} ahead={:?}",
                            br.short_name,
                            br.is_protected,
                            br.reachable_from_base,
                            br.upstream_missing,
                            br.upstream_ahead
                        );
                    }
                }
                if let Some(ch) = &health.checkout_health {
                    println!(
                        "  Checkout: status={} head={:?} dirty={} untracked={} (mode={}) ahead={:?} behind={:?}",
                        ch.git_status,
                        ch.head_branch,
                        ch.dirty_tracked_count,
                        ch.untracked_count,
                        ch.untracked_mode,
                        ch.ahead,
                        ch.behind
                    );
                }
            }
            Ok(EXIT_OK)
        }
        Commands::Size { project_ids } => {
            let ro = AtlasReadOnly::open(cli.db)?;
            let est = ro
                .estimate_projects_storage(&project_ids, ctrl_c_token())
                .await?;
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&est)?);
            } else {
                println!("Selection Storage Estimate:");
                println!("  selected_logical_bytes  = {}", est.selected_logical_bytes);
                println!("  potential_unlink_bytes  = {}", est.potential_unlink_bytes);
                println!(
                    "  immediate_freed_bytes   = {} (v0.1.0 read-only)",
                    est.immediate_freed_bytes
                );
                println!("  git_bytes (deduped)     = {}", est.git_bytes);
                println!("  reclaimable_cache_bytes = {}", est.reclaimable_cache_bytes);
                println!("  unknown_bytes           = {}", est.unknown_bytes);
                println!(
                    "  external_hardlinks={} sparse_or_compressed={} cloud_skipped={}",
                    est.external_hardlink_files,
                    est.sparse_or_compressed_files,
                    est.cloud_placeholder_entries
                );
            }
            Ok(EXIT_OK)
        }
        Commands::Roots {
            action: RootsCmd::List,
        } => {
            let ro = AtlasReadOnly::open(cli.db)?;
            let roots = ro.list_scan_roots()?;
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&roots)?);
            } else if roots.is_empty() {
                println!("No custom scan_roots configured.");
            } else {
                for r in &roots {
                    println!(
                        "  #{} [enabled={} depth={} follow_symlinks={}] {} ({})",
                        r.id, r.enabled, r.max_depth, r.follow_symlinks, r.path_display, r.label
                    );
                }
            }
            Ok(EXIT_OK)
        }
        Commands::Plan {
            action: PlanCmd::Get { plan_id },
        } => {
            let ro = AtlasReadOnly::open(cli.db)?;
            let pwr = ro.get_plan(&plan_id)?;
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&pwr)?);
            } else {
                println!(
                    "Plan {} [{}] | run={:?} | items={}",
                    pwr.plan.plan_id,
                    pwr.plan.kind.as_str(),
                    pwr.run.as_ref().map(|r| (&r.id, &r.state)),
                    pwr.items.len()
                );
                for it in &pwr.items {
                    println!("  item #{}: state={}", it.n, it.state);
                }
            }
            Ok(EXIT_OK)
        }
        Commands::Plan {
            action: PlanCmd::List { project, limit },
        } => {
            let ro = AtlasReadOnly::open(cli.db)?;
            let plans = ro.list_plans(project.as_deref(), limit)?;
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&plans)?);
            } else {
                for p in &plans {
                    println!(
                        "  {} | {:14} | rev={} | run={}",
                        p.id,
                        p.kind,
                        p.at_revision,
                        p.run_state.as_deref().unwrap_or("unexecuted")
                    );
                }
            }
            Ok(EXIT_OK)
        }

        // Mutating commands: open full `AtlasEngine` (still refuses foreign DBs read-only before WAL/migrate!).
        Commands::Scan {
            no_agy,
            no_codex,
            no_claude,
            no_disk,
            no_auto_disk,
            extra_roots,
        } => {
            let engine = AtlasEngine::open(cli.db)?;
            let scope = ScanScope {
                include_agy: !no_agy,
                include_codex: !no_codex,
                include_claude: !no_claude,
                include_disk: !no_disk,
                extra_roots,
            };
            let overrides = SourceOverrides {
                auto_discover_disk: if no_auto_disk { Some(false) } else { None },
                ..Default::default()
            };
            let summary = engine
                .scan(scope, overrides, ctrl_c_token())
                .await?;
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&summary)?);
            } else {
                println!(
                    "Scan {} ({}) | db_revision={} | projects={} (ghosts={}) | candidate_edges={}",
                    summary.scan_id,
                    summary.state,
                    summary.db_revision,
                    summary.coverage.projects_total,
                    summary.coverage.ghosts_total,
                    summary.coverage.edges_total,
                );
                for (name, src) in &summary.coverage.sources {
                    println!(
                        "  [{}] status={} evidence={} unknown={} warnings={}",
                        name,
                        src.status,
                        src.evidence_count,
                        src.unknown_count,
                        src.warnings.len()
                    );
                }
            }
            Ok(EXIT_OK)
        }
        Commands::Roots { action } => {
            let engine = AtlasEngine::open(cli.db)?;
            match action {
                RootsCmd::List => unreachable!("handled in read-only branch"),
                RootsCmd::Add {
                    path,
                    label,
                    follow_symlinks,
                    max_depth,
                } => {
                    let (id, rev) = engine
                        .add_scan_root(&path, label, follow_symlinks, max_depth)
                        .await?;
                    if cli.json {
                        println!(
                            "{}",
                            serde_json::to_string_pretty(&json!({
                                "id": id,
                                "db_revision": rev.to_string(),
                            }))?
                        );
                    } else {
                        println!("Added scan root #{id} (db_revision={rev})");
                    }
                    Ok(EXIT_OK)
                }
                RootsCmd::Remove { id } => {
                    let (removed, rev) = engine.remove_scan_root(id).await?;
                    if cli.json {
                        println!(
                            "{}",
                            serde_json::to_string_pretty(&json!({
                                "removed": removed,
                                "db_revision": rev.to_string(),
                            }))?
                        );
                    } else {
                        println!("Removed={removed} (db_revision={rev})");
                    }
                    Ok(EXIT_OK)
                }
            }
        }
        Commands::Triage {
            project_id,
            expected_rev,
            bucket,
            note,
            add_tags,
            remove_tags,
        } => {
            let engine = AtlasEngine::open(cli.db)?;
            let bucket_patch = match bucket {
                None => None,
                Some(0) => Some(None),
                Some(n) => Some(Some(n)),
            };
            let patch = TriagePatch {
                bucket: bucket_patch,
                note,
                add_tags,
                remove_tags,
            };
            let outcome = engine
                .update_triage(project_id.clone(), expected_rev, patch)
                .await?;
            match outcome {
                TriageUpdateOutcome::Updated {
                    triage,
                    db_revision,
                } => {
                    if cli.json {
                        println!(
                            "{}",
                            serde_json::to_string_pretty(&json!({
                                "status": "updated",
                                "triage": triage,
                                "user_revision": triage.user_revision.to_string(),
                                "db_revision": db_revision.to_string(),
                            }))?
                        );
                    } else {
                        println!(
                            "Updated {} (user_revision={}, db_revision={})",
                            project_id, triage.user_revision, db_revision
                        );
                    }
                    Ok(EXIT_OK)
                }
                TriageUpdateOutcome::Conflict { current } => {
                    if cli.json {
                        println!(
                            "{}",
                            serde_json::to_string_pretty(&json!({
                                "status": "conflict",
                                "current": current,
                                "user_revision": current.user_revision.to_string(),
                            }))?
                        );
                    } else {
                        eprintln!(
                            "Conflict: project {} is at user_revision {} (expected {})",
                            project_id, current.user_revision, expected_rev
                        );
                    }
                    Ok(EXIT_CAS_CONFLICT)
                }
            }
        }
        Commands::Plan { action } => match action {
            PlanCmd::Get { .. } | PlanCmd::List { .. } => {
                unreachable!("handled in read-only branch")
            }
            PlanCmd::Create {
                kind,
                output_dir,
                digest_format,
                include_paths,
                include_titles,
                include_notes,
                include_remotes,
                summary,
                include_untracked,
                allow_sensitive,
                selected_refs,
                project_ids,
            } => {
                let engine = AtlasEngine::open(cli.db)?;
                let policy = PlanPolicy {
                    digest_format: digest_format.into(),
                    include_paths,
                    include_titles,
                    include_notes,
                    include_remotes,
                    user_summary: summary,
                    include_untracked,
                    include_sensitive_override: allow_sensitive,
                    selected_refs,
                };
                let plan = engine
                    .create_plan(
                        kind.into(),
                        &project_ids,
                        policy,
                        output_dir.as_deref(),
                        ctrl_c_token(),
                    )
                    .await?;
                if cli.json {
                    println!("{}", serde_json::to_string_pretty(&plan)?);
                } else {
                    println!(
                        "Created Plan {} [{}] at db_revision={} ({} target(s))",
                        plan.plan_id,
                        plan.kind.as_str(),
                        plan.at_revision,
                        plan.targets.len()
                    );
                    println!(
                        "  Red Lights: dirty={:?} untracked={:?} ahead={:?} no_remote={:?} worktrees={:?}",
                        plan.summary_red_lights.dirty_tracked.state,
                        plan.summary_red_lights.untracked.state,
                        plan.summary_red_lights.ahead_of_upstream.state,
                        plan.summary_red_lights.no_remote.state,
                        plan.summary_red_lights.active_worktrees.state,
                    );
                    println!(
                        "  Storage: logical={} potential_unlink={} git={} unknown={} immediate_freed={}",
                        plan.storage.selected_logical_bytes,
                        plan.storage.potential_unlink_bytes,
                        plan.storage.git_bytes,
                        plan.storage.unknown_bytes,
                        plan.storage.immediate_freed_bytes,
                    );
                    if !plan.warnings.is_empty() {
                        for w in &plan.warnings {
                            println!("  Warning: {w}");
                        }
                    }
                }
                Ok(EXIT_OK)
            }
        },
        Commands::Exec { plan_id } => {
            let engine = AtlasEngine::open(cli.db)?;
            let res = engine.execute_plan(&plan_id, ctrl_c_token()).await?;
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&res)?);
            } else {
                println!(
                    "Executed plan {} -> run {} ({}) | succeeded={} failed={} unknown={}",
                    res.plan_id,
                    res.run_id,
                    res.state,
                    res.items_succeeded,
                    res.items_failed,
                    res.items_unknown
                );
            }
            if res.state == "succeeded" {
                Ok(EXIT_OK)
            } else {
                Ok(EXIT_ERROR)
            }
        }
        Commands::Reconcile => {
            let engine = AtlasEngine::open(cli.db)?;
            let rep = engine.reconcile_pending_runs().await?;
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&rep)?);
            } else {
                println!(
                    "Reconciled {} pending run(s) (skipped {} active): succeeded={} failed={} unknown={}",
                    rep.runs_reconciled,
                    rep.runs_skipped_active,
                    rep.items_succeeded,
                    rep.items_failed,
                    rep.items_unknown
                );
            }
            Ok(EXIT_OK)
        }
        Commands::Clean {
            category,
            apply,
            permanent,
        } => {
            let db_path = cli
                .db
                .unwrap_or_else(atlas_core::state::db::default_db_path);
            let snap = atlas_core::maintenance::deep_clean::scan_deep_clean(
                &db_path,
                &ctrl_c_token(),
            );
            let filtered: Vec<_> = snap
                .items
                .iter()
                .filter(|it| {
                    category
                        .as_deref()
                        .map_or(true, |c| it.category.eq_ignore_ascii_case(c))
                })
                .cloned()
                .collect();

            if apply {
                let targets: Vec<_> = filtered
                    .into_iter()
                    .filter(|it| {
                        it.tier == "safe"
                            && it.default_checked
                            && !it.whitelisted
                            && it.action_kind != "advisory_only"
                    })
                    .collect();
                let outcomes = atlas_core::maintenance::deep_clean::execute_deep_clean_items(
                    &db_path,
                    &targets,
                    permanent,
                    &ctrl_c_token(),
                );
                if cli.json {
                    println!("{}", serde_json::to_string_pretty(&outcomes)?);
                } else {
                    for o in &outcomes {
                        println!(
                            "[{}] {} — {}",
                            if o.ok { "OK" } else { "ERR" },
                            o.title,
                            o.message
                        );
                    }
                }
            } else if cli.json {
                println!("{}", serde_json::to_string_pretty(&snap)?);
            } else {
                println!(
                    "Deep Clean dry-run ({}ms) | total={} B | safe={} B ({} items)",
                    snap.scan_duration_ms,
                    snap.total_bytes,
                    snap.safe_bytes,
                    filtered.len()
                );
                for it in filtered.iter().take(25) {
                    println!(
                        "  [{:<8}] {:>10} B  {}  ({})",
                        it.tier, it.bytes, it.title, it.path
                    );
                }
                println!("Pass `--apply` to move safe default-checked items to Recycle Bin.");
            }
            Ok(EXIT_OK)
        }
        Commands::Analyze { path } => {
            let db_path = cli
                .db
                .unwrap_or_else(atlas_core::state::db::default_db_path);
            let target = path.unwrap_or_else(|| {
                std::env::var("USERPROFILE").unwrap_or_else(|_| "C:\\".to_string())
            });
            let snap = atlas_core::maintenance::analyze::analyze_directory(
                &db_path,
                &target,
                &ctrl_c_token(),
            )?;
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&snap)?);
            } else {
                println!(
                    "Analyze {} [{}] ({}ms) | total={} B | files={} dirs={}",
                    snap.root_path,
                    snap.engine_mode,
                    snap.scan_duration_ms,
                    snap.total_bytes,
                    snap.total_files,
                    snap.total_dirs
                );
                for e in snap.entries.iter().take(20) {
                    println!(
                        "  {:>5.1}%  {:>12} B  {}{}",
                        e.share_pct,
                        e.bytes,
                        e.name,
                        if e.is_dir { "\\" } else { "" }
                    );
                }
            }
            Ok(EXIT_OK)
        }
        Commands::Status => {
            let snap = atlas_core::maintenance::status::sample_system_status();
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&snap)?);
            } else {
                println!(
                    "CPU: {:.1}% ({} cores) | RAM: {}% ({}/{} MB) | Listening Ports: {}",
                    snap.cpu_usage_pct,
                    snap.cpu_cores,
                    snap.mem_load_pct,
                    snap.mem_used_bytes / (1024 * 1024),
                    snap.mem_total_bytes / (1024 * 1024),
                    snap.listening_ports.len()
                );
                for p in snap.listening_ports.iter().filter(|p| p.is_dev_port).take(15) {
                    println!(
                        "  DEV :{:<5}  PID {:<6}  {}",
                        p.port, p.pid, p.process_name
                    );
                }
            }
            Ok(EXIT_OK)
        }
        Commands::Apps { search, leftovers } => {
            let mut apps = atlas_core::maintenance::apps::list_installed_apps();
            if let Some(ref q) = search {
                let low = q.to_ascii_lowercase();
                apps.retain(|a| {
                    a.name.to_ascii_lowercase().contains(&low)
                        || a.publisher.to_ascii_lowercase().contains(&low)
                });
            }
            if leftovers {
                let first = apps.first().cloned();
                let items = match first {
                    Some(app) => {
                        let found = atlas_core::maintenance::apps::scan_app_leftovers(
                            &app,
                            &ctrl_c_token(),
                        );
                        json!({ "app": app, "leftovers": found })
                    }
                    None => json!({ "app": null, "leftovers": [] }),
                };
                println!("{}", serde_json::to_string_pretty(&items)?);
            } else if cli.json {
                println!("{}", serde_json::to_string_pretty(&apps)?);
            } else {
                println!("Installed apps: {}", apps.len());
                for a in apps.iter().take(25) {
                    println!("  {} ({}) — {}", a.name, a.version, a.publisher);
                }
            }
            Ok(EXIT_OK)
        }
        Commands::Optimize { run } => {
            if let Some(task_id) = run {
                let res = atlas_core::maintenance::optimize::run_optimize_task(
                    &task_id,
                    &ctrl_c_token(),
                );
                if cli.json {
                    println!("{}", serde_json::to_string_pretty(&res)?);
                } else {
                    println!(
                        "[{}] {} — {}",
                        if res.ok { "OK" } else { "ERR" },
                        res.task_id,
                        res.message
                    );
                }
                return Ok(if res.ok { EXIT_OK } else { EXIT_ERROR });
            }
            let ov = atlas_core::maintenance::optimize::get_optimize_overview();
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&ov)?);
            } else {
                println!("Safe maintenance tasks:");
                for t in &ov.tasks {
                    println!("  {:<26} {} ({})", t.id, t.title, t.metric_label);
                }
                println!("Startup items: {}", ov.startup_items.len());
            }
            Ok(EXIT_OK)
        }
        Commands::Whitelist { action } => {
            let db_path = cli
                .db
                .unwrap_or_else(atlas_core::state::db::default_db_path);
            match action {
                WhitelistCmd::List => {
                    let list = atlas_core::maintenance::whitelist::list_whitelist(&db_path);
                    if cli.json {
                        println!("{}", serde_json::to_string_pretty(&list)?);
                    } else if list.is_empty() {
                        println!("Whitelist is empty.");
                    } else {
                        for w in &list {
                            println!("  {} — {}", w.label, w.display_path);
                        }
                    }
                }
                WhitelistCmd::Add { path, label } => {
                    let entry = atlas_core::maintenance::whitelist::add_whitelist(
                        &db_path, &path, &label,
                    );
                    if cli.json {
                        println!("{}", serde_json::to_string_pretty(&entry)?);
                    } else {
                        println!("Whitelisted: {} ({})", entry.label, entry.display_path);
                    }
                }
                WhitelistCmd::Remove { path } => {
                    atlas_core::maintenance::whitelist::remove_whitelist(&db_path, &path);
                    if cli.json {
                        println!("{}", json!({ "removed": path }));
                    } else {
                        println!("Removed from whitelist: {path}");
                    }
                }
            }
            Ok(EXIT_OK)
        }
    }
}

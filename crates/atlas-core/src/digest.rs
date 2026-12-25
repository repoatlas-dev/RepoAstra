use crate::error::{AtlasError, Result};
use crate::model::{LocationState, ProjectKind};
use crate::plan::{ActionPlanSpec, FiveRedLights, PlanPolicy};
use crate::platform::{BoundOutputDir, LockedStagingFile};
use crate::state::db::{now_unix_s, open_reader_db};
use crate::state::repo::{count_distinct_evidence_for_projects, get_project_detail_in_conn};
use crate::storage::publish::hash_open_file_from_start;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::Path;

pub const DIGEST_SCHEMA_VERSION: &str = "atlas.digest.v1";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DigestPrivacyFlags {
    pub include_paths: bool,
    pub include_titles: bool,
    pub include_notes: bool,
    pub include_remotes: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DigestAggregateSummary {
    pub total_projects: usize,
    pub by_kind: BTreeMap<String, usize>,
    pub by_source: BTreeMap<String, usize>,
    /// Selection-wide `COUNT(DISTINCT e)` (never double-counts multi-workspace conversations, Fixes P2-6!).
    pub total_distinct_evidence: i64,
    pub storage_logical_bytes: u64,
    pub storage_potential_unlink_bytes: u64,
    pub storage_git_bytes: u64,
    pub storage_unknown_bytes: u64,
    pub immediate_freed_bytes: u64,
    pub summary_red_lights: FiveRedLights,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DigestProjectEntry {
    pub project_id: String,
    pub name: String,
    pub kind: ProjectKind,
    pub location_state: Option<LocationState>,
    pub sources: Vec<String>,
    pub distinct_evidence_count: i64,
    pub triage_bucket: Option<i64>,
    pub tags: Vec<String>,
    pub is_worktree: bool,
    pub is_submodule: bool,
    pub branch_count: Option<usize>,
    pub active_worktree_count: Option<usize>,
    pub red_lights: FiveRedLights,
    pub unknowns: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub display_path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub session_titles: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub remotes_sanitized: Option<Vec<String>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProjectDigestDto {
    pub schema_version: String,
    pub generated_at_s: i64,
    pub plan_id: String,
    pub run_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub user_summary: Option<String>,
    pub privacy: DigestPrivacyFlags,
    pub summary: DigestAggregateSummary,
    pub projects: Vec<DigestProjectEntry>,
}

/// Build ONE `ProjectDigestDto` inside ONE SQLite read snapshot so both Markdown and JSON formats
/// agree 100%, with true selection-wide `COUNT(DISTINCT e)` (Fixes P2-6 & P1-16!).
pub fn build_project_digest(
    db_path: &Path,
    plan: &ActionPlanSpec,
    run_id: &str,
) -> Result<ProjectDigestDto> {
    let conn = open_reader_db(db_path)?;
    conn.execute_batch("BEGIN DEFERRED;")?;
    let res = (|| -> Result<ProjectDigestDto> {
        let policy: &PlanPolicy = &plan.policy;

        let mut by_kind: BTreeMap<String, usize> = BTreeMap::new();
        let mut by_source: BTreeMap<String, usize> = BTreeMap::new();
        let mut projects = Vec::with_capacity(plan.targets.len());
        let selected_ids: Vec<String> = plan.targets.iter().map(|t| t.project_id.clone()).collect();
        let total_distinct_evidence = count_distinct_evidence_for_projects(&conn, &selected_ids)?;

        for target in &plan.targets {
            *by_kind
                .entry(target.project_kind.as_str().to_string())
                .or_insert(0) += 1;

            // Use `get_project_detail_in_conn` inside the outer `BEGIN DEFERRED` snapshot (NO nested tx!)
            // and propagate errors instead of swallowing them with `.ok()` (Fixes Finding 22!).
            let d = get_project_detail_in_conn(&conn, &target.project_id)?;
            let titles: Vec<String> = d
                .evidence
                .iter()
                .filter_map(|e| {
                    e.meta
                        .get("title")
                        .and_then(|v| v.as_str())
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(ToOwned::to_owned)
                })
                .take(10)
                .collect();
            let sources = d.project.sources;
            let ev_count = d.project.distinct_evidence_count;
            let bucket = d.project.triage.bucket;
            let tags = d.project.triage.tags;
            let note = d.project.triage.note;
            let unknowns = d.unknowns;

            for s in &sources {
                *by_source.entry(s.clone()).or_insert(0) += 1;
            }

            let remotes_sanitized = if policy.include_remotes {
                let urls: Vec<String> = target
                    .repo_health
                    .as_ref()
                    .map(|r| {
                        r.remotes
                            .iter()
                            .map(|rm| format!("{}: {}", rm.name, rm.url_sanitized))
                            .collect()
                    })
                    .unwrap_or_default();
                Some(urls)
            } else {
                None
            };

            projects.push(DigestProjectEntry {
                project_id: target.project_id.clone(),
                name: target.project_name.clone(),
                kind: target.project_kind,
                location_state: target.location_state,
                sources,
                distinct_evidence_count: ev_count,
                triage_bucket: bucket,
                tags,
                is_worktree: target.is_worktree,
                is_submodule: target.is_submodule,
                branch_count: target.repo_health.as_ref().map(|r| r.branches.len()),
                active_worktree_count: target.repo_health.as_ref().map(|r| r.active_worktree_count),
                red_lights: target.red_lights.clone(),
                unknowns,
                display_path: if policy.include_paths {
                    Some(target.display_path.clone())
                } else {
                    None
                },
                session_titles: if policy.include_titles {
                    Some(titles)
                } else {
                    None
                },
                note: if policy.include_notes && !note.is_empty() {
                    Some(note)
                } else {
                    None
                },
                remotes_sanitized,
            });
        }

        Ok(ProjectDigestDto {
            schema_version: DIGEST_SCHEMA_VERSION.to_string(),
            generated_at_s: now_unix_s(),
            plan_id: plan.plan_id.clone(),
            run_id: run_id.to_string(),
            user_summary: policy.user_summary.clone(),
            privacy: DigestPrivacyFlags {
                include_paths: policy.include_paths,
                include_titles: policy.include_titles,
                include_notes: policy.include_notes,
                include_remotes: policy.include_remotes,
            },
            summary: DigestAggregateSummary {
                total_projects: projects.len(),
                by_kind,
                by_source,
                total_distinct_evidence,
                storage_logical_bytes: plan.storage.selected_logical_bytes,
                storage_potential_unlink_bytes: plan.storage.potential_unlink_bytes,
                storage_git_bytes: plan.storage.git_bytes,
                storage_unknown_bytes: plan.storage.unknown_bytes,
                immediate_freed_bytes: 0,
                summary_red_lights: plan.summary_red_lights.clone(),
            },
            projects,
        })
    })();
    let _ = conn.execute_batch("COMMIT;");
    res
}

pub fn render_digest_markdown(dto: &ProjectDigestDto) -> String {
    let mut md = String::new();
    md.push_str("# Atlas Project Digest\n\n");
    md.push_str(&format!("- **Schema**: `{}`\n", dto.schema_version));
    md.push_str(&format!("- **Plan ID**: `{}`\n", dto.plan_id));
    md.push_str(&format!("- **Run ID**: `{}`\n", dto.run_id));
    md.push_str(&format!("- **Generated At (UTC epoch)**: `{}`\n", dto.generated_at_s));
    md.push_str(&format!(
        "- **Privacy**: paths={}, titles={}, notes={}, remotes={}\n",
        dto.privacy.include_paths,
        dto.privacy.include_titles,
        dto.privacy.include_notes,
        dto.privacy.include_remotes
    ));
    if let Some(summary) = &dto.user_summary {
        md.push_str(&format!("\n> {}\n", summary.trim()));
    }

    md.push_str("\n## Aggregate Summary\n\n");
    md.push_str(&format!("- **Total Projects**: {}\n", dto.summary.total_projects));
    md.push_str(&format!(
        "- **Distinct Evidence Records (Selection-wide)**: {}\n",
        dto.summary.total_distinct_evidence
    ));
    md.push_str(&format!(
        "- **Selected Logical Bytes**: {}\n",
        dto.summary.storage_logical_bytes
    ));
    md.push_str(&format!(
        "- **Potential Unlink Bytes (Hardlink-adjusted)**: {}\n",
        dto.summary.storage_potential_unlink_bytes
    ));
    md.push_str(&format!(
        "- **Repository Git Bytes (Deduplicated)**: {}\n",
        dto.summary.storage_git_bytes
    ));
    md.push_str(&format!(
        "- **Unknown / Cloud-Skipped Bytes**: {}\n",
        dto.summary.storage_unknown_bytes
    ));
    md.push_str("- **Immediate Freed Bytes (v0.1.0 Export)**: 0\n\n");

    md.push_str("## Projects\n\n");
    md.push_str("| Name | Kind | Sources | Evidence | Bucket | Dirty | Untracked | Ahead | No Remote | Worktrees |\n");
    md.push_str("| :--- | :--- | :--- | ---: | :--- | :--- | :--- | :--- | :--- | :--- |\n");
    for p in &dto.projects {
        let bucket = p
            .triage_bucket
            .map(|b| b.to_string())
            .unwrap_or_else(|| "Inbox".to_string());
        md.push_str(&format!(
            "| {} | {} | {} | {} | {} | {:?} | {:?} | {:?} | {:?} | {:?} |\n",
            p.name.replace('|', "\\|"),
            p.kind.as_str(),
            p.sources.join(", "),
            p.distinct_evidence_count,
            bucket,
            p.red_lights.dirty_tracked.state,
            p.red_lights.untracked.state,
            p.red_lights.ahead_of_upstream.state,
            p.red_lights.no_remote.state,
            p.red_lights.active_worktrees.state,
        ));
    }

    let any_extra = dto.projects.iter().any(|p| {
        p.display_path.is_some()
            || p.note.is_some()
            || p.remotes_sanitized.is_some()
            || p.session_titles.is_some()
            || !p.unknowns.is_empty()
    });
    if any_extra {
        md.push_str("\n## Selected Details\n\n");
        for p in &dto.projects {
            md.push_str(&format!("### {}\n\n", p.name));
            if let Some(path) = &p.display_path {
                md.push_str(&format!("- Path: `{path}`\n"));
            }
            if let Some(note) = &p.note {
                md.push_str(&format!("- Note: {note}\n"));
            }
            if let Some(remotes) = &p.remotes_sanitized {
                if !remotes.is_empty() {
                    md.push_str(&format!("- Remotes: {}\n", remotes.join("; ")));
                }
            }
            if let Some(titles) = &p.session_titles {
                if !titles.is_empty() {
                    md.push_str("- Recent Session Titles:\n");
                    for t in titles {
                        md.push_str(&format!("  - {t}\n"));
                    }
                }
            }
            if !p.unknowns.is_empty() {
                md.push_str(&format!("- Unknowns: {}\n", p.unknowns.join(", ")));
            }
            md.push('\n');
        }
    }

    md
}

/// Exclusively create, write, sync, and independently re-open + SHA-256 verify a digest artifact
/// while keeping its `LockedStagingFile` handle locked against external mutation (Fixes P0-1, P0-2, P2-6!).
pub fn write_and_verify_digest_locked(
    bound_dir: &BoundOutputDir,
    temp_name: &str,
    dto: &ProjectDigestDto,
    is_json: bool,
) -> Result<(LockedStagingFile, String, u64)> {
    let content = if is_json {
        serde_json::to_string_pretty(dto)?
    } else {
        render_digest_markdown(dto)
    };
    let expected_bytes = content.as_bytes();
    let expected_sha = {
        let d = Sha256::digest(expected_bytes);
        let mut s = String::with_capacity(64);
        for b in d {
            use std::fmt::Write;
            let _ = write!(&mut s, "{b:02x}");
        }
        s
    };

    let mut staged = LockedStagingFile::create_exclusive(bound_dir, temp_name)?;
    if let Err(e) = (|| -> Result<()> {
        staged.file_mut().write_all(expected_bytes)?;
        staged.file_mut().sync_all()?;
        Ok(())
    })() {
        staged.delete_self();
        return Err(e);
    }

    // Independent identity-verified re-open verification via bound_dir's native volume-GUID path
    // (proves the reopened handle is the EXACT same FileId128 as `staged` while lock stays held, Fixes Finding 2!).
    let verify_res = (|| -> Result<(String, u64)> {
        let mut reopened_file = staged.reopen_readonly_verified(bound_dir, temp_name)?;
        let (actual_sha, actual_len) = hash_open_file_from_start(&mut reopened_file)?;
        if actual_sha != expected_sha || actual_len != expected_bytes.len() as u64 {
            return Err(AtlasError::Platform(format!(
                "digest re-open SHA-256/length mismatch (expected {expected_sha}/{}, got {actual_sha}/{actual_len})",
                expected_bytes.len()
            )));
        }
        reopened_file.seek(SeekFrom::Start(0))?;
        let mut reopened = String::new();
        reopened_file.read_to_string(&mut reopened)?;
        if is_json {
            let parsed: ProjectDigestDto = serde_json::from_str(&reopened)?;
            if parsed.schema_version != DIGEST_SCHEMA_VERSION || parsed.run_id != dto.run_id {
                return Err(AtlasError::Platform(
                    "digest JSON re-open schema/run_id mismatch".to_string(),
                ));
            }
        }
        Ok((actual_sha, actual_len))
    })();

    match verify_res {
        Ok((sha, len)) => Ok((staged, sha, len)),
        Err(e) => {
            staged.delete_self();
            Err(e)
        }
    }
}

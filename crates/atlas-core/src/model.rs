use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Five-state physical location lifecycle (Spec §3.2 / §5).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LocationState {
    Present,
    Missing,
    Offline,
    Inaccessible,
    Unresolved,
}

impl LocationState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Present => "present",
            Self::Missing => "missing",
            Self::Offline => "offline",
            Self::Inaccessible => "inaccessible",
            Self::Unresolved => "unresolved",
        }
    }

    pub fn from_db(s: &str) -> Self {
        match s {
            "present" => Self::Present,
            "missing" => Self::Missing,
            "offline" => Self::Offline,
            "inaccessible" => Self::Inaccessible,
            _ => Self::Unresolved,
        }
    }
}

/// Physical file/directory identity on Windows NTFS/ReFS.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct FileIdentity {
    pub volume: [u8; 8],
    pub fid: [u8; 16],
}

/// Canonical project kinds stored in `projects.kind`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProjectKind {
    Git,
    Bare,
    Directory,
    Ghost,
}

impl ProjectKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Git => "git",
            Self::Bare => "bare",
            Self::Directory => "directory",
            Self::Ghost => "ghost",
        }
    }

    pub fn from_db(s: &str) -> Self {
        match s {
            "git" => Self::Git,
            "bare" => Self::Bare,
            "directory" => Self::Directory,
            _ => Self::Ghost,
        }
    }
}

/// Six triage buckets (1..=6); `None` represents Inbox (unassessed).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[repr(u8)]
pub enum TriageBucket {
    Active = 1,
    Keep = 2,
    ToArchive = 3,
    OnHold = 4,
    Cleanup = 5,
    Ignore = 6,
}

impl TriageBucket {
    pub fn from_i64(v: i64) -> Option<Self> {
        match v {
            1 => Some(Self::Active),
            2 => Some(Self::Keep),
            3 => Some(Self::ToArchive),
            4 => Some(Self::OnHold),
            5 => Some(Self::Cleanup),
            6 => Some(Self::Ignore),
            _ => None,
        }
    }

    pub fn as_i64(self) -> i64 {
        self as i64
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Active => "Active",
            Self::Keep => "Keep",
            Self::ToArchive => "To Archive",
            Self::OnHold => "On Hold",
            Self::Cleanup => "Cleanup",
            Self::Ignore => "Ignore",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanRoot {
    pub id: i64,
    pub path_display: String,
    pub path16: Vec<u8>,
    pub label: String,
    pub enabled: bool,
    pub follow_symlinks: bool,
    pub max_depth: i64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ScanScope {
    pub include_agy: bool,
    pub include_codex: bool,
    pub include_claude: bool,
    pub include_disk: bool,
    /// Optional explicit scan roots override (if empty, uses DB `scan_roots` + built-in agy scratch/worktrees).
    pub extra_roots: Vec<String>,
}

impl ScanScope {
    pub fn all() -> Self {
        Self {
            include_agy: true,
            include_codex: true,
            include_claude: true,
            include_disk: true,
            extra_roots: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SourceCoverage {
    pub source: String,
    pub status: String, // "complete" | "skipped" | "partial" | "unavailable" | "cancelled"
    pub evidence_count: usize,
    pub unknown_count: usize,
    pub warnings: Vec<String>,
    pub stale_marked: usize,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ScanCoverage {
    pub sources: BTreeMap<String, SourceCoverage>,
    pub uncovered_paths: Vec<UncoveredPath>,
    pub git_available: bool,
    pub git_version: Option<String>,
    pub projects_total: usize,
    pub ghosts_total: usize,
    pub edges_total: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UncoveredPath {
    pub path: String,
    pub reason: String, // "depth_budget" | "entry_budget" | "cloud_placeholder" | "reparse_point" | "inaccessible" | "wsl_not_woken"
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanSummary {
    pub scan_id: String,
    pub state: String,
    pub db_revision: String,
    pub coverage: ScanCoverage,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct TriageState {
    pub bucket: Option<i64>,
    pub note: String,
    pub tags: Vec<String>,
    pub user_revision: i64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct TriagePatch {
    /// Tri-state JSON wire contract:
    /// - field omitted in JSON -> `None` (keep existing bucket)
    /// - `"bucket": null` in JSON -> `Some(None)` (clear back to Inbox)
    /// - `"bucket": 3` in JSON -> `Some(Some(3))` (set bucket 1..=6)
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_tri_state_bucket"
    )]
    pub bucket: Option<Option<i64>>,
    #[serde(default)]
    pub note: Option<String>,
    #[serde(default)]
    pub add_tags: Vec<String>,
    #[serde(default)]
    pub remove_tags: Vec<String>,
}

fn deserialize_tri_state_bucket<'de, D>(
    deserializer: D,
) -> std::result::Result<Option<Option<i64>>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    Option::<i64>::deserialize(deserializer).map(Some)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProjectRow {
    pub id: String,
    pub name: String,
    pub kind: ProjectKind,
    pub git_detected: bool,
    pub git_trust: String,
    pub location_id: Option<i64>,
    pub location_state: Option<LocationState>,
    pub display_path: String,
    pub repo_id: Option<i64>,
    pub checkout_id: Option<i64>,
    pub is_worktree: bool,
    pub is_submodule: bool,
    pub origin_url_norm: Option<String>,
    pub sources: Vec<String>,
    pub distinct_evidence_count: i64,
    pub last_seen_s: Option<i64>,
    pub triage: TriageState,
    pub candidate_edge_count: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProjectListResponse {
    pub rows: Vec<ProjectRow>,
    pub db_revision: String,
    pub active_scan: Option<String>,
    pub total: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EvidenceDetail {
    pub id: i64,
    pub source: String,
    pub native_id: String,
    pub raw_locator: String,
    pub basis: String,
    pub seen_s: i64,
    pub absent_since_s: Option<i64>,
    pub meta: serde_json::Value,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EdgeDetail {
    pub src: String,
    pub dst: String,
    pub other_project_id: String,
    pub other_project_name: String,
    pub other_display_path: String,
    pub kind: String,
    pub decision: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProjectDetail {
    pub project: ProjectRow,
    pub all_paths: Vec<String>,
    pub evidence: Vec<EvidenceDetail>,
    pub edges: Vec<EdgeDetail>,
    pub repo_facts: Option<serde_json::Value>,
    pub checkout_facts: Option<serde_json::Value>,
    pub unknowns: Vec<String>,
    pub db_revision: String,
    pub user_revision: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ProjectFilter {
    pub kind: Option<ProjectKind>,
    pub source: Option<String>,
    pub bucket: Option<Option<i64>>, // None = any, Some(None) = inbox, Some(Some(n)) = bucket n
    pub search: Option<String>,
    pub limit: Option<usize>,
    pub offset: Option<usize>,
}

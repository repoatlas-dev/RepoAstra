use thiserror::Error;

#[derive(Debug, Error)]
pub enum AtlasError {
    #[error("SQLite error: {0}")]
    Sqlite(#[from] rusqlite::Error),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("JSON serialization error: {0}")]
    Json(#[from] serde_json::Error),

    #[error("unsupported database schema version: found {found}, max supported {supported}")]
    UnsupportedSchemaVersion { found: i64, supported: i64 },

    #[error("scan already running: scan_id={scan_id}")]
    ScanAlreadyRunning { scan_id: String, until_s: i64 },

    #[error("scan lease lost or expired")]
    LeaseLost,

    #[error("scan cancelled")]
    Cancelled,

    #[error("triage revision conflict for project {project_id}: expected {expected}, current {current}")]
    TriageConflict {
        project_id: String,
        expected: i64,
        current: i64,
    },

    #[error("not found: {0}")]
    NotFound(String),

    #[error("invalid argument: {0}")]
    InvalidArgument(String),

    #[error("writer channel closed")]
    WriterClosed,

    #[error("git command failed: {0}")]
    Git(String),

    #[error("platform error: {0}")]
    Platform(String),
}

pub type Result<T> = std::result::Result<T, AtlasError>;

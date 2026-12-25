pub mod path;

#[cfg(windows)]
pub mod windows;

#[cfg(windows)]
pub use self::windows::fast_walk::{
    FastChildEntry, FastDirEntry, FastDirStats, adaptive_worker_count, fast_dir_stats,
    fast_dir_stats_with_workers, fast_list_children, filetime_to_unix_s, stream_dir_wide_nt,
    stream_dir_wide_nt_fast_child,
};
#[cfg(windows)]
pub use self::windows::fs::{
    BoundOutputDir, EnumDirStopReason, ExclusiveTempDir, FileSizingStat, LockedStagingFile,
    PinnedChildInspect, ProbeResult, SafeDescendantOpen, Win32DirEntry, Win32FileStandardInfo,
    delete_child_under_pinned_dir_if_identity_matches, delete_file_if_identity_matches,
    enumerate_dir, enumerate_dir_streaming, final_path_dos_u16_from_handle, final_path_from_handle,
    final_path_guid_u16_from_handle, inspect_child_under_pinned_dir, is_cloud_recall_risk,
    open_verified_descendant_file, probe_location, read_file_standard_info, resolve_final_path,
    stat_file_for_sizing,
};
#[cfg(windows)]
pub use self::windows::process::{
    ProcessFileOutput, ProcessOutput, ProcessSpec, build_clean_git_env, run_process_in_job,
    run_process_stdout_to_file_in_job, run_process_with_stdin_bytes_in_job,
    run_process_with_stdin_file_in_job,
};
#[cfg(windows)]
pub use self::windows::quota::{
    CrossProcessQuota, QuotaLease, QuotaPriority, QuotaWeight, RunOwnershipLock,
};
#[cfg(windows)]
pub use self::windows::recycle::{
    delete_path_controlled, delete_path_guarded, empty_recycle_bin, is_current_exe_inside,
    is_dangerous_root_path, move_batch_to_recycle_bin, move_to_recycle_bin,
    query_recycle_bin_stats, validate_delete_gate,
};

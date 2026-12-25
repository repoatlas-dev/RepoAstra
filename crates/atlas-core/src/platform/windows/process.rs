use crate::error::{AtlasError, Result};
use std::collections::BTreeMap;
use std::ffi::c_void;
use std::fs::File;
use std::io::Write;
use std::mem::size_of;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::io::AsRawHandle;
use std::path::Path;
use std::ptr::null_mut;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread;
use std::time::{Duration, Instant};
use tokio_util::sync::CancellationToken;
use windows::Win32::Foundation::{
    CloseHandle, DUPLICATE_SAME_ACCESS, DuplicateHandle, ERROR_BROKEN_PIPE,
    ERROR_OPERATION_ABORTED, GetLastError, HANDLE, HANDLE_FLAG_INHERIT, SetHandleInformation,
    WAIT_OBJECT_0,
};
use windows::Win32::Security::SECURITY_ATTRIBUTES;
use windows::Win32::Storage::FileSystem::{
    CreateFileW, FILE_BEGIN, FILE_GENERIC_READ, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING,
    SetFilePointerEx, WriteFile,
};
use windows::Win32::System::IO::CancelSynchronousIo;
use windows::Win32::System::JobObjects::{
    CreateJobObjectW, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
    JobObjectExtendedLimitInformation, SetInformationJobObject, TerminateJobObject,
};
use windows::Win32::System::Pipes::CreatePipe;
use windows::Win32::System::Threading::{
    CREATE_NO_WINDOW, CREATE_UNICODE_ENVIRONMENT, CreateProcessW, DeleteProcThreadAttributeList,
    EXTENDED_STARTUPINFO_PRESENT, GetCurrentProcess, GetExitCodeProcess,
    InitializeProcThreadAttributeList, LPPROC_THREAD_ATTRIBUTE_LIST,
    PROC_THREAD_ATTRIBUTE_HANDLE_LIST, PROC_THREAD_ATTRIBUTE_JOB_LIST, PROCESS_INFORMATION,
    STARTF_USESTDHANDLES, STARTUPINFOEXW, UpdateProcThreadAttribute, WaitForSingleObject,
};
use windows::core::{PCWSTR, PWSTR};

/// Output of a JobObject-confined Win32 child process execution.
#[derive(Debug, Clone)]
pub struct ProcessOutput {
    pub exit_code: u32,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub stdout_truncated: bool,
    pub stderr_truncated: bool,
}

/// Output when stdout was streamed directly into a caller-owned `File` sink.
#[derive(Debug, Clone)]
pub struct ProcessFileOutput {
    pub exit_code: u32,
    pub stdout_bytes: u64,
    pub stderr: Vec<u8>,
    pub stderr_truncated: bool,
}

#[derive(Debug, Clone)]
pub struct ProcessSpec<'a> {
    pub exe: &'a Path,
    pub args: &'a [String],
    pub cwd: Option<&'a Path>,
    pub env: BTreeMap<String, String>,
    pub timeout: Duration,
    pub max_stdout_bytes: usize,
    pub max_stderr_bytes: usize,
}

struct OwnedHandle(HANDLE);
impl Drop for OwnedHandle {
    fn drop(&mut self) {
        if !self.0.is_invalid() && self.0 != HANDLE::default() {
            unsafe {
                let _ = CloseHandle(self.0);
            }
        }
    }
}

struct AttrListGuard {
    buf: Vec<u8>,
    initialized: bool,
}

impl Drop for AttrListGuard {
    fn drop(&mut self) {
        if self.initialized {
            unsafe {
                DeleteProcThreadAttributeList(LPPROC_THREAD_ATTRIBUTE_LIST(
                    self.buf.as_mut_ptr().cast(),
                ));
            }
        }
    }
}

/// Run a child process natively on Windows with:
/// - `CREATE_NO_WINDOW` (zero console flash)
/// - Atomic Job Object binding (`PROC_THREAD_ATTRIBUTE_JOB_LIST` + `KILL_ON_JOB_CLOSE`)
/// - Explicit `PROC_THREAD_ATTRIBUTE_HANDLE_LIST` (only stdio pipe handles inherited)
/// - `CREATE_UNICODE_ENVIRONMENT` with sanitized, sorted environment block (`GIT_NO_LAZY_FETCH=1`)
/// - Parallel bounded stdout/stderr drainer threads supervised under the SAME deadline as the process
///   (Fixes P1-14: lingering grandchildren holding pipe handles are terminated via `TerminateJobObject`
///   so pipe drainers NEVER block indefinitely!).
pub fn run_process_in_job(
    spec: &ProcessSpec<'_>,
    cancel: &CancellationToken,
) -> Result<ProcessOutput> {
    match run_process_inner(
        spec,
        StdinSource::Nul,
        StdoutTarget::Memory(spec.max_stdout_bytes),
        cancel,
    )? {
        InnerOutput::Memory(out) => Ok(out),
        InnerOutput::File(_) => unreachable!(),
    }
}

/// Run a child process in the same JobObject-confined sandbox, streaming binary `stdout` directly
/// into a caller-owned `File` sink (e.g. an Atlas-owned `LockedStagingFile` for `git bundle create -`,
/// eliminating staging directories and `remove_dir_all` completely — Fixes Finding 1!).
pub fn run_process_stdout_to_file_in_job(
    spec: &ProcessSpec<'_>,
    out_file: &File,
    cancel: &CancellationToken,
) -> Result<ProcessFileOutput> {
    let sink = out_file.try_clone()?;
    match run_process_inner(spec, StdinSource::Nul, StdoutTarget::File(sink), cancel)? {
        InnerOutput::File(out) => Ok(out),
        InnerOutput::Memory(_) => unreachable!(),
    }
}

/// Run a child process in the JobObject sandbox with `hStdInput` bound directly to an inheritable
/// duplicate of a caller-owned read-only `File` handle rewound to byte 0 (so `git bundle list-heads -`,
/// `bundle verify -`, and `bundle unbundle -` read the EXACT identity-verified reopened handle with
/// ZERO DOS path indirection! Fixes R3 P0 Finding 2!).
pub fn run_process_with_stdin_file_in_job(
    spec: &ProcessSpec<'_>,
    stdin_file: &File,
    cancel: &CancellationToken,
) -> Result<ProcessOutput> {
    match run_process_inner(
        spec,
        StdinSource::File(stdin_file),
        StdoutTarget::Memory(spec.max_stdout_bytes),
        cancel,
    )? {
        InnerOutput::Memory(out) => Ok(out),
        InnerOutput::File(_) => unreachable!(),
    }
}

/// Run a child process in the JobObject sandbox feeding exact `stdin_bytes` over an anonymous pipe
/// (used by `git update-ref --stdin -z` during isolated empty-bare bundle verification).
pub fn run_process_with_stdin_bytes_in_job(
    spec: &ProcessSpec<'_>,
    stdin_bytes: &[u8],
    cancel: &CancellationToken,
) -> Result<ProcessOutput> {
    match run_process_inner(
        spec,
        StdinSource::Bytes(stdin_bytes),
        StdoutTarget::Memory(spec.max_stdout_bytes),
        cancel,
    )? {
        InnerOutput::Memory(out) => Ok(out),
        InnerOutput::File(_) => unreachable!(),
    }
}

enum StdinSource<'a> {
    Nul,
    File(&'a File),
    Bytes(&'a [u8]),
}

enum StdoutTarget {
    Memory(usize),
    File(File),
}

enum InnerOutput {
    Memory(ProcessOutput),
    File(ProcessFileOutput),
}

enum StdoutDrainResult {
    Memory(Vec<u8>, bool),
    File(u64),
}

fn run_process_inner(
    spec: &ProcessSpec<'_>,
    stdin_source: StdinSource<'_>,
    stdout_target: StdoutTarget,
    cancel: &CancellationToken,
) -> Result<InnerOutput> {
    if cancel.is_cancelled() {
        return Err(AtlasError::Cancelled);
    }

    let job_handle = unsafe { CreateJobObjectW(None, PCWSTR::null()) }
        .map_err(|e| AtlasError::Platform(format!("CreateJobObjectW failed: {e}")))?;
    let job = OwnedHandle(job_handle);

    let mut limit_info = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
    limit_info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
    unsafe {
        SetInformationJobObject(
            job.0,
            JobObjectExtendedLimitInformation,
            (&limit_info as *const JOBOBJECT_EXTENDED_LIMIT_INFORMATION).cast(),
            size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
        )
    }
    .map_err(|e| AtlasError::Platform(format!("SetInformationJobObject failed: {e}")))?;

    let sa_inherit = SECURITY_ATTRIBUTES {
        nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: null_mut(),
        bInheritHandle: true.into(),
    };

    let (stdout_read, stdout_write) = create_pipe_pair(&sa_inherit)?;
    let (stderr_read, stderr_write) = create_pipe_pair(&sa_inherit)?;

    unsafe {
        SetHandleInformation(stdout_read.0, HANDLE_FLAG_INHERIT.0, Default::default())
            .map_err(|e| AtlasError::Platform(format!("SetHandleInformation stdout_read: {e}")))?;
        SetHandleInformation(stderr_read.0, HANDLE_FLAG_INHERIT.0, Default::default())
            .map_err(|e| AtlasError::Platform(format!("SetHandleInformation stderr_read: {e}")))?;
    }

    let (stdin_child, stdin_writer_payload): (OwnedHandle, Option<(OwnedHandle, Vec<u8>)>) =
        match stdin_source {
            StdinSource::Nul => {
                let nul_wide: Vec<u16> = "NUL\0".encode_utf16().collect();
                let h = unsafe {
                    CreateFileW(
                        PCWSTR(nul_wide.as_ptr()),
                        FILE_GENERIC_READ.0,
                        FILE_SHARE_READ | FILE_SHARE_WRITE,
                        Some(&sa_inherit),
                        OPEN_EXISTING,
                        Default::default(),
                        None,
                    )
                }
                .map_err(|e| AtlasError::Platform(format!("CreateFileW(NUL) failed: {e}")))?;
                (OwnedHandle(h), None)
            }
            StdinSource::File(file) => {
                let src_h = HANDLE(file.as_raw_handle());
                unsafe {
                    SetFilePointerEx(src_h, 0, None, FILE_BEGIN).map_err(|e| {
                        AtlasError::Platform(format!("failed to rewind stdin file handle: {e}"))
                    })?;
                }
                let mut dup_h = HANDLE::default();
                let cur_proc = unsafe { GetCurrentProcess() };
                unsafe {
                    DuplicateHandle(
                        cur_proc,
                        src_h,
                        cur_proc,
                        &mut dup_h,
                        0,
                        true,
                        DUPLICATE_SAME_ACCESS,
                    )
                    .map_err(|e| {
                        AtlasError::Platform(format!(
                            "failed to duplicate verified stdin file handle: {e}"
                        ))
                    })?;
                }
                (OwnedHandle(dup_h), None)
            }
            StdinSource::Bytes(bytes) => {
                let (in_read, in_write) = create_pipe_pair(&sa_inherit)?;
                unsafe {
                    SetHandleInformation(in_write.0, HANDLE_FLAG_INHERIT.0, Default::default())
                        .map_err(|e| {
                            AtlasError::Platform(format!("SetHandleInformation stdin_write: {e}"))
                        })?;
                }
                (in_read, Some((in_write, bytes.to_vec())))
            }
        };

    let mut attr_size: usize = 0;
    let _ = unsafe { InitializeProcThreadAttributeList(None, 2, Some(0), &mut attr_size) };
    let mut attr_guard = AttrListGuard {
        buf: vec![0u8; attr_size.max(64)],
        initialized: false,
    };
    let attr_list = LPPROC_THREAD_ATTRIBUTE_LIST(attr_guard.buf.as_mut_ptr().cast());
    unsafe { InitializeProcThreadAttributeList(Some(attr_list), 2, Some(0), &mut attr_size) }
        .map_err(|e| {
            AtlasError::Platform(format!("InitializeProcThreadAttributeList failed: {e}"))
        })?;
    attr_guard.initialized = true;

    let mut inherit_handles: [HANDLE; 3] = [stdin_child.0, stdout_write.0, stderr_write.0];
    unsafe {
        UpdateProcThreadAttribute(
            attr_list,
            0,
            PROC_THREAD_ATTRIBUTE_HANDLE_LIST as usize,
            Some(inherit_handles.as_mut_ptr().cast::<c_void>()),
            size_of::<[HANDLE; 3]>(),
            None,
            None,
        )
    }
    .map_err(|e| {
        AtlasError::Platform(format!("UpdateProcThreadAttribute HANDLE_LIST failed: {e}"))
    })?;

    let mut job_handles: [HANDLE; 1] = [job.0];
    unsafe {
        UpdateProcThreadAttribute(
            attr_list,
            0,
            PROC_THREAD_ATTRIBUTE_JOB_LIST as usize,
            Some(job_handles.as_mut_ptr().cast::<c_void>()),
            size_of::<[HANDLE; 1]>(),
            None,
            None,
        )
    }
    .map_err(|e| AtlasError::Platform(format!("UpdateProcThreadAttribute JOB_LIST failed: {e}")))?;

    let exe_wide = to_null_wide(spec.exe.as_os_str());
    let mut cmdline_wide = build_command_line(spec.exe, spec.args);
    let cwd_wide = spec.cwd.map(|p| to_null_wide(p.as_os_str()));
    let env_wide = build_unicode_env_block(&spec.env);

    let mut si = STARTUPINFOEXW::default();
    si.StartupInfo.cb = size_of::<STARTUPINFOEXW>() as u32;
    si.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
    si.StartupInfo.hStdInput = stdin_child.0;
    si.StartupInfo.hStdOutput = stdout_write.0;
    si.StartupInfo.hStdError = stderr_write.0;
    si.lpAttributeList = attr_list;

    let mut pi = PROCESS_INFORMATION::default();
    let creation_flags =
        CREATE_NO_WINDOW | EXTENDED_STARTUPINFO_PRESENT | CREATE_UNICODE_ENVIRONMENT;

    unsafe {
        CreateProcessW(
            PCWSTR(exe_wide.as_ptr()),
            Some(PWSTR(cmdline_wide.as_mut_ptr())),
            None,
            None,
            true,
            creation_flags,
            Some(env_wide.as_ptr().cast::<c_void>()),
            cwd_wide
                .as_ref()
                .map_or(PCWSTR::null(), |w| PCWSTR(w.as_ptr())),
            &si.StartupInfo,
            &mut pi,
        )
    }
    .map_err(|e| {
        AtlasError::Platform(format!(
            "CreateProcessW failed for {}: {e}",
            spec.exe.display()
        ))
    })?;

    let proc_handle = OwnedHandle(pi.hProcess);
    let _thread_handle = OwnedHandle(pi.hThread);

    // Close parent's copies of child-facing stdio handles immediately so pipes reach EOF cleanly!
    drop(stdout_write);
    drop(stderr_write);
    drop(stdin_child);
    drop(attr_guard);

    let t_in = stdin_writer_payload.map(|(in_write, payload)| {
        let in_raw = in_write.0.0 as usize;
        std::mem::forget(in_write);
        thread::spawn(move || {
            let _guard = OwnedHandle(HANDLE(in_raw as *mut c_void));
            let mut offset = 0usize;
            while offset < payload.len() {
                let end = (offset + 64 * 1024).min(payload.len());
                let mut written = 0u32;
                let res = unsafe {
                    WriteFile(
                        HANDLE(in_raw as *mut c_void),
                        Some(&payload[offset..end]),
                        Some(&mut written),
                        None,
                    )
                };
                if res.is_err() || written == 0 {
                    break;
                }
                offset += written as usize;
            }
        })
    });

    let max_err = spec.max_stderr_bytes;
    let out_raw = stdout_read.0.0 as usize;
    let err_raw = stderr_read.0.0 as usize;
    std::mem::forget(stdout_read);
    std::mem::forget(stderr_read);

    // Panic-safe completion notifier + active-I/O progress clock so:
    // 1. Even if a drainer panics, `pipes_done` ALWAYS increments and wakes the supervisor for error reporting;
    // 2. Slow streaming writes (e.g. `git bundle create -` flushing buffered bytes to disk) are NEVER
    //    cancelled prematurely while actively making forward progress before the overall command deadline! (Fixes R3 Finding 16!)
    struct NotifyDoneOnDrop(Arc<(Mutex<u8>, Condvar)>);
    impl Drop for NotifyDoneOnDrop {
        fn drop(&mut self) {
            let (lock, cv) = &*self.0;
            if let Ok(mut g) = lock.lock() {
                *g += 1;
            }
            cv.notify_all();
        }
    }

    let start_instant = Instant::now();
    let last_progress_ms = Arc::new(AtomicU64::new(0));
    let writing_to_sink = Arc::new(AtomicBool::new(false));
    let pipes_done = Arc::new((Mutex::new(0u8), Condvar::new()));
    let pd_out = Arc::clone(&pipes_done);
    let pd_err = Arc::clone(&pipes_done);
    let lp_out = Arc::clone(&last_progress_ms);
    let lp_err = Arc::clone(&last_progress_ms);
    let ws_out = Arc::clone(&writing_to_sink);

    let t_out = thread::spawn(move || -> std::result::Result<StdoutDrainResult, String> {
        let _notify = NotifyDoneOnDrop(pd_out);
        match stdout_target {
            StdoutTarget::Memory(max_out) => {
                read_pipe_bounded(HANDLE(out_raw as *mut c_void), max_out, start_instant, &lp_out)
                    .map(|(buf, trunc)| StdoutDrainResult::Memory(buf, trunc))
            }
            StdoutTarget::File(file) => stream_pipe_to_file(
                HANDLE(out_raw as *mut c_void),
                file,
                start_instant,
                &lp_out,
                &ws_out,
            )
            .map(StdoutDrainResult::File),
        }
    });
    let t_err = thread::spawn(move || -> std::result::Result<(Vec<u8>, bool), String> {
        let _notify = NotifyDoneOnDrop(pd_err);
        read_pipe_bounded(HANDLE(err_raw as *mut c_void), max_err, start_instant, &lp_err)
    });

    let deadline = start_instant + spec.timeout;
    let mut terminated_reason: Option<AtlasError> = None;

    // 1. Wait for direct child process under deadline + cancellation.
    loop {
        if cancel.is_cancelled() {
            unsafe {
                let _ = TerminateJobObject(job.0, 1);
            }
            terminated_reason = Some(AtlasError::Cancelled);
            break;
        }
        let now = Instant::now();
        if now >= deadline {
            unsafe {
                let _ = TerminateJobObject(job.0, 1);
            }
            terminated_reason = Some(AtlasError::Git(format!(
                "command timed out after {:?}",
                spec.timeout
            )));
            break;
        }
        let slice_ms = (deadline - now).min(Duration::from_millis(25)).as_millis() as u32;
        let wait = unsafe { WaitForSingleObject(proc_handle.0, slice_ms.max(1)) };
        if wait == WAIT_OBJECT_0 {
            break;
        }
    }

    // 2. Supervise pipe draining under the SAME deadline + progress-aware idle guard + CancelSynchronousIo!
    let mut job_terminated = terminated_reason.is_some();
    let mut io_cancelled = false;
    let mut job_terminated_at: Option<Instant> = if job_terminated {
        Some(Instant::now())
    } else {
        None
    };
    let child_exited_at = Instant::now();
    let hard_drainer_deadline = deadline + Duration::from_millis(750);
    let all_pipes_finished = {
        let (lock, cv) = &*pipes_done;
        let mut count = lock.lock().unwrap();
        while *count < 2 {
            let now = Instant::now();
            let elapsed_ms = now.saturating_duration_since(start_instant).as_millis() as u64;
            let last_prog = last_progress_ms.load(Ordering::Relaxed);
            let idle_ms = elapsed_ms.saturating_sub(last_prog);
            let active_sink_write = writing_to_sink.load(Ordering::Acquire);
            let since_child_exit = now.saturating_duration_since(child_exited_at);

            if cancel.is_cancelled() && !job_terminated {
                unsafe {
                    let _ = TerminateJobObject(job.0, 1);
                }
                job_terminated = true;
                job_terminated_at = Some(now);
                if terminated_reason.is_none() {
                    terminated_reason = Some(AtlasError::Cancelled);
                }
            } else if now >= deadline && !job_terminated {
                unsafe {
                    let _ = TerminateJobObject(job.0, 1);
                }
                job_terminated = true;
                job_terminated_at = Some(now);
                if terminated_reason.is_none() {
                    terminated_reason = Some(AtlasError::Git(format!(
                        "command descendants timed out holding pipes after {:?}",
                        spec.timeout
                    )));
                }
            } else if !job_terminated
                && !active_sink_write
                && since_child_exit >= Duration::from_millis(1_000)
                && idle_ms >= 1_000
            {
                // Direct child exited, drainer is NOT inside a slow sink write/flush, AND pipes have been
                // completely idle for 1s -> kill any stray idle grandchild holding stdout/stderr handles!
                unsafe {
                    let _ = TerminateJobObject(job.0, 1);
                }
                job_terminated = true;
                job_terminated_at = Some(now);
            }

            // Cancel stuck synchronous ReadFile calls ONLY if job was terminated, pipes remained idle
            // after termination (or overall deadline/cancel fired), AND CancelSynchronousIo actually
            // cancelled an in-flight I/O (`Ok(())`)! (Fixes R4 #16 & avoids false errors when thread is finishing!)
            if let Some(term_at) = job_terminated_at {
                let stuck_after_term = now.saturating_duration_since(term_at) >= Duration::from_millis(1_000)
                    && ((!active_sink_write && idle_ms >= 1_000) || now >= deadline || cancel.is_cancelled());
                if stuck_after_term {
                    let out_cancelled =
                        unsafe { CancelSynchronousIo(HANDLE(t_out.as_raw_handle())).is_ok() };
                    let err_cancelled =
                        unsafe { CancelSynchronousIo(HANDLE(t_err.as_raw_handle())).is_ok() };
                    if out_cancelled || err_cancelled {
                        io_cancelled = true;
                        if terminated_reason.is_none() {
                            terminated_reason = Some(AtlasError::Git(format!(
                                "pipe drainer did not reach EOF after process exit/termination (timeout {:?})",
                                spec.timeout
                            )));
                        }
                    }
                }
            }

            if now >= hard_drainer_deadline {
                break;
            }
            let (guard, _) = cv.wait_timeout(count, Duration::from_millis(25)).unwrap();
            count = guard;
        }
        *count >= 2
    };

    if !job_terminated {
        unsafe {
            let _ = TerminateJobObject(job.0, 0);
        }
    }
    let _ = unsafe { WaitForSingleObject(proc_handle.0, 1_000) };

    if let Some(tin) = t_in {
        unsafe {
            let _ = CancelSynchronousIo(HANDLE(tin.as_raw_handle()));
        }
        let _ = tin.join();
    }

    if !all_pipes_finished {
        // Bounded cancellation did not finish within hard grace; never block indefinitely on join!
        unsafe {
            let _ = CancelSynchronousIo(HANDLE(t_out.as_raw_handle()));
            let _ = CancelSynchronousIo(HANDLE(t_err.as_raw_handle()));
        }
        return Err(terminated_reason.unwrap_or_else(|| {
            AtlasError::Git("process pipe drainers remained blocked past hard deadline".to_string())
        }));
    }

    let out_res = t_out
        .join()
        .map_err(|_| AtlasError::Platform("stdout pipe drainer thread panicked".to_string()))?;
    let err_res = t_err
        .join()
        .map_err(|_| AtlasError::Platform("stderr pipe drainer thread panicked".to_string()))?;

    if let Some(err) = terminated_reason {
        return Err(err);
    }
    if io_cancelled {
        return Err(AtlasError::Git(
            "pipe I/O was forcefully cancelled before clean EOF".to_string(),
        ));
    }

    let out_val = out_res.map_err(|e| AtlasError::Platform(format!("stdout read error: {e}")))?;
    let (stderr, stderr_truncated) =
        err_res.map_err(|e| AtlasError::Platform(format!("stderr read error: {e}")))?;

    let mut exit_code: u32 = 1;
    let _ = unsafe { GetExitCodeProcess(proc_handle.0, &mut exit_code) };

    match out_val {
        StdoutDrainResult::Memory(stdout, stdout_truncated) => Ok(InnerOutput::Memory(ProcessOutput {
            exit_code,
            stdout,
            stderr,
            stdout_truncated,
            stderr_truncated,
        })),
        StdoutDrainResult::File(stdout_bytes) => Ok(InnerOutput::File(ProcessFileOutput {
            exit_code,
            stdout_bytes,
            stderr,
            stderr_truncated,
        })),
    }
}

fn create_pipe_pair(sa: &SECURITY_ATTRIBUTES) -> Result<(OwnedHandle, OwnedHandle)> {
    let mut read_h = HANDLE::default();
    let mut write_h = HANDLE::default();
    unsafe { CreatePipe(&mut read_h, &mut write_h, Some(sa), 0) }
        .map_err(|e| AtlasError::Platform(format!("CreatePipe failed: {e}")))?;
    Ok((OwnedHandle(read_h), OwnedHandle(write_h)))
}

fn read_pipe_bounded(
    handle: HANDLE,
    max_bytes: usize,
    start: Instant,
    last_progress_ms: &AtomicU64,
) -> std::result::Result<(Vec<u8>, bool), String> {
    use windows::Win32::Storage::FileSystem::ReadFile;
    let _guard = OwnedHandle(handle);
    let mut out = Vec::new();
    let mut truncated = false;
    let mut buf = [0u8; 8192];
    loop {
        let mut read_n: u32 = 0;
        let ok = unsafe { ReadFile(handle, Some(&mut buf), Some(&mut read_n), None) };
        match ok {
            Ok(()) if read_n == 0 => break,
            Ok(()) => {
                let elapsed = Instant::now().saturating_duration_since(start).as_millis() as u64;
                last_progress_ms.store(elapsed, Ordering::Relaxed);
                let chunk = &buf[..read_n as usize];
                if out.len() < max_bytes {
                    let take = (max_bytes - out.len()).min(chunk.len());
                    out.extend_from_slice(&chunk[..take]);
                    if take < chunk.len() {
                        truncated = true;
                    }
                } else {
                    truncated = true;
                }
            }
            Err(e) => {
                let code = unsafe { GetLastError() };
                if code == ERROR_BROKEN_PIPE {
                    break;
                }
                if code == ERROR_OPERATION_ABORTED {
                    return Err("pipe read cancelled".to_string());
                }
                return Err(format!("ReadFile failed (code={}): {e}", code.0));
            }
        }
    }
    Ok((out, truncated))
}

fn stream_pipe_to_file(
    handle: HANDLE,
    mut file: File,
    start: Instant,
    last_progress_ms: &AtomicU64,
    writing_to_sink: &AtomicBool,
) -> std::result::Result<u64, String> {
    struct ActiveWriteGuard<'a>(&'a AtomicBool);
    impl Drop for ActiveWriteGuard<'_> {
        fn drop(&mut self) {
            self.0.store(false, Ordering::Release);
        }
    }

    use windows::Win32::Storage::FileSystem::ReadFile;
    let _guard = OwnedHandle(handle);
    let mut total = 0u64;
    let mut buf = [0u8; 64 * 1024];
    loop {
        let mut read_n: u32 = 0;
        let ok = unsafe { ReadFile(handle, Some(&mut buf), Some(&mut read_n), None) };
        match ok {
            Ok(()) if read_n == 0 => break,
            Ok(()) => {
                let elapsed = Instant::now().saturating_duration_since(start).as_millis() as u64;
                last_progress_ms.store(elapsed, Ordering::Relaxed);
                let chunk = &buf[..read_n as usize];
                {
                    writing_to_sink.store(true, Ordering::Release);
                    let _wg = ActiveWriteGuard(writing_to_sink);
                    file.write_all(chunk)
                        .map_err(|e| format!("write to staging file failed: {e}"))?;
                }
                let after = Instant::now().saturating_duration_since(start).as_millis() as u64;
                last_progress_ms.store(after, Ordering::Relaxed);
                total = total.saturating_add(chunk.len() as u64);
            }
            Err(e) => {
                let code = unsafe { GetLastError() };
                if code == ERROR_BROKEN_PIPE {
                    break;
                }
                if code == ERROR_OPERATION_ABORTED {
                    return Err("pipe stream cancelled".to_string());
                }
                return Err(format!("ReadFile failed while streaming (code={}): {e}", code.0));
            }
        }
    }
    {
        writing_to_sink.store(true, Ordering::Release);
        let _wg = ActiveWriteGuard(writing_to_sink);
        file.flush()
            .map_err(|e| format!("flush staging file failed: {e}"))?;
    }
    let done = Instant::now().saturating_duration_since(start).as_millis() as u64;
    last_progress_ms.store(done, Ordering::Relaxed);
    Ok(total)
}

fn to_null_wide(s: &std::ffi::OsStr) -> Vec<u16> {
    s.encode_wide().chain(std::iter::once(0)).collect()
}

fn build_command_line(exe: &Path, args: &[String]) -> Vec<u16> {
    let mut cmd = String::new();
    push_win_arg(&mut cmd, &exe.to_string_lossy());
    for arg in args {
        cmd.push(' ');
        push_win_arg(&mut cmd, arg);
    }
    cmd.encode_utf16().chain(std::iter::once(0)).collect()
}

fn push_win_arg(dst: &mut String, arg: &str) {
    let needs_quote =
        arg.is_empty() || arg.bytes().any(|b| matches!(b, b' ' | b'\t' | b'\n' | b'\r' | b'"'));
    if !needs_quote {
        dst.push_str(arg);
        return;
    }
    dst.push('"');
    let mut backslashes = 0usize;
    for ch in arg.chars() {
        match ch {
            '\\' => backslashes += 1,
            '"' => {
                for _ in 0..(backslashes * 2 + 1) {
                    dst.push('\\');
                }
                dst.push('"');
                backslashes = 0;
            }
            _ => {
                for _ in 0..backslashes {
                    dst.push('\\');
                }
                backslashes = 0;
                dst.push(ch);
            }
        }
    }
    for _ in 0..(backslashes * 2) {
        dst.push('\\');
    }
    dst.push('"');
}

fn build_unicode_env_block(env: &BTreeMap<String, String>) -> Vec<u16> {
    let mut entries: Vec<(&String, &String)> = env.iter().collect();
    entries.sort_by(|a, b| a.0.to_ascii_uppercase().cmp(&b.0.to_ascii_uppercase()));

    let mut block: Vec<u16> = Vec::new();
    for (k, v) in entries {
        block.extend(k.encode_utf16());
        block.push(b'=' as u16);
        block.extend(v.encode_utf16());
        block.push(0);
    }
    if block.is_empty() {
        block.push(0);
    }
    block.push(0);
    block
}

/// Build a clean environment for `git.exe`, stripping any inherited `GIT_*` overrides,
/// disabling lazy fetch (`GIT_NO_LAZY_FETCH=1`, Fixes P1-7!), and retaining user profile vars
/// so Git's `safe.directory` check remains intact (Spec §4.1).
pub fn build_clean_git_env() -> BTreeMap<String, String> {
    let mut env = BTreeMap::new();
    const KEEP_KEYS: &[&str] = &[
        "PATH",
        "SYSTEMROOT",
        "WINDIR",
        "COMSPEC",
        "TEMP",
        "TMP",
        "USERPROFILE",
        "HOMEDRIVE",
        "HOMEPATH",
        "HOME",
        "LOCALAPPDATA",
        "APPDATA",
        "PROGRAMDATA",
        "PROGRAMFILES",
        "PROGRAMFILES(X86)",
        "PATHEXT",
    ];

    for (k, v) in std::env::vars() {
        let ku = k.to_ascii_uppercase();
        if KEEP_KEYS.contains(&ku.as_str()) {
            env.insert(k, v);
        }
    }

    env.insert("GIT_TERMINAL_PROMPT".to_string(), "0".to_string());
    env.insert("GCM_INTERACTIVE".to_string(), "never".to_string());
    env.insert("GIT_OPTIONAL_LOCKS".to_string(), "0".to_string());
    env.insert("GIT_NO_LAZY_FETCH".to_string(), "1".to_string());
    env.insert("LC_ALL".to_string(), "C".to_string());
    env
}

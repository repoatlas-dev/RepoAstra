use crate::error::{AtlasError, Result};
use crate::platform::path::to_win32_wide_path;
use sha2::{Digest, Sha256};
use std::collections::hash_map::DefaultHasher;
use std::hash::{Hash, Hasher};
use std::path::{Path, PathBuf};
use windows::Win32::Foundation::{
    CloseHandle, ERROR_LOCK_VIOLATION, ERROR_SHARING_VIOLATION, HANDLE,
};
use windows::Win32::Storage::FileSystem::{
    CreateFileW, FILE_ATTRIBUTE_NORMAL, FILE_GENERIC_READ, FILE_GENERIC_WRITE,
    FILE_SHARE_READ, FILE_SHARE_WRITE, LOCKFILE_EXCLUSIVE_LOCK, LOCKFILE_FAIL_IMMEDIATELY,
    LockFileEx, OPEN_ALWAYS, UnlockFileEx,
};
use windows::Win32::System::IO::OVERLAPPED;
use windows::core::PCWSTR;

const VOLUME_REGION_BASE: u64 = 100;
const VOLUME_BUCKETS: u64 = 64;
const VOLUME_STRIDE: u64 = 4; // +0 heavy (1 slot), +1/+2 light (2 slots)

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QuotaPriority {
    Foreground,
    Background,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QuotaWeight {
    Light,
    Heavy,
}

/// Cross-process byte-range quota coordinator & per-run ownership lock backed by Win32 `LockFileEx`.
#[derive(Debug, Clone)]
pub struct CrossProcessQuota {
    lock_file_path: PathBuf,
}

pub struct QuotaLease {
    handle: HANDLE,
    locked_offsets: Vec<u64>,
}

unsafe impl Send for QuotaLease {}

impl Drop for QuotaLease {
    fn drop(&mut self) {
        for &offset in self.locked_offsets.iter().rev() {
            unlock_byte(self.handle, offset);
        }
        if !self.handle.is_invalid() && self.handle != HANDLE::default() {
            unsafe {
                let _ = CloseHandle(self.handle);
            }
        }
    }
}

/// Cross-process exclusive ownership lock for an active `action_run` (Fixes P1-1!).
/// Held by `execute_plan` until finalized; `reconcile_pending_runs` MUST acquire it before touching a pending run!
pub struct RunOwnershipLock {
    handle: HANDLE,
    offset: u64,
}

unsafe impl Send for RunOwnershipLock {}

impl Drop for RunOwnershipLock {
    fn drop(&mut self) {
        unlock_byte(self.handle, self.offset);
        if !self.handle.is_invalid() && self.handle != HANDLE::default() {
            unsafe {
                let _ = CloseHandle(self.handle);
            }
        }
    }
}

impl CrossProcessQuota {
    pub fn for_db_path(db_path: &Path) -> Self {
        let lock_file_path = db_path
            .parent()
            .unwrap_or_else(|| Path::new("."))
            .join("atlas.quota.lock");
        Self { lock_file_path }
    }

    pub fn new(lock_file_path: PathBuf) -> Self {
        Self { lock_file_path }
    }

    pub fn volume_key_for_path(path: &Path) -> String {
        let s = path.to_string_lossy();
        let trimmed = s.strip_prefix(r"\\?\").unwrap_or(&s);
        let b = trimmed.as_bytes();
        if b.len() >= 2 && b[0].is_ascii_alphabetic() && b[1] == b':' {
            return format!("{}:", (b[0] as char).to_ascii_uppercase());
        }
        if let Some(rest) = trimmed.strip_prefix(r"\\") {
            let mut parts = rest.split('\\');
            if let (Some(srv), Some(share)) = (parts.next(), parts.next()) {
                return format!(
                    "\\\\{}\\{}",
                    srv.to_ascii_lowercase(),
                    share.to_ascii_lowercase()
                );
            }
        }
        "default".to_string()
    }

    /// Non-blocking all-or-nothing acquisition of `(global_slot, volume_slot)` byte locks.
    /// Distinguishes lock contention (`Ok(None)`) from permanent filesystem errors (`Err(...)`, Fixes P2-2!).
    pub fn try_acquire(
        &self,
        priority: QuotaPriority,
        volume_key: &str,
        weight: QuotaWeight,
    ) -> Result<Option<QuotaLease>> {
        let handle = self.open_lock_handle()?;

        let global_candidates: &[u64] = match priority {
            QuotaPriority::Foreground => &[3, 0, 1, 2],
            QuotaPriority::Background => &[0, 1, 2],
        };

        let mut acquired_global = None;
        for &off in global_candidates {
            match try_lock_byte(handle, off) {
                Ok(true) => {
                    acquired_global = Some(off);
                    break;
                }
                Ok(false) => continue,
                Err(e) => {
                    unsafe {
                        let _ = CloseHandle(handle);
                    }
                    return Err(e);
                }
            }
        }

        let Some(global_offset) = acquired_global else {
            unsafe {
                let _ = CloseHandle(handle);
            }
            return Ok(None);
        };

        let bucket = volume_bucket(volume_key);
        let vol_base = VOLUME_REGION_BASE + bucket * VOLUME_STRIDE;
        let vol_candidates: Vec<u64> = match weight {
            QuotaWeight::Heavy => vec![vol_base],
            QuotaWeight::Light => vec![vol_base + 1, vol_base + 2],
        };

        let mut acquired_vol = None;
        for off in vol_candidates {
            match try_lock_byte(handle, off) {
                Ok(true) => {
                    acquired_vol = Some(off);
                    break;
                }
                Ok(false) => continue,
                Err(e) => {
                    unlock_byte(handle, global_offset);
                    unsafe {
                        let _ = CloseHandle(handle);
                    }
                    return Err(e);
                }
            }
        }

        let Some(vol_offset) = acquired_vol else {
            unlock_byte(handle, global_offset);
            unsafe {
                let _ = CloseHandle(handle);
            }
            return Ok(None);
        };

        Ok(Some(QuotaLease {
            handle,
            locked_offsets: vec![global_offset, vol_offset],
        }))
    }

    /// Acquire a dedicated cross-process exclusive lock for a specific `run_id` using a
    /// 64-bit SHA-256 derived offset in a separate lock file region (`0x1_0000_0000 + ...`).
    /// Returns `Ok(None)` if another live process currently owns this run! (Fixes P1-1!)
    pub fn try_acquire_run_lock(&self, run_id: &str) -> Result<Option<RunOwnershipLock>> {
        let handle = self.open_lock_handle()?;
        let digest = Sha256::digest(run_id.as_bytes());
        let hash_u48 = u64::from_le_bytes([
            digest[0], digest[1], digest[2], digest[3], digest[4], digest[5], 0, 0,
        ]);
        // Byte locks on Win32 support arbitrary 64-bit offsets beyond EOF without allocating disk space!
        let offset = 0x0001_0000_0000u64 + hash_u48;
        match try_lock_byte(handle, offset) {
            Ok(true) => Ok(Some(RunOwnershipLock { handle, offset })),
            Ok(false) => {
                unsafe {
                    let _ = CloseHandle(handle);
                }
                Ok(None)
            }
            Err(e) => {
                unsafe {
                    let _ = CloseHandle(handle);
                }
                Err(e)
            }
        }
    }

    fn open_lock_handle(&self) -> Result<HANDLE> {
        if let Some(parent) = self.lock_file_path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
            }
        }
        let wide = to_win32_wide_path(&self.lock_file_path);
        unsafe {
            CreateFileW(
                PCWSTR(wide.as_ptr()),
                (FILE_GENERIC_READ | FILE_GENERIC_WRITE).0,
                FILE_SHARE_READ | FILE_SHARE_WRITE, // Intentionally NO FILE_SHARE_DELETE so lock file cannot be unlinked/replaced while locked! (Fixes Finding 5)
                None,
                OPEN_ALWAYS,
                FILE_ATTRIBUTE_NORMAL,
                None,
            )
        }
        .map_err(|e| {
            AtlasError::Platform(format!(
                "failed to open quota lock file {}: {e}",
                self.lock_file_path.display()
            ))
        })
    }
}

fn volume_bucket(volume_key: &str) -> u64 {
    let b = volume_key.as_bytes();
    if b.len() == 2 && b[0].is_ascii_uppercase() && b[1] == b':' {
        return (b[0] - b'A') as u64;
    }
    let mut h = DefaultHasher::new();
    volume_key.hash(&mut h);
    26 + (h.finish() % (VOLUME_BUCKETS - 26))
}

fn try_lock_byte(handle: HANDLE, offset: u64) -> Result<bool> {
    let mut ov = OVERLAPPED::default();
    ov.Anonymous.Anonymous.Offset = offset as u32;
    ov.Anonymous.Anonymous.OffsetHigh = (offset >> 32) as u32;
    match unsafe {
        LockFileEx(
            handle,
            LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY,
            Some(0),
            1,
            0,
            &mut ov,
        )
    } {
        Ok(()) => Ok(true),
        Err(e) => {
            let code = std::io::Error::last_os_error().raw_os_error().unwrap_or(0) as u32;
            if code == ERROR_LOCK_VIOLATION.0 || code == ERROR_SHARING_VIOLATION.0 {
                Ok(false)
            } else {
                Err(AtlasError::Platform(format!(
                    "LockFileEx permanent error (code={code}) at offset {offset}: {e}"
                )))
            }
        }
    }
}

fn unlock_byte(handle: HANDLE, offset: u64) {
    let mut ov = OVERLAPPED::default();
    ov.Anonymous.Anonymous.Offset = offset as u32;
    ov.Anonymous.Anonymous.OffsetHigh = (offset >> 32) as u32;
    unsafe {
        let _ = UnlockFileEx(handle, Some(0), 1, 0, &mut ov);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn background_limited_to_3_slots_and_foreground_keeps_4th() {
        let tmp = TempDir::new().unwrap();
        let quota = CrossProcessQuota::new(tmp.path().join("quota.lock"));

        let l1 = quota
            .try_acquire(QuotaPriority::Background, "A:", QuotaWeight::Light)
            .unwrap()
            .expect("bg 1");
        let l2 = quota
            .try_acquire(QuotaPriority::Background, "B:", QuotaWeight::Light)
            .unwrap()
            .expect("bg 2");
        let l3 = quota
            .try_acquire(QuotaPriority::Background, "C:", QuotaWeight::Light)
            .unwrap()
            .expect("bg 3");

        assert!(
            quota
                .try_acquire(QuotaPriority::Background, "D:", QuotaWeight::Light)
                .unwrap()
                .is_none()
        );

        let fg = quota
            .try_acquire(QuotaPriority::Foreground, "D:", QuotaWeight::Light)
            .unwrap()
            .expect("fg reserved 4th slot");
        assert!(
            quota
                .try_acquire(QuotaPriority::Foreground, "E:", QuotaWeight::Light)
                .unwrap()
                .is_none()
        );

        drop(fg);
        drop(l1);
        drop(l2);
        drop(l3);

        // Per-run ownership lock test
        let run_lock = quota
            .try_acquire_run_lock("run-123")
            .unwrap()
            .expect("first run lock");
        assert!(
            quota.try_acquire_run_lock("run-123").unwrap().is_none(),
            "second acquirer must see active run lock"
        );
        drop(run_lock);
        assert!(quota.try_acquire_run_lock("run-123").unwrap().is_some());
    }
}

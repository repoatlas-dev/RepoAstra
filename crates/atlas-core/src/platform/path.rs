use std::ffi::{OsStr, OsString};
use std::path::{Component, Path, PathBuf};

#[cfg(windows)]
use std::os::windows::ffi::{OsStrExt, OsStringExt};

/// Normalized representation of a locator without ever calling `.to_lowercase()` on the full path
/// (preserving case-sensitive NTFS directory siblings like `Foo` vs `foo`, Spec §3.3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NormalizedLocator {
    /// Original raw bytes as read from source.
    pub raw_locator: Vec<u8>,
    /// Round-trippable UTF-16LE bytes (used as `location_paths.path16` primary key).
    pub path16: Vec<u8>,
    /// Human-readable display path (verbatim `\\?\` stripped, slashes standardized).
    pub display_path: String,
    /// Native OS path ready for filesystem calls (preserves arbitrary UTF-16 code units).
    pub os_path: PathBuf,
    /// True if this locator points into WSL (`\\wsl.localhost\...` or `\\wsl$\...`).
    pub is_wsl: bool,
    /// True if this locator is a remote/non-file URI that cannot be resolved locally.
    pub is_non_local: bool,
}

/// Encode an `OsStr` into exact round-trippable UTF-16LE bytes.
pub fn encode_os_path16(s: &OsStr) -> Vec<u8> {
    #[cfg(windows)]
    {
        let mut out = Vec::with_capacity(s.len() * 2);
        for unit in s.encode_wide() {
            out.extend_from_slice(&unit.to_le_bytes());
        }
        out
    }
    #[cfg(not(windows))]
    {
        let lossy = s.to_string_lossy();
        let mut out = Vec::with_capacity(lossy.len() * 2);
        for unit in lossy.encode_utf16() {
            out.extend_from_slice(&unit.to_le_bytes());
        }
        out
    }
}

pub fn encode_str_path16(s: &str) -> Vec<u8> {
    encode_os_path16(OsStr::new(s))
}

pub fn encode_u16_slice_path16(units: &[u16]) -> Vec<u8> {
    let mut out = Vec::with_capacity(units.len() * 2);
    for &u in units {
        out.extend_from_slice(&u.to_le_bytes());
    }
    out
}

pub fn utf16le_bytes_to_osstring(bytes: &[u8]) -> OsString {
    let units: Vec<u16> = bytes
        .chunks_exact(2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .collect();
    #[cfg(windows)]
    {
        OsString::from_wide(&units)
    }
    #[cfg(not(windows))]
    {
        OsString::from(String::from_utf16_lossy(&units))
    }
}

pub fn utf16le_bytes_to_string(bytes: &[u8]) -> String {
    let units: Vec<u16> = bytes
        .chunks_exact(2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .collect();
    String::from_utf16_lossy(&units)
}

/// Parse a raw locator string (either a `file:` URI or a native path, possibly with `\\?\`).
///
/// Rules (Spec §3.3):
/// - Only `file:` URIs are percent-decoded, and strictly ONCE per path component.
/// - Native paths containing `%` are preserved verbatim without percent-decoding.
/// - Full path casing is NEVER lowercased; only Windows drive letter (`c:` -> `C:`) and
///   separators (`/` -> `\`) are normalized.
pub fn normalize_raw_locator(raw: &str) -> Option<NormalizedLocator> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let raw_bytes = trimmed.as_bytes().to_vec();

    if has_uri_scheme(trimmed) {
        let lower_prefix = trimmed.get(..5).map(str::to_ascii_lowercase);
        if lower_prefix.as_deref() == Some("file:") {
            let decoded = decode_file_uri_once(trimmed)?;
            let units: Vec<u16> = decoded.encode_utf16().collect();
            return Some(finalize_windows_wide(raw_bytes, units));
        }
        return Some(NormalizedLocator {
            raw_locator: raw_bytes,
            path16: encode_str_path16(trimmed),
            display_path: trimmed.to_string(),
            os_path: PathBuf::from(trimmed),
            is_wsl: false,
            is_non_local: true,
        });
    }

    let units: Vec<u16> = trimmed.encode_utf16().collect();
    Some(finalize_windows_wide(raw_bytes, units))
}

/// Normalize a native `Path` directly in UTF-16 without `to_string_lossy()` corruption
/// (Fixes P2-4: preserves distinguishable unpaired UTF-16 surrogates verbatim!).
pub fn normalize_native_path(path: &Path) -> NormalizedLocator {
    #[cfg(windows)]
    {
        let units: Vec<u16> = path.as_os_str().encode_wide().collect();
        let raw_bytes = encode_u16_slice_path16(&units);
        finalize_windows_wide(raw_bytes, units)
    }
    #[cfg(not(windows))]
    {
        let s = path.to_string_lossy();
        let units: Vec<u16> = s.encode_utf16().collect();
        finalize_windows_wide(s.as_bytes().to_vec(), units)
    }
}

fn finalize_windows_wide(raw_locator: Vec<u8>, mut units: Vec<u16>) -> NormalizedLocator {
    // 1. Standardize `/` -> `\` in UTF-16.
    for u in &mut units {
        if *u == b'/' as u16 {
            *u = b'\\' as u16;
        }
    }

    // 2. Strip Windows verbatim prefixes (`\\?\UNC\...` -> `\\...`, `\\?\C:\...` -> `C:\...`).
    const VERBATIM_UNC: [u16; 8] = [
        b'\\' as u16,
        b'\\' as u16,
        b'?' as u16,
        b'\\' as u16,
        b'U' as u16,
        b'N' as u16,
        b'C' as u16,
        b'\\' as u16,
    ];
    const VERBATIM: [u16; 4] = [b'\\' as u16, b'\\' as u16, b'?' as u16, b'\\' as u16];

    if units.len() >= 8
        && units[0..4] == VERBATIM
        && (units[4] == b'U' as u16 || units[4] == b'u' as u16)
        && (units[5] == b'N' as u16 || units[5] == b'n' as u16)
        && (units[6] == b'C' as u16 || units[6] == b'c' as u16)
        && units[7] == b'\\' as u16
    {
        let mut unc = Vec::with_capacity(units.len() - 6);
        unc.push(b'\\' as u16);
        unc.push(b'\\' as u16);
        unc.extend_from_slice(&units[8..]);
        units = unc;
    } else if units.len() >= 4 && units[0..4] == VERBATIM {
        units = units[4..].to_vec();
    }
    let _ = VERBATIM_UNC;

    // 3. Collapse redundant consecutive `\` (preserving leading `\\` for UNC).
    units = collapse_backslashes_wide(&units);

    // 4. Uppercase ONLY single ASCII drive letter (`c:` -> `C:`), preserving rest verbatim!
    if units.len() >= 2
        && units[0] >= b'a' as u16
        && units[0] <= b'z' as u16
        && units[1] == b':' as u16
    {
        units[0] -= b'a' as u16 - b'A' as u16;
    }

    // 5. Ensure drive-only `C:` becomes `C:\`, and strip trailing `\` on non-root paths.
    if units.len() == 2
        && units[0] <= 0x7F
        && (units[0] as u8).is_ascii_alphabetic()
        && units[1] == b':' as u16
    {
        units.push(b'\\' as u16);
    } else if units.len() > 3 {
        while units.len() > 3 && units.last() == Some(&(b'\\' as u16)) {
            units.pop();
        }
    }

    let path16 = encode_u16_slice_path16(&units);
    let display_path = String::from_utf16_lossy(&units);
    #[cfg(windows)]
    let os_path = PathBuf::from(OsString::from_wide(&units));
    #[cfg(not(windows))]
    let os_path = PathBuf::from(&display_path);

    let is_wsl = is_wsl_unc_path(&display_path);

    NormalizedLocator {
        raw_locator,
        path16,
        display_path,
        os_path,
        is_wsl,
        is_non_local: false,
    }
}

fn collapse_backslashes_wide(units: &[u16]) -> Vec<u16> {
    let slash = b'\\' as u16;
    let is_unc = units.len() >= 2 && units[0] == slash && units[1] == slash;
    let mut out = Vec::with_capacity(units.len());
    let mut idx = 0;
    if is_unc {
        out.push(slash);
        out.push(slash);
        while idx < units.len() && units[idx] == slash {
            idx += 1;
        }
    }
    let mut prev_slash = false;
    for &u in &units[idx..] {
        if u == slash {
            if !prev_slash {
                out.push(slash);
            }
            prev_slash = true;
        } else {
            out.push(u);
            prev_slash = false;
        }
    }
    out
}

fn has_uri_scheme(s: &str) -> bool {
    let bytes = s.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        return false;
    }
    if let Some(colon) = s.find(':') {
        if colon >= 2 {
            let scheme = &s[..colon];
            if scheme
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'+' || b == b'-' || b == b'.')
            {
                return s[colon + 1..].starts_with("//")
                    || scheme.eq_ignore_ascii_case("file");
            }
        }
    }
    false
}

fn decode_file_uri_once(uri: &str) -> Option<String> {
    let parsed = url::Url::parse(uri).ok()?;
    if parsed.scheme() != "file" {
        return None;
    }
    let host = parsed.host_str().unwrap_or("");
    let raw_path = parsed.path();
    let decoded_path = percent_decode_once(raw_path);

    if !host.is_empty() && !host.eq_ignore_ascii_case("localhost") {
        let rest = decoded_path.trim_start_matches('/').replace('/', "\\");
        return Some(format!("\\\\{host}\\{rest}"));
    }

    let stripped = decoded_path.strip_prefix('/').unwrap_or(&decoded_path);
    let b = stripped.as_bytes();
    if b.len() >= 2 && b[0].is_ascii_alphabetic() && b[1] == b':' {
        return Some(stripped.replace('/', "\\"));
    }

    Some(decoded_path.replace('/', "\\"))
}

fn percent_decode_once(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(h), Some(l)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2])) {
                out.push((h << 4) | l);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

pub fn is_wsl_unc_path(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    lower.starts_with(r"\\wsl.localhost\") || lower.starts_with(r"\\wsl$\")
}

/// Safe component-based containment check (Fixes P2-3: ZERO UTF-8 byte slicing, never panics on
/// CJK/Unicode paths like `C:\a` vs `C:\中文`!).
///
/// Uses case-insensitive component comparison conservatively for security containment checks
/// (e.g. forbidding output directories from landing inside source repositories).
pub fn is_same_or_inside_path_components(candidate: &Path, ancestor: &Path) -> bool {
    let c_norm = normalize_native_path(candidate);
    let a_norm = normalize_native_path(ancestor);
    let c_comps: Vec<Component<'_>> = c_norm.os_path.components().collect();
    let a_comps: Vec<Component<'_>> = a_norm.os_path.components().collect();
    if a_comps.is_empty() || c_comps.len() < a_comps.len() {
        return false;
    }
    for (cc, ac) in c_comps.iter().zip(a_comps.iter()) {
        let cs = cc.as_os_str().to_string_lossy().to_lowercase();
        let as_ = ac.as_os_str().to_string_lossy().to_lowercase();
        if cs != as_ {
            return false;
        }
    }
    true
}

/// Case-exact component-based containment check (preserves case-sensitive sibling directories
/// like `Foo` vs `foo`, Fixes P2-4).
pub fn is_strict_descendant_exact_case(candidate: &Path, ancestor: &Path) -> bool {
    let c_norm = normalize_native_path(candidate);
    let a_norm = normalize_native_path(ancestor);
    let c_comps: Vec<Component<'_>> = c_norm.os_path.components().collect();
    let a_comps: Vec<Component<'_>> = a_norm.os_path.components().collect();
    if a_comps.is_empty() || c_comps.len() <= a_comps.len() {
        return false;
    }
    c_comps
        .iter()
        .zip(a_comps.iter())
        .all(|(cc, ac)| cc.as_os_str() == ac.as_os_str())
}

/// Case-exact native UTF-16LE component containment check (`candidate == ancestor` OR strict descendant).
/// Used for disk absence scoping so case-sensitive siblings NEVER mark each other absent (Fixes Finding 14).
pub fn is_same_or_inside_exact_case_u16(candidate_path16: &[u8], ancestor_path16: &[u8]) -> bool {
    let c_os = utf16le_bytes_to_osstring(candidate_path16);
    let a_os = utf16le_bytes_to_osstring(ancestor_path16);
    let c_norm = normalize_native_path(Path::new(&c_os));
    let a_norm = normalize_native_path(Path::new(&a_os));
    let c_comps: Vec<Component<'_>> = c_norm.os_path.components().collect();
    let a_comps: Vec<Component<'_>> = a_norm.os_path.components().collect();
    if a_comps.is_empty() || c_comps.len() < a_comps.len() {
        return false;
    }
    c_comps
        .iter()
        .zip(a_comps.iter())
        .all(|(cc, ac)| cc.as_os_str() == ac.as_os_str())
}

/// Exact UTF-16 code-unit strict-descendant check for verbatim Win32 paths (`\\?\Volume{...}\...`).
/// Zero case folding, zero UTF-8 conversion loss, zero ambiguity (Fixes Finding 3!).
pub fn is_strict_descendant_verbatim_u16(leaf: &[u16], root: &[u16]) -> bool {
    let root_trim = match root.last() {
        Some(&c) if c == b'\\' as u16 => &root[..root.len() - 1],
        _ => root,
    };
    if root_trim.is_empty() || leaf.len() <= root_trim.len() + 1 {
        return false;
    }
    leaf[..root_trim.len()] == *root_trim && leaf[root_trim.len()] == b'\\' as u16
}

/// Convert a verbatim Win32 UTF-16 path (`\\?\C:\...` or `\\?\UNC\server\share`) into a
/// human-readable display string WITHOUT turning `\\?\UNC\...` into a relative `UNC\...` path (Fixes Finding 2).
/// Never reconstruct filesystem paths from this display string!
pub fn display_from_verbatim_u16(u16s: &[u16]) -> String {
    let s = String::from_utf16_lossy(u16s);
    if let Some(rest) = s.strip_prefix(r"\\?\UNC\") {
        format!(r"\\{rest}")
    } else if let Some(rest) = s.strip_prefix(r"\\?\") {
        rest.to_string()
    } else {
        s
    }
}

/// Convert a native Windows `OsStr` path into a null-terminated UTF-16 vector with extended-length
/// `\\?\` prefix when needed.
#[cfg(windows)]
pub fn to_win32_wide_path(path: &Path) -> Vec<u16> {
    let raw: Vec<u16> = path.as_os_str().encode_wide().collect();
    if raw.len() >= 4
        && raw[0] == b'\\' as u16
        && raw[1] == b'\\' as u16
        && (raw[2] == b'?' as u16 || raw[2] == b'.' as u16)
        && raw[3] == b'\\' as u16
    {
        let mut out = raw;
        out.push(0);
        return out;
    }
    if raw.len() >= 2 && raw[0] == b'\\' as u16 && raw[1] == b'\\' as u16 {
        let prefix: Vec<u16> = r"\\?\UNC\".encode_utf16().collect();
        let mut out = Vec::with_capacity(prefix.len() + raw.len() - 1);
        out.extend_from_slice(&prefix);
        out.extend_from_slice(&raw[2..]);
        out.push(0);
        return out;
    }
    if raw.len() >= 3
        && raw[1] == b':' as u16
        && raw[2] == b'\\' as u16
        && raw[0] <= 0x7F
        && (raw[0] as u8).is_ascii_alphabetic()
    {
        let prefix: Vec<u16> = r"\\?\".encode_utf16().collect();
        let mut out = Vec::with_capacity(prefix.len() + raw.len() + 1);
        out.extend_from_slice(&prefix);
        out.extend_from_slice(&raw);
        out.push(0);
        return out;
    }
    let mut out = raw;
    out.push(0);
    out
}

pub fn display_name_from_path(display_path: &str) -> String {
    let trimmed = display_path.trim_end_matches(['\\', '/']);
    if let Some(pos) = trimmed.rfind(['\\', '/']) {
        let tail = &trimmed[pos + 1..];
        if !tail.is_empty() {
            return tail.to_string();
        }
    }
    trimmed.to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn preserves_case_and_decodes_file_uri_once() {
        let a = normalize_raw_locator("file:///c%3A/Users/Dev/Repo/Foo").unwrap();
        let b = normalize_raw_locator("file:///C:/Users/Dev/Repo/foo").unwrap();
        assert_eq!(a.display_path, r"C:\Users\Dev\Repo\Foo");
        assert_eq!(b.display_path, r"C:\Users\Dev\Repo\foo");
        assert_ne!(a.path16, b.path16, "case-sensitive siblings must not collide");
    }

    #[test]
    fn native_percent_is_not_decoded() {
        let n = normalize_raw_locator(r"\\?\C:\Users\Dev\100%20real").unwrap();
        assert_eq!(n.display_path, r"C:\Users\Dev\100%20real");
    }

    #[test]
    fn detects_wsl_without_corrupting_path() {
        let w = normalize_raw_locator(r"\\wsl.localhost\Ubuntu\home\dev\proj").unwrap();
        assert!(w.is_wsl);
        assert_eq!(w.display_path, r"\\wsl.localhost\Ubuntu\home\dev\proj");
    }

    #[test]
    fn unicode_containment_never_panics_and_exact_case_preserves_siblings() {
        assert!(!is_same_or_inside_path_components(
            Path::new(r"C:\中文"),
            Path::new(r"C:\a")
        ));
        assert!(is_same_or_inside_path_components(
            Path::new(r"C:\中文\子目录"),
            Path::new(r"C:\中文")
        ));
        assert!(!is_strict_descendant_exact_case(
            Path::new(r"C:\Repo\Foo\nested"),
            Path::new(r"C:\Repo\foo")
        ));
        assert!(is_strict_descendant_exact_case(
            Path::new(r"C:\Repo\Foo\nested"),
            Path::new(r"C:\Repo\Foo")
        ));
    }
}

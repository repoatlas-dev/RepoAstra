/// Known public Git hosting domains eligible for HTTPS/SSH canonicalization (Spec §3.3).
const KNOWN_GIT_HOSTS: &[&str] = &[
    "github.com",
    "gitlab.com",
    "bitbucket.org",
    "gitee.com",
    "codeberg.org",
];

/// Allowlisted hierarchical URL schemes safe to serialize after userinfo/query/fragment stripping (Fixes Finding 18!).
const ALLOWED_HIERARCHICAL_SCHEMES: &[&str] = &["http", "https", "ssh", "git", "git+ssh"];

/// Strip ALL embedded credentials (userinfo, query parameters, and fragments) from a Git remote URL
/// (Spec §4.3; Fixes P1-16 & Finding 18!).
///
/// Only serializes allowlisted hierarchical URLs with a validated host where `set_username("")` and
/// `set_password(None)` succeed, or strictly recognized SCP `[user@]host:path` syntax.
/// ALL opaque, non-allowlisted, or malformed URLs are redacted to `<redacted_remote_url>`!
pub fn sanitize_remote_url(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return String::new();
    }

    // 1. Hierarchical URL with allowlisted scheme & explicit host (`://`).
    if trimmed.contains("://") {
        if let Ok(mut u) = url::Url::parse(trimmed) {
            let scheme = u.scheme().to_ascii_lowercase();
            if ALLOWED_HIERARCHICAL_SCHEMES.contains(&scheme.as_str())
                && !u.cannot_be_a_base()
                && u.has_host()
                && u.set_username("").is_ok()
                && u.set_password(None).is_ok()
            {
                u.set_query(None);
                u.set_fragment(None);
                return u.to_string();
            }
        }
        return "<redacted_remote_url>".to_string();
    }

    // 2. Recognized SCP-style SSH remote: `[user@]host:owner/repo[.git]`
    //    Reject Windows drive paths (`C:\...`) and opaque URLs like `mailto:`, `ext::`, `custom:secret@host`.
    if let Some((host, clean_path)) = parse_strict_scp_remote(trimmed) {
        return format!("{host}:{clean_path}");
    }

    // 3. Fail-closed redaction for ALL other forms (opaque URLs, `ext::`, credentials in path, etc.).
    "<redacted_remote_url>".to_string()
}

/// Strictly parse SCP-style Git remote `[user@]host:owner/repo[.git]` while rejecting drive letters,
/// spaces, opaque `scheme:key=value` payloads (e.g. `com.example.auth:access_token=EXAMPLE`),
/// and any credential-like syntax in the path (Fixes R3 Finding 18!).
fn parse_strict_scp_remote(trimmed: &str) -> Option<(&str, &str)> {
    if trimmed.contains("://") || trimmed.contains("::") {
        return None;
    }
    let bytes = trimmed.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        // Windows drive path, not an SCP remote.
        return None;
    }
    let (left, right) = trimmed.split_once(':')?;
    if left.is_empty()
        || right.is_empty()
        || left.contains('/')
        || left.contains('\\')
        || left.chars().any(char::is_whitespace)
    {
        return None;
    }
    // Require either an explicit `@` (e.g. `git@host:owner/repo`) OR a dotted hostname (`github.com:org/repo`).
    let (has_user, host) = match left.rsplit_once('@') {
        Some((user, h)) => {
            if user.is_empty() || user.contains(':') {
                return None;
            }
            (true, h)
        }
        None => (false, left),
    };
    if host.is_empty() || (!has_user && !host.contains('.')) {
        return None;
    }
    if !host
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
    {
        return None;
    }
    let clean_right = right.split(['?', '#']).next().unwrap_or("").trim();
    // Require a hierarchical `owner/repo` path segment AND forbid `=` / `@` / `:` / whitespace
    // AND require either an explicit SSH username (`git@...`), a known Git host, or a `.git` path
    // suffix so opaque payloads like `com.example.auth:api_key/EXAMPLE` are ALWAYS redacted! (Fixes R4 Finding 18!)
    if clean_right.is_empty()
        || !clean_right.contains('/')
        || clean_right.contains('@')
        || clean_right.contains('=')
        || clean_right.contains(':')
        || clean_right.chars().any(char::is_whitespace)
    {
        return None;
    }
    let host_lower = host.to_ascii_lowercase();
    let recognized_git_host = KNOWN_GIT_HOSTS.contains(&host_lower.as_str())
        || host_lower.starts_with("git.")
        || host_lower.contains(".git.")
        || host_lower == "ssh.dev.azure.com"
        || host_lower == "vs-ssh.visualstudio.com";
    let ends_with_dot_git = clean_right.to_ascii_lowercase().ends_with(".git");
    if !has_user && !recognized_git_host && !ends_with_dot_git {
        return None;
    }
    let lower_right = clean_right.to_ascii_lowercase();
    for forbidden in [
        "token",
        "secret",
        "password",
        "passwd",
        "api_key",
        "apikey",
        "bearer",
        "credential",
        "auth_key",
        "private_key",
    ] {
        if lower_right.contains(forbidden) {
            return None;
        }
    }
    Some((host, clean_right))
}

/// Normalize a Git remote `origin` URL for candidate clone edge detection (Spec §3.3):
/// - Credentials, query strings, and fragments are ALWAYS stripped.
/// - Only allowlisted hierarchical schemes (`http`, `https`, `ssh`, `git`, `git+ssh`) and strict SCP
///   syntax are accepted; opaque/unrecognized URLs return `None` (never persisted unredacted!).
pub fn normalize_origin_url(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }

    if !trimmed.contains("://") {
        let (host, clean_path) = parse_strict_scp_remote(trimmed)?;
        return format_normalized_remote("ssh", host, None, clean_path);
    }

    let parsed = url::Url::parse(trimmed).ok()?;
    let scheme = parsed.scheme().to_ascii_lowercase();
    if !ALLOWED_HIERARCHICAL_SCHEMES.contains(&scheme.as_str()) || parsed.cannot_be_a_base() {
        return None;
    }
    let host = parsed.host_str()?;
    let port = parsed.port();
    let path = parsed.path();
    format_normalized_remote(&scheme, host, port, path)
}

fn format_normalized_remote(
    scheme: &str,
    host: &str,
    port: Option<u16>,
    path: &str,
) -> Option<String> {
    let host_lower = host.to_ascii_lowercase();
    let clean_path = path.trim_matches('/').trim_end_matches(".git");
    if clean_path.is_empty() {
        return None;
    }

    let is_known_host = KNOWN_GIT_HOSTS.contains(&host_lower.as_str());
    let is_default_port = match port {
        None => true,
        Some(22) if scheme == "ssh" || scheme == "git+ssh" => true,
        Some(443) if scheme == "https" => true,
        Some(80) if scheme == "http" => true,
        _ => false,
    };

    if is_known_host && is_default_port {
        return Some(format!(
            "https://{}/{}",
            host_lower,
            clean_path.to_ascii_lowercase()
        ));
    }

    let canonical_scheme = match scheme {
        "ssh" | "git+ssh" => "ssh",
        other => other,
    };
    match port {
        Some(p) => Some(format!("{canonical_scheme}://{host}:{p}/{clean_path}")),
        None => Some(format!("{canonical_scheme}://{host}/{clean_path}")),
    }
}

/// Safely parse ISO-8601 / agy datetime string to Unix seconds without EVER panicking on multibyte
/// UTF-8 suffixes (Fixes Finding 25!).
pub fn parse_datetime_to_unix_s(s: &str) -> Option<i64> {
    let s = s.trim();
    if s.len() < 19 || !s.is_char_boundary(19) {
        return None;
    }
    let year: i64 = s.get(0..4)?.parse().ok()?;
    let month: i64 = s.get(5..7)?.parse().ok()?;
    let day: i64 = s.get(8..10)?.parse().ok()?;
    let hour: i64 = s.get(11..13)?.parse().ok()?;
    let min: i64 = s.get(14..16)?.parse().ok()?;
    let sec: i64 = s.get(17..19)?.parse().ok()?;

    if !(1..=12).contains(&month)
        || !(1..=31).contains(&day)
        || !(0..=23).contains(&hour)
        || !(0..=59).contains(&min)
        || !(0..=60).contains(&sec)
    {
        return None;
    }

    let days = days_from_civil(year, month, day);
    let mut total = days * 86_400 + hour * 3_600 + min * 60 + sec;

    let rest = s.get(19..)?;
    if let Some(tz_pos) = rest.rfind(['+', '-']) {
        let tz = rest.get(tz_pos..)?;
        let sign: i64 = if tz.starts_with('-') { -1 } else { 1 };
        let tz_body = tz.get(1..)?;
        let (tzh, tzm): (i64, i64) = if let Some((h, m)) = tz_body.split_once(':') {
            (h.parse().ok()?, m.parse().ok()?)
        } else if tz_body.len() == 4 && tz_body.bytes().all(|b| b.is_ascii_digit()) {
            (tz_body.get(0..2)?.parse().ok()?, tz_body.get(2..4)?.parse().ok()?)
        } else {
            (0, 0)
        };
        total -= sign * (tzh * 3_600 + tzm * 60);
    }

    Some(total)
}

fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    let y = if month <= 2 { year - 1 } else { year };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = if month > 2 { month - 3 } else { month + 9 };
    let doy = (153 * mp + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

pub fn clean_title_snippet(raw: &str, max_chars: usize) -> String {
    let first_line = raw
        .lines()
        .map(str::trim)
        .find(|l| !l.is_empty())
        .unwrap_or("");
    if first_line.chars().count() <= max_chars {
        first_line.to_string()
    } else {
        let mut s: String = first_line.chars().take(max_chars).collect();
        s.push('…');
        s
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_known_hosts_ssh_and_https_equally() {
        let a = normalize_origin_url("git@github.com:Zero/RepoAstra.git").unwrap();
        let b = normalize_origin_url("https://token123@GitHub.com/zero/repoastra?token=xyz#frag")
            .unwrap();
        let c = normalize_origin_url("ssh://git@github.com:22/ZERO/RepoAstra.git").unwrap();
        assert_eq!(a, "https://github.com/zero/repoastra");
        assert_eq!(a, b);
        assert_eq!(a, c);
    }

    #[test]
    fn strips_query_and_fragment_credentials_and_redacts_opaque_urls() {
        let s = sanitize_remote_url(
            "https://user:pass@github.com/Zero/App.git?access_token=SECRET123#hash_secret",
        );
        assert_eq!(s, "https://github.com/Zero/App.git");
        assert!(!s.contains("SECRET123"));
        assert!(!s.contains("hash_secret"));
        assert!(!s.contains("pass"));

        // Opaque URLs carrying credentials MUST be redacted in BOTH sanitize and normalize! (Finding 18)
        let opaque = sanitize_remote_url("custom:user:supersecret@internal/repo");
        assert_eq!(opaque, "<redacted_remote_url>");
        assert_eq!(normalize_origin_url("custom:user:supersecret@internal/repo"), None);

        let ext_url = sanitize_remote_url("ext::sh -c evil");
        assert_eq!(ext_url, "<redacted_remote_url>");
        assert_eq!(normalize_origin_url("ext::sh -c evil"), None);

        let bad = sanitize_remote_url("not a url with secret_token=abc@host");
        assert_eq!(bad, "<redacted_remote_url>");
    }

    #[test]
    fn preserves_self_hosted_port_and_case_while_stripping_creds() {
        let a = normalize_origin_url("https://user:secret@Git.Internal.Corp:8443/TeamA/App.git")
            .unwrap();
        let b = normalize_origin_url("https://Git.Internal.Corp:8443/TeamA/app.git").unwrap();
        let c = normalize_origin_url("https://Git.Internal.Corp:9443/TeamA/App.git").unwrap();
        assert_eq!(a, "https://git.internal.corp:8443/TeamA/App");
        assert_ne!(a, b);
        assert_ne!(a, c);
        assert!(!a.contains("secret"));
    }

    #[test]
    fn parses_agy_timestamp_and_never_panics_on_multibyte_tz() {
        let ts = parse_datetime_to_unix_s("2026-11-21 18:05:48.7819044+00:00").unwrap();
        assert!(ts > 1_700_000_000);
        let ts_tz = parse_datetime_to_unix_s("2026-11-21T20:05:48+02:00").unwrap();
        assert_eq!(ts, ts_tz);
        // 4-byte UTF-8 emoji / multibyte suffix after `+` MUST NOT panic! (Finding 25)
        let _ = parse_datetime_to_unix_s("2026-11-21T20:05:48+😀");
        let _ = parse_datetime_to_unix_s("2026-11-21T20:05:48+中a");
    }
}

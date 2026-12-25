use atlas_core::model::LocationState;
use atlas_core::platform::probe_location;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::process::Command;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OpenTarget {
    Explorer,
    Terminal,
    Editor,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OpenResult {
    pub launched: String,
    pub path: String,
}

/// Open a verified local present directory in Explorer, Terminal, or Editor strictly by direct
/// executable path + argv (ZERO shell interpolation, ZERO cloud placeholder hydration!).
pub fn launch_verified_directory(path_str: &str, target: OpenTarget) -> Result<OpenResult, String> {
    if path_str.trim().is_empty() {
        return Err("project has no local directory path".to_string());
    }
    let path = Path::new(path_str);
    let probe = probe_location(path, false);
    if probe.is_cloud_placeholder || probe.state == LocationState::Offline {
        return Err(
            "refusing to open an offline cloud placeholder directory (would trigger download)"
                .to_string(),
        );
    }
    if probe.state != LocationState::Present || !probe.is_dir {
        return Err(format!(
            "directory is not present on disk (state={})",
            probe.state.as_str()
        ));
    }

    match target {
        OpenTarget::Explorer => {
            let sys_root = std::env::var_os("SystemRoot")
                .map(PathBuf::from)
                .unwrap_or_else(|| PathBuf::from(r"C:\Windows"));
            let explorer = sys_root.join("explorer.exe");
            Command::new(&explorer)
                .arg(path)
                .spawn()
                .map_err(|e| format!("failed to launch explorer.exe: {e}"))?;
            Ok(OpenResult {
                launched: "explorer.exe".to_string(),
                path: path_str.to_string(),
            })
        }
        OpenTarget::Terminal => launch_terminal(path, path_str),
        OpenTarget::Editor => launch_editor(path, path_str),
    }
}

/// Probe and launch terminal strictly in Spec order: `wt.exe` -> `pwsh.exe` -> `powershell.exe`.
fn launch_terminal(dir: &Path, path_str: &str) -> Result<OpenResult, String> {
    if let Some(wt) = find_executable_on_path(&["wt.exe"]) {
        Command::new(&wt)
            .arg("-d")
            .arg(dir)
            .spawn()
            .map_err(|e| format!("failed to launch Windows Terminal: {e}"))?;
        return Ok(OpenResult {
            launched: "wt.exe".to_string(),
            path: path_str.to_string(),
        });
    }
    if let Some(pwsh) = find_executable_on_path(&["pwsh.exe"]) {
        Command::new(&pwsh)
            .arg("-NoExit")
            .arg("-WorkingDirectory")
            .arg(dir)
            .spawn()
            .map_err(|e| format!("failed to launch pwsh.exe: {e}"))?;
        return Ok(OpenResult {
            launched: "pwsh.exe".to_string(),
            path: path_str.to_string(),
        });
    }
    if let Some(ps) = find_executable_on_path(&["powershell.exe"]) {
        Command::new(&ps)
            .arg("-NoExit")
            .current_dir(dir)
            .spawn()
            .map_err(|e| format!("failed to launch powershell.exe: {e}"))?;
        return Ok(OpenResult {
            launched: "powershell.exe".to_string(),
            path: path_str.to_string(),
        });
    }
    Err("no supported terminal (wt.exe / pwsh.exe / powershell.exe) found on PATH".to_string())
}

/// Probe and launch editor strictly in Spec order: `antigravity` -> `code` -> `cursor`.
fn launch_editor(dir: &Path, path_str: &str) -> Result<OpenResult, String> {
    let candidates: &[(&str, &[&str])] = &[
        ("antigravity", &["antigravity.exe", "antigravity.cmd"]),
        ("code", &["code.exe", "code.cmd"]),
        ("cursor", &["cursor.exe", "cursor.cmd"]),
    ];

    for (label, names) in candidates {
        if let Some(exe) = find_executable_on_path(names) {
            spawn_editor_exe(&exe, dir)
                .map_err(|e| format!("failed to launch {label} ({}): {e}", exe.display()))?;
            return Ok(OpenResult {
                launched: (*label).to_string(),
                path: path_str.to_string(),
            });
        }
    }

    // Also probe standard `%LOCALAPPDATA%\Programs` install locations when PATH omits them.
    if let Some(local_app) = std::env::var_os("LOCALAPPDATA").map(PathBuf::from) {
        let fallbacks = [
            ("antigravity", local_app.join("Programs").join("Antigravity").join("Antigravity.exe")),
            ("code", local_app.join("Programs").join("Microsoft VS Code").join("Code.exe")),
            ("cursor", local_app.join("Programs").join("cursor").join("Cursor.exe")),
        ];
        for (label, exe) in fallbacks {
            if exe.is_file() {
                spawn_editor_exe(&exe, dir)
                    .map_err(|e| format!("failed to launch {label}: {e}"))?;
                return Ok(OpenResult {
                    launched: label.to_string(),
                    path: path_str.to_string(),
                });
            }
        }
    }

    Err("no supported editor (antigravity / code / cursor) found".to_string())
}

fn spawn_editor_exe(exe: &Path, dir: &Path) -> std::io::Result<()> {
    let is_cmd = exe
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("cmd") || e.eq_ignore_ascii_case("bat"));

    if is_cmd {
        // Resolve the real GUI `.exe` next to `<app>\bin\*.cmd` when available, avoiding cmd.exe flash!
        if let Some(parent) = exe.parent().and_then(|p| p.parent()) {
            let stem = exe
                .file_stem()
                .and_then(|s| s.to_str())
                .unwrap_or("")
                .to_ascii_lowercase();
            let gui_names: &[&str] = match stem.as_str() {
                "antigravity" => &["Antigravity.exe"],
                "code" => &["Code.exe"],
                "cursor" => &["Cursor.exe"],
                _ => &[],
            };
            for g in gui_names {
                let candidate = parent.join(g);
                if candidate.is_file() {
                    Command::new(candidate).arg(dir).spawn()?;
                    return Ok(());
                }
            }
        }
    }

    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        let mut cmd = Command::new(exe);
        cmd.arg(dir);
        if is_cmd {
            cmd.creation_flags(CREATE_NO_WINDOW);
        }
        cmd.spawn()?;
    }
    #[cfg(not(windows))]
    {
        Command::new(exe).arg(dir).spawn()?;
    }
    Ok(())
}

fn find_executable_on_path(names: &[&str]) -> Option<PathBuf> {
    let path_var = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_var) {
        if dir.as_os_str().is_empty() {
            continue;
        }
        for name in names {
            let cand = dir.join(name);
            if cand.is_file() {
                return Some(cand);
            }
        }
    }
    None
}

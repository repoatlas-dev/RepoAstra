#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

fn main() {
    // Opt-in UAC-elevated one-shot NTFS $MFT turbo scanner invoked ONLY when user clicks "极速全盘 (MFT)"
    let args: Vec<String> = std::env::args().collect();
    if args.len() >= 4 && args[1] == "--atlas-mft-scan" {
        let drive = args[2].chars().next().unwrap_or('C');
        let out_path = &args[3];
        match atlas_core::maintenance::analyze::analyze_drive_mft_tree(drive) {
            Ok(tree) => {
                if let Ok(json) = serde_json::to_string(&tree) {
                    let _ = std::fs::write(out_path, json);
                }
                std::process::exit(0);
            }
            Err(_) => {
                std::process::exit(1);
            }
        }
    }

    atlas_desktop_lib::run();
}

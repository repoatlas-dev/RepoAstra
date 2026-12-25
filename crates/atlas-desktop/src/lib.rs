mod commands;
mod launcher;
mod llm;

use crate::commands::{AtlasEvent, DesktopState};
use atlas_core::AtlasEngine;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tauri::menu::{Menu, MenuItem};
use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use tauri::{Manager, WindowEvent};

#[cfg(windows)]
fn apply_win11_square_borderless(hwnd: isize) {
    // DWMWA_WINDOW_CORNER_PREFERENCE = 33, DWMWCP_DONOTROUND = 1
    // DWMWA_BORDER_COLOR = 34, DWMWA_COLOR_NONE = 0xFFFFFFFE
    #[link(name = "dwmapi")]
    unsafe extern "system" {
        fn DwmSetWindowAttribute(
            hwnd: isize,
            dw_attribute: u32,
            pv_attribute: *const u32,
            cb_attribute: u32,
        ) -> i32;
    }
    const DWMWA_WINDOW_CORNER_PREFERENCE: u32 = 33;
    const DWMWCP_DONOTROUND: u32 = 1;
    const DWMWA_BORDER_COLOR: u32 = 34;
    const DWMWA_COLOR_NONE: u32 = 0xFFFF_FFFE;

    unsafe {
        let _ = DwmSetWindowAttribute(
            hwnd,
            DWMWA_WINDOW_CORNER_PREFERENCE,
            &DWMWCP_DONOTROUND,
            std::mem::size_of::<u32>() as u32,
        );
        let _ = DwmSetWindowAttribute(
            hwnd,
            DWMWA_BORDER_COLOR,
            &DWMWA_COLOR_NONE,
            std::mem::size_of::<u32>() as u32,
        );
    }
}

pub fn run() {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();

    let tray_available = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let tray_available_for_win = Arc::clone(&tray_available);

    tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .setup(move |app| {
            #[cfg(windows)]
            if let Some(win) = app.get_webview_window("main") {
                if let Ok(hwnd) = win.hwnd() {
                    apply_win11_square_borderless(hwnd.0 as isize);
                }
            }

            let db_override = std::env::var_os("ATLAS_DB").map(PathBuf::from);
            let runtime_handle = tauri::async_runtime::handle().inner().clone();
            let engine = AtlasEngine::open_with_handle(db_override, Some(runtime_handle))
                .map_err(|e| Box::new(e) as Box<dyn std::error::Error>)?;

            let initial_rev = engine.db_revision().unwrap_or(0);
            let state = Arc::new(DesktopState {
                engine,
                channels: Arc::new(Mutex::new(Vec::new())),
                active_scan_cancel: Arc::new(Mutex::new(None)),
                active_health_cancel: Arc::new(Mutex::new(None)),
                active_chat_cancel: Arc::new(Mutex::new(None)),
                active_warmup_cancel: Arc::new(Mutex::new(None)),
                active_deep_clean_cancel: Arc::new(Mutex::new(None)),
                active_analyze_cancel: Arc::new(Mutex::new(None)),
            });
            app.manage(Arc::clone(&state));

            // Optional System Tray HUD (Q7: strictly honors `settings.minimize_to_tray`, default false!)
            if let (Ok(show_i), Ok(quit_i)) = (
                MenuItem::with_id(app, "tray_show", "显示 RepoAstra", true, None::<&str>),
                MenuItem::with_id(app, "tray_quit", "彻底退出 RepoAstra", true, None::<&str>),
            ) {
                if let Ok(menu) = Menu::with_items(app, &[&show_i, &quit_i]) {
                    let mut tb = TrayIconBuilder::new()
                        .tooltip("RepoAstra · 本地项目与系统清理工作台")
                        .menu(&menu)
                        .show_menu_on_left_click(false)
                        .on_menu_event(|app_h, ev| match ev.id.as_ref() {
                            "tray_show" => {
                                if let Some(w) = app_h.get_webview_window("main") {
                                    let _ = w.unminimize();
                                    let _ = w.show();
                                    let _ = w.set_focus();
                                }
                            }
                            "tray_quit" => {
                                app_h.exit(0);
                            }
                            _ => {}
                        })
                        .on_tray_icon_event(|tray, ev| {
                            if let TrayIconEvent::Click {
                                button: MouseButton::Left,
                                button_state: MouseButtonState::Up,
                                ..
                            } = ev
                            {
                                let app_h = tray.app_handle();
                                if let Some(w) = app_h.get_webview_window("main") {
                                    let _ = w.unminimize();
                                    let _ = w.show();
                                    let _ = w.set_focus();
                                }
                            }
                        });
                    if let Some(icon) = app.default_window_icon() {
                        tb = tb.icon(icon.clone());
                    }
                    if tb.build(app).is_ok() {
                        tray_available.store(true, std::sync::atomic::Ordering::Relaxed);
                    }
                }
            }

            // 0. Tier-1 Silent Incremental Startup Refresh (<10ms fingerprint skip on unchanged projects; Q3/Q5)
            //    + Silent Background Auto-Discover Scan (when `auto_discover_projects == true`).
            let state_boot = Arc::clone(&state);
            tauri::async_runtime::spawn(async move {
                tokio::time::sleep(Duration::from_millis(150)).await;
                commands::spawn_background_warmup(Arc::clone(&state_boot), false);

                let cfg = llm::load_settings(state_boot.engine.db_path());
                if cfg.auto_discover_projects {
                    let _ = commands::run_scan_internal(
                        Arc::clone(&state_boot),
                        atlas_core::model::ScanScope::all(),
                        true,
                        false,
                        true,
                    )
                    .await;
                }
            });

            // 1. Background startup reconciliation for any interrupted prior export runs (Spec §5.3).
            let state_rec = Arc::clone(&state);
            tauri::async_runtime::spawn(async move {
                match state_rec.engine.reconcile_pending_runs().await {
                    Ok(report) if report.runs_reconciled > 0 => {
                        tracing::info!(?report, "reconciled interrupted runs on startup");
                        state_rec.emit(AtlasEvent::ReconcileFinished { report });
                    }
                    Ok(_) => {}
                    Err(e) => {
                        tracing::warn!(error = %e, "startup pending-run reconciliation skipped");
                    }
                }
            });

            // 2. 500ms lightweight cross-process `meta.db_revision` poller (Spec §5.2 / §7):
            //    automatically refreshes the desktop workbench whenever `atlas-cli` modifies SQLite!
            let state_poll = Arc::clone(&state);
            tauri::async_runtime::spawn(async move {
                let mut last_rev = initial_rev;
                let mut interval = tokio::time::interval(Duration::from_millis(500));
                interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
                loop {
                    interval.tick().await;
                    let engine_c = state_poll.engine.clone();
                    if let Ok(Ok(curr_rev)) =
                        tokio::task::spawn_blocking(move || engine_c.db_revision()).await
                    {
                        if curr_rev != last_rev {
                            last_rev = curr_rev;
                            state_poll.emit(AtlasEvent::DbRevisionChanged {
                                db_revision: curr_rev.to_string(),
                            });
                        }
                    }
                }
            });

            Ok(())
        })
        .on_window_event({
            let tray_ok = Arc::clone(&tray_available_for_win);
            move |win, ev| {
                if let WindowEvent::CloseRequested { api, .. } = ev {
                    if tray_ok.load(std::sync::atomic::Ordering::Relaxed) {
                        let st = win.state::<Arc<DesktopState>>();
                        let cfg = llm::load_settings(st.engine.db_path());
                        if cfg.minimize_to_tray {
                            api.prevent_close();
                            let _ = win.hide();
                        }
                    }
                }
            }
        })
        .invoke_handler(tauri::generate_handler![
            commands::subscribe_events,
            commands::start_scan,
            commands::cancel_scan,
            commands::list_projects,
            commands::get_project_detail,
            commands::inspect_project_health,
            commands::estimate_storage,
            commands::update_triage,
            commands::create_plan,
            commands::execute_plan,
            commands::get_plan,
            commands::list_plans,
            commands::reconcile_runs,
            commands::list_scan_roots,
            commands::list_auto_scan_roots,
            commands::add_scan_root,
            commands::remove_scan_root,
            commands::pick_directory,
            commands::open_project_target,
            commands::open_plan_output_dir,
            commands::get_workspace_snapshot,
            commands::inspect_project_workspace,
            commands::execute_action_items,
            commands::delete_project,
            commands::trigger_warmup,
            commands::gh_upload_project,
            commands::get_llm_settings,
            commands::save_llm_settings,
            commands::cancel_chat,
            commands::chat_agent_turn,
            commands::get_cached_deep_clean,
            commands::scan_deep_clean,
            commands::execute_deep_clean_items,
            commands::list_whitelist,
            commands::add_whitelist_entry,
            commands::remove_whitelist_entry,
            commands::get_protected_zones,
            commands::open_raw_path,
            commands::list_local_drives,
            commands::get_cached_analyze,
            commands::analyze_directory,
            commands::analyze_drive_mft_turbo,
            commands::delete_analyze_target,
            commands::sample_system_status,
            commands::kill_process_safe,
            commands::list_installed_apps,
            commands::launch_official_uninstaller,
            commands::scan_app_leftovers,
            commands::clean_app_leftovers,
            commands::get_optimize_overview,
            commands::run_optimize_task,
            commands::set_startup_item_enabled,
            commands::get_default_user_home,
            commands::scan_zombie_processes,
            commands::kill_zombie_processes,
            commands::scan_ai_storage,
            commands::compact_state_vscdb_safe,
            commands::build_redacted_receipt,
        ])
        .run(tauri::generate_context!())
        .expect("error while running RepoAstra desktop application");
}

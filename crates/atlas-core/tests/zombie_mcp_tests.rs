use atlas_core::maintenance::zombies::{
    FILETIME_TICKS_PER_SEC, FingerprintTier, ParentLinkState, RawProcessInfo, TcpProcessStats,
    ZombieKillTarget, ZombieScanSnapshot, ZombieTier, classify_process_snapshot,
    is_true_live_parent, kill_zombie_processes, parse_codex_toml_mcp_str, parse_mcp_json_str,
    redact_cmdline_secrets, scan_zombie_processes,
};
use std::collections::{HashMap, HashSet};
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Command;

const CREATE_NO_WINDOW: u32 = 0x0800_0000;

fn mk_proc(
    pid: u32,
    ppid: u32,
    creation_ft: u64,
    exe: &str,
    exe_path: &str,
    cmd: &str,
) -> RawProcessInfo {
    RawProcessInfo {
        pid,
        ppid,
        creation_ft,
        exe_name: exe.to_string(),
        exe_path: exe_path.to_string(),
        cmdline: Some(cmd.to_string()),
        rss_bytes: 128 * 1024 * 1024,
        private_bytes: 96 * 1024 * 1024,
        handle_count: 140,
        io_counters_available: true,
        io_ops: 25,
        io_bytes: 8192,
        cpu_100ns: 50_000,
        dual_sampled: true,
        delta_io_ops: 0,
        delta_io_bytes: 0,
        delta_cpu_pct: 0.0,
    }
}

#[test]
fn pid_reuse_vs_live_parent_and_elevated_parent_fail_closed() {
    let now_ft = 100_000 * FILETIME_TICKS_PER_SEC;
    let old_ide_ct = now_ft - 3600 * FILETIME_TICKS_PER_SEC;
    let mcp_ct = now_ft - 600 * FILETIME_TICKS_PER_SEC;
    let recycled_ct = now_ft - 30 * FILETIME_TICKS_PER_SEC;

    assert!(is_true_live_parent(2002, mcp_ct, 2000, old_ide_ct));
    assert!(!is_true_live_parent(2001, mcp_ct, 1999, recycled_ct));
    assert!(!is_true_live_parent(2001, mcp_ct, 2001, mcp_ct));

    // 1. Recycled parent PID (younger than child) -> L1 ConfirmedZombie
    // 2. Live older Cursor.exe parent -> L3 ObserveOnly (live host attached)
    // 3. Elevated parent (creation_ft == 0) -> fail-closed L3 ObserveOnly
    let mut elevated_parent = mk_proc(3000, 100, 0, "Cursor.exe", "", "");
    elevated_parent.cmdline = None;

    let procs = vec![
        mk_proc(1999, 100, recycled_ct, "svchost.exe", r"C:\Windows\System32\svchost.exe", ""),
        mk_proc(
            2001,
            1999,
            mcp_ct,
            "node.exe",
            r"C:\Program Files\nodejs\node.exe",
            "node.exe C:\\npm\\@modelcontextprotocol\\server-filesystem\\dist\\index.js",
        ),
        mk_proc(2000, 100, old_ide_ct, "Cursor.exe", r"C:\Users\Dev\AppData\Local\Programs\cursor\Cursor.exe", ""),
        mk_proc(
            2002,
            2000,
            mcp_ct,
            "node.exe",
            r"C:\Program Files\nodejs\node.exe",
            "node.exe C:\\npm\\@modelcontextprotocol\\server-memory\\dist\\index.js",
        ),
        elevated_parent,
        mk_proc(
            3001,
            3000,
            mcp_ct,
            "node.exe",
            r"C:\Program Files\nodejs\node.exe",
            "node.exe C:\\npm\\@playwright\\mcp\\cli.js",
        ),
    ];

    let snap = classify_process_snapshot(
        &procs,
        now_ft,
        55555,
        &HashSet::new(),
        &HashMap::new(),
        &[],
        &[],
        1_766_665_432,
        4,
    );

    assert_eq!(snap.confirmed_count, 1);
    let z = snap.items.iter().find(|i| i.pid == 2001).unwrap();
    assert_eq!(z.tier, ZombieTier::ConfirmedZombie);
    assert_eq!(z.parent_state, ParentLinkState::ParentPidRecycled);
    assert!(z.default_selected);
    assert!(z.killable);

    let live = snap.items.iter().find(|i| i.pid == 2002).unwrap();
    assert_eq!(live.tier, ZombieTier::ObserveOnly);
    assert!(live.has_live_host_ancestor);
    assert!(!live.killable);

    let elev = snap.items.iter().find(|i| i.pid == 3001).unwrap();
    assert_eq!(elev.tier, ZombieTier::ObserveOnly);
    assert_eq!(elev.parent_state, ParentLinkState::ParentAccessDenied);
    assert!(elev.has_live_host_ancestor);
    assert!(!elev.killable);
}

#[test]
fn visible_window_vetoes_self_and_entire_parent_subtree() {
    let now_ft = 100_000 * FILETIME_TICKS_PER_SEC;
    let t_root = now_ft - 900 * FILETIME_TICKS_PER_SEC;
    let t_child = now_ft - 890 * FILETIME_TICKS_PER_SEC;

    let procs = vec![
        // Direct visible window on broken MCP
        mk_proc(
            4001,
            99999,
            t_root,
            "node.exe",
            r"C:\node\node.exe",
            "node.exe @playwright/mcp",
        ),
        // Subtree where child browser owns a visible window -> veto must bubble up to 4010!
        mk_proc(
            4010,
            88888,
            t_root,
            "node.exe",
            r"C:\node\node.exe",
            "node.exe @playwright/mcp --browser chromium",
        ),
        mk_proc(
            4011,
            4010,
            t_child,
            "chrome-headless-shell.exe",
            r"C:\ms-playwright\chrome-headless-shell.exe",
            "chrome-headless-shell.exe --remote-debugging-port=9222",
        ),
    ];

    let visible: HashSet<u32> = [4001, 4011].into_iter().collect();
    let snap = classify_process_snapshot(
        &procs,
        now_ft,
        55555,
        &visible,
        &HashMap::new(),
        &[],
        &[],
        1_766_665_432,
        3,
    );

    assert_eq!(snap.confirmed_count, 0);
    assert_eq!(snap.review_count, 0);
    for pid in [4001, 4010] {
        let it = snap.items.iter().find(|i| i.pid == pid).unwrap();
        assert_eq!(it.tier, ZombieTier::ObserveOnly);
        assert!(it.has_visible_window);
        assert!(!it.default_selected);
        assert!(!it.killable);
        assert_eq!(it.reason_code, "observe_visible_window");
    }
}

#[test]
fn established_tcp_vetoes_l1_while_listen_only_allows_l1_and_reports_reclaimable_ports() {
    let now_ft = 100_000 * FILETIME_TICKS_PER_SEC;
    let t0 = now_ft - 700 * FILETIME_TICKS_PER_SEC;

    let procs = vec![
        // Active SSE MCP with ESTABLISHED connection -> MUST be vetoed to L3 ObserveOnly!
        mk_proc(
            5001,
            99991,
            t0,
            "python.exe",
            r"C:\Python312\python.exe",
            "python.exe -m fastmcp --transport sse --port 8765",
        ),
        // Orphaned MCP holding ONLY a LISTEN port (:9222) with 0 ESTABLISHED -> L1 + reclaimable port!
        mk_proc(
            5002,
            99992,
            t0,
            "node.exe",
            r"C:\node\node.exe",
            "node.exe @playwright/mcp --port 9222",
        ),
    ];

    let mut tcp = HashMap::new();
    tcp.insert(
        5001,
        TcpProcessStats {
            established_count: 2,
            listening_ports: vec![8765],
        },
    );
    tcp.insert(
        5002,
        TcpProcessStats {
            established_count: 0,
            listening_ports: vec![9222],
        },
    );

    let snap = classify_process_snapshot(
        &procs,
        now_ft,
        55555,
        &HashSet::new(),
        &tcp,
        &[],
        &[],
        1_766_665_432,
        3,
    );

    let active_sse = snap.items.iter().find(|i| i.pid == 5001).unwrap();
    assert_eq!(active_sse.tier, ZombieTier::ObserveOnly);
    assert!(active_sse.has_established_tcp);
    assert_eq!(active_sse.established_tcp_count, 2);
    assert!(!active_sse.killable);
    assert_eq!(active_sse.reason_code, "observe_active_tcp");

    let stuck_listen = snap.items.iter().find(|i| i.pid == 5002).unwrap();
    // Safety demotion (ZMB-P0-5): listening MCP server with 0 ESTABLISHED TCP is demoted to L2 NeedsReview
    // (never auto-killed by `--apply`, requires manual review) while still exposing its listening port!
    assert_eq!(stuck_listen.tier, ZombieTier::NeedsReview);
    assert!(!stuck_listen.has_established_tcp);
    assert_eq!(stuck_listen.listening_ports, vec![9222]);
    assert!(!stuck_listen.default_selected);
    assert!(stuck_listen.killable);
}

#[test]
fn self_ancestor_chain_is_strictly_immune_even_when_parent_chain_is_broken() {
    let now_ft = 100_000 * FILETIME_TICKS_PER_SEC;
    let t1 = now_ft - 900 * FILETIME_TICKS_PER_SEC;
    let t2 = now_ft - 800 * FILETIME_TICKS_PER_SEC;
    let t3 = now_ft - 700 * FILETIME_TICKS_PER_SEC;

    // Even if `claude.exe` (6001) and `node.exe` (6002) have a broken parent (99999),
    // because they are ancestors of `self_pid` (6003), they MUST be L0 Immune and omitted!
    let procs = vec![
        mk_proc(6001, 99999, t1, "claude.exe", r"C:\Tools\claude.exe", "claude --headless"),
        mk_proc(6002, 6001, t2, "node.exe", r"C:\node\node.exe", "node.exe @modelcontextprotocol/server-git"),
        mk_proc(6003, 6002, t3, "atlas.exe", r"C:\RepoAstra\atlas.exe", "atlas zombies --json"),
        // Unrelated sibling zombie under dead parent IS still detected
        mk_proc(6009, 88888, t1, "codex.exe", r"C:\Tools\codex.exe", "codex --mcp"),
    ];

    let snap = classify_process_snapshot(
        &procs,
        now_ft,
        6003,
        &HashSet::new(),
        &HashMap::new(),
        &[],
        &[],
        1_766_665_432,
        2,
    );

    assert!(snap.items.iter().all(|i| !matches!(i.pid, 6001..=6003)));
    assert_eq!(snap.confirmed_count, 1);
    assert_eq!(snap.items[0].pid, 6009);
    assert!(snap.immune_processes_skipped >= 3);
}

#[test]
fn strict_l1_l2_l3_boundaries_and_reload_window_duplicate_and_tree_consolidation() {
    let now_ft = 100_000 * FILETIME_TICKS_PER_SEC;
    let t_ide = now_ft - 7200 * FILETIME_TICKS_PER_SEC;
    let t_old = now_ft - 1200 * FILETIME_TICKS_PER_SEC; // 20 min
    let t_new = now_ft - 100 * FILETIME_TICKS_PER_SEC;  // 100s (newer reload copy)
    let t_299s = now_ft - 299 * FILETIME_TICKS_PER_SEC; // 1s short of 5m!
    let t_300s = now_ft - 300 * FILETIME_TICKS_PER_SEC; // exact 5m boundary!
    let t_40m = now_ft - 2400 * FILETIME_TICKS_PER_SEC; // 40m

    let mut active_io_mcp = mk_proc(
        7003,
        99903,
        t_old,
        "node.exe",
        r"C:\node\node.exe",
        "node.exe @modelcontextprotocol/server-sqlite",
    );
    active_io_mcp.delta_io_ops = 1;

    let mut incomplete_telem_mcp = mk_proc(
        7004,
        99904,
        t_old,
        "node.exe",
        r"C:\node\node.exe",
        "node.exe @modelcontextprotocol/server-fetch",
    );
    incomplete_telem_mcp.dual_sampled = false;

    let procs = vec![
        // Exact 299s broken Tier-A -> L3 warmup grace (NOT L1!)
        mk_proc(
            7001,
            99901,
            t_299s,
            "language_server_windows_x64.exe",
            r"C:\Users\Dev\.gemini\antigravity\language_server_windows_x64.exe",
            "language_server_windows_x64.exe --headless",
        ),
        // Exact 300s broken Tier-A (non-serve stdio MCP) -> L1 ConfirmedZombie!
        mk_proc(
            7002,
            99902,
            t_300s,
            "opencode.exe",
            r"C:\Tools\opencode.exe",
            "opencode.exe --stdio",
        ),
        // Active I/O -> L3 ObserveOnly
        active_io_mcp,
        // Incomplete dual-sample telemetry -> L3 ObserveOnly
        incomplete_telem_mcp,
        // Ambiguous broken wrapper (no explicit mcp token) -> L2 NeedsReview (default_selected=false)
        mk_proc(
            7005,
            99905,
            t_old,
            "node.exe",
            r"C:\node\node.exe",
            "npx -y tsx scripts/dev-worker.ts",
        ),
        // Broken generic node referencing known project (>=30m) -> L2 NeedsReview
        mk_proc(
            7006,
            99906,
            t_40m,
            "node.exe",
            r"C:\node\node.exe",
            r"node.exe C:\Work\RepoAstra\scripts\helper.js",
        ),
        // Broken unknown generic python -> L3 ObserveOnly (killable=false)
        mk_proc(
            7007,
            99907,
            t_40m,
            "python.exe",
            r"C:\Python312\python.exe",
            "python.exe my_daemon.py",
        ),
        // Reload Window duplicate under live Cursor.exe:
        mk_proc(7100, 100, t_ide, "Cursor.exe", r"C:\Cursor\Cursor.exe", "Cursor.exe"),
        mk_proc(
            7101,
            7100,
            t_old,
            "node.exe",
            r"C:\node\node.exe",
            "node.exe @upstash/context7-mcp",
        ),
        mk_proc(
            7102,
            7100,
            t_new,
            "node.exe",
            r"C:\node\node.exe",
            "node.exe @upstash/context7-mcp",
        ),
        // Broken wrapper subtree consolidation: cmd.exe -> node (@playwright/mcp) -> chrome-headless-shell
        mk_proc(
            7200,
            99920,
            t_old,
            "cmd.exe",
            r"C:\Windows\System32\cmd.exe",
            "cmd.exe /c npx -y @playwright/mcp",
        ),
        mk_proc(
            7201,
            7200,
            t_old + FILETIME_TICKS_PER_SEC,
            "node.exe",
            r"C:\node\node.exe",
            "node.exe @playwright/mcp",
        ),
        mk_proc(
            7202,
            7201,
            t_old + 2 * FILETIME_TICKS_PER_SEC,
            "chrome-headless-shell.exe",
            r"C:\ms-playwright\chrome-headless-shell.exe",
            "chrome-headless-shell.exe --headless",
        ),
    ];

    let known_projects = vec![PathBuf::from(r"C:\Work\RepoAstra")];
    let snap = classify_process_snapshot(
        &procs,
        now_ft,
        55555,
        &HashSet::new(),
        &HashMap::new(),
        &[],
        &known_projects,
        1_766_665_432,
        6,
    );

    // 7001 (<5m): L3 observe_warmup_grace
    let p7001 = snap.items.iter().find(|i| i.pid == 7001).unwrap();
    assert_eq!(p7001.tier, ZombieTier::ObserveOnly);
    assert_eq!(p7001.reason_code, "observe_warmup_grace");
    assert_eq!(p7001.host_client.as_deref(), Some("antigravity"));

    // 7002 (exact 300s): L1 ConfirmedZombie
    let p7002 = snap.items.iter().find(|i| i.pid == 7002).unwrap();
    assert_eq!(p7002.tier, ZombieTier::ConfirmedZombie);
    assert!(p7002.default_selected);

    // 7003 (delta_io_ops=1): L3 observe_active_io
    let p7003 = snap.items.iter().find(|i| i.pid == 7003).unwrap();
    assert_eq!(p7003.tier, ZombieTier::ObserveOnly);
    assert_eq!(p7003.reason_code, "observe_active_io");

    // 7004 (dual_sampled=false): L3 observe_incomplete_telemetry
    let p7004 = snap.items.iter().find(|i| i.pid == 7004).unwrap();
    assert_eq!(p7004.tier, ZombieTier::ObserveOnly);
    assert_eq!(p7004.reason_code, "observe_incomplete_telemetry");

    // 7005 (ambiguous wrapper): L2 NeedsReview, unchecked by default
    let p7005 = snap.items.iter().find(|i| i.pid == 7005).unwrap();
    assert_eq!(p7005.tier, ZombieTier::NeedsReview);
    assert_eq!(p7005.fingerprint_tier, FingerprintTier::TierB);
    assert!(!p7005.default_selected);
    assert!(p7005.killable);
    assert_eq!(p7005.reason_code, "l2_broken_ambiguous_wrapper");

    // 7006 (project-attributed broken node >=30m): L2 NeedsReview
    let p7006 = snap.items.iter().find(|i| i.pid == 7006).unwrap();
    assert_eq!(p7006.tier, ZombieTier::NeedsReview);
    assert_eq!(
        p7006.matched_project_path.as_deref(),
        Some(r"C:\Work\RepoAstra")
    );
    assert!(!p7006.default_selected);
    assert_eq!(p7006.reason_code, "l2_orphan_project_runtime");

    // 7007 (unknown broken generic python): L3 ObserveOnly, NOT killable
    let p7007 = snap.items.iter().find(|i| i.pid == 7007).unwrap();
    assert_eq!(p7007.tier, ZombieTier::ObserveOnly);
    assert!(!p7007.killable);

    // 7101 (older Reload Window duplicate under live Cursor): L2 NeedsReview; 7102 (newer): L3
    let p7101 = snap.items.iter().find(|i| i.pid == 7101).unwrap();
    assert_eq!(p7101.tier, ZombieTier::NeedsReview);
    assert!(p7101.is_reload_duplicate);
    assert!(!p7101.default_selected);
    assert_eq!(p7101.reason_code, "l2_reload_window_duplicate");

    let p7102 = snap.items.iter().find(|i| i.pid == 7102).unwrap();
    assert_eq!(p7102.tier, ZombieTier::ObserveOnly);
    assert!(!p7102.is_reload_duplicate);

    // 7200 subtree consolidated: 7201 & 7202 are NOT separate rows, tree_rss = 3 * 128 MB!
    assert!(snap.items.iter().all(|i| i.pid != 7201 && i.pid != 7202));
    let p7200 = snap.items.iter().find(|i| i.pid == 7200).unwrap();
    assert_eq!(p7200.tier, ZombieTier::ConfirmedZombie);
    assert_eq!(p7200.descendant_pids.len(), 2);
    assert!(p7200.descendant_pids.contains(&7201));
    assert!(p7200.descendant_pids.contains(&7202));
    assert_eq!(p7200.tree_rss_bytes, 3 * 128 * 1024 * 1024);

    // Verify sorting order: L1 first, then L2, then L3
    let ranks: Vec<u8> = snap
        .items
        .iter()
        .map(|i| match i.tier {
            ZombieTier::ConfirmedZombie => 0,
            ZombieTier::NeedsReview => 1,
            ZombieTier::ObserveOnly => 2,
            ZombieTier::Immune => 3,
        })
        .collect();
    let mut sorted_ranks = ranks.clone();
    sorted_ranks.sort_unstable();
    assert_eq!(ranks, sorted_ranks);
}

#[test]
fn mcp_config_attribution_maps_host_server_and_project_and_redacts_cmdline_secrets() {
    let cursor_cfg = r#"{
        "mcpServers": {
            "custom-db-bridge": {
                "command": "node",
                "args": ["C:\\Tools\\acme-db-bridge\\server.mjs", "--stdio"],
                "env": { "DATABASE_PASSWORD": "ultra-secret-password" }
            }
        }
    }"#;
    let codex_cfg = r#"
[mcp_servers.memory_graph]
command = "uvx"
args = ["acme-memory-graph-tool@1.4.0"]

[mcp_servers.memory_graph.env]
OPENAI_API_KEY = "sk-proj-codex-env-secret-999999"
"#;

    let mut mcp_configs = parse_mcp_json_str(
        cursor_cfg,
        "cursor",
        Some(Path::new(r"C:\Work\CustomerApp")),
    );
    mcp_configs.extend(parse_codex_toml_mcp_str(codex_cfg));

    let now_ft = 100_000 * FILETIME_TICKS_PER_SEC;
    let t0 = now_ft - 900 * FILETIME_TICKS_PER_SEC;

    // Notice neither command line contains the literal word "mcp", yet registry attribution promotes
    // both to Tier-A and attaches host_client + mcp_server_name + matched_project_path!
    let procs = vec![
        mk_proc(
            8001,
            99981,
            t0,
            "node.exe",
            r"C:\node\node.exe",
            r#"node.exe C:\Tools\acme-db-bridge\server.mjs --api-key sk-ant-secret1234567890 KEY=topsecret999"#,
        ),
        mk_proc(
            8002,
            99982,
            t0,
            "python.exe",
            r"C:\Python\python.exe",
            r#"python.exe C:\Users\Dev\.cache\uv\acme-memory-graph-tool --token=ghp_1234567890abcdef --header "Authorization: Bearer my-bearer-secret""#,
        ),
    ];

    let snap = classify_process_snapshot(
        &procs,
        now_ft,
        55555,
        &HashSet::new(),
        &HashMap::new(),
        &mcp_configs,
        &[],
        1_766_665_432,
        4,
    );

    assert_eq!(snap.confirmed_count, 2);
    let p1 = snap.items.iter().find(|i| i.pid == 8001).unwrap();
    assert_eq!(p1.host_client.as_deref(), Some("cursor"));
    assert_eq!(p1.mcp_server_name.as_deref(), Some("custom-db-bridge"));
    assert_eq!(
        p1.matched_project_path.as_deref(),
        Some(r"C:\Work\CustomerApp")
    );
    assert!(!p1.cmdline_redacted.contains("sk-ant-secret1234567890"));
    assert!(!p1.cmdline_redacted.contains("topsecret999"));
    assert!(p1.cmdline_redacted.contains("***REDACTED***"));

    let p2 = snap.items.iter().find(|i| i.pid == 8002).unwrap();
    assert_eq!(p2.host_client.as_deref(), Some("codex"));
    assert_eq!(p2.mcp_server_name.as_deref(), Some("memory_graph"));
    assert!(!p2.cmdline_redacted.contains("ghp_1234567890abcdef"));
    assert!(!p2.cmdline_redacted.contains("my-bearer-secret"));
    assert!(p2.cmdline_redacted.contains("Bearer ***REDACTED***"));
}

#[test]
fn secret_redactor_preserves_harmless_args_and_scrubs_all_secret_classes() {
    let raw = r#"uvx mcp-proxy --api-key "sk-live-secret-key-987654" --token ghp_aBcDeFgHiJkLmNoP --secret=super_secret_val --env="MY_SECRET=plainpass123" -e=API_KEY=plain456 OPENAI_API_KEY=sk-proj-1234567890abc KEY=plainsecret Bearer my_bearer_tok_123 MONKEY=safe --port 8080 C:\Work\RepoAstra\index.js"#;
    let red = redact_cmdline_secrets(raw);
    for leaked in [
        "sk-live-secret-key-987654",
        "ghp_aBcDeFgHiJkLmNoP",
        "super_secret_val",
        "plainpass123",
        "plain456",
        "sk-proj-1234567890abc",
        "plainsecret",
        "my_bearer_tok_123",
    ] {
        assert!(!red.contains(leaked), "leaked `{leaked}` in `{red}`");
    }
    assert!(red.contains("MONKEY=safe"), "false-positive redaction in `{red}`");
    assert!(red.contains("--port 8080"), "lost normal flag in `{red}`");
    assert!(red.contains(r"C:\Work\RepoAstra\index.js"), "lost path in `{red}`");
}

#[test]
fn windows_backslash_agent_paths_match_tier_a_and_conhost_visible_window_vetoes() {
    let now_ft = 100_000 * FILETIME_TICKS_PER_SEC;
    let t0 = now_ft - 900 * FILETIME_TICKS_PER_SEC;

    let procs = vec![
        // Windows backslash path to @anthropic-ai\claude-code -> Tier-A -> L1
        mk_proc(
            8501,
            99851,
            t0,
            "node.exe",
            r"C:\Program Files\nodejs\node.exe",
            r"node.exe C:\Users\Dev\AppData\Roaming\npm\node_modules\@anthropic-ai\claude-code\cli.js",
        ),
        // Windows backslash path to @openai\codex -> Tier-A -> L1
        mk_proc(
            8502,
            99852,
            t0,
            "node.exe",
            r"C:\Program Files\nodejs\node.exe",
            r"node.exe C:\Users\Dev\AppData\Roaming\npm\node_modules\@openai\codex\bin\codex.js",
        ),
        // Orphaned MCP whose attached conhost.exe owns a visible console window -> VETOED to L3!
        mk_proc(
            8510,
            99853,
            t0,
            "node.exe",
            r"C:\Program Files\nodejs\node.exe",
            r"node.exe C:\npm\node_modules\@modelcontextprotocol\server-git\index.js",
        ),
        mk_proc(
            8511,
            8510,
            t0 + FILETIME_TICKS_PER_SEC,
            "conhost.exe",
            r"C:\Windows\System32\conhost.exe",
            r"\??\C:\Windows\system32\conhost.exe 0xffffffff -ForceV1",
        ),
    ];

    let visible: HashSet<u32> = [8511].into_iter().collect();
    let snap = classify_process_snapshot(
        &procs,
        now_ft,
        55555,
        &visible,
        &HashMap::new(),
        &[],
        &[],
        1_766_665_432,
        2,
    );

    let claude = snap.items.iter().find(|i| i.pid == 8501).unwrap();
    assert_eq!(claude.tier, ZombieTier::ConfirmedZombie);
    assert_eq!(claude.host_client.as_deref(), Some("claude_code"));

    let codex = snap.items.iter().find(|i| i.pid == 8502).unwrap();
    assert_eq!(codex.tier, ZombieTier::ConfirmedZombie);
    assert_eq!(codex.host_client.as_deref(), Some("codex"));

    let visible_console_mcp = snap.items.iter().find(|i| i.pid == 8510).unwrap();
    assert_eq!(visible_console_mcp.tier, ZombieTier::ObserveOnly);
    assert!(visible_console_mcp.has_visible_window);
    assert_eq!(visible_console_mcp.reason_code, "observe_visible_window");
    assert!(
        visible_console_mcp.descendant_pids.is_empty(),
        "conhost.exe should not pollute descendant_pids"
    );
}

#[test]
fn live_win32_tree_kill_terminates_verified_parent_and_child_and_protects_caller_parent() {
    use windows::Win32::Foundation::{CloseHandle, FILETIME};
    use windows::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW,
        TH32CS_SNAPPROCESS,
    };
    use windows::Win32::System::Threading::{
        GetProcessTimes, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION,
    };

    // 1. Find our own parent PID and confirm kill guard REFUSES to kill our caller parent!
    let self_pid = std::process::id();
    let mut self_ppid = 0u32;
    if let Ok(snap) = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) } {
        let mut entry = PROCESSENTRY32W {
            dwSize: std::mem::size_of::<PROCESSENTRY32W>() as u32,
            ..Default::default()
        };
        if unsafe { Process32FirstW(snap, &mut entry) }.is_ok() {
            loop {
                if entry.th32ProcessID == self_pid {
                    self_ppid = entry.th32ParentProcessID;
                    break;
                }
                if unsafe { Process32NextW(snap, &mut entry) }.is_err() {
                    break;
                }
            }
        }
        unsafe {
            let _ = CloseHandle(snap);
        }
    }
    if self_ppid > 4 {
        let res = kill_zombie_processes(&[ZombieKillTarget {
            pid: self_ppid,
            expected_creation_ft: 123456,
            expected_exe_name: None,
            kill_tree: true,
            expected_descendant_pids: None,
        }]);
        assert!(!res[0].killed);
        assert_eq!(res[0].reason_code, "refused_self_ancestor");
    }

    // 2. Spawn a real 2-level tree: `cmd.exe /c ping.exe -n 30 127.0.0.1`
    let mut parent = Command::new("cmd.exe")
        .args(["/c", "ping.exe", "-n", "30", "127.0.0.1"])
        .creation_flags(CREATE_NO_WINDOW)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .expect("spawn cmd.exe -> ping.exe");
    let parent_pid = parent.id();

    // Wait briefly until `ping.exe` child appears under `parent_pid`
    let mut found_child = false;
    for _ in 0..20 {
        std::thread::sleep(std::time::Duration::from_millis(50));
        if let Ok(snap) = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) } {
            let mut entry = PROCESSENTRY32W {
                dwSize: std::mem::size_of::<PROCESSENTRY32W>() as u32,
                ..Default::default()
            };
            if unsafe { Process32FirstW(snap, &mut entry) }.is_ok() {
                loop {
                    if entry.th32ParentProcessID == parent_pid {
                        let nlen = entry
                            .szExeFile
                            .iter()
                            .position(|&c| c == 0)
                            .unwrap_or(entry.szExeFile.len());
                        let name = String::from_utf16_lossy(&entry.szExeFile[..nlen]);
                        if name.eq_ignore_ascii_case("ping.exe") {
                            found_child = true;
                            break;
                        }
                    }
                    if unsafe { Process32NextW(snap, &mut entry) }.is_err() {
                        break;
                    }
                }
            }
            unsafe {
                let _ = CloseHandle(snap);
            }
        }
        if found_child {
            break;
        }
    }
    assert!(found_child, "expected ping.exe child under cmd.exe");

    struct TestOwnedHandle(windows::Win32::Foundation::HANDLE);
    impl Drop for TestOwnedHandle {
        fn drop(&mut self) {
            unsafe {
                let _ = CloseHandle(self.0);
            }
        }
    }

    let parent_ct = {
        let h = TestOwnedHandle(
            unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, parent_pid) }
                .expect("open cmd.exe"),
        );
        let mut c = FILETIME::default();
        let mut e = FILETIME::default();
        let mut k = FILETIME::default();
        let mut u = FILETIME::default();
        unsafe {
            GetProcessTimes(h.0, &mut c, &mut e, &mut k, &mut u).expect("GetProcessTimes");
        }
        ((c.dwHighDateTime as u64) << 32) | (c.dwLowDateTime as u64)
    };

    // 2a. Missing expected_descendant_pids on `kill_tree: true` MUST fail closed (P0-03)!
    let missing_desc_res = kill_zombie_processes(&[ZombieKillTarget {
        pid: parent_pid,
        expected_creation_ft: parent_ct,
        expected_exe_name: Some("cmd.exe".to_string()),
        kill_tree: true,
        expected_descendant_pids: None,
    }]);
    assert!(
        !missing_desc_res[0].killed,
        "kill_tree=true without expected_descendant_pids MUST fail closed"
    );
    assert_eq!(
        missing_desc_res[0].reason_code,
        "refused_missing_descendant_allowlist"
    );

    // 2b. Collect actual live child PID of `cmd.exe` (ping.exe) to pass as reviewed allowlist!
    let mut reviewed_children = Vec::new();
    if let Ok(snap) = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) } {
        let mut entry = PROCESSENTRY32W {
            dwSize: std::mem::size_of::<PROCESSENTRY32W>() as u32,
            ..Default::default()
        };
        if unsafe { Process32FirstW(snap, &mut entry) }.is_ok() {
            loop {
                if entry.th32ParentProcessID == parent_pid {
                    reviewed_children.push(entry.th32ProcessID);
                }
                if unsafe { Process32NextW(snap, &mut entry) }.is_err() {
                    break;
                }
            }
        }
        unsafe {
            let _ = CloseHandle(snap);
        }
    }
    assert!(
        !reviewed_children.is_empty(),
        "expected cmd.exe to have live ping.exe child"
    );

    let res = kill_zombie_processes(&[ZombieKillTarget {
        pid: parent_pid,
        expected_creation_ft: parent_ct,
        expected_exe_name: Some("cmd.exe".to_string()),
        kill_tree: true,
        expected_descendant_pids: Some(reviewed_children),
    }]);
    assert!(res[0].killed, "outcome={:?}", res[0]);
    assert!(
        res[0].terminated_pids.len() >= 2,
        "expected both cmd.exe and ping.exe terminated, got {:?}",
        res[0].terminated_pids
    );
    assert!(res[0].terminated_pids.contains(&parent_pid));

    let _ = parent.wait();
}

#[test]
fn live_win32_scan_runs_zero_uac_and_serializes_with_bilingual_reasons() {
    let snap = scan_zombie_processes(&[]);
    assert!(snap.total_processes_scanned > 10);
    assert!(snap.immune_processes_skipped > 0);

    let self_pid = std::process::id();
    assert!(
        snap.items.iter().all(|i| i.pid != self_pid),
        "current process must NEVER appear in zombie scan items"
    );
    for item in &snap.items {
        assert!(!item.reason_code.is_empty());
        assert!(!item.reason_en.is_empty());
        assert!(!item.reason_zh.is_empty());
        assert_ne!(item.tier, ZombieTier::Immune);
        if item.tier == ZombieTier::ConfirmedZombie {
            assert!(item.default_selected);
            assert!(item.killable);
        } else if item.tier == ZombieTier::NeedsReview {
            assert!(!item.default_selected);
            assert!(item.killable);
        } else {
            assert!(!item.default_selected);
            assert!(!item.killable);
        }
    }

    // Verify warm second scan also succeeds fast and preserves invariants
    std::thread::sleep(std::time::Duration::from_millis(60));
    let warm = scan_zombie_processes(&[]);
    eprintln!(
        "[zombie-mcp live bench] cold_ms={} warm_ms={} total_procs={} immune_skipped={} mcp_configs={} L1={} L2={} L3={}",
        snap.scan_duration_ms,
        warm.scan_duration_ms,
        warm.total_processes_scanned,
        warm.immune_processes_skipped,
        warm.mcp_configs_loaded,
        warm.confirmed_count,
        warm.review_count,
        warm.observe_count,
    );
    assert!(warm.total_processes_scanned > 10);

    // Verify full JSON round-trip cleanly
    let json = serde_json::to_string(&snap).unwrap();
    let parsed: ZombieScanSnapshot = serde_json::from_str(&json).unwrap();
    assert_eq!(parsed.total_processes_scanned, snap.total_processes_scanned);
    assert_eq!(parsed.items.len(), snap.items.len());
}

#[test]
fn live_kill_guard_refuses_system_self_missing_ct_and_enforces_toctou_on_real_child() {
    // 1. Hard refusals
    let refused = kill_zombie_processes(&[
        ZombieKillTarget {
            pid: 4,
            expected_creation_ft: 12345,
            expected_exe_name: None,
            kill_tree: true,
            expected_descendant_pids: None,
        },
        ZombieKillTarget {
            pid: std::process::id(),
            expected_creation_ft: 12345,
            expected_exe_name: None,
            kill_tree: true,
            expected_descendant_pids: None,
        },
        ZombieKillTarget {
            pid: 999_999,
            expected_creation_ft: 0,
            expected_exe_name: None,
            kill_tree: true,
            expected_descendant_pids: None,
        },
    ]);
    assert_eq!(refused.len(), 3);
    assert!(!refused[0].killed);
    assert_eq!(refused[0].reason_code, "refused_system_pid");
    assert!(!refused[1].killed);
    assert_eq!(refused[1].reason_code, "refused_self_process");
    assert!(!refused[2].killed);
    assert_eq!(refused[2].reason_code, "refused_missing_creation_time");

    // 2. Real harmless sleeper child (`ping.exe -n 30 127.0.0.1`, zero window)
    let mut child = Command::new("ping.exe")
        .args(["-n", "30", "127.0.0.1"])
        .creation_flags(CREATE_NO_WINDOW)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .expect("spawn ping.exe sleeper");

    let child_pid = child.id();

    // Read child's actual Win32 FILETIME creation timestamp via RAII handle guard (ZMB-P0-9)
    let actual_ct = {
        use windows::Win32::Foundation::{CloseHandle, FILETIME, HANDLE};
        use windows::Win32::System::Threading::{
            GetProcessTimes, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION,
        };
        struct Guard(HANDLE);
        impl Drop for Guard {
            fn drop(&mut self) {
                unsafe {
                    let _ = CloseHandle(self.0);
                }
            }
        }
        let h = Guard(
            unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, child_pid) }
                .expect("open child process"),
        );
        let mut c = FILETIME::default();
        let mut e = FILETIME::default();
        let mut k = FILETIME::default();
        let mut u = FILETIME::default();
        unsafe {
            GetProcessTimes(h.0, &mut c, &mut e, &mut k, &mut u).expect("GetProcessTimes");
        }
        ((c.dwHighDateTime as u64) << 32) | (c.dwLowDateTime as u64)
    };
    assert!(actual_ct > 0);

    // 2a. Wrong creation_ft MUST be rejected by TOCTOU guard and leave child ALIVE!
    let wrong_ct_res = kill_zombie_processes(&[ZombieKillTarget {
        pid: child_pid,
        expected_creation_ft: actual_ct + 1,
        expected_exe_name: Some("ping.exe".to_string()),
        kill_tree: true,
        expected_descendant_pids: None,
    }]);
    assert!(!wrong_ct_res[0].killed);
    assert_eq!(wrong_ct_res[0].reason_code, "pid_recycled_toctou");
    assert!(
        child.try_wait().unwrap().is_none(),
        "child must stay alive when TOCTOU creation_ft mismatches"
    );

    // 2b. Wrong expected_exe_name MUST be rejected and leave child ALIVE!
    let wrong_exe_res = kill_zombie_processes(&[ZombieKillTarget {
        pid: child_pid,
        expected_creation_ft: actual_ct,
        expected_exe_name: Some("definitely_not_ping.exe".to_string()),
        kill_tree: true,
        expected_descendant_pids: None,
    }]);
    assert!(!wrong_exe_res[0].killed);
    assert_eq!(wrong_exe_res[0].reason_code, "exe_mismatch_toctou");
    assert!(
        child.try_wait().unwrap().is_none(),
        "child must stay alive when expected_exe_name mismatches"
    );

    // 2c. Exact verified (pid, creation_ft, exe_name, reviewed empty descendant list) MUST safely terminate child!
    let ok_res = kill_zombie_processes(&[ZombieKillTarget {
        pid: child_pid,
        expected_creation_ft: actual_ct,
        expected_exe_name: Some("PING.EXE".to_string()),
        kill_tree: true,
        expected_descendant_pids: Some(Vec::new()),
    }]);
    assert!(ok_res[0].killed, "outcome={:?}", ok_res[0]);
    assert_eq!(ok_res[0].reason_code, "terminated_verified_tree");
    assert!(ok_res[0].terminated_pids.contains(&child_pid));
    assert!(!ok_res[0].reason_en.is_empty());
    assert!(!ok_res[0].reason_zh.is_empty());

    // Confirm child actually exited cleanly (reap handle)
    let status = child.wait().expect("reap terminated child");
    assert!(!status.success());
}

#[test]
fn audit_r1_zombie_utf8_path_non_panic_weak_token_and_redaction_hardening() {
    let now_ft = 100_000 * FILETIME_TICKS_PER_SEC;
    let t_old = now_ft - 900 * FILETIME_TICKS_PER_SEC;

    // 1. ZMB-P0-7: Non-ASCII project path prefix collision MUST NOT panic on UTF-8 char boundary!
    let procs = vec![mk_proc(
        8101,
        99999,
        t_old,
        "node.exe",
        r"C:\node\node.exe",
        "node.exe 项目2/server.js --port 3000",
    )];
    let known = vec![PathBuf::from("项目")];
    let cfgs = parse_mcp_json_str(
        r#"{"mcpServers":{"demo":{"command":"node","args":["--port","3000","--token","SuperSecretValue123"]}}}"#,
        "cursor",
        None,
    );
    // ZMB-P1-12: stateful array redaction MUST scrub "SuperSecretValue123"!
    for c in &cfgs {
        assert!(c.args.iter().all(|a| !a.contains("SuperSecretValue123")));
        assert!(c.match_tokens.iter().all(|t| t != "3000" && !t.contains("SuperSecretValue123")));
    }
    let snap = classify_process_snapshot(
        &procs,
        now_ft,
        55555,
        &HashSet::new(),
        &HashMap::new(),
        &cfgs,
        &known,
        1_766_665_432,
        1,
    );
    // ZMB-P0-4: ordinary `node.exe ... --port 3000` MUST NOT be promoted to L1!
    assert_eq!(snap.confirmed_count, 0);

    // 2. ZMB-P1-10 & ZMB-P1-11: quoted `--token=VAL`, escaped quote, query param, single-token URL
    let red = redact_cmdline_secrets(
        r#"node mcp.js "--token=QUOTED_VAL" --api-token --DASH_VAL -e DATABASE_URL=pg://u:p@h https://ghp_onlyuser@github.com/r?access_token=QTOK99"#,
    );
    assert!(!red.contains("QUOTED_VAL"), "red={red}");
    assert!(!red.contains("DASH_VAL"), "red={red}");
    assert!(!red.contains("pg://u:p@h"), "red={red}");
    assert!(!red.contains("ghp_onlyuser"), "red={red}");
    assert!(!red.contains("QTOK99"), "red={red}");
}

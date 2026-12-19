// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2025-2026 jjh138792
// MirageForge: https://github.com/jjh138792/MirageForge

mod alchemy;
mod audit;
mod backup;
mod compiler;
mod daemon;
mod device_info;
mod fs_atomic;
mod ipc;
mod models;
mod probe;
mod store;
mod watcher;

use alchemy::parse_build_prop;
use device_info::{clone_host_as_template, collect_host_device_info};
use fs_atomic::{is_safe_token, read_file_str, write_file_atomic};
use models::*;
use probe::{CapturePropInput, ProbeDoctor};
use std::collections::{BTreeMap, HashSet};
use std::env;
use std::io::{self, Read, Write};
use std::process;
use std::thread;
use std::time::Duration;
use store::StoreEngine;

fn has_flag(args: &[String], flag: &str) -> bool {
    args.iter().any(|a| a == flag)
}

fn find_opt<'a>(args: &'a [String], opt: &str) -> Option<&'a str> {
    for i in 0..args.len().saturating_sub(1) {
        if args[i] == opt {
            return Some(&args[i + 1]);
        }
    }
    None
}

fn get_opt<'a>(args: &'a [String], opt: &str, def: &'a str) -> &'a str {
    find_opt(args, opt).unwrap_or(def)
}

fn parse_bool_val(s: &str) -> bool {
    s == "1" || s.eq_ignore_ascii_case("true")
}

fn read_stdin_all() -> String {
    let mut buf = String::new();
    let _ = io::stdin().read_to_string(&mut buf);
    buf
}

fn load_flight_logs_fallback(pkg: &str, sid: &str, limit: usize) -> Vec<FlightLogEvent> {
    let raw = read_file_str(FLIGHT_LOG_FILE);
    let mut rows = Vec::new();
    for line in raw.lines().rev() {
        let tr = line.trim();
        if tr.is_empty() {
            continue;
        }
        if let Ok(ev) = serde_json::from_str::<FlightLogEvent>(tr) {
            if !pkg.is_empty() && ev.pkg != pkg {
                continue;
            }
            if !sid.is_empty() && ev.sid != sid {
                continue;
            }
            rows.push(ev);
            if rows.len() >= limit {
                break;
            }
        }
    }
    rows
}

fn fetch_daemon_logs(pkg: &str, sid: &str, limit: usize) -> Vec<FlightLogEvent> {
    ipc::call_daemon(
        "log.query",
        serde_json::json!({ "pkg": pkg, "sid": sid, "limit": limit }),
        250,
    )
    .and_then(|r| if r.ok { r.data } else { None })
    .and_then(|d| serde_json::from_value::<Vec<FlightLogEvent>>(d).ok())
    .unwrap_or_else(|| load_flight_logs_fallback(pkg, sid, limit))
}

fn print_flight_event_pretty(ev: &FlightLogEvent) {
    let err_part = if ev.errno != 0 {
        format!(" errno={}", ev.errno)
    } else {
        String::new()
    };
    let cnt_part = if ev.count > 1 {
        format!(" x{}", ev.count)
    } else {
        String::new()
    };
    println!(
        "[{}][+{}ms][{}][{}] {} ({}) :: {} -> {}{} | {}{}",
        ev.level,
        ev.dt_ms,
        ev.phase,
        ev.domain,
        ev.pkg,
        ev.sid,
        ev.target,
        ev.result,
        err_part,
        ev.detail,
        cnt_part
    );
}

fn run_follow_logs(pkg: &str, sid: &str, initial_tail: usize, json_mode: bool) {
    let mut seen: HashSet<String> = HashSet::with_capacity(512);
    let mut initial = fetch_daemon_logs(pkg, sid, initial_tail.clamp(1, 200));
    initial.reverse();

    let emit = |ev: &FlightLogEvent, seen_set: &mut HashSet<String>| {
        let sig = format!(
            "{}|{}|{}|{}|{}|{}|{}",
            ev.sid, ev.ts, ev.phase, ev.domain, ev.action, ev.target, ev.count
        );
        if seen_set.len() > 8000 {
            seen_set.clear();
        }
        if seen_set.insert(sig) {
            if json_mode {
                if let Ok(line) = serde_json::to_string(ev) {
                    println!("{}", line);
                }
            } else {
                print_flight_event_pretty(ev);
            }
            let _ = io::stdout().flush();
        }
    };

    for ev in &initial {
        emit(ev, &mut seen);
    }

    loop {
        thread::sleep(Duration::from_millis(500));
        let mut batch = fetch_daemon_logs(pkg, sid, 150);
        batch.reverse();
        for ev in &batch {
            emit(ev, &mut seen);
        }
    }
}

fn print_audit_pretty(report: &audit::AuditReport) {
    println!("==========================================");
    println!(
        "  红队内核体检: {} [{}]",
        report.pkg, report.overall
    );
    println!("==========================================");
    println!(
        "- 配置态: {} | Prop:{} | GPU:{} | MountNS:{} | Scope:{} | Probe:{}",
        if report.configured {
            report.tpl_id.as_str()
        } else {
            "原生(未配置)"
        },
        report.prop_mode,
        report.gpu_mode,
        report.mount_ns as u8,
        report.process_scope,
        report.probe as u8
    );
    println!(
        "- 宿主机: PID1泄漏={} | .st_ns残留={}",
        report.host_leaked_mounts, report.stage_dir_residue
    );
    for c in &report.checks {
        println!(
            "  [{}] {}: {} ({})",
            c.status.to_uppercase(),
            c.title,
            c.summary,
            c.detail
        );
    }
    if !report.processes.is_empty() {
        println!("- 活跃进程矩阵:");
        for p in &report.processes {
            println!(
                "  * PID={} UID={} {} | so={} anon={} dirty={}KB (s:{} p:{}) | mounts(p:{} s:{} prop:{})",
                p.pid,
                p.uid,
                p.proc,
                p.so_maps_count,
                p.anon_prop_count,
                p.prop_dirty_kb,
                p.prop_vma_shared,
                p.prop_vma_private,
                p.proc_mounts,
                p.sys_mounts,
                p.prop_mounts
            );
        }
    }
}

fn main() {
    let args: Vec<String> = env::args().collect();
    let meta = read_module_meta();

    if args.len() < 2 {
        println!(
            "蜃楼工坊 · MirageForge Rust CLI Engine v{} (code {}) [from module.prop]",
            meta.version, meta.version_code
        );
        return;
    }

    let cmd = args[1].as_str();
    let json_mode = has_flag(&args, "--json");

    if cmd == "daemon" {
        let sub = args.get(2).map(|s| s.as_str()).unwrap_or("start");
        match sub {
            "start" => {
                daemon::run_daemon();
            }
            "ping" | "status" => {
                if let Some(info) = ipc::ping_daemon() {
                    if json_mode {
                        println!(
                            "{{\"ok\":true,\"running\":true,\"ipcReady\":true,\"pid\":{},\"uptimeSec\":{},\"version\":\"{}\",\"cachedApps\":{},\"runtimeStatuses\":{},\"bufferedLogs\":{},\"watcherActive\":{}}}",
                            info.pid,
                            info.uptime_sec,
                            info.version,
                            info.cached_apps,
                            info.runtime_statuses,
                            info.buffered_logs,
                            info.watcher_active
                        );
                    } else {
                        println!(
                            "[MirageForge Daemon] 运行中 PID={} | Uptime={}s | 缓存应用={} | 内存日志={} | 监听={}",
                            info.pid,
                            info.uptime_sec,
                            info.cached_apps,
                            info.buffered_logs,
                            if info.watcher_active { "开启" } else { "关闭" }
                        );
                    }
                } else {
                    let fallback_pid = daemon::get_running_daemon_pid().unwrap_or(0);
                    if json_mode {
                        println!(
                            "{{\"ok\":true,\"running\":{},\"ipcReady\":false,\"pid\":{}}}",
                            fallback_pid > 0,
                            fallback_pid
                        );
                    } else {
                        println!("[MirageForge Daemon] 未就绪 (PID={})", fallback_pid);
                    }
                    if sub == "ping" {
                        process::exit(1);
                    }
                }
            }
            "reload" => {
                let ok = ipc::notify_daemon_reload();
                println!("{{\"ok\":{}}}", ok);
                if !ok {
                    process::exit(1);
                }
            }
            "logs" => {
                let pkg = get_opt(&args, "--pkg", "");
                let sid = get_opt(&args, "--sid", "");
                let limit = get_opt(&args, "--limit", "150")
                    .parse::<usize>()
                    .unwrap_or(150)
                    .clamp(1, 1000);

                if has_flag(&args, "--follow") || has_flag(&args, "-f") {
                    run_follow_logs(pkg, sid, limit.min(40), json_mode);
                    return;
                }

                let events = fetch_daemon_logs(pkg, sid, limit);
                if json_mode {
                    println!(
                        "{}",
                        serde_json::to_string(&events).unwrap_or_else(|_| "[]".into())
                    );
                } else if events.is_empty() {
                    println!("  (暂无飞行记录仪日志)");
                } else {
                    for ev in &events {
                        print_flight_event_pretty(ev);
                    }
                }
            }
            "clear-logs" => {
                if !ipc::call_daemon("log.clear", serde_json::json!({}), 200)
                    .map(|r| r.ok)
                    .unwrap_or(false)
                {
                    write_file_atomic(FLIGHT_LOG_FILE, "", 0o600);
                }
                println!("{{\"ok\":true}}");
            }
            _ => process::exit(1),
        }
        return;
    }

    if cmd == "audit" {
        let pkg = match args.get(2) {
            Some(p) if is_safe_token(p) => p.as_str(),
            _ => {
                println!("{{\"ok\":false,\"error\":\"invalid_pkg\"}}");
                process::exit(1);
            }
        };

        if json_mode {
            if let Some(data) = ipc::call_daemon(
                "audit.process",
                serde_json::json!({ "pkg": pkg }),
                400,
            )
            .and_then(|r| if r.ok { r.data } else { None })
            {
                println!("{}", serde_json::to_string(&data).unwrap_or_else(|_| "{}".into()));
                return;
            }
            let report = audit::audit_package(pkg);
            println!("{}", serde_json::to_string(&report).unwrap_or_else(|_| "{}".into()));
        } else {
            let report = audit::audit_package(pkg);
            print_audit_pretty(&report);
        }
        return;
    }

    if cmd == "zygisk-fetch" {
        if args.len() < 3 || !is_safe_token(&args[2]) {
            process::exit(1);
        }
        let conf_path = format!("{}/{}.conf", APPS_DIR, args[2]);
        let content = read_file_str(&conf_path);
        if content.is_empty() {
            process::exit(1);
        }
        print!("{}", content);
        return;
    }

    if cmd == "watch-installs" {
        if has_flag(&args, "--init-snapshot") {
            let _ = watcher::scan_once(true);
            if json_mode {
                println!("{{\"ok\":true,\"mode\":\"init-snapshot\"}}");
            }
            return;
        }
        if has_flag(&args, "--once") {
            let added = watcher::scan_once(false);
            if json_mode {
                println!("{{\"ok\":true,\"added\":{}}}", added);
            } else {
                println!("[MirageForge] watch-installs --once added {} app(s).", added);
            }
            return;
        }
        daemon::run_daemon();
        return;
    }

    if cmd == "device-info" {
        let info = collect_host_device_info();
        if json_mode {
            println!("{}", serde_json::to_string(&info).unwrap_or_else(|_| "{}".into()));
        } else {
            println!("Device  : {} {} ({})", info.brand, info.model, info.device);
            println!("Android : {} (SDK {})", info.android_release, info.sdk_int);
            println!("Kernel  : {} ({})", info.kernel_release, info.arch);
            println!("CPU     : {} ({} cores | {})", info.cpu_hardware, info.cpu_cores, info.cpu_clusters);
            println!("GPU     : {}", info.gpu_renderer);
            println!("RAM     : {} GB", info.ram_gb);
            println!("Root    : {} {}", info.root_manager, info.root_version);
            println!("Zygisk  : {} {}", info.zygisk_impl, info.zygisk_version);
        }
        return;
    }

    let mut store = StoreEngine::new();

    if cmd == "init" {
        store.init_storage(true);
        if json_mode {
            println!(
                "{{\"ok\":true,\"version\":\"{}\",\"versionCode\":{}}}",
                store.meta.version, store.meta.version_code
            );
        } else {
            println!(
                "[MirageForge] Rust CLI v{} initialized ({} templates ready).",
                store.meta.version,
                store.templates.len()
            );
        }
        return;
    }

    store.init_storage(false);

    match cmd {
        "status" => {
            let ping = ipc::ping_daemon();
            let daemon_pid = ping
                .as_ref()
                .map(|p| p.pid)
                .or_else(daemon::get_running_daemon_pid);
            let ipc_ready = ping.is_some();
            let buffered_logs = ping.as_ref().map(|p| p.buffered_logs).unwrap_or(0);
            let runtime_map = StoreEngine::load_runtime_status();
            if json_mode {
                println!(
                    "{{\"ok\":true,\"version\":\"{}\",\"versionCode\":{},\"activeApps\":{},\"templateCount\":{},\"autoSpoofEnabled\":{},\"watcherRunning\":{},\"watcherPid\":{},\"daemonRunning\":{},\"daemonPid\":{},\"ipcReady\":{},\"bufferedLogs\":{},\"runtimeStatusCount\":{}}}",
                    store.meta.version,
                    store.meta.version_code,
                    store.routes.len(),
                    store.templates.len(),
                    store.auto_spoof.enabled,
                    daemon_pid.is_some(),
                    daemon_pid.unwrap_or(0),
                    daemon_pid.is_some(),
                    daemon_pid.unwrap_or(0),
                    ipc_ready,
                    buffered_logs,
                    runtime_map.len()
                );
            } else {
                println!("==========================================");
                println!("  蜃楼工坊 · MirageForge v{} (Rust Core)", store.meta.version);
                println!("==========================================");
                println!("- 已储备全息模板数: {} 套", store.templates.len());
                println!("- 当前生效分流应用: {} 款", store.routes.len());
                println!(
                    "- 统一守护中枢: {} (UDS IPC: {} | 内存日志: {} 条)",
                    daemon_pid
                        .map(|p| format!("运行中 PID {}", p))
                        .unwrap_or_else(|| "未运行".into()),
                    if ipc_ready { "就绪" } else { "文件回退" },
                    buffered_logs
                );
                println!(
                    "- 新应用自动托管: {}",
                    if store.auto_spoof.enabled {
                        format!("开启 -> {}", store.auto_spoof.tpl_id)
                    } else {
                        "关闭".into()
                    }
                );
                for r in store.routes.values() {
                    let m_name = store
                        .templates
                        .get(&r.tpl_id)
                        .map(|t| t.name.as_str())
                        .unwrap_or(&r.tpl_id);
                    println!(
                        "  * {} -> [{} | Build:{}({}) GL:{}({}) HDR:{} CPU:{} Mem:{} Nodes:{} MountNS:{} Proc:{} Probe:{} SDK:{} FPS:{}Hz]",
                        r.pkg_name,
                        m_name,
                        r.build as u8,
                        r.prop_mode,
                        r.gl as u8,
                        r.gpu_mode,
                        r.hdr_spoof as u8,
                        r.cpu as u8,
                        r.mem as u8,
                        r.vfs_nodes as u8,
                        r.mount_ns as u8,
                        r.process_scope,
                        r.probe as u8,
                        r.sdk_spoof as u8,
                        r.refresh_rate
                    );
                }
            }
        }
        "state" => {
            println!("{}", store.export_full_json());
        }
        "sync" => {
            store.save_all_and_compile();
            println!("{{\"ok\":true}}");
        }
        "backup" => {
            let sub = args.get(2).map(|s| s.as_str()).unwrap_or("");
            match sub {
                "export" => {
                    let out = args.get(3).map(|s| s.as_str()).unwrap_or("-");
                    if out == "-" {
                        print!("{}", backup::build_backup_json(&store));
                    } else {
                        let ok = backup::export_backup_to_file(&store, out);
                        println!(
                            "{{\"ok\":{},\"path\":\"{}\",\"templates\":{},\"routes\":{}}}",
                            ok,
                            out,
                            store.templates.len(),
                            store.routes.len()
                        );
                        if !ok {
                            process::exit(1);
                        }
                    }
                }
                "import" => {
                    let src = match args.get(3) {
                        Some(s) => s.as_str(),
                        None => process::exit(1),
                    };
                    let replace_mode = get_opt(&args, "--mode", "merge")
                        .eq_ignore_ascii_case("replace");
                    let raw = if src == "-" {
                        read_stdin_all()
                    } else {
                        read_file_str(src)
                    };
                    let rep = backup::import_backup_from_json(&mut store, &raw, replace_mode);
                    println!("{}", serde_json::to_string(&rep).unwrap_or_else(|_| "{\"ok\":false}".into()));
                    if !rep.ok {
                        process::exit(1);
                    }
                }
                _ => process::exit(1),
            }
        }
        "runtime-status" => {
            let sub = args.get(2).map(|s| s.as_str()).unwrap_or("list");
            match sub {
                "clear" => {
                    if !ipc::clear_daemon_runtime_status() {
                        StoreEngine::clear_runtime_status();
                    }
                    println!("{{\"ok\":true}}");
                }
                _ => {
                    let map = ipc::call_daemon("status.get", serde_json::json!({}), 150)
                        .and_then(|r| if r.ok { r.data } else { None })
                        .and_then(|d| {
                            serde_json::from_value::<BTreeMap<String, RuntimeStatusEntry>>(d).ok()
                        })
                        .unwrap_or_else(StoreEngine::load_runtime_status);
                    if json_mode {
                        println!("{}", serde_json::to_string(&map).unwrap_or_else(|_| "{}".into()));
                    } else if map.is_empty() {
                        println!("  (暂无已记录的应用运行态状态)");
                    } else {
                        for (pkg, st) in map {
                            println!(
                                "  * {} [PID:{}] Prop:{}->{} (核验:{}, +插:{}) | VFS:{}/{} (活体:{}) | 零驻留:{}",
                                pkg,
                                st.pid,
                                st.prop_req,
                                st.prop_eff,
                                st.prop_verified,
                                st.prop_inserted,
                                st.vfs_mounted,
                                st.vfs_requested,
                                st.live_nodes,
                                if st.zero_residence { "是" } else { "否" }
                            );
                        }
                    }
                }
            }
        }
        "auto-spoof" => {
            let sub = args.get(2).map(|s| s.as_str()).unwrap_or("get");
            match sub {
                "get" => {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&store.auto_spoof).unwrap_or_else(|_| "{}".into())
                    );
                }
                "status" => {
                    let pid = watcher::get_running_watcher_pid();
                    let ipc_ready = ipc::ping_daemon().is_some();
                    println!(
                        "{{\"ok\":true,\"enabled\":{},\"tplId\":\"{}\",\"watcherRunning\":{},\"watcherPid\":{},\"ipcReady\":{}}}",
                        store.auto_spoof.enabled,
                        store.auto_spoof.tpl_id,
                        pid.is_some(),
                        pid.unwrap_or(0),
                        ipc_ready
                    );
                }
                "set" | "set-stdin" => {
                    let payload = if sub == "set-stdin" {
                        read_stdin_all()
                    } else {
                        get_opt(&args, "--json", "").to_string()
                    };
                    match serde_json::from_str::<AutoSpoofConfig>(&payload) {
                        Ok(cfg) => {
                            let will_enable = cfg.enabled;
                            if store.save_auto_spoof(cfg) {
                                if will_enable {
                                    let _ = watcher::scan_once(true);
                                }
                                println!("{{\"ok\":true}}");
                            } else {
                                println!("{{\"ok\":false,\"error\":\"invalid_auto_spoof\"}}");
                                process::exit(1);
                            }
                        }
                        Err(_) => {
                            println!("{{\"ok\":false,\"error\":\"json_parse_error\"}}");
                            process::exit(1);
                        }
                    }
                }
                _ => process::exit(1),
            }
        }
        "clone-device" => {
            let custom_id = get_opt(&args, "--id", "");
            let cid_opt = if custom_id.is_empty() { None } else { Some(custom_id) };
            if let Some(tpl) = clone_host_as_template(cid_opt) {
                if has_flag(&args, "--save") {
                    store.upsert_template(tpl.clone());
                }
                println!("{}", serde_json::to_string(&tpl).unwrap_or_default());
            } else {
                println!("{{\"ok\":false,\"error\":\"clone_failed\"}}");
                process::exit(1);
            }
        }
        "template" => {
            let sub = args.get(2).map(|s| s.as_str()).unwrap_or("list");
            match sub {
                "list" => println!("{}", store.export_full_json()),
                "get" => {
                    if let Some(id) = args.get(3) {
                        if let Some(tpl) = store.templates.get(id) {
                            println!("{}", serde_json::to_string(tpl).unwrap_or_default());
                            return;
                        }
                    }
                    println!("{{\"ok\":false,\"error\":\"not_found\"}}");
                    process::exit(1);
                }
                "export-share" => {
                    if let Some(id) = args.get(3) {
                        if let Some(tpl) = store.templates.get(id) {
                            let code = encode_template_share_code(tpl);
                            if json_mode {
                                println!("{{\"ok\":true,\"id\":\"{}\",\"code\":\"{}\"}}", id, code);
                            } else {
                                println!("{}", code);
                            }
                            return;
                        }
                    }
                    println!("{{\"ok\":false,\"error\":\"not_found\"}}");
                    process::exit(1);
                }
                "import-share" => {
                    let raw = match args.get(3) {
                        Some(s) if s != "-" => s.clone(),
                        _ => read_stdin_all(),
                    };
                    if let Some(tpl) = decode_template_share_code(&raw) {
                        if has_flag(&args, "--save") {
                            store.upsert_template(tpl.clone());
                        }
                        println!("{}", serde_json::to_string(&tpl).unwrap_or_default());
                    } else {
                        println!("{{\"ok\":false,\"error\":\"invalid_share_code\"}}");
                        process::exit(1);
                    }
                }
                "set" | "set-stdin" => {
                    let payload = if sub == "set-stdin" {
                        read_stdin_all()
                    } else {
                        get_opt(&args, "--json", "").to_string()
                    };
                    match serde_json::from_str::<DeviceTemplate>(&payload) {
                        Ok(tpl) => {
                            let id = tpl.id.clone();
                            if store.upsert_template(tpl) {
                                println!("{{\"ok\":true,\"id\":\"{}\"}}", id);
                            } else {
                                println!("{{\"ok\":false,\"error\":\"invalid_template\"}}");
                                process::exit(1);
                            }
                        }
                        Err(_) => {
                            println!("{{\"ok\":false,\"error\":\"json_parse_error\"}}");
                            process::exit(1);
                        }
                    }
                }
                "delete" => {
                    let ok = args.get(3).map(|id| store.delete_template(id)).unwrap_or(false);
                    println!("{{\"ok\":{}}}", ok);
                    if !ok {
                        process::exit(1);
                    }
                }
                _ => process::exit(1),
            }
        }
        "parse-prop" => {
            let src = match args.get(2) {
                Some(s) => s.as_str(),
                None => process::exit(1),
            };
            let raw = if src == "-" {
                read_stdin_all()
            } else {
                read_file_str(src)
            };
            let custom_id = get_opt(&args, "--id", "");
            let cid_opt = if custom_id.is_empty() { None } else { Some(custom_id) };

            if let Some(parsed) = parse_build_prop(&raw, cid_opt) {
                if has_flag(&args, "--save") {
                    store.upsert_template(parsed.clone());
                }
                println!("{}", serde_json::to_string(&parsed).unwrap_or_default());
            } else {
                println!("{{\"ok\":false,\"error\":\"no_valid_props\"}}");
                process::exit(1);
            }
        }
        "route" => {
            let sub = args.get(2).map(|s| s.as_str()).unwrap_or("");
            if sub == "set" && args.len() >= 5 {
                let fps_str = get_opt(&args, "--fps", get_opt(&args, "--refresh-rate", "0"));
                let mount_ns_str = get_opt(&args, "--mount-ns", get_opt(&args, "--seccomp", "0"));
                let legacy_vfs = parse_bool_val(get_opt(&args, "--vfs", "1"));
                let cpu = find_opt(&args, "--cpu").map(parse_bool_val).unwrap_or(legacy_vfs);
                let mem = find_opt(&args, "--mem").map(parse_bool_val).unwrap_or(legacy_vfs);
                let vfs_nodes = find_opt(&args, "--vfs-nodes").map(parse_bool_val).unwrap_or(legacy_vfs);

                let prop_mode = if let Some(pm) = find_opt(&args, "--prop-mode") {
                    sanitize_prop_mode(pm)
                } else if parse_bool_val(get_opt(&args, "--cow-prop", "0")) {
                    "cow".into()
                } else {
                    "hook".into()
                };

                let gpu_mode = sanitize_gpu_mode(get_opt(&args, "--gpu-mode", "safe"));
                let process_scope =
                    sanitize_process_scope(get_opt(&args, "--process-scope", "smart"));
                let process_rules = if let Some(b64) = find_opt(&args, "--process-rules-b64") {
                    base64_url_decode(b64)
                        .and_then(|bytes| String::from_utf8(bytes).ok())
                        .map(|s| sanitize_process_rules(&s))
                        .unwrap_or_default()
                } else {
                    sanitize_process_rules(get_opt(&args, "--process-rules", ""))
                };

                let mut overrides = find_opt(&args, "--overrides-b64")
                    .and_then(base64_url_decode)
                    .and_then(|bytes| serde_json::from_slice::<AppOverrides>(&bytes).ok())
                    .unwrap_or_default();

                if let Some(ram_s) = find_opt(&args, "--ram-override") {
                    overrides.ram_gb = ram_s.trim().parse::<i32>().ok().filter(|&v| v > 0);
                }
                if let Some(cores_s) = find_opt(&args, "--cores-override") {
                    overrides.cpu_cores = cores_s.trim().parse::<i32>().ok().filter(|&v| v > 0);
                }
                if let Some(cp_b64) = find_opt(&args, "--custom-props-b64") {
                    if let Some(bytes) = base64_url_decode(cp_b64) {
                        if let Ok(text) = String::from_utf8(bytes) {
                            overrides.custom_props = text;
                        }
                    }
                }
                overrides.normalize();

                let mut route = AppRoute {
                    pkg_name: args[3].clone(),
                    tpl_id: args[4].clone(),
                    build: parse_bool_val(get_opt(&args, "--build", "1")),
                    prop_mode,
                    cow_prop: false,
                    gl: parse_bool_val(get_opt(&args, "--gl", "1")),
                    gpu_mode,
                    vfs: cpu || mem || vfs_nodes,
                    cpu,
                    mem,
                    vfs_nodes,
                    probe: parse_bool_val(get_opt(&args, "--probe", "0")),
                    sdk_spoof: parse_bool_val(get_opt(&args, "--sdk", "0")),
                    hdr_spoof: parse_bool_val(get_opt(&args, "--hdr", "0")),
                    refresh_rate: sanitize_refresh_rate(fps_str.parse::<i32>().unwrap_or(0)),
                    mount_ns: parse_bool_val(mount_ns_str),
                    mount_ns_skip_dynamic_prop: parse_bool_val(get_opt(
                        &args,
                        "--mount-ns-skip-dynamic-prop",
                        "1",
                    )),
                    vfs_passthrough_cpufreq: parse_bool_val(get_opt(
                        &args,
                        "--vfs-passthrough-cpufreq",
                        "0",
                    )),
                    process_scope,
                    process_rules,
                    overrides,
                };
                route.normalize();
                let restart = has_flag(&args, "--restart");
                let ok = store.set_route(route, restart);
                println!("{{\"ok\":{}}}", ok);
                if !ok {
                    process::exit(1);
                }
            } else if sub == "remove" && args.len() >= 4 {
                let restart = has_flag(&args, "--restart");
                let ok = store.remove_route(&args[3], restart);
                println!("{{\"ok\":{}}}", ok);
                if !ok {
                    process::exit(1);
                }
            } else {
                process::exit(1);
            }
        }
        "probe" => {
            let sub = args.get(2).map(|s| s.as_str()).unwrap_or("list");
            let limit = get_opt(&args, "--limit", "150").parse::<usize>().unwrap_or(150).max(1);
            match sub {
                "sessions" => {
                    let filter_q = get_opt(&args, "--pkg", get_opt(&args, "--q", ""));
                    let sess_limit = get_opt(&args, "--limit", "20")
                        .parse::<usize>()
                        .unwrap_or(20)
                        .clamp(1, 50);
                    let sessions = ProbeDoctor::query_flight_sessions(filter_q, sess_limit);
                    if json_mode {
                        println!(
                            "{}",
                            serde_json::to_string(&sessions).unwrap_or_else(|_| "[]".into())
                        );
                    } else if sessions.is_empty() {
                        println!("  (暂无飞行记录仪冷启动会话)");
                    } else {
                        for s in sessions {
                            println!(
                                "=== {} [{}] PID={} (+{}ms | 零驻留:{} | 噪音折叠:{}) ===",
                                s.pkg,
                                s.sid,
                                s.pid,
                                s.total_ms,
                                if s.zero_residence { "是" } else { "否" },
                                s.noise_count
                            );
                            for st in &s.stages {
                                println!(
                                    "  [{}] {}: {} (errno={}) {}",
                                    st.status.to_uppercase(),
                                    st.label,
                                    st.result,
                                    st.errno,
                                    st.detail
                                );
                            }
                            if !s.blockers.is_empty() {
                                println!("  阻断项: {}", s.blockers.join(", "));
                            }
                        }
                    }
                }
                "list" => {
                    let filter_pkg = get_opt(&args, "--pkg", "");
                    let unmapped = has_flag(&args, "--unmapped");
                    let events = ProbeDoctor::query_probe_logs(filter_pkg, unmapped, limit);
                    if json_mode {
                        println!("{}", serde_json::to_string(&events).unwrap_or_else(|_| "[]".into()));
                    } else {
                        for e in events {
                            print!("[{}] {} : {} => {}", e.domain, e.pkg, e.key, e.value);
                            if !e.stack.is_empty() {
                                print!("\n    \\_ Stack: {}", e.stack);
                            }
                            println!();
                        }
                    }
                }
                "crashes" => {
                    let crashes = ProbeDoctor::query_crash_logs(limit);
                    if json_mode {
                        println!("{}", serde_json::to_string(&crashes).unwrap_or_else(|_| "[]".into()));
                    } else {
                        for c in crashes {
                            println!(
                                "[CRASH][{}] {} ({})\n    \\_ Stack: {}",
                                c.signal, c.pkg, c.detail, c.stack
                            );
                        }
                    }
                }
                "telemetry" => {
                    let tele = ProbeDoctor::query_telemetry(limit);
                    if json_mode {
                        println!("{}", serde_json::to_string(&tele).unwrap_or_else(|_| "[]".into()));
                    } else {
                        for t in tele {
                            println!(
                                "[PID:{}] {} => {} | {} | {}",
                                t.pid, t.pkg, t.model, t.gpu, t.ram
                            );
                        }
                    }
                }
                "capture" if args.len() >= 6 => {
                    let ok = ProbeDoctor::capture_property(&mut store, &args[3], &args[4], &args[5]);
                    println!("{{\"ok\":{}}}", ok);
                    if !ok {
                        process::exit(1);
                    }
                }
                "capture-batch" if args.len() >= 4 => {
                    let raw = read_stdin_all();
                    match serde_json::from_str::<Vec<CapturePropInput>>(&raw) {
                        Ok(items) => {
                            let cnt = ProbeDoctor::capture_properties_batch(&mut store, &args[3], &items);
                            println!("{{\"ok\":{},\"captured\":{}}}", cnt > 0, cnt);
                            if cnt == 0 {
                                process::exit(1);
                            }
                        }
                        Err(_) => {
                            println!("{{\"ok\":false,\"error\":\"json_parse_error\"}}");
                            process::exit(1);
                        }
                    }
                }
                "clear" => {
                    ProbeDoctor::clear_logs();
                    println!("{{\"ok\":true}}");
                }
                "clear-crashes" => {
                    ProbeDoctor::clear_crashes();
                    println!("{{\"ok\":true}}");
                }
                "clear-telemetry" => {
                    ProbeDoctor::clear_telemetry();
                    println!("{{\"ok\":true}}");
                }
                "bundle" if args.len() >= 4 => {
                    let ok = ProbeDoctor::export_diagnostic_bundle(&store, &args[3]);
                    println!("{{\"ok\":{}}}", ok);
                    if !ok {
                        process::exit(1);
                    }
                }
                _ => process::exit(1),
            }
        }
        "export" if args.len() >= 3 => {
            let out_path = args[2].as_str();
            let ok = if !out_path.is_empty()
                && !out_path.contains("..")
                && out_path.starts_with('/')
            {
                write_file_atomic(out_path, &store.export_full_json(), 0o644)
            } else {
                false
            };
            println!("{{\"ok\":{}}}", ok);
            if !ok {
                process::exit(1);
            }
        }
        _ => process::exit(1),
    }
}

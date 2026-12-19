// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2025-2026 jjh138792
// MirageForge: https://github.com/jjh138792/MirageForge

use crate::audit;
use crate::fs_atomic::{ensure_dir, is_safe_token, read_file_str, write_file_atomic};
use crate::ipc::{read_frame, verify_peer_is_root, write_frame};
use crate::models::*;
use crate::store::StoreEngine;
use std::collections::{BTreeMap, VecDeque};
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::os::raw::c_int;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::os::unix::io::AsRawFd;
use std::os::unix::net::{UnixListener, UnixStream};
use std::process;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const LOCK_EX: c_int = 2;
const LOCK_NB: c_int = 4;
const MAX_LOG_RING_ENTRIES: usize = 4000;
const MAX_FLIGHT_LOG_BYTES: u64 = 2 * 1024 * 1024;
const MAX_RUNTIME_STATUS_APPS: usize = 128;
const MAX_CONCURRENT_RPC_THREADS: usize = 32;

extern "C" {
    fn flock(fd: c_int, operation: c_int) -> c_int;
}

pub struct DaemonState {
    pub version: String,
    pub routes_mtime: Option<SystemTime>,
    pub compiled_apps: BTreeMap<String, Vec<(String, String)>>,
    pub runtime_status: BTreeMap<String, RuntimeStatusEntry>,
    pub log_ring: VecDeque<FlightLogEvent>,
}

impl DaemonState {
    fn new() -> Self {
        let mut st = Self {
            version: read_module_meta().version,
            routes_mtime: None,
            compiled_apps: BTreeMap::new(),
            runtime_status: StoreEngine::load_runtime_status(),
            log_ring: VecDeque::with_capacity(256),
        };
        st.reload_from_disk();
        st.load_flight_log_tail();
        st
    }

    fn current_routes_mtime() -> Option<SystemTime> {
        fs::metadata(ROUTES_DB).ok()?.modified().ok()
    }

    pub fn reload_from_disk(&mut self) {
        self.version = read_module_meta().version;
        self.compiled_apps.clear();
        self.routes_mtime = Self::current_routes_mtime();

        let entries = match fs::read_dir(APPS_DIR) {
            Ok(d) => d,
            Err(_) => return,
        };

        for ent in entries.flatten() {
            let fname_os = ent.file_name();
            let fname = match fname_os.to_str() {
                Some(s) if s.ends_with(".conf") && s.len() > 5 => s,
                _ => continue,
            };
            let pkg = &fname[..fname.len() - 5];
            if !is_safe_token(pkg) {
                continue;
            }
            let raw = match fs::read_to_string(ent.path()) {
                Ok(s) => s,
                Err(_) => continue,
            };

            let mut kvs = Vec::with_capacity(64);
            for line in raw.lines() {
                let tr = line.trim_end_matches('\r');
                if tr.is_empty() || tr.starts_with('#') {
                    continue;
                }
                if let Some((k, v)) = tr.split_once('=') {
                    if !k.is_empty() && !v.is_empty() {
                        kvs.push((k.to_string(), v.to_string()));
                    }
                }
            }
            if !kvs.is_empty() {
                self.compiled_apps.insert(pkg.to_string(), kvs);
            }
        }
    }

    fn load_flight_log_tail(&mut self) {
        let raw = read_file_str(FLIGHT_LOG_FILE);
        if raw.is_empty() {
            return;
        }
        for line in raw.lines() {
            let tr = line.trim();
            if tr.is_empty() {
                continue;
            }
            if let Ok(ev) = serde_json::from_str::<FlightLogEvent>(tr) {
                if self.log_ring.len() >= MAX_LOG_RING_ENTRIES {
                    self.log_ring.pop_front();
                }
                self.log_ring.push_back(ev);
            }
        }
    }

    fn upsert_runtime_status(&mut self, pkg: String, rec: RuntimeStatusEntry) {
        if self.runtime_status.len() >= MAX_RUNTIME_STATUS_APPS
            && !self.runtime_status.contains_key(&pkg)
        {
            if let Some(oldest_key) = self
                .runtime_status
                .iter()
                .min_by_key(|(_, v)| v.timestamp)
                .map(|(k, _)| k.clone())
            {
                self.runtime_status.remove(&oldest_key);
            }
        }
        self.runtime_status.insert(pkg, rec);
        let payload =
            serde_json::to_string_pretty(&self.runtime_status).unwrap_or_else(|_| "{}".into());
        ensure_dir(DATA_ROOT_DIR, 0o700);
        write_file_atomic(RUNTIME_STATUS_FILE, &(payload + "\n"), 0o600);
    }

    fn clear_runtime_status(&mut self) {
        self.runtime_status.clear();
        StoreEngine::clear_runtime_status();
    }

    fn push_log_batch_mem(&mut self, events: Vec<FlightLogEvent>) -> (usize, String) {
        if events.is_empty() {
            return (0, String::new());
        }
        let mut serialized_lines = String::with_capacity(events.len() * 192);
        let mut added = 0usize;

        for mut ev in events {
            if ev.count == 0 {
                ev.count = 1;
            }
            let merged = if !ev.sid.is_empty() && !ev.target.is_empty() {
                self.log_ring
                    .iter_mut()
                    .rev()
                    .take(64)
                    .find(|prev| {
                        prev.sid == ev.sid
                            && prev.domain == ev.domain
                            && prev.action == ev.action
                            && prev.target == ev.target
                            && prev.result == ev.result
                    })
                    .map(|prev| {
                        prev.count = prev.count.saturating_add(ev.count);
                        prev.ts = ev.ts;
                        true
                    })
                    .unwrap_or(false)
            } else {
                false
            };

            if !merged {
                if let Ok(line) = serde_json::to_string(&ev) {
                    serialized_lines.push_str(&line);
                    serialized_lines.push('\n');
                }
                if self.log_ring.len() >= MAX_LOG_RING_ENTRIES {
                    self.log_ring.pop_front();
                }
                self.log_ring.push_back(ev);
            }
            added += 1;
        }

        (added, serialized_lines)
    }

    fn snapshot_log_tail_for_rotate(&self) -> String {
        let mut rebuilt = String::with_capacity(self.log_ring.len() * 160);
        let skip = self.log_ring.len().saturating_sub(MAX_LOG_RING_ENTRIES / 2);
        for ev in self.log_ring.iter().skip(skip) {
            if let Ok(line) = serde_json::to_string(ev) {
                rebuilt.push_str(&line);
                rebuilt.push('\n');
            }
        }
        rebuilt
    }

    fn query_logs(
        &self,
        filter_pkg: Option<&str>,
        filter_sid: Option<&str>,
        limit: usize,
    ) -> Vec<FlightLogEvent> {
        let mut out = Vec::with_capacity(limit.min(self.log_ring.len()));
        for ev in self.log_ring.iter().rev() {
            if let Some(pkg) = filter_pkg {
                if !pkg.is_empty() && ev.pkg != pkg {
                    continue;
                }
            }
            if let Some(sid) = filter_sid {
                if !sid.is_empty() && ev.sid != sid {
                    continue;
                }
            }
            out.push(ev.clone());
            if out.len() >= limit {
                break;
            }
        }
        out
    }

    fn clear_logs(&mut self, io_lock: &Mutex<()>) {
        self.log_ring.clear();
        let _guard = io_lock.lock().ok();
        ensure_dir(DATA_ROOT_DIR, 0o700);
        write_file_atomic(FLIGHT_LOG_FILE, "", 0o600);
    }
}

pub fn get_running_daemon_pid() -> Option<u32> {
    for pid_file in [DAEMON_PID_FILE, WATCHER_PID_FILE] {
        let raw = read_file_str(pid_file);
        if let Ok(pid) = raw.trim().parse::<u32>() {
            if pid == 0 || pid == process::id() {
                continue;
            }
            if let Ok(cmdline) = fs::read(format!("/proc/{}/cmdline", pid)) {
                let s = String::from_utf8_lossy(&cmdline);
                if s.contains("mirageforge_cli")
                    && (s.contains("daemon") || s.contains("watch-installs"))
                {
                    return Some(pid);
                }
            }
        }
    }
    None
}

fn acquire_single_instance_lock() -> Option<File> {
    ensure_dir(DATA_ROOT_DIR, 0o700);
    let file = OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .mode(0o600)
        .open(DAEMON_LOCK_FILE)
        .ok()?;
    let ret = unsafe { flock(file.as_raw_fd(), LOCK_EX | LOCK_NB) };
    if ret == 0 {
        Some(file)
    } else {
        None
    }
}

fn append_telemetry_line(io_lock: &Mutex<()>, pkg: &str, pid: i32, model: &str, gpu: &str, ram_gb: i32) {
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    let ram_label = if ram_gb > 0 {
        format!("{}GB", ram_gb)
    } else {
        "Native".to_string()
    };
    let line = format!("{}|{}|{}|{}|{}|{}\n", ts, pkg, pid, model, gpu, ram_label);
    let _guard = io_lock.lock().ok();
    ensure_dir(DATA_ROOT_DIR, 0o700);
    if let Ok(mut f) = OpenOptions::new()
        .create(true)
        .append(true)
        .mode(0o600)
        .open(LAUNCH_LOG_FILE)
    {
        let _ = f.write_all(line.as_bytes());
    }
}

fn dispatch_rpc(
    req: RpcRequest,
    state: &Arc<RwLock<DaemonState>>,
    io_lock: &Arc<Mutex<()>>,
    watcher_active: &Arc<AtomicBool>,
    started_at: Instant,
) -> RpcResponse {
    match req.op.as_str() {
        "daemon.ping" => {
            let guard = match state.read() {
                Ok(g) => g,
                Err(_) => return RpcResponse::err(req.id, "lock_poisoned"),
            };
            let info = DaemonPingInfo {
                pid: process::id(),
                uptime_sec: started_at.elapsed().as_secs(),
                version: guard.version.clone(),
                cached_apps: guard.compiled_apps.len(),
                runtime_statuses: guard.runtime_status.len(),
                buffered_logs: guard.log_ring.len(),
                watcher_active: watcher_active.load(Ordering::Acquire),
            };
            RpcResponse::ok(req.id, serde_json::to_value(info).unwrap_or_default())
        }
        "config.get_app" => {
            let pkg = req
                .params
                .get("pkg")
                .and_then(|v| v.as_str())
                .unwrap_or("");
            if !is_safe_token(pkg) {
                return RpcResponse::err(req.id, "invalid_pkg");
            }

            let cur_mtime = DaemonState::current_routes_mtime();
            let need_reload = state
                .read()
                .map(|g| g.routes_mtime != cur_mtime)
                .unwrap_or(false);
            if need_reload {
                if let Ok(mut wg) = state.write() {
                    if wg.routes_mtime != cur_mtime {
                        wg.reload_from_disk();
                    }
                }
            }

            let guard = match state.read() {
                Ok(g) => g,
                Err(_) => return RpcResponse::err(req.id, "lock_poisoned"),
            };
            if let Some(entries) = guard.compiled_apps.get(pkg) {
                RpcResponse::ok(
                    req.id,
                    serde_json::json!({
                        "hit": true,
                        "version": guard.version,
                        "entries": entries,
                    }),
                )
            } else {
                RpcResponse::ok(
                    req.id,
                    serde_json::json!({
                        "hit": false,
                        "version": guard.version,
                        "entries": [],
                    }),
                )
            }
        }
        "config.reload" => {
            let mut wg = match state.write() {
                Ok(g) => g,
                Err(_) => return RpcResponse::err(req.id, "lock_poisoned"),
            };
            wg.reload_from_disk();
            RpcResponse::ok(
                req.id,
                serde_json::json!({
                    "reloaded": true,
                    "cachedApps": wg.compiled_apps.len(),
                }),
            )
        }
        "status.report" => {
            let pkg = match req.params.get("pkg").and_then(|v| v.as_str()) {
                Some(p) if is_safe_token(p) => p.to_string(),
                _ => return RpcResponse::err(req.id, "invalid_pkg"),
            };
            let status_val = match req.params.get("status") {
                Some(v) => v.clone(),
                None => return RpcResponse::err(req.id, "missing_status"),
            };
            let entry = match serde_json::from_value::<RuntimeStatusEntry>(status_val) {
                Ok(e) => e,
                Err(_) => return RpcResponse::err(req.id, "invalid_status"),
            };
            let mut wg = match state.write() {
                Ok(g) => g,
                Err(_) => return RpcResponse::err(req.id, "lock_poisoned"),
            };
            wg.upsert_runtime_status(pkg, entry);
            RpcResponse::ok(req.id, serde_json::json!({ "saved": true }))
        }
        "status.get" => {
            let guard = match state.read() {
                Ok(g) => g,
                Err(_) => return RpcResponse::err(req.id, "lock_poisoned"),
            };
            RpcResponse::ok(
                req.id,
                serde_json::to_value(&guard.runtime_status).unwrap_or_default(),
            )
        }
        "status.clear" => {
            let mut wg = match state.write() {
                Ok(g) => g,
                Err(_) => return RpcResponse::err(req.id, "lock_poisoned"),
            };
            wg.clear_runtime_status();
            RpcResponse::ok(req.id, serde_json::json!({ "cleared": true }))
        }
        "telemetry.push" => {
            let pkg = req.params.get("pkg").and_then(|v| v.as_str()).unwrap_or("");
            if !is_safe_token(pkg) {
                return RpcResponse::err(req.id, "invalid_pkg");
            }
            let pid = req.params.get("pid").and_then(|v| v.as_i64()).unwrap_or(0) as i32;
            let model = req.params.get("model").and_then(|v| v.as_str()).unwrap_or("Native");
            let gpu = req.params.get("gpu").and_then(|v| v.as_str()).unwrap_or("NativeGPU");
            let ram_gb = req.params.get("ramGb").and_then(|v| v.as_i64()).unwrap_or(0) as i32;
            append_telemetry_line(io_lock, pkg, pid, model, gpu, ram_gb);
            RpcResponse::ok(req.id, serde_json::json!({ "logged": true }))
        }
        "log.push_batch" => {
            let events_val = match req.params.get("events") {
                Some(v) => v.clone(),
                None => return RpcResponse::err(req.id, "missing_events"),
            };
            let events = match serde_json::from_value::<Vec<FlightLogEvent>>(events_val) {
                Ok(e) => e,
                Err(_) => return RpcResponse::err(req.id, "invalid_events"),
            };
            let (added, serialized_lines) = {
                let mut wg = match state.write() {
                    Ok(g) => g,
                    Err(_) => return RpcResponse::err(req.id, "lock_poisoned"),
                };
                wg.push_log_batch_mem(events)
            };
            if !serialized_lines.is_empty() {
                let _guard = io_lock.lock().ok();
                ensure_dir(DATA_ROOT_DIR, 0o700);
                let need_rotate = fs::metadata(FLIGHT_LOG_FILE)
                    .map(|m| m.len() >= MAX_FLIGHT_LOG_BYTES)
                    .unwrap_or(false);
                if need_rotate {
                    let rebuilt = state
                        .read()
                        .map(|rg| rg.snapshot_log_tail_for_rotate())
                        .unwrap_or_default();
                    if !rebuilt.is_empty() {
                        write_file_atomic(FLIGHT_LOG_FILE, &rebuilt, 0o600);
                    }
                } else if let Ok(mut f) = OpenOptions::new()
                    .create(true)
                    .append(true)
                    .mode(0o600)
                    .open(FLIGHT_LOG_FILE)
                {
                    let _ = f.write_all(serialized_lines.as_bytes());
                }
            }
            RpcResponse::ok(req.id, serde_json::json!({ "accepted": added }))
        }
        "log.query" => {
            let pkg = req.params.get("pkg").and_then(|v| v.as_str());
            let sid = req.params.get("sid").and_then(|v| v.as_str());
            let limit = req
                .params
                .get("limit")
                .and_then(|v| v.as_u64())
                .unwrap_or(150)
                .clamp(1, 1000) as usize;
            let guard = match state.read() {
                Ok(g) => g,
                Err(_) => return RpcResponse::err(req.id, "lock_poisoned"),
            };
            let rows = guard.query_logs(pkg, sid, limit);
            RpcResponse::ok(req.id, serde_json::to_value(rows).unwrap_or_default())
        }
        "log.clear" => {
            let mut wg = match state.write() {
                Ok(g) => g,
                Err(_) => return RpcResponse::err(req.id, "lock_poisoned"),
            };
            wg.clear_logs(io_lock);
            RpcResponse::ok(req.id, serde_json::json!({ "cleared": true }))
        }
        "audit.process" => {
            let pkg = req
                .params
                .get("pkg")
                .and_then(|v| v.as_str())
                .unwrap_or("");
            if !is_safe_token(pkg) {
                return RpcResponse::err(req.id, "invalid_pkg");
            }
            let report = audit::audit_package(pkg);
            RpcResponse::ok(req.id, serde_json::to_value(report).unwrap_or_default())
        }
        _ => RpcResponse::err(req.id, "unknown_op"),
    }
}

fn handle_client(
    mut stream: UnixStream,
    state: Arc<RwLock<DaemonState>>,
    io_lock: Arc<Mutex<()>>,
    watcher_active: Arc<AtomicBool>,
    started_at: Instant,
) {
    if !verify_peer_is_root(&stream) {
        return;
    }
    let timeout = Some(Duration::from_secs(2));
    let _ = stream.set_read_timeout(timeout);
    let _ = stream.set_write_timeout(timeout);

    loop {
        let frame = match read_frame(&mut stream) {
            Ok(f) => f,
            Err(_) => break,
        };

        let resp = match serde_json::from_slice::<RpcRequest>(&frame) {
            Ok(req) => dispatch_rpc(req, &state, &io_lock, &watcher_active, started_at),
            Err(_) => RpcResponse::err(0, "invalid_json"),
        };

        let out = match serde_json::to_vec(&resp) {
            Ok(b) => b,
            Err(_) => break,
        };
        if write_frame(&mut stream, &out).is_err() {
            break;
        }
    }
}

pub fn run_daemon() {
    let _lock_file = match acquire_single_instance_lock() {
        Some(f) => f,
        None => return,
    };

    ensure_dir(DATA_ROOT_DIR, 0o700);
    let pid_text = format!("{}\n", process::id());
    write_file_atomic(DAEMON_PID_FILE, &pid_text, 0o600);
    write_file_atomic(WATCHER_PID_FILE, &pid_text, 0o600);

    let started_at = Instant::now();
    let state = Arc::new(RwLock::new(DaemonState::new()));
    let io_lock = Arc::new(Mutex::new(()));
    let watcher_active = Arc::new(AtomicBool::new(false));
    let active_workers = Arc::new(AtomicUsize::new(0));

    {
        let st_watch = Arc::clone(&state);
        let flag_watch = Arc::clone(&watcher_active);
        thread::spawn(move || {
            flag_watch.store(true, Ordering::Release);
            crate::watcher::run_watch_loop_embedded(move || {
                if let Ok(mut wg) = st_watch.write() {
                    wg.reload_from_disk();
                }
            });
        });
    }

    let _ = fs::remove_file(IPC_SOCK_PATH);
    let listener = match UnixListener::bind(IPC_SOCK_PATH) {
        Ok(l) => l,
        Err(_) => loop {
            thread::sleep(Duration::from_secs(60));
        },
    };
    let _ = fs::set_permissions(IPC_SOCK_PATH, fs::Permissions::from_mode(0o600));

    for incoming in listener.incoming() {
        let stream = match incoming {
            Ok(s) => s,
            Err(_) => {
                thread::sleep(Duration::from_millis(50));
                continue;
            }
        };

        if active_workers.load(Ordering::Acquire) >= MAX_CONCURRENT_RPC_THREADS {
            drop(stream);
            continue;
        }

        let st = Arc::clone(&state);
        let io = Arc::clone(&io_lock);
        let wa = Arc::clone(&watcher_active);
        let workers = Arc::clone(&active_workers);
        workers.fetch_add(1, Ordering::AcqRel);

        thread::spawn(move || {
            handle_client(stream, st, io, wa, started_at);
            workers.fetch_sub(1, Ordering::AcqRel);
        });
    }
}

// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2025-2026 jjh138792
// MirageForge: https://github.com/jjh138792/MirageForge

use serde::{Deserialize, Deserializer, Serialize};
use std::collections::BTreeMap;
use std::fs;

pub const MODULE_PROP_PATH: &str = "/data/adb/modules/mirage_forge/module.prop";
pub const DATA_ROOT_DIR: &str = "/data/adb/mirage_forge";
pub const TPL_DIR: &str = "/data/adb/mirage_forge/templates";
pub const APPS_DIR: &str = "/data/adb/mirage_forge/apps";
pub const ROUTES_DB: &str = "/data/adb/mirage_forge/routes.db";
pub const CONFIG_JSON: &str = "/data/adb/mirage_forge/config.json";
pub const AUTO_SPOOF_JSON: &str = "/data/adb/mirage_forge/auto_spoof.json";
pub const KNOWN_PKGS_DB: &str = "/data/adb/mirage_forge/known_pkgs.db";
pub const WATCHER_PID_FILE: &str = "/data/adb/mirage_forge/watch_installs.pid";
pub const DAEMON_PID_FILE: &str = "/data/adb/mirage_forge/daemon.pid";
pub const DAEMON_LOCK_FILE: &str = "/data/adb/mirage_forge/daemon.lock";
pub const IPC_SOCK_PATH: &str = "/data/adb/mirage_forge/.ipc.sock";
pub const RUNTIME_STATUS_FILE: &str = "/data/adb/mirage_forge/runtime_status.json";
pub const LAUNCH_LOG_FILE: &str = "/data/adb/mirage_forge/launch_history.log";
pub const PROBE_LOG_FILE: &str = "/data/adb/mirage_forge/probe_events.log";
pub const CRASH_LOG_FILE: &str = "/data/adb/mirage_forge/crash_events.log";
pub const FLIGHT_LOG_FILE: &str = "/data/adb/mirage_forge/flight_log.jsonl";

#[derive(Debug, Clone)]
pub struct ModuleMeta {
    pub version: String,
    pub version_code: u32,
}

pub fn read_module_meta() -> ModuleMeta {
    let candidates = [MODULE_PROP_PATH, "./module.prop", "../module/module.prop"];
    let mut version = String::new();
    let mut version_code = 0u32;

    for path in candidates {
        if let Ok(raw) = fs::read_to_string(path) {
            for line in raw.lines() {
                let tr = line.trim();
                if let Some(v) = tr.strip_prefix("version=") {
                    version = v.trim().trim_start_matches('v').to_string();
                } else if let Some(vc) = tr.strip_prefix("versionCode=") {
                    version_code = vc.trim().parse::<u32>().unwrap_or(0);
                }
            }
            if !version.is_empty() {
                break;
            }
        }
    }

    if version.is_empty() {
        version = env!("CARGO_PKG_VERSION").to_string();
    }
    if version_code == 0 {
        version_code = 140;
    }

    ModuleMeta {
        version,
        version_code,
    }
}

fn de_i32_flex<'de, D>(deserializer: D) -> Result<i32, D::Error>
where
    D: Deserializer<'de>,
{
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum IntOrStr {
        Null,
        Int(i32),
        Str(String),
    }
    match IntOrStr::deserialize(deserializer)? {
        IntOrStr::Null => Ok(0),
        IntOrStr::Int(v) => Ok(v),
        IntOrStr::Str(s) => Ok(s.trim().parse::<i32>().unwrap_or(0)),
    }
}

fn de_u32_flex<'de, D>(deserializer: D) -> Result<u32, D::Error>
where
    D: Deserializer<'de>,
{
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum UintOrStr {
        Null,
        Uint(u32),
        Int(i64),
        Str(String),
    }
    match UintOrStr::deserialize(deserializer)? {
        UintOrStr::Null => Ok(0),
        UintOrStr::Uint(v) => Ok(v),
        UintOrStr::Int(v) => Ok(if v > 0 { v as u32 } else { 0 }),
        UintOrStr::Str(s) => Ok(s.trim().parse::<u32>().unwrap_or(0)),
    }
}

fn de_opt_i32_flex<'de, D>(deserializer: D) -> Result<Option<i32>, D::Error>
where
    D: Deserializer<'de>,
{
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum OptIntOrStr {
        Null,
        Int(i32),
        Str(String),
    }
    match OptIntOrStr::deserialize(deserializer)? {
        OptIntOrStr::Null => Ok(None),
        OptIntOrStr::Int(v) => Ok(if v > 0 { Some(v) } else { None }),
        OptIntOrStr::Str(s) => Ok(s.trim().parse::<i32>().ok().filter(|&v| v > 0)),
    }
}

pub fn sanitize_prop_mode(raw: &str) -> String {
    match raw.trim().to_ascii_lowercase().as_str() {
        "cow" => "cow".into(),
        "mount_ns" | "mountns" => "mount_ns".into(),
        _ => "hook".into(),
    }
}

pub fn sanitize_gpu_mode(raw: &str) -> String {
    match raw.trim().to_ascii_lowercase().as_str() {
        "full" => "full".into(),
        _ => "safe".into(),
    }
}

pub fn sanitize_process_scope(raw: &str) -> String {
    match raw.trim().to_ascii_lowercase().as_str() {
        "main_only" | "main" => "main_only".into(),
        "all" => "all".into(),
        "custom" => "custom".into(),
        _ => "smart".into(),
    }
}

pub fn sanitize_process_rules(raw: &str) -> String {
    let mut cleaned = Vec::new();
    for tok in raw.split(|c: char| c == ',' || c == ';' || c == '\n' || c == '\r') {
        let t = tok.trim();
        if t.is_empty() || t.len() > 96 {
            continue;
        }
        if t.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | ':' | '.' | '_' | '*'))
        {
            cleaned.push(t.to_string());
        }
    }
    cleaned.join(",")
}

fn default_true() -> bool { true }
fn default_prop_mode_cow() -> String { "cow".into() }
fn default_gpu_mode_safe() -> String { "safe".into() }
fn default_process_scope_smart() -> String { "smart".into() }
fn default_one_u32() -> u32 { 1 }

// ============================================================================
// 设备硬件模板：所有结构化字段默认为空 / 0，绝不静默脑补任何默认假值
// ============================================================================
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DeviceTemplate {
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub name: String,
    #[serde(rename = "MODEL", default)]
    pub model: String,
    #[serde(rename = "BRAND", default)]
    pub brand: String,
    #[serde(rename = "MANUFACTURER", default)]
    pub manufacturer: String,
    #[serde(rename = "DEVICE", default)]
    pub device: String,
    #[serde(rename = "PRODUCT", default)]
    pub product: String,
    #[serde(rename = "BOARD", default)]
    pub board: String,
    #[serde(rename = "HARDWARE", default)]
    pub hardware: String,
    #[serde(rename = "BOOTLOADER", default)]
    pub bootloader: String,
    #[serde(rename = "SOC_MANUFACTURER", default)]
    pub soc_manufacturer: String,
    #[serde(rename = "SOC_MODEL", default)]
    pub soc_model: String,
    #[serde(rename = "SUPPORTED_ABIS", default)]
    pub supported_abis: String,
    #[serde(rename = "BUILD_ID", default)]
    pub build_id: String,
    #[serde(rename = "DISPLAY_ID", default)]
    pub display_id: String,
    #[serde(rename = "INCREMENTAL", default)]
    pub incremental: String,
    #[serde(rename = "BUILD_HOST", default)]
    pub build_host: String,
    #[serde(rename = "BUILD_USER", default)]
    pub build_user: String,
    #[serde(rename = "BUILD_TIME", default)]
    pub build_time: String,
    #[serde(rename = "RELEASE", default)]
    pub release: String,
    #[serde(rename = "SDK_INT", default)]
    pub sdk_int: String,
    #[serde(rename = "SECURITY_PATCH", default)]
    pub security_patch: String,
    #[serde(rename = "FINGERPRINT", default)]
    pub fingerprint: String,

    // OpenGL ES 独立渲染层参数
    #[serde(rename = "GL_VENDOR", default)]
    pub gl_vendor: String,
    #[serde(rename = "GL_RENDERER", default)]
    pub gl_renderer: String,
    #[serde(rename = "GL_VERSION", default)]
    pub gl_version: String,

    // Vulkan 独立渲染层参数（绝不从 GLES 借值）
    #[serde(rename = "VK_DEVICE_NAME", default)]
    pub vk_device_name: String,
    #[serde(rename = "VK_VENDOR_ID", default)]
    pub vk_vendor_id: String,
    #[serde(rename = "VK_DEVICE_ID", default)]
    pub vk_device_id: String,
    #[serde(rename = "VK_API_VERSION", default)]
    pub vk_api_version: String,
    #[serde(rename = "VK_DRIVER_VERSION", default)]
    pub vk_driver_version: String,
    #[serde(rename = "VK_DRIVER_NAME", default)]
    pub vk_driver_name: String,
    #[serde(rename = "VK_DRIVER_INFO", default)]
    pub vk_driver_info: String,

    // OpenCL 独立计算层参数（全部可选，留空 / 0 即透传宿主机原值且不挂钩）
    #[serde(rename = "OCL_DEVICE_NAME", default)]
    pub ocl_device_name: String,
    #[serde(rename = "OCL_VENDOR", default)]
    pub ocl_vendor: String,
    #[serde(rename = "OCL_PLATFORM_NAME", default)]
    pub ocl_platform_name: String,
    #[serde(rename = "OCL_VERSION", default)]
    pub ocl_version: String,
    #[serde(rename = "OCL_DRIVER_VERSION", default)]
    pub ocl_driver_version: String,
    #[serde(rename = "OCL_VENDOR_ID", default)]
    pub ocl_vendor_id: String,
    #[serde(rename = "OCL_COMPUTE_UNITS", default, deserialize_with = "de_u32_flex")]
    pub ocl_compute_units: u32,
    #[serde(rename = "OCL_MAX_CLOCK_MHZ", default, deserialize_with = "de_u32_flex")]
    pub ocl_max_clock_mhz: u32,

    #[serde(rename = "MAX_REFRESH_RATE", default, deserialize_with = "de_i32_flex")]
    pub max_refresh_rate: i32,

    #[serde(rename = "CPU_HARDWARE", default)]
    pub cpu_hardware: String,
    #[serde(rename = "CPU_CORES", default, deserialize_with = "de_i32_flex")]
    pub cpu_cores: i32,
    #[serde(rename = "CPU_MAX_FREQ", default, deserialize_with = "de_i32_flex")]
    pub cpu_max_freq: i32,
    #[serde(rename = "CPU_CLUSTERS", default)]
    pub cpu_clusters: String,
    #[serde(rename = "RAM_GB", default, deserialize_with = "de_i32_flex")]
    pub ram_gb: i32,
    #[serde(rename = "DDR_TYPE", default)]
    pub ddr_type: String,
    #[serde(rename = "DDR_VENDOR", default)]
    pub ddr_vendor: String,
    #[serde(rename = "SOC_ID", default)]
    pub soc_id: String,
    #[serde(rename = "SOC_MACHINE", default)]
    pub soc_machine: String,
    #[serde(rename = "KERNEL_RELEASE", default)]
    pub kernel_release: String,
    #[serde(rename = "KERNEL_VERSION", default)]
    pub kernel_version: String,

    // 自定义属性池：编译时 100% 原样保留用户写入的所有 key=value（含 =0）
    #[serde(rename = "CUSTOM_PROPS", default)]
    pub custom_props: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct AppOverrides {
    #[serde(
        rename = "ramGb",
        default,
        deserialize_with = "de_opt_i32_flex",
        skip_serializing_if = "Option::is_none"
    )]
    pub ram_gb: Option<i32>,
    #[serde(
        rename = "cpuCores",
        default,
        deserialize_with = "de_opt_i32_flex",
        skip_serializing_if = "Option::is_none"
    )]
    pub cpu_cores: Option<i32>,
    #[serde(rename = "customProps", default, skip_serializing_if = "String::is_empty")]
    pub custom_props: String,
}

impl AppOverrides {
    pub fn normalize(&mut self) {
        self.ram_gb = self.ram_gb.filter(|&v| (1..=128).contains(&v));
        self.cpu_cores = self.cpu_cores.filter(|&v| (1..=32).contains(&v));
        self.custom_props = self.custom_props.trim().to_string();
    }

    pub fn is_empty(&self) -> bool {
        self.ram_gb.is_none() && self.cpu_cores.is_none() && self.custom_props.trim().is_empty()
    }
}

#[derive(Deserialize)]
struct AppRouteDe {
    #[serde(rename = "tplId")]
    tpl_id: String,
    #[serde(default = "default_true")]
    build: bool,
    #[serde(rename = "propMode", default)]
    prop_mode: Option<String>,
    #[serde(rename = "cowProp", default)]
    cow_prop: bool,
    #[serde(default = "default_true")]
    gl: bool,
    #[serde(rename = "gpuMode", default)]
    gpu_mode: Option<String>,
    #[serde(default = "default_true")]
    vfs: bool,
    #[serde(default)]
    cpu: Option<bool>,
    #[serde(default)]
    mem: Option<bool>,
    #[serde(rename = "vfsNodes", default)]
    vfs_nodes: Option<bool>,
    #[serde(default)]
    probe: bool,
    #[serde(rename = "sdkSpoof", default)]
    sdk_spoof: bool,
    #[serde(rename = "hdrSpoof", default)]
    hdr_spoof: bool,
    #[serde(rename = "refreshRate", default, deserialize_with = "de_i32_flex")]
    refresh_rate: i32,
    #[serde(rename = "mountNs", alias = "seccomp", default)]
    mount_ns: bool,
    #[serde(rename = "mountNsSkipDynamicProp", default = "default_true")]
    mount_ns_skip_dynamic_prop: bool,
    #[serde(rename = "vfsPassthroughCpufreq", default)]
    vfs_passthrough_cpufreq: bool,
    #[serde(rename = "processScope", default)]
    process_scope: Option<String>,
    #[serde(rename = "processRules", default)]
    process_rules: String,
    #[serde(default)]
    overrides: AppOverrides,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(from = "AppRouteDe")]
pub struct AppRoute {
    #[serde(skip_serializing_if = "String::is_empty")]
    pub pkg_name: String,
    #[serde(rename = "tplId")]
    pub tpl_id: String,
    pub build: bool,
    #[serde(rename = "propMode")]
    pub prop_mode: String,
    #[serde(rename = "cowProp")]
    pub cow_prop: bool,
    pub gl: bool,
    #[serde(rename = "gpuMode")]
    pub gpu_mode: String,
    pub vfs: bool,
    pub cpu: bool,
    pub mem: bool,
    #[serde(rename = "vfsNodes")]
    pub vfs_nodes: bool,
    pub probe: bool,
    #[serde(rename = "sdkSpoof")]
    pub sdk_spoof: bool,
    #[serde(rename = "hdrSpoof")]
    pub hdr_spoof: bool,
    #[serde(rename = "refreshRate")]
    pub refresh_rate: i32,
    #[serde(rename = "mountNs")]
    pub mount_ns: bool,
    #[serde(rename = "mountNsSkipDynamicProp", default = "default_true")]
    pub mount_ns_skip_dynamic_prop: bool,
    #[serde(rename = "vfsPassthroughCpufreq", default)]
    pub vfs_passthrough_cpufreq: bool,
    #[serde(rename = "processScope")]
    pub process_scope: String,
    #[serde(rename = "processRules", default, skip_serializing_if = "String::is_empty")]
    pub process_rules: String,
    #[serde(default, skip_serializing_if = "AppOverrides::is_empty")]
    pub overrides: AppOverrides,
}

impl From<AppRouteDe> for AppRoute {
    fn from(raw: AppRouteDe) -> Self {
        let cpu = raw.cpu.unwrap_or(raw.vfs);
        let mem = raw.mem.unwrap_or(raw.vfs);
        let vfs_nodes = raw.vfs_nodes.unwrap_or(raw.vfs);
        let vfs = cpu || mem || vfs_nodes;
        let resolved_mode = match raw.prop_mode {
            Some(m) if !m.trim().is_empty() => sanitize_prop_mode(&m),
            _ => {
                if raw.cow_prop {
                    "cow".into()
                } else {
                    "hook".into()
                }
            }
        };
        let gpu_mode = raw
            .gpu_mode
            .as_deref()
            .map(sanitize_gpu_mode)
            .unwrap_or_else(default_gpu_mode_safe);
        let process_scope = raw
            .process_scope
            .as_deref()
            .map(sanitize_process_scope)
            .unwrap_or_else(default_process_scope_smart);

        let mut route = Self {
            pkg_name: String::new(),
            tpl_id: raw.tpl_id,
            build: raw.build,
            prop_mode: resolved_mode,
            cow_prop: false,
            gl: raw.gl,
            gpu_mode,
            vfs,
            cpu,
            mem,
            vfs_nodes,
            probe: raw.probe,
            sdk_spoof: raw.sdk_spoof,
            hdr_spoof: raw.hdr_spoof,
            refresh_rate: sanitize_refresh_rate(raw.refresh_rate),
            mount_ns: raw.mount_ns,
            mount_ns_skip_dynamic_prop: raw.mount_ns_skip_dynamic_prop,
            vfs_passthrough_cpufreq: raw.vfs_passthrough_cpufreq,
            process_scope,
            process_rules: raw.process_rules,
            overrides: raw.overrides,
        };
        route.normalize();
        route
    }
}

impl AppRoute {
    pub fn normalize(&mut self) {
        self.prop_mode = sanitize_prop_mode(&self.prop_mode);
        if !self.build {
            self.prop_mode = "hook".into();
            self.sdk_spoof = false;
        }
        self.cow_prop = self.build && self.prop_mode == "cow";
        self.gpu_mode = sanitize_gpu_mode(&self.gpu_mode);
        if !self.gl {
            self.gpu_mode = "safe".into();
        }
        self.vfs = self.cpu || self.mem || self.vfs_nodes;
        if !self.vfs {
            self.mount_ns = false;
        }
        if !self.build && !self.gl {
            self.hdr_spoof = false;
            self.refresh_rate = 0;
        } else {
            self.refresh_rate = sanitize_refresh_rate(self.refresh_rate);
        }
        self.process_scope = sanitize_process_scope(&self.process_scope);
        self.process_rules = sanitize_process_rules(&self.process_rules);
        self.overrides.normalize();
    }

    pub fn is_any_enabled(&self) -> bool {
        self.build || self.gl || self.cpu || self.mem || self.vfs_nodes || self.probe
    }
}

pub fn sanitize_refresh_rate(hz: i32) -> i32 {
    if (90..=240).contains(&hz) {
        hz
    } else {
        0
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AutoSpoofConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(rename = "tplId", default)]
    pub tpl_id: String,
    #[serde(default = "default_true")]
    pub build: bool,
    #[serde(rename = "propMode", default = "default_prop_mode_cow")]
    pub prop_mode: String,
    #[serde(default = "default_true")]
    pub gl: bool,
    #[serde(rename = "gpuMode", default = "default_gpu_mode_safe")]
    pub gpu_mode: String,
    #[serde(default = "default_true")]
    pub cpu: bool,
    #[serde(default = "default_true")]
    pub mem: bool,
    #[serde(rename = "vfsNodes", default = "default_true")]
    pub vfs_nodes: bool,
    #[serde(rename = "mountNs", default)]
    pub mount_ns: bool,
    #[serde(rename = "hdrSpoof", default)]
    pub hdr_spoof: bool,
    #[serde(rename = "refreshRate", default, deserialize_with = "de_i32_flex")]
    pub refresh_rate: i32,
    #[serde(rename = "processScope", default = "default_process_scope_smart")]
    pub process_scope: String,
    #[serde(rename = "excludePackages", default)]
    pub exclude_packages: Vec<String>,
}

impl Default for AutoSpoofConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            tpl_id: String::new(),
            build: true,
            prop_mode: "cow".into(),
            gl: true,
            gpu_mode: "safe".into(),
            cpu: true,
            mem: true,
            vfs_nodes: true,
            mount_ns: false,
            hdr_spoof: false,
            refresh_rate: 0,
            process_scope: "smart".into(),
            exclude_packages: Vec::new(),
        }
    }
}

impl AutoSpoofConfig {
    pub fn normalize(&mut self) {
        self.prop_mode = sanitize_prop_mode(&self.prop_mode);
        if !self.build {
            self.prop_mode = "hook".into();
        }
        self.gpu_mode = sanitize_gpu_mode(&self.gpu_mode);
        if !self.gl {
            self.gpu_mode = "safe".into();
        }
        let any_vfs = self.cpu || self.mem || self.vfs_nodes;
        if !any_vfs {
            self.mount_ns = false;
        }
        self.refresh_rate = sanitize_refresh_rate(self.refresh_rate);
        self.process_scope = sanitize_process_scope(&self.process_scope);
        self.exclude_packages = self
            .exclude_packages
            .iter()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();
        self.exclude_packages.sort();
        self.exclude_packages.dedup();
    }

    pub fn build_route_for(&self, pkg: &str) -> AppRoute {
        let mut r = AppRoute {
            pkg_name: pkg.to_string(),
            tpl_id: self.tpl_id.clone(),
            build: self.build,
            prop_mode: self.prop_mode.clone(),
            cow_prop: false,
            gl: self.gl,
            gpu_mode: self.gpu_mode.clone(),
            vfs: self.cpu || self.mem || self.vfs_nodes,
            cpu: self.cpu,
            mem: self.mem,
            vfs_nodes: self.vfs_nodes,
            probe: false,
            sdk_spoof: false,
            hdr_spoof: self.hdr_spoof,
            refresh_rate: self.refresh_rate,
            mount_ns: self.mount_ns,
            mount_ns_skip_dynamic_prop: true,
            vfs_passthrough_cpufreq: false,
            process_scope: self.process_scope.clone(),
            process_rules: String::new(),
            overrides: AppOverrides::default(),
        };
        r.normalize();
        r
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RuntimeStatusEntry {
    #[serde(default)]
    pub timestamp: i64,
    #[serde(default)]
    pub pid: i32,
    #[serde(rename = "propReq", default)]
    pub prop_req: String,
    #[serde(rename = "propEff", default)]
    pub prop_eff: String,
    #[serde(rename = "propVerified", default)]
    pub prop_verified: u32,
    #[serde(rename = "propInserted", default)]
    pub prop_inserted: u32,
    #[serde(rename = "vfsMounted", default)]
    pub vfs_mounted: u32,
    #[serde(rename = "vfsRequested", default)]
    pub vfs_requested: u32,
    #[serde(rename = "liveNodes", default)]
    pub live_nodes: u32,
    #[serde(rename = "zeroResidence", default)]
    pub zero_residence: bool,
    #[serde(default)]
    pub diag: String,
}

// ============================================================================
// v1.4.0 私有 UDS JSON-RPC 协议与飞行记录仪基础数据模型
// ============================================================================
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RpcRequest {
    #[serde(default = "default_one_u32")]
    pub v: u32,
    #[serde(default)]
    pub id: u64,
    pub op: String,
    #[serde(default)]
    pub params: serde_json::Value,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RpcResponse {
    pub v: u32,
    pub id: u64,
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data: Option<serde_json::Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub err: Option<String>,
}

impl RpcResponse {
    pub fn ok(id: u64, data: serde_json::Value) -> Self {
        Self {
            v: 1,
            id,
            ok: true,
            data: Some(data),
            err: None,
        }
    }

    pub fn err(id: u64, msg: impl Into<String>) -> Self {
        Self {
            v: 1,
            id,
            ok: false,
            data: None,
            err: Some(msg.into()),
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DaemonPingInfo {
    pub pid: u32,
    #[serde(rename = "uptimeSec")]
    pub uptime_sec: u64,
    pub version: String,
    #[serde(rename = "cachedApps")]
    pub cached_apps: usize,
    #[serde(rename = "runtimeStatuses")]
    pub runtime_statuses: usize,
    #[serde(rename = "bufferedLogs")]
    pub buffered_logs: usize,
    #[serde(rename = "watcherActive")]
    pub watcher_active: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct FlightLogEvent {
    #[serde(default)]
    pub ts: i64,
    #[serde(default)]
    pub dt_ms: u32,
    #[serde(default)]
    pub sid: String,
    #[serde(default)]
    pub pid: i32,
    #[serde(default)]
    pub pkg: String,
    #[serde(default)]
    pub proc: String,
    #[serde(default)]
    pub phase: String,
    #[serde(default)]
    pub level: String,
    #[serde(default)]
    pub domain: String,
    #[serde(default)]
    pub action: String,
    #[serde(default)]
    pub target: String,
    #[serde(default)]
    pub result: String,
    #[serde(default)]
    pub errno: i32,
    #[serde(default)]
    pub detail: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub stack: String,
    #[serde(default = "default_one_u32")]
    pub count: u32,
}

// ============================================================================
// 零第三方依赖的 URL-Safe Base64 编解码器
// ============================================================================
const B64_CHARS: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

pub fn base64_url_encode(data: &[u8]) -> String {
    let mut out = String::with_capacity((data.len() + 2) / 3 * 4);
    for chunk in data.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
        let n = (b0 << 16) | (b1 << 8) | b2;

        out.push(B64_CHARS[((n >> 18) & 0x3F) as usize] as char);
        out.push(B64_CHARS[((n >> 12) & 0x3F) as usize] as char);
        if chunk.len() > 1 {
            out.push(B64_CHARS[((n >> 6) & 0x3F) as usize] as char);
        }
        if chunk.len() > 2 {
            out.push(B64_CHARS[(n & 0x3F) as usize] as char);
        }
    }
    out
}

pub fn base64_url_decode(input: &str) -> Option<Vec<u8>> {
    let mut vals = Vec::with_capacity(input.len());
    for b in input.bytes() {
        let v = match b {
            b'A'..=b'Z' => b - b'A',
            b'a'..=b'z' => b - b'a' + 26,
            b'0'..=b'9' => b - b'0' + 52,
            b'-' | b'+' => 62,
            b'_' | b'/' => 63,
            b'=' | b'\r' | b'\n' | b' ' | b'\t' => continue,
            _ => return None,
        };
        vals.push(v as u32);
    }

    let mut out = Vec::with_capacity(vals.len() * 3 / 4);
    for chunk in vals.chunks(4) {
        if chunk.len() < 2 {
            break;
        }
        let n = (chunk[0] << 18)
            | (chunk[1] << 12)
            | (if chunk.len() > 2 { chunk[2] << 6 } else { 0 })
            | (if chunk.len() > 3 { chunk[3] } else { 0 });

        out.push(((n >> 16) & 0xFF) as u8);
        if chunk.len() > 2 {
            out.push(((n >> 8) & 0xFF) as u8);
        }
        if chunk.len() > 3 {
            out.push((n & 0xFF) as u8);
        }
    }
    Some(out)
}

pub fn encode_template_share_code(tpl: &DeviceTemplate) -> String {
    let json = serde_json::to_string(tpl).unwrap_or_default();
    format!("mf://{}", base64_url_encode(json.as_bytes()))
}

pub fn decode_template_share_code(raw_code: &str) -> Option<DeviceTemplate> {
    let trimmed = raw_code.trim();
    if trimmed.starts_with('{') {
        serde_json::from_str::<DeviceTemplate>(trimmed).ok()
    } else {
        let payload = trimmed
            .strip_prefix("mf://")
            .or_else(|| trimmed.strip_prefix("MF://"))
            .unwrap_or(trimmed);
        let bytes = base64_url_decode(payload)?;
        let json_str = String::from_utf8(bytes).ok()?;
        serde_json::from_str::<DeviceTemplate>(&json_str).ok()
    }
}

#[derive(Debug, Serialize, Deserialize)]
pub struct FullStateExport {
    pub version: String,
    #[serde(rename = "versionCode")]
    pub version_code: u32,
    #[serde(rename = "activeCount")]
    pub active_count: usize,
    #[serde(rename = "templateCount")]
    pub template_count: usize,
    pub templates: BTreeMap<String, DeviceTemplate>,
    #[serde(rename = "appRoutes")]
    pub app_routes: BTreeMap<String, AppRoute>,
    #[serde(rename = "autoSpoof", default)]
    pub auto_spoof: AutoSpoofConfig,
    #[serde(
        rename = "runtimeStatus",
        default,
        skip_serializing_if = "BTreeMap::is_empty"
    )]
    pub runtime_status: BTreeMap<String, RuntimeStatusEntry>,
}

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct HostDeviceInfo {
    pub model: String,
    pub brand: String,
    #[serde(rename = "marketName")]
    pub market_name: String,
    pub device: String,
    #[serde(rename = "androidRelease")]
    pub android_release: String,
    #[serde(rename = "sdkInt")]
    pub sdk_int: String,
    #[serde(rename = "securityPatch")]
    pub security_patch: String,
    #[serde(rename = "kernelRelease")]
    pub kernel_release: String,
    pub arch: String,
    #[serde(rename = "socModel")]
    pub soc_model: String,
    #[serde(rename = "cpuHardware")]
    pub cpu_hardware: String,
    #[serde(rename = "cpuCores")]
    pub cpu_cores: i32,
    #[serde(rename = "cpuMaxFreq")]
    pub cpu_max_freq: i32,
    #[serde(rename = "cpuClusters")]
    pub cpu_clusters: String,
    #[serde(rename = "gpuRenderer")]
    pub gpu_renderer: String,
    #[serde(rename = "ramGb")]
    pub ram_gb: i32,
    #[serde(rename = "rootManager")]
    pub root_manager: String,
    #[serde(rename = "rootVersion")]
    pub root_version: String,
    #[serde(rename = "zygiskImpl")]
    pub zygisk_impl: String,
    #[serde(rename = "zygiskVersion")]
    pub zygisk_version: String,
}

#[derive(Debug, Serialize)]
pub struct ProbeEvent {
    pub pkg: String,
    pub domain: String,
    pub key: String,
    pub value: String,
    pub stack: String,
    pub unmapped: bool,
}

#[derive(Debug, Serialize)]
pub struct CrashEvent {
    pub pkg: String,
    pub signal: String,
    pub detail: String,
    pub stack: String,
}

#[derive(Debug, Serialize)]
pub struct TelemetryEvent {
    pub timestamp: i64,
    pub pkg: String,
    pub pid: i32,
    pub model: String,
    pub gpu: String,
    pub ram: String,
}

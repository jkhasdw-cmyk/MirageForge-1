// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2025-2026 jjh138792
// MirageForge: https://github.com/jjh138792/MirageForge

use std::cell::{Cell, UnsafeCell};
use std::collections::HashMap;
use std::ffi::CStr;
use std::fs;
use std::io::{self, Read, Write};
use std::marker::PhantomData;
use std::sync::atomic::{AtomicBool, AtomicPtr, Ordering};
use std::sync::{Mutex, MutexGuard, OnceLock, RwLock, RwLockReadGuard, RwLockWriteGuard};

struct FnPtrShapeAssert<F>(PhantomData<F>);
impl<F> FnPtrShapeAssert<F> {
    const ASSERT: () = {
        assert!(
            std::mem::size_of::<F>() == std::mem::size_of::<*mut ()>(),
            "function pointer size mismatch"
        );
    };
}

/// 线程安全函数指针槽位：运行期仅通过 `AtomicPtr` 无锁读取，
/// 与 Zygisk `pltHookRegister`/`pltHookCommit` 交互时通过独立的 `'static` staging 槽位中转，
/// 彻底杜绝非原子 C 写入与 Rust 原子读取混用引发的数据竞争。
pub struct AtomicFnSlot<F> {
    atom: AtomicPtr<()>,
    staging: UnsafeCell<*const libc::c_void>,
    _marker: PhantomData<F>,
}

// SAFETY: `atom` provides atomic synchronization across threads, and `staging` is only accessed
// exclusively under `MAPS_MTX` during `pltHookRegister` / `pltHookCommit` synchronization.
unsafe impl<F: Send> Sync for AtomicFnSlot<F> {}
// SAFETY: function pointers `F` are trivially shareable across threads.
unsafe impl<F: Send> Send for AtomicFnSlot<F> {}

impl<F: Copy> AtomicFnSlot<F> {
    pub const fn new() -> Self {
        Self {
            atom: AtomicPtr::new(std::ptr::null_mut()),
            staging: UnsafeCell::new(std::ptr::null()),
            _marker: PhantomData,
        }
    }

    #[inline]
    pub const fn raw_atomic(&self) -> &AtomicPtr<()> {
        &self.atom
    }

    #[inline]
    pub fn is_set(&self) -> bool {
        !self.atom.load(Ordering::Acquire).is_null()
    }

    #[inline]
    pub fn load(&self) -> Option<F> {
        let () = FnPtrShapeAssert::<F>::ASSERT;
        let ptr = self.atom.load(Ordering::Acquire);
        if ptr.is_null() {
            None
        } else {
            // SAFETY: `FnPtrShapeAssert` guarantees `size_of::<F>() == size_of::<*mut ()>()`,
            // and `ptr` was stored from a valid function pointer matching `F`.
            Some(unsafe { std::mem::transmute_copy::<*mut (), F>(&ptr) })
        }
    }

    #[inline]
    pub fn store_raw_if_not_hook(&self, ptr: *mut (), hook_ptr: *const ()) {
        if !ptr.is_null() && !std::ptr::eq(ptr.cast_const(), hook_ptr) {
            self.atom.store(ptr, Ordering::Release);
        }
    }

    #[inline]
    pub fn clear_if_eq(&self, hook_ptr: *const ()) -> bool {
        let cur = self.atom.load(Ordering::Acquire);
        if std::ptr::eq(cur.cast_const(), hook_ptr) {
            self.atom.store(std::ptr::null_mut(), Ordering::Release);
            true
        } else {
            false
        }
    }

    pub fn resolve_default(&self, sym: &CStr) {
        if self.is_set() {
            return;
        }
        // SAFETY: `RTLD_DEFAULT` and `sym.as_ptr()` are valid arguments to `dlsym`.
        let p = unsafe { libc::dlsym(libc::RTLD_DEFAULT, sym.as_ptr()) };
        if !p.is_null() {
            self.atom.store(p.cast(), Ordering::Release);
        }
    }

    /// 返回给 Zygisk `plt_hook_register_fn` 的 `'static` 输出槽位指针；
    /// 必须在持有 `MAPS_MTX` 期间调用，并在 `plt_hook_commit` 后调用 `sync_from_staging`。
    ///
    /// # Safety
    /// 调用方必须持有 `MAPS_MTX` 互斥锁，确保无其他线程并发访问 `staging`。
    pub unsafe fn staging_mut_ptr(&self) -> *mut *const libc::c_void {
        self.staging.get()
    }

    /// # Safety
    /// 调用方必须持有 `MAPS_MTX` 互斥锁，且 `plt_hook_commit` 已完成写入。
    pub unsafe fn sync_from_staging(&self, hook_ptr: *const ()) {
        // SAFETY: caller holds `MAPS_MTX`, so no concurrent accesses to `self.staging` exist.
        let val = unsafe { *self.staging.get() };
        if !val.is_null() && val.cast::<()>() != hook_ptr && !self.is_set() {
            self.atom
                .store(val.cast::<()>().cast_mut(), Ordering::Release);
        }
    }
}

impl<F: Copy> Default for AtomicFnSlot<F> {
    fn default() -> Self {
        Self::new()
    }
}

pub const MODULE_PROP_PATH: &str = "/data/adb/modules/mirage_forge/module.prop";
pub const DATA_ROOT_DIR: &str = "/data/adb/mirage_forge";
pub const ROUTES_DB_PATH: &str = "/data/adb/mirage_forge/routes.db";
pub const APPS_CONF_DIR: &str = "/data/adb/mirage_forge/apps";
pub const LAUNCH_LOG_PATH: &str = "/data/adb/mirage_forge/launch_history.log";
pub const RUNTIME_STATUS_PATH: &str = "/data/adb/mirage_forge/runtime_status.json";

pub const MAX_WIRE_STR_LEN: usize = 524_288;

#[inline]
pub fn lock_or_recover<T>(mtx: &Mutex<T>) -> MutexGuard<'_, T> {
    mtx.lock().unwrap_or_else(|e| e.into_inner())
}

#[inline]
pub fn read_or_recover<T>(rw: &RwLock<T>) -> RwLockReadGuard<'_, T> {
    rw.read().unwrap_or_else(|e| e.into_inner())
}

#[inline]
pub fn write_or_recover<T>(rw: &RwLock<T>) -> RwLockWriteGuard<'_, T> {
    rw.write().unwrap_or_else(|e| e.into_inner())
}

pub fn read_module_prop_version() -> String {
    let Ok(raw) = fs::read_to_string(MODULE_PROP_PATH) else {
        return "dynamic".to_string();
    };
    for line in raw.lines() {
        let tr = line.trim_end_matches('\r');
        if let Some(rest) = tr.strip_prefix("version=") {
            let ver = rest.strip_prefix('v').unwrap_or(rest);
            return if ver.is_empty() {
                "dynamic".to_string()
            } else {
                ver.to_string()
            };
        }
    }
    "dynamic".to_string()
}

pub fn volatile_scrub_string(s: &mut String) {
    if s.is_empty() {
        return;
    }
    // SAFETY: `as_mut_vec` gives mutable access to the backing byte buffer; we immediately
    // overwrite each byte with 0 via `write_volatile` and then `clear()` + `shrink_to_fit()`
    // before dropping, ensuring the scrubbed buffer never leaves non-UTF-8 bytes observable.
    let bytes = unsafe { s.as_mut_vec() };
    for b in bytes.iter_mut() {
        // SAFETY: `b` points to an initialized valid element inside `Vec<u8>`.
        unsafe { std::ptr::write_volatile(b as *mut u8, 0) };
    }
    s.clear();
    s.shrink_to_fit();
}

pub fn volatile_scrub_map(m: &mut HashMap<String, String>) {
    for v in m.values_mut() {
        volatile_scrub_string(v);
    }
    m.clear();
}

#[cfg(target_os = "android")]
unsafe extern "C" {
    fn __errno() -> *mut libc::c_int;
}

#[cfg(all(unix, not(target_os = "android")))]
unsafe extern "C" {
    fn __errno_location() -> *mut libc::c_int;
}

#[inline]
pub fn get_errno() -> libc::c_int {
    #[cfg(target_os = "android")]
    {
        // SAFETY: Bionic `__errno()` returns a non-null thread-local pointer to `errno`.
        unsafe { *__errno() }
    }
    #[cfg(all(unix, not(target_os = "android")))]
    {
        // SAFETY: glibc `__errno_location()` returns a non-null thread-local pointer to `errno`.
        unsafe { *__errno_location() }
    }
}

#[inline]
pub fn set_errno(val: libc::c_int) {
    #[cfg(target_os = "android")]
    {
        // SAFETY: Bionic `__errno()` returns a valid mutable thread-local pointer to `errno`.
        unsafe {
            *__errno() = val;
        }
    }
    #[cfg(all(unix, not(target_os = "android")))]
    {
        // SAFETY: glibc `__errno_location()` returns a valid mutable thread-local pointer to `errno`.
        unsafe {
            *__errno_location() = val;
        }
    }
}

pub struct ErrnoRestorer {
    saved_errno: libc::c_int,
}

impl ErrnoRestorer {
    #[inline]
    pub fn new() -> Self {
        Self {
            saved_errno: get_errno(),
        }
    }
}

impl Default for ErrnoRestorer {
    fn default() -> Self {
        Self::new()
    }
}

impl Drop for ErrnoRestorer {
    #[inline]
    fn drop(&mut self) {
        set_errno(self.saved_errno);
    }
}

thread_local! {
    static TLS_IN_HOOK: Cell<bool> = const { Cell::new(false) };
}

pub struct ScopedHookGuard {
    saved_errno: libc::c_int,
    entered: bool,
}

impl ScopedHookGuard {
    #[inline]
    pub fn new() -> Self {
        let saved_errno = get_errno();
        let entered = TLS_IN_HOOK.with(|c| {
            if c.get() {
                false
            } else {
                c.set(true);
                true
            }
        });
        Self {
            saved_errno,
            entered,
        }
    }

    #[inline]
    pub fn entered(&self) -> bool {
        self.entered
    }
}

impl Default for ScopedHookGuard {
    fn default() -> Self {
        Self::new()
    }
}

impl Drop for ScopedHookGuard {
    #[inline]
    fn drop(&mut self) {
        if self.entered {
            TLS_IN_HOOK.with(|c| c.set(false));
        }
        set_errno(self.saved_errno);
    }
}

static ON_VULKAN_PROP_HIT: OnceLock<fn()> = OnceLock::new();

pub fn set_on_vulkan_prop_hit(cb: fn()) {
    let _ = ON_VULKAN_PROP_HIT.set(cb);
}

#[inline]
pub fn get_on_vulkan_prop_hit() -> Option<fn()> {
    ON_VULKAN_PROP_HIT.get().copied()
}

#[inline]
pub const fn fnv1a_64(bytes: &[u8]) -> u64 {
    let mut hash: u64 = 14695981039346656037u64;
    let mut i = 0;
    while i < bytes.len() {
        hash ^= bytes[i] as u64;
        hash = hash.wrapping_mul(1099511628211u64);
        i += 1;
    }
    hash
}

#[inline]
pub fn hash_str(s: &str) -> u64 {
    fnv1a_64(s.as_bytes())
}

pub fn parse_c_uint_prefix(raw: &str, radix: u32) -> u32 {
    let s = raw.trim_start_matches([' ', '\t']);
    let digit_end = s
        .bytes()
        .take_while(|&b| match radix {
            16 => b.is_ascii_hexdigit(),
            8 => (b'0'..=b'7').contains(&b),
            _ => b.is_ascii_digit(),
        })
        .count();
    if digit_end == 0 {
        return 0;
    }
    u32::from_str_radix(&s[..digit_end], radix)
        .unwrap_or_else(|_| u64::from_str_radix(&s[..digit_end], radix).unwrap_or(u64::MAX) as u32)
}

pub fn parse_vk_u32(raw: &str) -> u32 {
    let s = raw.trim_start_matches([' ', '\t']);
    if s.is_empty() {
        return 0;
    }
    if let Some(hex_body) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        return parse_c_uint_prefix(hex_body, 16);
    }
    let has_hex_alpha = s.bytes().any(|b| matches!(b, b'a'..=b'f' | b'A'..=b'F'));
    if has_hex_alpha {
        return parse_c_uint_prefix(s, 16);
    }
    if s.starts_with('0') && s.len() > 1 && s.as_bytes()[1].is_ascii_digit() {
        return parse_c_uint_prefix(&s[1..], 8);
    }
    parse_c_uint_prefix(s, 10)
}

pub fn pack_vk_version_str(raw: &str) -> u32 {
    if raw.is_empty() {
        return 0;
    }
    if !raw.contains('.') {
        return parse_vk_u32(raw);
    }
    let mut parts = raw.split('.');
    let major = parts
        .next()
        .and_then(|p| p.trim().parse::<u32>().ok())
        .unwrap_or(u32::MAX);
    let Some(minor_str) = parts.next() else {
        return 0;
    };
    let Ok(minor) = minor_str.trim().parse::<u32>() else {
        return 0;
    };
    if major == u32::MAX {
        return 0;
    }
    let patch = parts
        .next()
        .map(|p| parse_c_uint_prefix(p, 10))
        .unwrap_or(0);
    ((major & 0x3FFu32) << 22) | ((minor & 0x3FFu32) << 12) | (patch & 0xFFFu32)
}

pub fn parse_i32_lossy(raw: &str) -> i32 {
    let s = raw.trim_start_matches([' ', '\t']);
    let (neg, digits_start) = if let Some(rest) = s.strip_prefix('-') {
        (true, rest)
    } else if let Some(rest) = s.strip_prefix('+') {
        (false, rest)
    } else {
        (false, s)
    };
    let len = digits_start
        .bytes()
        .take_while(|b| b.is_ascii_digit())
        .count();
    if len == 0 {
        return 0;
    }
    let val = digits_start[..len].parse::<i64>().unwrap_or(0);
    if neg { (-val) as i32 } else { val as i32 }
}

pub fn parse_i64_lossy(raw: &str) -> i64 {
    let s = raw.trim_start_matches([' ', '\t']);
    let (neg, digits_start) = if let Some(rest) = s.strip_prefix('-') {
        (true, rest)
    } else if let Some(rest) = s.strip_prefix('+') {
        (false, rest)
    } else {
        (false, s)
    };
    let len = digits_start
        .bytes()
        .take_while(|b| b.is_ascii_digit())
        .count();
    if len == 0 {
        return 0;
    }
    let val = digits_start[..len].parse::<i64>().unwrap_or(0);
    if neg { -val } else { val }
}

// ============================================================================
// 系统属性伪装三引擎模式：Hook / 纯 COW / MountNS（零脏页 MAP_SHARED）
// ============================================================================
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[repr(u8)]
pub enum PropSpoofMode {
    #[default]
    Hook = 0,
    Cow = 1,
    MountNs = 2,
}

impl PropSpoofMode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Cow => "cow",
            Self::MountNs => "mount_ns",
            Self::Hook => "hook",
        }
    }

    pub fn parse(s: &str) -> Self {
        match s {
            "cow" | "COW" => Self::Cow,
            "mount_ns" | "mountns" | "MOUNT_NS" => Self::MountNs,
            _ => Self::Hook,
        }
    }
}

// ============================================================================
// GPU 伪装模式：SAFE（默认安全兼容，不改 PCI ID / 驱动版本）/ FULL（全量标识）
// ============================================================================
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[repr(u8)]
pub enum GpuSpoofMode {
    #[default]
    Safe = 0,
    Full = 1,
}

impl GpuSpoofMode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Full => "full",
            Self::Safe => "safe",
        }
    }

    pub fn parse(s: &str) -> Self {
        match s {
            "full" | "FULL" => Self::Full,
            _ => Self::Safe,
        }
    }
}

// ============================================================================
// 微模块 1：系统属性三引擎配置（Hook / 纯 COW / MountNS + Java Build 反射）
// ============================================================================
#[derive(Debug, Clone)]
pub struct BuildModuleConfig {
    pub enabled: bool,
    pub prop_mode: PropSpoofMode,
    pub effective_prop_mode: PropSpoofMode,
    pub force_spoof_sdk: bool,
    pub mount_ns_skip_dynamic_prop: bool,
    pub prop_map: HashMap<String, String>,
}

impl Default for BuildModuleConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            prop_mode: PropSpoofMode::default(),
            effective_prop_mode: PropSpoofMode::default(),
            force_spoof_sdk: false,
            mount_ns_skip_dynamic_prop: true,
            prop_map: HashMap::new(),
        }
    }
}

/// Java Build / Build$VERSION 一次性反射表：独立存放于 Mutex<Option<...>>，
/// 反射完成即原地擦除内存并释放，绝不在运行期修改已冻结的全局 ModularConfig。
#[derive(Debug, Clone, Default)]
pub struct JavaReflectionMaps {
    pub build_map: HashMap<String, String>,
    pub version_map: HashMap<String, String>,
}

impl JavaReflectionMaps {
    pub fn total_len(&self) -> u32 {
        (self.build_map.len() + self.version_map.len()) as u32
    }

    pub fn wipe(&mut self) {
        volatile_scrub_map(&mut self.build_map);
        volatile_scrub_map(&mut self.version_map);
    }
}

// ============================================================================
// 微模块 2：OpenGL ES / Vulkan / OpenCL 独立应用边界层 / 屏幕高刷 / HDR
// ============================================================================
#[derive(Debug, Clone, Default)]
pub struct GraphicsModuleConfig {
    pub enabled: bool,
    pub gpu_mode: GpuSpoofMode,
    pub max_refresh_rate: i32,
    pub enable_hdr_spoof: bool,

    // OpenGL ES
    pub gl_vendor: String,
    pub gl_renderer: String,
    pub gl_version: String,
    pub gl_glsl_version: String,

    // Vulkan
    pub vk_device_name: String,
    pub vk_vendor_id: u32,
    pub vk_device_id: u32,
    pub vk_api_version: String,
    pub vk_api_version_packed: u32,
    pub vk_driver_version: String,
    pub vk_driver_version_packed: u32,
    pub vk_driver_name: String,
    pub vk_driver_info: String,

    // OpenCL
    pub ocl_device_name: String,
    pub ocl_vendor: String,
    pub ocl_platform_name: String,
    pub ocl_version: String,
    pub ocl_driver_version: String,
    pub ocl_vendor_id: u32,
    pub ocl_compute_units: u32,
    pub ocl_max_clock_mhz: u32,
}

impl GraphicsModuleConfig {
    #[inline]
    pub fn has_any_gles(&self) -> bool {
        !self.gl_vendor.is_empty()
            || !self.gl_renderer.is_empty()
            || !self.gl_version.is_empty()
            || !self.gl_glsl_version.is_empty()
    }

    #[inline]
    pub fn has_any_vulkan(&self) -> bool {
        if !self.vk_device_name.is_empty() {
            return true;
        }
        if self.gpu_mode != GpuSpoofMode::Full {
            return false;
        }
        self.vk_vendor_id != 0
            || self.vk_device_id != 0
            || self.vk_api_version_packed != 0
            || self.vk_driver_version_packed != 0
            || !self.vk_driver_name.is_empty()
            || !self.vk_driver_info.is_empty()
    }

    #[inline]
    pub fn has_any_opencl(&self) -> bool {
        if !self.ocl_device_name.is_empty()
            || !self.ocl_vendor.is_empty()
            || !self.ocl_platform_name.is_empty()
        {
            return true;
        }
        if self.gpu_mode != GpuSpoofMode::Full {
            return false;
        }
        !self.ocl_version.is_empty()
            || !self.ocl_driver_version.is_empty()
            || self.ocl_vendor_id != 0
            || self.ocl_compute_units != 0
            || self.ocl_max_clock_mhz != 0
    }

    #[inline]
    pub fn has_any_graphics_spoof(&self) -> bool {
        self.enabled && (self.has_any_gles() || self.has_any_vulkan() || self.has_any_opencl())
    }
}

// ============================================================================
// 微模块 3：细粒度硬件与文件节点伪装配置
// ============================================================================
#[derive(Debug, Clone, Default)]
pub struct CpuClusterSpec {
    pub first_core: i32,
    pub last_core: i32,
    pub min_freq_khz: i32,
    pub max_freq_khz: i32,
    pub cpu_part: u32,
    pub capacity: i32,
    pub opp_freqs_khz: Vec<i32>,
}

#[derive(Debug, Clone, Default)]
pub struct VfsModuleConfig {
    pub enabled: bool,
    pub enable_cpu: bool,
    pub enable_mem: bool,
    pub enable_vfs_nodes: bool,
    pub enable_mount_ns: bool,
    pub passthrough_cpufreq: bool,

    pub cpu_hardware: String,
    pub cpu_arch: String,
    pub soc_id: String,
    pub soc_family: String,
    pub soc_machine: String,
    pub cpu_midr_el1: String,
    pub cpu_clusters_spec: String,
    pub cpu_cores: i32,
    pub cpu_max_freq_khz: i32,
    pub ram_gb: i32,
    pub ddr_type: String,
    pub ddr_vendor: String,
    pub kernel_release: String,
    pub kernel_version: String,
    pub clusters: Vec<CpuClusterSpec>,
}

impl VfsModuleConfig {
    #[inline]
    pub fn any_enabled(&self) -> bool {
        self.enable_cpu || self.enable_mem || self.enable_vfs_nodes
    }
}

// ============================================================================
// 微模块 4：幻境探针与崩溃捕获配置
// ============================================================================
#[derive(Debug, Clone, Default)]
pub struct ProbeModuleConfig {
    pub enabled: bool,
}

#[derive(Debug, Clone, Default)]
pub struct ModularConfig {
    pub pkg_name: String,

    pub build: BuildModuleConfig,
    pub gl: GraphicsModuleConfig,
    pub vfs: VfsModuleConfig,
    pub probe: ProbeModuleConfig,
}

impl ModularConfig {
    #[inline]
    pub fn is_any_enabled(&self) -> bool {
        self.build.enabled || self.gl.enabled || self.vfs.any_enabled() || self.probe.enabled
    }

    pub fn parse_from_kvs(
        pkg_name: String,
        raw_kvs: &[(String, String)],
    ) -> (Self, JavaReflectionMaps) {
        let mut cfg = Self {
            pkg_name,
            ..Self::default()
        };
        let mut refl = JavaReflectionMaps::default();

        let mut legacy_vfs_on = false;
        let mut has_granular_vfs = false;
        let mut has_prop_mode = false;
        let mut legacy_cow_on = false;

        for (k, v) in raw_kvs {
            match k.as_str() {
                "META:ENABLE_BUILD" => cfg.build.enabled = v == "1",
                "META:PROP_MODE" => {
                    cfg.build.prop_mode = PropSpoofMode::parse(v);
                    has_prop_mode = true;
                }
                "META:ENABLE_COW_PROP" => legacy_cow_on = v == "1",
                "META:ENABLE_GL" => cfg.gl.enabled = v == "1",
                "META:GPU_MODE" => cfg.gl.gpu_mode = GpuSpoofMode::parse(v),
                "META:ENABLE_HDR" => cfg.gl.enable_hdr_spoof = v == "1",
                "META:ENABLE_VFS" => legacy_vfs_on = v == "1",
                "META:ENABLE_CPU" => {
                    cfg.vfs.enable_cpu = v == "1";
                    has_granular_vfs = true;
                }
                "META:ENABLE_MEM" => {
                    cfg.vfs.enable_mem = v == "1";
                    has_granular_vfs = true;
                }
                "META:ENABLE_VFS_NODES" => {
                    cfg.vfs.enable_vfs_nodes = v == "1";
                    has_granular_vfs = true;
                }
                "META:ENABLE_PROBE" => cfg.probe.enabled = v == "1",
                "META:FORCE_SPOOF_SDK" => cfg.build.force_spoof_sdk = v == "1",
                "META:REFRESH_RATE" => cfg.gl.max_refresh_rate = parse_i32_lossy(v),
                "META:ENABLE_MOUNT_NS" => cfg.vfs.enable_mount_ns = v == "1",
                "META:MOUNT_NS_SKIP_DYNAMIC_PROP" => {
                    cfg.build.mount_ns_skip_dynamic_prop = v != "0";
                }
                "META:VFS_PASSTHROUGH_CPUFREQ" => {
                    cfg.vfs.passthrough_cpufreq = v == "1";
                }
                _ => {}
            }
        }

        if !has_granular_vfs && legacy_vfs_on {
            cfg.vfs.enable_cpu = true;
            cfg.vfs.enable_mem = true;
            cfg.vfs.enable_vfs_nodes = true;
        }
        cfg.vfs.enabled = cfg.vfs.any_enabled();

        if !has_prop_mode && legacy_cow_on {
            cfg.build.prop_mode = PropSpoofMode::Cow;
        }
        if !cfg.build.enabled {
            cfg.build.prop_mode = PropSpoofMode::Hook;
            cfg.build.force_spoof_sdk = false;
        }
        cfg.build.effective_prop_mode = cfg.build.prop_mode;

        for (k, v) in raw_kvs {
            if k.starts_with("META:") {
                continue;
            }
            if k.starts_with("GLES:") {
                if k == "GLES:REFRESH_RATE"
                    && (cfg.build.enabled || cfg.gl.enabled)
                    && cfg.gl.max_refresh_rate == 0
                {
                    cfg.gl.max_refresh_rate = parse_i32_lossy(v);
                }
                if !cfg.gl.enabled {
                    continue;
                }
                match k.as_str() {
                    "GLES:VENDOR" => cfg.gl.gl_vendor = v.clone(),
                    "GLES:RENDERER" => cfg.gl.gl_renderer = v.clone(),
                    "GLES:VERSION" => cfg.gl.gl_version = v.clone(),
                    "GLES:GLSL_VERSION" => cfg.gl.gl_glsl_version = v.clone(),
                    _ => {}
                }
                continue;
            }
            if k.starts_with("VULKAN:") {
                if !cfg.gl.enabled {
                    continue;
                }
                match k.as_str() {
                    "VULKAN:DEVICE_NAME" => cfg.gl.vk_device_name = v.clone(),
                    "VULKAN:VENDOR_ID" => cfg.gl.vk_vendor_id = parse_vk_u32(v),
                    "VULKAN:DEVICE_ID" => cfg.gl.vk_device_id = parse_vk_u32(v),
                    "VULKAN:API_VERSION" => {
                        cfg.gl.vk_api_version = v.clone();
                        cfg.gl.vk_api_version_packed = pack_vk_version_str(v);
                    }
                    "VULKAN:DRIVER_VERSION" => {
                        cfg.gl.vk_driver_version = v.clone();
                        cfg.gl.vk_driver_version_packed = pack_vk_version_str(v);
                    }
                    "VULKAN:DRIVER_NAME" => cfg.gl.vk_driver_name = v.clone(),
                    "VULKAN:DRIVER_INFO" => cfg.gl.vk_driver_info = v.clone(),
                    _ => {}
                }
                continue;
            }
            if k.starts_with("OPENCL:") {
                if !cfg.gl.enabled {
                    continue;
                }
                match k.as_str() {
                    "OPENCL:DEVICE_NAME" => cfg.gl.ocl_device_name = v.clone(),
                    "OPENCL:VENDOR" => cfg.gl.ocl_vendor = v.clone(),
                    "OPENCL:PLATFORM_NAME" => cfg.gl.ocl_platform_name = v.clone(),
                    "OPENCL:VERSION" => cfg.gl.ocl_version = v.clone(),
                    "OPENCL:DRIVER_VERSION" => cfg.gl.ocl_driver_version = v.clone(),
                    "OPENCL:VENDOR_ID" => cfg.gl.ocl_vendor_id = parse_vk_u32(v),
                    "OPENCL:COMPUTE_UNITS" => {
                        cfg.gl.ocl_compute_units = parse_c_uint_prefix(v, 10);
                    }
                    "OPENCL:MAX_CLOCK_MHZ" => {
                        cfg.gl.ocl_max_clock_mhz = parse_c_uint_prefix(v, 10);
                    }
                    _ => {}
                }
                continue;
            }
            if k.starts_with("VFS:") {
                if !cfg.vfs.any_enabled() {
                    continue;
                }
                match k.as_str() {
                    "VFS:CPU_HARDWARE" => cfg.vfs.cpu_hardware = v.clone(),
                    "VFS:CPU_ARCH" => cfg.vfs.cpu_arch = v.clone(),
                    "VFS:CPU_CORES" => cfg.vfs.cpu_cores = parse_i32_lossy(v),
                    "VFS:CPU_MAX_FREQ" => cfg.vfs.cpu_max_freq_khz = parse_i32_lossy(v),
                    "VFS:CPU_CLUSTERS" => cfg.vfs.cpu_clusters_spec = v.clone(),
                    "VFS:CPU_MIDR_EL1" => cfg.vfs.cpu_midr_el1 = v.clone(),
                    "VFS:RAM_GB" => cfg.vfs.ram_gb = parse_i32_lossy(v),
                    "VFS:DDR_TYPE" => cfg.vfs.ddr_type = v.clone(),
                    "VFS:DDR_VENDOR" => cfg.vfs.ddr_vendor = v.clone(),
                    "VFS:SOC_ID" => cfg.vfs.soc_id = v.clone(),
                    "VFS:SOC_FAMILY" => cfg.vfs.soc_family = v.clone(),
                    "VFS:SOC_MACHINE" => cfg.vfs.soc_machine = v.clone(),
                    "VFS:KERNEL_RELEASE" => cfg.vfs.kernel_release = v.clone(),
                    "VFS:KERNEL_VERSION" => cfg.vfs.kernel_version = v.clone(),
                    _ => {}
                }
                continue;
            }

            if !cfg.build.enabled {
                continue;
            }

            if let Some(b_field) = k.strip_prefix("BUILD:") {
                refl.build_map.insert(b_field.to_string(), v.clone());
            } else if let Some(v_field) = k.strip_prefix("VERSION:") {
                if !cfg.build.force_spoof_sdk
                    && matches!(
                        v_field,
                        "SDK_INT"
                            | "DEVICE_INITIAL_SDK_INT"
                            | "RELEASE"
                            | "CODENAME"
                            | "PREVIEW_SDK_INT"
                    )
                {
                    continue;
                }
                refl.version_map.insert(v_field.to_string(), v.clone());
            } else {
                if !cfg.build.force_spoof_sdk
                    && (k.contains("build.version.sdk")
                        || k.contains("build.version.release")
                        || k.contains("first_api_level")
                        || k.contains("preview_sdk")
                        || k.contains("version.codename"))
                {
                    continue;
                }
                cfg.build.prop_map.insert(k.clone(), v.clone());
            }
        }

        (cfg, refl)
    }
}

/// 冻结后的全局配置快照：仅在 `pre_app_specialize` 全部降级逻辑收口后发布一次，
/// 之后跨线程永久只读无锁访问。
static FROZEN_CFG: OnceLock<ModularConfig> = OnceLock::new();
static CFG_ACTIVE: AtomicBool = AtomicBool::new(false);
static PENDING_REFLECTION_MAPS: Mutex<Option<JavaReflectionMaps>> = Mutex::new(None);

pub fn publish_frozen_config(cfg: ModularConfig) {
    let _ = FROZEN_CFG.set(cfg);
}

pub fn mark_config_active() {
    CFG_ACTIVE.store(true, Ordering::Release);
}

#[inline]
pub fn is_config_active() -> bool {
    CFG_ACTIVE.load(Ordering::Acquire)
}

#[inline]
pub fn get_cfg() -> Option<&'static ModularConfig> {
    FROZEN_CFG.get()
}

pub fn set_pending_reflection_maps(maps: JavaReflectionMaps) {
    let mut guard = lock_or_recover(&PENDING_REFLECTION_MAPS);
    *guard = Some(maps);
}

pub fn take_pending_reflection_maps() -> Option<JavaReflectionMaps> {
    let mut guard = lock_or_recover(&PENDING_REFLECTION_MAPS);
    guard.take()
}

// ============================================================================
// Companion <-> App 二进制 Wire I/O 原语
// ============================================================================
pub fn write_full_io<W: Write>(w: &mut W, buf: &[u8]) -> bool {
    w.write_all(buf).is_ok()
}

pub fn read_full_io<R: Read>(r: &mut R, buf: &mut [u8]) -> bool {
    r.read_exact(buf).is_ok()
}

pub fn write_u8<W: Write>(w: &mut W, v: u8) -> bool {
    write_full_io(w, &[v])
}

pub fn read_u8<R: Read>(r: &mut R) -> Option<u8> {
    let mut b = [0u8; 1];
    if read_full_io(r, &mut b) {
        Some(b[0])
    } else {
        None
    }
}

pub fn write_u32<W: Write>(w: &mut W, v: u32) -> bool {
    write_full_io(w, &v.to_ne_bytes())
}

pub fn read_u32<R: Read>(r: &mut R) -> Option<u32> {
    let mut b = [0u8; 4];
    if read_full_io(r, &mut b) {
        Some(u32::from_ne_bytes(b))
    } else {
        None
    }
}

pub fn write_i32<W: Write>(w: &mut W, v: i32) -> bool {
    write_full_io(w, &v.to_ne_bytes())
}

pub fn read_i32<R: Read>(r: &mut R) -> Option<i32> {
    let mut b = [0u8; 4];
    if read_full_io(r, &mut b) {
        Some(i32::from_ne_bytes(b))
    } else {
        None
    }
}

pub fn write_str_io<W: Write>(w: &mut W, s: &str) -> bool {
    let bytes = s.as_bytes();
    let Ok(len) = u32::try_from(bytes.len()) else {
        return false;
    };
    if !write_u32(w, len) {
        return false;
    }
    if len > 0 && !write_full_io(w, bytes) {
        return false;
    }
    true
}

pub fn read_str_io<R: Read>(r: &mut R) -> io::Result<String> {
    let mut len_buf = [0u8; 4];
    r.read_exact(&mut len_buf)?;
    let len = u32::from_ne_bytes(len_buf) as usize;
    if len == 0 {
        return Ok(String::new());
    }
    if len > MAX_WIRE_STR_LEN {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "wire string exceeds 512KiB",
        ));
    }
    let mut buf = vec![0u8; len];
    r.read_exact(&mut buf)?;
    Ok(String::from_utf8_lossy(&buf).into_owned())
}

pub fn read_str_or_empty<R: Read>(r: &mut R) -> String {
    read_str_io(r).unwrap_or_default()
}

pub fn write_full_fd(fd: libc::c_int, mut buf: &[u8]) -> bool {
    while !buf.is_empty() {
        // SAFETY: `fd` is an open file descriptor provided by the caller and `buf` is valid for
        // `buf.len()` bytes for the duration of the `write` syscall.
        let n = unsafe { libc::write(fd, buf.as_ptr().cast(), buf.len()) };
        if n < 0 {
            if get_errno() == libc::EINTR {
                continue;
            }
            return false;
        }
        if n == 0 {
            return false;
        }
        buf = &buf[n as usize..];
    }
    true
}

pub fn split_str(s: &str, delim: char) -> Vec<String> {
    s.split(delim)
        .filter(|part| !part.is_empty())
        .map(str::to_string)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_vk_parsing_and_packing() {
        assert_eq!(parse_vk_u32("0x5143"), 0x5143);
        assert_eq!(parse_vk_u32("13B5"), 0x13B5);
        assert_eq!(parse_vk_u32("  20740 "), 20740);
        assert_eq!(pack_vk_version_str("1.3.260"), (1 << 22) | (3 << 12) | 260);
        assert_eq!(pack_vk_version_str("512.1.0"), (512 << 22) | (1 << 12));
        assert_eq!(pack_vk_version_str("0x00403100"), 0x00403100);
        assert_eq!(pack_vk_version_str("invalid"), 0);
    }

    #[test]
    fn test_modular_config_parsing_sdk_guard() {
        let raw = vec![
            ("META:ENABLE_BUILD".into(), "1".into()),
            ("META:PROP_MODE".into(), "mount_ns".into()),
            ("META:FORCE_SPOOF_SDK".into(), "0".into()),
            ("META:ENABLE_GL".into(), "1".into()),
            ("META:GPU_MODE".into(), "full".into()),
            ("BUILD:MODEL".into(), "Pixel 9 Pro".into()),
            ("VERSION:SDK_INT".into(), "35".into()),
            ("VERSION:SECURITY_PATCH".into(), "2025-01-05".into()),
            ("ro.build.version.sdk".into(), "35".into()),
            ("ro.product.model".into(), "Pixel 9 Pro".into()),
            ("GLES:RENDERER".into(), "Adreno 750".into()),
        ];
        let (cfg, refl) = ModularConfig::parse_from_kvs("com.example".into(), &raw);
        assert!(cfg.build.enabled);
        assert_eq!(cfg.build.prop_mode, PropSpoofMode::MountNs);
        assert!(!cfg.build.prop_map.contains_key("ro.build.version.sdk"));
        assert_eq!(
            cfg.build
                .prop_map
                .get("ro.product.model")
                .map(String::as_str),
            Some("Pixel 9 Pro")
        );
        assert!(!refl.version_map.contains_key("SDK_INT"));
        assert_eq!(
            refl.version_map.get("SECURITY_PATCH").map(String::as_str),
            Some("2025-01-05")
        );
        assert_eq!(cfg.gl.gpu_mode, GpuSpoofMode::Full);
        assert!(cfg.gl.has_any_gles());
        assert!(!cfg.gl.has_any_vulkan());
        assert!(!cfg.gl.has_any_opencl());
    }
}

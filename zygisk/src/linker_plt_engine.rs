// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2025-2026 jjh138792
// MirageForge: https://github.com/jjh138792/MirageForge

use crate::bionic::plt_prop_engine::{
    ORIG_SYSTEM_PROPERTY_FIND, ORIG_SYSTEM_PROPERTY_FIND_NTH, ORIG_SYSTEM_PROPERTY_FOREACH,
    ORIG_SYSTEM_PROPERTY_GET, ORIG_SYSTEM_PROPERTY_READ, ORIG_SYSTEM_PROPERTY_READ_CALLBACK,
    hook_system_property_find, hook_system_property_find_nth, hook_system_property_foreach,
    hook_system_property_get, hook_system_property_read, hook_system_property_read_callback,
    needs_prop_plt_hooks,
};
use crate::elf_got_patcher::{
    ElfAddrRange, GotPatchSpec, apply_direct_got_patches_all, is_embedded_protected_app_engine_str,
};
use crate::graphics::gles_drm_hook::{
    ORIG_DLSYM, ORIG_EGL_GET_PROC_ADDRESS, ORIG_GL_GET_STRING, ORIG_LOADER_DLSYM, PfnDlsym,
    PfnLoaderDlsym, hook_eglGetProcAddress, hook_glGetString,
};
use crate::graphics::opencl_hook::{
    ORIG_CL_GET_DEVICE_INFO, ORIG_CL_GET_PLATFORM_INFO, hook_clGetDeviceInfo,
    hook_clGetPlatformInfo,
};
use crate::graphics::vulkan_hal_hook::{
    ORIG_VK_GET_INSTANCE_PROC_ADDR, ORIG_VK_GET_PHYSICAL_DEVICE_PROPERTIES,
    ORIG_VK_GET_PHYSICAL_DEVICE_PROPERTIES2, hook_vkGetInstanceProcAddr,
    hook_vkGetPhysicalDeviceProperties, hook_vkGetPhysicalDeviceProperties2,
};
use crate::jvm_art_engine::try_lazy_spoof_display_modes;
use crate::mirage_config::{
    AtomicFnSlot, ErrnoRestorer, PropSpoofMode, ScopedHookGuard, get_cfg, lock_or_recover,
    set_on_vulkan_prop_hit,
};
use crate::mirage_logger::emit_probe;
use crate::vfs::io_hooks::{
    hook_access, hook_android_fdsan_close_with_tag, hook_close, hook_faccessat, hook_fclose,
    hook_fopen, hook_fopen64, hook_fstat, hook_fstat64, hook_fstatat, hook_fstatat64, hook_fstatfs,
    hook_fstatfs64, hook_lseek, hook_lseek64, hook_lstat, hook_lstat64, hook_open, hook_open_2,
    hook_open64, hook_openat, hook_openat_2, hook_openat64, hook_openat64_2, hook_readlink,
    hook_readlinkat, hook_stat, hook_stat64, hook_statfs, hook_statfs64,
};
use crate::vfs::mem_sysinfo::{hook_sysconf, hook_sysinfo, hook_uname};
use crate::vfs::proc_cloak::hook_popen;
use crate::vfs::vfs_common::{
    ORIG_ACCESS, ORIG_CLOSE, ORIG_FACCESSAT, ORIG_FCLOSE, ORIG_FDSAN_CLOSE, ORIG_FOPEN,
    ORIG_FOPEN64, ORIG_FSTAT, ORIG_FSTAT64, ORIG_FSTATAT, ORIG_FSTATAT64, ORIG_FSTATFS,
    ORIG_FSTATFS64, ORIG_LSEEK, ORIG_LSEEK64, ORIG_LSTAT, ORIG_LSTAT64, ORIG_OPEN, ORIG_OPEN_2,
    ORIG_OPEN64, ORIG_OPENAT, ORIG_OPENAT_2, ORIG_OPENAT64, ORIG_OPENAT64_2, ORIG_POPEN,
    ORIG_READLINK, ORIG_READLINKAT, ORIG_STAT, ORIG_STAT64, ORIG_STATFS, ORIG_STATFS64,
    ORIG_SYSCONF, ORIG_SYSINFO, ORIG_UNAME, is_vfs_ns_mounted,
};
use std::cell::UnsafeCell;
use std::collections::{HashMap, HashSet};
use std::ffi::CStr;
use std::fs::File;
use std::io::{BufRead, BufReader};
use std::os::fd::RawFd;
use std::sync::atomic::Ordering;
use std::sync::{Mutex, OnceLock};
use zygisk_api::api::{V4, ZygiskApi};

type FnPltHookRegister = unsafe extern "C" fn(
    libc::dev_t,
    libc::ino_t,
    *const libc::c_char,
    *const libc::c_void,
    *mut *const libc::c_void,
);
type FnPltHookCommit = extern "C" fn() -> bool;
type FnExemptFd = extern "C" fn(libc::c_int) -> bool;

#[repr(C)]
struct RawApiTableV4Compat {
    impl_ptr: *mut libc::c_void,
    register_module_fn: *const libc::c_void,
    hook_jni_native_methods_fn: *const libc::c_void,
    plt_hook_register_fn: FnPltHookRegister,
    exempt_fd_fn: FnExemptFd,
    plt_hook_commit_fn: FnPltHookCommit,
    connect_companion_fn: *const libc::c_void,
    set_option_fn: *const libc::c_void,
    get_module_dir_fn: *const libc::c_void,
    get_flags_fn: *const libc::c_void,
}

const _: () = assert!(
    std::mem::size_of::<RawApiTableV4Compat>()
        == std::mem::size_of::<zygisk_api::raw::v4::ApiTable>()
);

struct PltHookFns {
    register_fn: FnPltHookRegister,
    commit_fn: FnPltHookCommit,
}

static PLT_HOOK_FNS: OnceLock<PltHookFns> = OnceLock::new();
static SELF_DEV_INO: OnceLock<(libc::dev_t, libc::ino_t)> = OnceLock::new();
#[cfg(target_arch = "x86")]
static SELF_BASE_ADDR: OnceLock<usize> = OnceLock::new();
static HOOKED_ELF_SEGMENTS: Mutex<Option<HashSet<(libc::dev_t, libc::ino_t, usize)>>> =
    Mutex::new(None);
static MAPS_MTX: Mutex<()> = Mutex::new(());
static MAPS_RESCAN_PENDING: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

struct DiscardSlot(UnsafeCell<*const libc::c_void>);

// SAFETY: `DISCARD_OLD_SLOT` is only passed as a write-only sink pointer while `MAPS_MTX` is held,
// and its value is never read or dereferenced by any Rust or C code.
unsafe impl Sync for DiscardSlot {}

static DISCARD_OLD_SLOT: DiscardSlot = DiscardSlot(UnsafeCell::new(std::ptr::null()));

pub fn capture_plt_hook_fns(api: &ZygiskApi<'_, V4>) {
    // SAFETY: `api.dispatch()` returns Zygisk's `'static` process-wide `ApiTable` whose layout is
    // compile-time asserted to match `RawApiTableV4Compat`; `pltHookRegister`/`pltHookCommit` do
    // not take the `Api` instance pointer and remain valid throughout the Zygisk session.
    let raw: &RawApiTableV4Compat =
        unsafe { &*(api.dispatch() as *const _ as *const RawApiTableV4Compat) };
    let _ = PLT_HOOK_FNS.set(PltHookFns {
        register_fn: raw.plt_hook_register_fn,
        commit_fn: raw.plt_hook_commit_fn,
    });
}

pub fn exempt_fd(api: &ZygiskApi<'_, V4>, fd: RawFd) -> bool {
    if fd < 0 {
        return false;
    }
    // SAFETY: `api.dispatch()` returns a valid `RawApiTableV4Compat` table; `exempt_fd_fn` accepts a
    // valid open descriptor during `preAppSpecialize`.
    let raw: &RawApiTableV4Compat =
        unsafe { &*(api.dispatch() as *const _ as *const RawApiTableV4Compat) };
    (raw.exempt_fd_fn)(fd)
}

pub fn hooked_elf_segments_count() -> u32 {
    let guard = lock_or_recover(&HOOKED_ELF_SEGMENTS);
    guard.as_ref().map_or(0, |s| s.len() as u32)
}

pub type PfnDlopen = unsafe extern "C" fn(*const libc::c_char, libc::c_int) -> *mut libc::c_void;
pub type PfnAndroidDlopenExt = unsafe extern "C" fn(
    *const libc::c_char,
    libc::c_int,
    *const libc::c_void,
) -> *mut libc::c_void;
pub type PfnLoaderDlopen = unsafe extern "C" fn(
    *const libc::c_char,
    libc::c_int,
    *const libc::c_void,
) -> *mut libc::c_void;
pub type PfnLoaderAndroidDlopenExt = unsafe extern "C" fn(
    *const libc::c_char,
    libc::c_int,
    *const libc::c_void,
    *const libc::c_void,
) -> *mut libc::c_void;

pub static ORIG_DLOPEN: AtomicFnSlot<PfnDlopen> = AtomicFnSlot::new();
pub static ORIG_ANDROID_DLOPEN_EXT: AtomicFnSlot<PfnAndroidDlopenExt> = AtomicFnSlot::new();
pub static ORIG_LOADER_DLOPEN: AtomicFnSlot<PfnLoaderDlopen> = AtomicFnSlot::new();
pub static ORIG_LOADER_ANDROID_DLOPEN_EXT: AtomicFnSlot<PfnLoaderAndroidDlopenExt> =
    AtomicFnSlot::new();

#[inline]
pub fn needs_display_lazy_hook() -> bool {
    get_cfg().is_some_and(|cfg| {
        (cfg.build.enabled || cfg.gl.enabled)
            && (cfg.gl.max_refresh_rate >= 90 || cfg.gl.enable_hdr_spoof)
    })
}

#[inline]
pub fn needs_vfs_syscall_plt() -> bool {
    let Some(cfg) = get_cfg() else {
        return false;
    };
    if cfg.vfs.enable_mem && cfg.vfs.ram_gb > 0 {
        return true;
    }
    if cfg.vfs.enable_cpu
        && (cfg.vfs.cpu_cores > 0
            || !cfg.vfs.kernel_release.is_empty()
            || !cfg.vfs.cpu_arch.is_empty())
    {
        return true;
    }
    if cfg.vfs.enable_vfs_nodes && !cfg.vfs.kernel_release.is_empty() {
        return true;
    }
    false
}

// 严格 0 改动：仅在 VFS 未走 MountNS 或系统属性处于传统 Hook 模式时才挂载文件 I/O PLT Hook
#[inline]
pub fn needs_legacy_vfs_file_plt() -> bool {
    let Some(cfg) = get_cfg() else {
        return false;
    };
    if cfg.vfs.any_enabled() && !is_vfs_ns_mounted() {
        return true;
    }
    if cfg.build.enabled
        && cfg.build.effective_prop_mode == PropSpoofMode::Hook
        && !cfg.build.prop_map.is_empty()
    {
        return true;
    }
    false
}

#[inline]
pub fn should_use_file_io_plt() -> bool {
    needs_legacy_vfs_file_plt()
}

#[inline]
pub fn needs_dynamic_loader_hooks() -> bool {
    let gl_any = get_cfg().is_some_and(|c| c.gl.has_any_graphics_spoof());
    gl_any || needs_legacy_vfs_file_plt() || needs_prop_plt_hooks() || needs_display_lazy_hook()
}

#[inline]
pub fn needs_any_plt_hooks() -> bool {
    let probe_on = get_cfg().is_some_and(|c| c.probe.enabled);
    let gl_any = get_cfg().is_some_and(|c| c.gl.has_any_graphics_spoof());
    needs_prop_plt_hooks()
        || gl_any
        || needs_display_lazy_hook()
        || needs_vfs_syscall_plt()
        || needs_legacy_vfs_file_plt()
        || probe_on
}

pub fn init_linker_symbols() {
    if ORIG_DLOPEN.is_set() {
        return;
    }
    let _errno_guard = ErrnoRestorer::new();
    ORIG_DLOPEN.resolve_default(c"dlopen");
    ORIG_ANDROID_DLOPEN_EXT.resolve_default(c"android_dlopen_ext");
    ORIG_LOADER_DLOPEN.resolve_default(c"__loader_dlopen");
    ORIG_LOADER_ANDROID_DLOPEN_EXT.resolve_default(c"__loader_android_dlopen_ext");
    if !ORIG_LOADER_DLSYM.is_set() {
        ORIG_LOADER_DLSYM.resolve_default(c"__loader_dlsym");
    }
    if !ORIG_DLSYM.is_set() {
        ORIG_DLSYM.resolve_default(c"dlsym");
    }

    if SELF_DEV_INO.get().is_none() {
        // SAFETY: `libc::Dl_info` is a C ABI struct of pointers; zeroed before `dladdr`.
        let mut self_info: libc::Dl_info = unsafe { std::mem::zeroed() };
        // SAFETY: `init_linker_symbols` is a valid code address inside our own `.so`.
        if unsafe { libc::dladdr(init_linker_symbols as *const libc::c_void, &mut self_info) } != 0
            && !self_info.dli_fname.is_null()
        {
            #[cfg(target_arch = "x86")]
            if !self_info.dli_fbase.is_null() {
                let _ = SELF_BASE_ADDR.set(self_info.dli_fbase as usize);
            }
            // SAFETY: zero-initialized `libc::stat` filled by `stat`.
            let mut st: libc::stat = unsafe { std::mem::zeroed() };
            // SAFETY: `self_info.dli_fname` is a NUL-terminated path returned by `dladdr`.
            if unsafe { libc::stat(self_info.dli_fname, &mut st) } == 0 {
                let _ = SELF_DEV_INO.set((st.st_dev as libc::dev_t, st.st_ino as libc::ino_t));
            }
        }
    }
    set_on_vulkan_prop_hit(scan_and_commit_plt_hooks);
}

#[inline]
fn seg_matches_pkg(seg: &str, pkg: &str, allow_dash: bool) -> bool {
    if seg.is_empty() || pkg.is_empty() {
        return false;
    }
    let Some(rest) = seg.strip_prefix(pkg) else {
        return false;
    };
    rest.starts_with('/') || (allow_dash && rest.starts_with('-'))
}

#[inline]
fn match_app_subdir_with_pkg(sub: &str, pkg: &str) -> bool {
    if sub.is_empty() {
        return false;
    }
    if seg_matches_pkg(sub, pkg, true) {
        return true;
    }
    if sub.starts_with("~~")
        && let Some((_, after)) = sub.split_once('/')
    {
        return seg_matches_pkg(after, pkg, true);
    }
    false
}

#[inline]
fn match_user_subdir_with_pkg(sub: &str, pkg: &str) -> bool {
    let digit_end = sub
        .bytes()
        .position(|b| !b.is_ascii_digit())
        .unwrap_or(sub.len());
    if digit_end == 0 {
        return false;
    }
    let rest = &sub[digit_end..];
    rest.strip_prefix('/')
        .is_some_and(|after| seg_matches_pkg(after, pkg, false))
}

// ============================================================================
// 默认全拒绝（Default-Deny）纯白名单 #1：严格校验内核 maps 路径归属目标包
// ============================================================================
pub fn is_target_app_elf_path_for_pkg(path: &str, pkg: &str) -> bool {
    if !path.starts_with('/') || pkg.is_empty() {
        return false;
    }
    let is_binary = path.ends_with(".so") || path.ends_with(".apk") || path.contains(".so.");
    if !is_binary {
        return false;
    }
    let fname = path.rsplit('/').next().unwrap_or(path);
    if is_embedded_protected_app_engine_str(fname) {
        return false;
    }

    if let Some(sub) = path.strip_prefix("/data/app/") {
        return match_app_subdir_with_pkg(sub, pkg);
    }
    if let Some(sub) = path.strip_prefix("/data/data/") {
        return seg_matches_pkg(sub, pkg, false);
    }
    if let Some(sub) = path.strip_prefix("/data/user/") {
        return match_user_subdir_with_pkg(sub, pkg);
    }
    if let Some(sub) = path.strip_prefix("/data/user_de/") {
        return match_user_subdir_with_pkg(sub, pkg);
    }
    if let Some(sub) = path.strip_prefix("/mnt/asec/") {
        return seg_matches_pkg(sub, pkg, true);
    }
    if let Some(sub) = path.strip_prefix("/mnt/expand/")
        && let Some((_, after_uuid)) = sub.split_once('/')
    {
        if let Some(app_sub) = after_uuid.strip_prefix("app/") {
            return match_app_subdir_with_pkg(app_sub, pkg);
        }
        if let Some(user_sub) = after_uuid.strip_prefix("user/") {
            return match_user_subdir_with_pkg(user_sub, pkg);
        }
        if let Some(de_sub) = after_uuid.strip_prefix("user_de/") {
            return match_user_subdir_with_pkg(de_sub, pkg);
        }
    }
    false
}

#[inline]
pub fn is_target_app_elf_path(path: &str) -> bool {
    get_cfg().is_some_and(|cfg| is_target_app_elf_path_for_pkg(path, &cfg.pkg_name))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum ElfHookRole {
    None = 0,
    AppElf = 1,
    SysLoader = 2,
    SysSyscall = 3,
    SysFullCore = 4,
}

// ============================================================================
// 默认全拒绝（Default-Deny）纯白名单 #2：系统桥接库仅限 /system/ 与 /apex/
// ============================================================================
pub fn classify_system_bridge_elf(
    path: &str,
    use_loader: bool,
    use_syscall: bool,
    use_prop_or_file: bool,
) -> ElfHookRole {
    if !path.starts_with('/') || !path.ends_with(".so") {
        return ElfHookRole::None;
    }
    if !path.starts_with("/system/") && !path.starts_with("/apex/") {
        return ElfHookRole::None;
    }
    let fname = path.rsplit('/').next().unwrap_or(path);

    if matches!(fname, "libnativeloader.so" | "libnativeloader_lazy.so") {
        return if use_loader {
            ElfHookRole::SysLoader
        } else {
            ElfHookRole::None
        };
    }

    if matches!(
        fname,
        "libandroid_runtime.so"
            | "libjavacore.so"
            | "libopenjdk.so"
            | "libopenjdkjvm.so"
            | "libmeminfo.so"
    ) {
        if use_prop_or_file {
            return ElfHookRole::SysFullCore;
        }
        if use_syscall {
            return ElfHookRole::SysSyscall;
        }
        return ElfHookRole::None;
    }

    if use_prop_or_file
        && matches!(
            fname,
            "libprocinfo.so"
                | "libandroid.so"
                | "libandroidio.so"
                | "libbase.so"
                | "libcutils.so"
                | "libutils.so"
                | "libc++.so"
        )
    {
        return ElfHookRole::SysFullCore;
    }

    ElfHookRole::None
}

fn should_rescan_on_dlopen(filename: &str) -> bool {
    if filename.is_empty() {
        return false;
    }
    if filename.starts_with('/') {
        return is_target_app_elf_path(filename);
    }
    if !filename.ends_with(".so") || is_embedded_protected_app_engine_str(filename) {
        return false;
    }
    if matches!(
        filename,
        "libc.so"
            | "libm.so"
            | "libdl.so"
            | "libz.so"
            | "liblog.so"
            | "libvulkan.so"
            | "libOpenCL.so"
            | "libEGL.so"
            | "libGLESv1_CM.so"
            | "libGLESv2.so"
            | "libGLESv3.so"
            | "libandroid.so"
            | "libhwui.so"
    ) {
        return false;
    }
    let gl_any = get_cfg().is_some_and(|c| c.gl.has_any_graphics_spoof());
    gl_any || should_use_file_io_plt()
}

extern "C" fn hook_dlsym_all_impl(
    handle: *mut libc::c_void,
    symbol: *const libc::c_char,
    caller_addr: *const libc::c_void,
) -> *const libc::c_void {
    let real_sym = if let Some(f) = ORIG_LOADER_DLSYM.load() {
        // SAFETY: `ORIG_LOADER_DLSYM` holds `__loader_dlsym(handle, symbol, caller_addr)` and
        // `caller_addr` was captured directly at entry to the `hook_dlsym_all` trampoline.
        unsafe { f(handle, symbol, caller_addr) }
    } else if let Some(f) = ORIG_DLSYM.load() {
        // SAFETY: `ORIG_DLSYM` holds genuine `dlsym`.
        unsafe { f(handle, symbol) }
    } else {
        std::ptr::null()
    };

    if symbol.is_null() || real_sym.is_null() {
        return real_sym;
    }
    let Some(cfg) = get_cfg() else {
        return real_sym;
    };
    let guard = ScopedHookGuard::new();
    if !guard.entered() {
        return real_sym;
    }

    // SAFETY: `symbol` is non-null C string per `dlsym` contract.
    let sym = unsafe { CStr::from_ptr(symbol) }.to_bytes();

    if cfg.gl.enabled {
        if cfg.gl.has_any_vulkan() {
            match sym {
                b"vkGetInstanceProcAddr" => {
                    ORIG_VK_GET_INSTANCE_PROC_ADDR.store_raw_if_not_hook(
                        real_sym.cast::<()>().cast_mut(),
                        hook_vkGetInstanceProcAddr as *const (),
                    );
                    return hook_vkGetInstanceProcAddr as *const libc::c_void;
                }
                b"vkGetPhysicalDeviceProperties" => {
                    ORIG_VK_GET_PHYSICAL_DEVICE_PROPERTIES.store_raw_if_not_hook(
                        real_sym.cast::<()>().cast_mut(),
                        hook_vkGetPhysicalDeviceProperties as *const (),
                    );
                    return hook_vkGetPhysicalDeviceProperties as *const libc::c_void;
                }
                b"vkGetPhysicalDeviceProperties2" | b"vkGetPhysicalDeviceProperties2KHR" => {
                    ORIG_VK_GET_PHYSICAL_DEVICE_PROPERTIES2.store_raw_if_not_hook(
                        real_sym.cast::<()>().cast_mut(),
                        hook_vkGetPhysicalDeviceProperties2 as *const (),
                    );
                    return hook_vkGetPhysicalDeviceProperties2 as *const libc::c_void;
                }
                _ => {}
            }
        }
        if cfg.gl.has_any_gles() {
            match sym {
                b"glGetString" => {
                    ORIG_GL_GET_STRING.store_raw_if_not_hook(
                        real_sym.cast::<()>().cast_mut(),
                        hook_glGetString as *const (),
                    );
                    return hook_glGetString as *const libc::c_void;
                }
                b"eglGetProcAddress" => {
                    ORIG_EGL_GET_PROC_ADDRESS.store_raw_if_not_hook(
                        real_sym.cast::<()>().cast_mut(),
                        hook_eglGetProcAddress as *const (),
                    );
                    return hook_eglGetProcAddress as *const libc::c_void;
                }
                _ => {}
            }
        }
        if cfg.gl.has_any_opencl() {
            match sym {
                b"clGetPlatformInfo" => {
                    ORIG_CL_GET_PLATFORM_INFO.store_raw_if_not_hook(
                        real_sym.cast::<()>().cast_mut(),
                        hook_clGetPlatformInfo as *const (),
                    );
                    return hook_clGetPlatformInfo as *const libc::c_void;
                }
                b"clGetDeviceInfo" => {
                    ORIG_CL_GET_DEVICE_INFO.store_raw_if_not_hook(
                        real_sym.cast::<()>().cast_mut(),
                        hook_clGetDeviceInfo as *const (),
                    );
                    return hook_clGetDeviceInfo as *const libc::c_void;
                }
                _ => {}
            }
        }
    }

    if should_use_file_io_plt() {
        match sym {
            b"open" => return hook_open as *const libc::c_void,
            b"open64" => return hook_open64 as *const libc::c_void,
            b"openat" => return hook_openat as *const libc::c_void,
            b"openat64" => return hook_openat64 as *const libc::c_void,
            b"fopen" => return hook_fopen as *const libc::c_void,
            b"fopen64" => return hook_fopen64 as *const libc::c_void,
            b"statfs" => return hook_statfs as *const libc::c_void,
            b"statfs64" => return hook_statfs64 as *const libc::c_void,
            b"fstatfs" => return hook_fstatfs as *const libc::c_void,
            b"fstatfs64" => return hook_fstatfs64 as *const libc::c_void,
            _ => {}
        }
    }
    if cfg.vfs.enable_mem && cfg.vfs.ram_gb > 0 && sym == b"sysinfo" {
        return hook_sysinfo as *const libc::c_void;
    }
    if ((cfg.vfs.enable_cpu && cfg.vfs.cpu_cores > 0) || (cfg.vfs.enable_mem && cfg.vfs.ram_gb > 0))
        && sym == b"sysconf"
    {
        return hook_sysconf as *const libc::c_void;
    }
    if (cfg.vfs.enable_cpu || cfg.vfs.enable_vfs_nodes)
        && (!cfg.vfs.kernel_release.is_empty() || !cfg.vfs.cpu_arch.is_empty())
        && sym == b"uname"
    {
        return hook_uname as *const libc::c_void;
    }

    real_sym
}

extern "C" fn hook_dlopen_impl(
    filename: *const libc::c_char,
    flags: libc::c_int,
    caller_addr: *const libc::c_void,
) -> *mut libc::c_void {
    let handle = if let Some(f) = ORIG_LOADER_DLOPEN.load() {
        // SAFETY: `ORIG_LOADER_DLOPEN` holds `__loader_dlopen(filename, flags, caller_addr)`.
        unsafe { f(filename, flags, caller_addr) }
    } else if let Some(f) = ORIG_DLOPEN.load() {
        // SAFETY: `ORIG_DLOPEN` holds genuine `dlopen`.
        unsafe { f(filename, flags) }
    } else {
        std::ptr::null_mut()
    };

    if !handle.is_null() && !filename.is_null() {
        // SAFETY: `filename` is non-null C string per `dlopen` contract.
        let fname = unsafe { CStr::from_ptr(filename) }.to_string_lossy();
        if should_rescan_on_dlopen(&fname) {
            let guard = ScopedHookGuard::new();
            if guard.entered() {
                emit_probe("DLOPEN", &fname, "Incremental PLT Hook");
                scan_and_commit_plt_hooks();
                if needs_display_lazy_hook() {
                    try_lazy_spoof_display_modes();
                }
            }
        }
    }
    handle
}

extern "C" fn hook_android_dlopen_ext_impl(
    filename: *const libc::c_char,
    flags: libc::c_int,
    extinfo: *const libc::c_void,
    caller_addr: *const libc::c_void,
) -> *mut libc::c_void {
    let handle = if let Some(f) = ORIG_LOADER_ANDROID_DLOPEN_EXT.load() {
        // SAFETY: `ORIG_LOADER_ANDROID_DLOPEN_EXT` holds `__loader_android_dlopen_ext`.
        unsafe { f(filename, flags, extinfo, caller_addr) }
    } else if let Some(f) = ORIG_ANDROID_DLOPEN_EXT.load() {
        // SAFETY: `ORIG_ANDROID_DLOPEN_EXT` holds `android_dlopen_ext`.
        unsafe { f(filename, flags, extinfo) }
    } else {
        std::ptr::null_mut()
    };

    if !handle.is_null() && !filename.is_null() {
        // SAFETY: `filename` is non-null C string per `android_dlopen_ext` contract.
        let fname = unsafe { CStr::from_ptr(filename) }.to_string_lossy();
        if should_rescan_on_dlopen(&fname) {
            let guard = ScopedHookGuard::new();
            if guard.entered() {
                emit_probe("DLOPEN_EXT", &fname, "Incremental PLT Hook");
                scan_and_commit_plt_hooks();
                if needs_display_lazy_hook() {
                    try_lazy_spoof_display_modes();
                }
            }
        }
    }
    handle
}

/// # Safety
/// Must only be registered as a PLT/GOT hook replacing Bionic `dlsym`.
#[cfg(target_arch = "aarch64")]
#[unsafe(naked)]
pub unsafe extern "C" fn hook_dlsym_all(
    _handle: *mut libc::c_void,
    _symbol: *const libc::c_char,
) -> *const libc::c_void {
    // SAFETY: naked trampoline preserves x0/x1 and forwards link register `x30` as `x2` (`caller_addr`)
    // via tail branch into `hook_dlsym_all_impl` so Bionic linker namespace resolution sees the true caller.
    core::arch::naked_asm!(
        "mov x2, x30",
        "b {target}",
        target = sym hook_dlsym_all_impl,
    );
}

/// # Safety
/// Must only be registered as a PLT/GOT hook replacing Bionic `dlsym`.
#[cfg(target_arch = "arm")]
#[unsafe(naked)]
pub unsafe extern "C" fn hook_dlsym_all(
    _handle: *mut libc::c_void,
    _symbol: *const libc::c_char,
) -> *const libc::c_void {
    // SAFETY: naked trampoline preserves r0/r1 and forwards link register `lr` as `r2` (`caller_addr`)
    // via tail branch into `hook_dlsym_all_impl`.
    core::arch::naked_asm!(
        "mov r2, lr",
        "b {target}",
        target = sym hook_dlsym_all_impl,
    );
}

/// # Safety
/// Must only be registered as a PLT/GOT hook replacing Bionic `dlsym`.
#[cfg(target_arch = "x86_64")]
#[unsafe(naked)]
pub unsafe extern "C" fn hook_dlsym_all(
    _handle: *mut libc::c_void,
    _symbol: *const libc::c_char,
) -> *const libc::c_void {
    // SAFETY: naked SysV trampoline preserves rdi/rsi and loads return address `[rsp]` into `rdx`
    // (`caller_addr`) before tail-jumping into `hook_dlsym_all_impl`.
    core::arch::naked_asm!(
        "mov rdx, [rsp]",
        "jmp {target}",
        target = sym hook_dlsym_all_impl,
    );
}

/// # Safety
/// Must only be registered as a PLT/GOT hook replacing Bionic `dlopen`.
#[cfg(target_arch = "aarch64")]
#[unsafe(naked)]
pub unsafe extern "C" fn hook_dlopen(
    _filename: *const libc::c_char,
    _flags: libc::c_int,
) -> *mut libc::c_void {
    // SAFETY: forwards `x30` as `x2` (`caller_addr`) to `hook_dlopen_impl`.
    core::arch::naked_asm!(
        "mov x2, x30",
        "b {target}",
        target = sym hook_dlopen_impl,
    );
}

/// # Safety
/// Must only be registered as a PLT/GOT hook replacing Bionic `dlopen`.
#[cfg(target_arch = "arm")]
#[unsafe(naked)]
pub unsafe extern "C" fn hook_dlopen(
    _filename: *const libc::c_char,
    _flags: libc::c_int,
) -> *mut libc::c_void {
    // SAFETY: forwards `lr` as `r2` (`caller_addr`) to `hook_dlopen_impl`.
    core::arch::naked_asm!(
        "mov r2, lr",
        "b {target}",
        target = sym hook_dlopen_impl,
    );
}

/// # Safety
/// Must only be registered as a PLT/GOT hook replacing Bionic `dlopen`.
#[cfg(target_arch = "x86_64")]
#[unsafe(naked)]
pub unsafe extern "C" fn hook_dlopen(
    _filename: *const libc::c_char,
    _flags: libc::c_int,
) -> *mut libc::c_void {
    // SAFETY: loads `[rsp]` return address into `rdx` (`caller_addr`) before tail jump to `hook_dlopen_impl`.
    core::arch::naked_asm!(
        "mov rdx, [rsp]",
        "jmp {target}",
        target = sym hook_dlopen_impl,
    );
}

/// # Safety
/// Must only be registered as a PLT/GOT hook replacing Bionic `android_dlopen_ext`.
#[cfg(target_arch = "aarch64")]
#[unsafe(naked)]
pub unsafe extern "C" fn hook_android_dlopen_ext(
    _filename: *const libc::c_char,
    _flags: libc::c_int,
    _extinfo: *const libc::c_void,
) -> *mut libc::c_void {
    // SAFETY: preserves x0..x2 and forwards `x30` as `x3` (`caller_addr`) to `hook_android_dlopen_ext_impl`.
    core::arch::naked_asm!(
        "mov x3, x30",
        "b {target}",
        target = sym hook_android_dlopen_ext_impl,
    );
}

/// # Safety
/// Must only be registered as a PLT/GOT hook replacing Bionic `android_dlopen_ext`.
#[cfg(target_arch = "arm")]
#[unsafe(naked)]
pub unsafe extern "C" fn hook_android_dlopen_ext(
    _filename: *const libc::c_char,
    _flags: libc::c_int,
    _extinfo: *const libc::c_void,
) -> *mut libc::c_void {
    // SAFETY: preserves r0..r2 and forwards `lr` as `r3` (`caller_addr`) to `hook_android_dlopen_ext_impl`.
    core::arch::naked_asm!(
        "mov r3, lr",
        "b {target}",
        target = sym hook_android_dlopen_ext_impl,
    );
}

/// # Safety
/// Must only be registered as a PLT/GOT hook replacing Bionic `android_dlopen_ext`.
#[cfg(target_arch = "x86_64")]
#[unsafe(naked)]
pub unsafe extern "C" fn hook_android_dlopen_ext(
    _filename: *const libc::c_char,
    _flags: libc::c_int,
    _extinfo: *const libc::c_void,
) -> *mut libc::c_void {
    // SAFETY: preserves rdi/rsi/rdx and loads `[rsp]` return address into `rcx` (`caller_addr`) before tail jump.
    core::arch::naked_asm!(
        "mov rcx, [rsp]",
        "jmp {target}",
        target = sym hook_android_dlopen_ext_impl,
    );
}

#[cfg(target_arch = "x86")]
mod x86_caller_fallback {
    use super::SELF_BASE_ADDR;
    use std::ffi::c_void;

    unsafe extern "C" {
        fn _Unwind_Backtrace(
            trace: extern "C" fn(*mut c_void, *mut c_void) -> libc::c_int,
            arg: *mut c_void,
        ) -> libc::c_int;
        fn _Unwind_GetIP(ctx: *mut c_void) -> libc::uintptr_t;
    }

    struct SearchState {
        self_base: usize,
        caller: *const c_void,
        depth: usize,
    }

    extern "C" fn unwind_cb(ctx: *mut c_void, arg: *mut c_void) -> libc::c_int {
        if ctx.is_null() || arg.is_null() {
            return 5;
        }
        // SAFETY: `arg` points to `SearchState` on the stack of `resolve_caller_outside_self`.
        let st = unsafe { &mut *(arg as *mut SearchState) };
        st.depth += 1;
        if st.depth <= 1 {
            return 0;
        }
        // SAFETY: `ctx` is an active `_Unwind_Context*` passed by libunwind.
        let ip = unsafe { _Unwind_GetIP(ctx) };
        if ip == 0 {
            return 0;
        }
        if st.self_base != 0 {
            // SAFETY: zeroed `Dl_info` filled by `dladdr`.
            let mut info: libc::Dl_info = unsafe { std::mem::zeroed() };
            // SAFETY: probing code IP with `dladdr` is read-only.
            if unsafe { libc::dladdr(ip as *const c_void, &mut info) } != 0
                && info.dli_fbase as usize == st.self_base
            {
                return 0;
            }
        }
        st.caller = ip as *const c_void;
        5
    }

    pub fn resolve_caller_outside_self() -> *const c_void {
        let mut st = SearchState {
            self_base: SELF_BASE_ADDR.get().copied().unwrap_or(0),
            caller: std::ptr::null(),
            depth: 0,
        };
        // SAFETY: synchronous stack walk using stack-allocated `SearchState`.
        unsafe { _Unwind_Backtrace(unwind_cb, (&mut st as *mut SearchState).cast()) };
        if st.caller.is_null() {
            resolve_caller_outside_self as *const c_void
        } else {
            st.caller
        }
    }
}

/// # Safety
/// Must only be registered as a PLT/GOT hook replacing Bionic `dlsym`.
#[cfg(target_arch = "x86")]
pub unsafe extern "C" fn hook_dlsym_all(
    handle: *mut libc::c_void,
    symbol: *const libc::c_char,
) -> *const libc::c_void {
    let caller = x86_caller_fallback::resolve_caller_outside_self();
    hook_dlsym_all_impl(handle, symbol, caller)
}

/// # Safety
/// Must only be registered as a PLT/GOT hook replacing Bionic `dlopen`.
#[cfg(target_arch = "x86")]
pub unsafe extern "C" fn hook_dlopen(
    filename: *const libc::c_char,
    flags: libc::c_int,
) -> *mut libc::c_void {
    let caller = x86_caller_fallback::resolve_caller_outside_self();
    hook_dlopen_impl(filename, flags, caller)
}

/// # Safety
/// Must only be registered as a PLT/GOT hook replacing Bionic `android_dlopen_ext`.
#[cfg(target_arch = "x86")]
pub unsafe extern "C" fn hook_android_dlopen_ext(
    filename: *const libc::c_char,
    flags: libc::c_int,
    extinfo: *const libc::c_void,
) -> *mut libc::c_void {
    let caller = x86_caller_fallback::resolve_caller_outside_self();
    hook_android_dlopen_ext_impl(filename, flags, extinfo, caller)
}

// 仅对内核 maps 白名单确认属于目标 App 自身的可执行区间执行 GOT 直改
pub fn run_direct_got_patches(app_exec_ranges: &[ElfAddrRange]) {
    let Some(cfg) = get_cfg() else {
        return;
    };
    let use_file_plt = should_use_file_io_plt();
    let use_gfx = cfg.gl.has_any_graphics_spoof();
    if app_exec_ranges.is_empty() || (!use_gfx && !use_file_plt) {
        return;
    }

    let mut specs: Vec<GotPatchSpec> = Vec::with_capacity(20);

    if use_gfx {
        specs.push(GotPatchSpec {
            symbol: c"dlsym",
            replacement: hook_dlsym_all as *const (),
            orig_slot: Some(ORIG_DLSYM.raw_atomic()),
        });
        if cfg.gl.has_any_gles() {
            specs.push(GotPatchSpec {
                symbol: c"glGetString",
                replacement: hook_glGetString as *const (),
                orig_slot: Some(ORIG_GL_GET_STRING.raw_atomic()),
            });
            specs.push(GotPatchSpec {
                symbol: c"eglGetProcAddress",
                replacement: hook_eglGetProcAddress as *const (),
                orig_slot: Some(ORIG_EGL_GET_PROC_ADDRESS.raw_atomic()),
            });
        }
        if cfg.gl.has_any_vulkan() {
            specs.push(GotPatchSpec {
                symbol: c"vkGetInstanceProcAddr",
                replacement: hook_vkGetInstanceProcAddr as *const (),
                orig_slot: Some(ORIG_VK_GET_INSTANCE_PROC_ADDR.raw_atomic()),
            });
            specs.push(GotPatchSpec {
                symbol: c"vkGetPhysicalDeviceProperties",
                replacement: hook_vkGetPhysicalDeviceProperties as *const (),
                orig_slot: Some(ORIG_VK_GET_PHYSICAL_DEVICE_PROPERTIES.raw_atomic()),
            });
            specs.push(GotPatchSpec {
                symbol: c"vkGetPhysicalDeviceProperties2",
                replacement: hook_vkGetPhysicalDeviceProperties2 as *const (),
                orig_slot: Some(ORIG_VK_GET_PHYSICAL_DEVICE_PROPERTIES2.raw_atomic()),
            });
            specs.push(GotPatchSpec {
                symbol: c"vkGetPhysicalDeviceProperties2KHR",
                replacement: hook_vkGetPhysicalDeviceProperties2 as *const (),
                orig_slot: Some(ORIG_VK_GET_PHYSICAL_DEVICE_PROPERTIES2.raw_atomic()),
            });
        }
        if cfg.gl.has_any_opencl() {
            specs.push(GotPatchSpec {
                symbol: c"clGetPlatformInfo",
                replacement: hook_clGetPlatformInfo as *const (),
                orig_slot: Some(ORIG_CL_GET_PLATFORM_INFO.raw_atomic()),
            });
            specs.push(GotPatchSpec {
                symbol: c"clGetDeviceInfo",
                replacement: hook_clGetDeviceInfo as *const (),
                orig_slot: Some(ORIG_CL_GET_DEVICE_INFO.raw_atomic()),
            });
        }
    }

    if use_file_plt {
        specs.extend([
            GotPatchSpec {
                symbol: c"open",
                replacement: hook_open as *const (),
                orig_slot: Some(ORIG_OPEN.raw_atomic()),
            },
            GotPatchSpec {
                symbol: c"open64",
                replacement: hook_open64 as *const (),
                orig_slot: Some(ORIG_OPEN64.raw_atomic()),
            },
            GotPatchSpec {
                symbol: c"openat",
                replacement: hook_openat as *const (),
                orig_slot: Some(ORIG_OPENAT.raw_atomic()),
            },
            GotPatchSpec {
                symbol: c"openat64",
                replacement: hook_openat64 as *const (),
                orig_slot: Some(ORIG_OPENAT64.raw_atomic()),
            },
            GotPatchSpec {
                symbol: c"fopen",
                replacement: hook_fopen as *const (),
                orig_slot: Some(ORIG_FOPEN.raw_atomic()),
            },
            GotPatchSpec {
                symbol: c"fopen64",
                replacement: hook_fopen64 as *const (),
                orig_slot: Some(ORIG_FOPEN64.raw_atomic()),
            },
        ]);
    }

    let patched = apply_direct_got_patches_all(&specs, app_exec_ranges);
    if patched > 0 && cfg.probe.enabled {
        emit_probe(
            "GOT_DIRECT",
            "app_whitelist",
            &format!("patched_slots={patched}"),
        );
    }
}

struct MapsExecLine {
    start: usize,
    end: usize,
    offset: usize,
    dev: libc::dev_t,
    inode: libc::ino_t,
    path: String,
}

fn parse_maps_exec_line(line: &str) -> Option<MapsExecLine> {
    let mut parts = line.split_whitespace();
    let range_s = parts.next()?;
    let perms = parts.next()?;
    if perms.as_bytes().get(2).copied() != Some(b'x') {
        return None;
    }
    let off_s = parts.next()?;
    let dev_s = parts.next()?;
    let ino_s = parts.next()?;

    let (start_s, end_s) = range_s.split_once('-')?;
    let start = usize::from_str_radix(start_s, 16).ok()?;
    let end = usize::from_str_radix(end_s, 16).ok()?;
    if end <= start {
        return None;
    }
    let offset = usize::from_str_radix(off_s, 16).ok()?;
    let (maj_s, min_s) = dev_s.split_once(':')?;
    let dev_maj = u32::from_str_radix(maj_s, 16).ok()?;
    let dev_min = u32::from_str_radix(min_s, 16).ok()?;
    let inode_u64 = ino_s.parse::<u64>().ok()?;
    if inode_u64 == 0 {
        return None;
    }

    let dev = libc::makedev(dev_maj as _, dev_min as _);
    let inode = inode_u64 as libc::ino_t;

    let path = parts.next().unwrap_or("").trim().to_string();
    Some(MapsExecLine {
        start,
        end,
        offset,
        dev,
        inode,
        path,
    })
}

fn read_maps_exec_lines_no_hook() -> Vec<MapsExecLine> {
    let mut out = Vec::new();
    if let Some(f) = ORIG_FOPEN.load() {
        // SAFETY: reading `/proc/self/maps` via unhooked `ORIG_FOPEN` avoids re-entering our hooks.
        let fp = unsafe { f(c"/proc/self/maps".as_ptr(), c"r".as_ptr()) };
        if !fp.is_null() {
            let mut raw = Vec::with_capacity(8192);
            let mut chunk = [0u8; 4096];
            loop {
                // SAFETY: `chunk` is a writable stack buffer and `fp` is an open read stream.
                let n = unsafe { libc::fread(chunk.as_mut_ptr().cast(), 1, chunk.len(), fp) };
                if n == 0 {
                    break;
                }
                raw.extend_from_slice(&chunk[..n]);
                if raw.len() > 8 * 1024 * 1024 {
                    break;
                }
            }
            if let Some(fc) = ORIG_FCLOSE.load() {
                // SAFETY: `fp` was returned by `ORIG_FOPEN`.
                unsafe { fc(fp) };
            } else {
                // SAFETY: `fp` was returned by `fopen`.
                unsafe { libc::fclose(fp) };
            }
            let text = String::from_utf8_lossy(&raw);
            for line in text.lines() {
                if let Some(parsed) = parse_maps_exec_line(line) {
                    out.push(parsed);
                }
            }
            return out;
        }
    }

    if let Ok(file) = File::open("/proc/self/maps") {
        let mut reader = BufReader::new(file);
        let mut line = String::with_capacity(256);
        loop {
            line.clear();
            match reader.read_line(&mut line) {
                Ok(0) | Err(_) => break,
                Ok(_) => {
                    if let Some(parsed) = parse_maps_exec_line(line.trim_end()) {
                        out.push(parsed);
                    }
                }
            }
        }
    }
    out
}

pub fn scan_and_commit_plt_hooks() {
    let Some(fns) = PLT_HOOK_FNS.get() else {
        return;
    };
    let Some(cfg) = get_cfg() else {
        return;
    };
    if !needs_any_plt_hooks() {
        return;
    }

    let _errno_guard = ErrnoRestorer::new();
    let Ok(_maps_guard) = MAPS_MTX.try_lock() else {
        MAPS_RESCAN_PENDING.store(true, Ordering::Release);
        return;
    };

    loop {
        MAPS_RESCAN_PENDING.store(false, Ordering::Release);
        scan_and_commit_plt_hooks_once(fns, cfg);
        if !MAPS_RESCAN_PENDING.swap(false, Ordering::AcqRel) {
            break;
        }
    }
}

fn scan_and_commit_plt_hooks_once(fns: &PltHookFns, cfg: &crate::mirage_config::ModularConfig) {

    let exec_lines = read_maps_exec_lines_no_hook();

    let use_file_plt = should_use_file_io_plt();
    let use_prop_plt = needs_prop_plt_hooks();
    let use_popen_plt = cfg.build.enabled
        && cfg.build.effective_prop_mode == PropSpoofMode::Hook
        && !cfg.build.prop_map.is_empty();
    let use_syscall_plt = needs_vfs_syscall_plt();
    let use_loader_plt = needs_dynamic_loader_hooks();
    let use_prop_or_file = use_prop_plt || use_file_plt || use_popen_plt;

    let use_gles_plt = cfg.gl.enabled && cfg.gl.has_any_gles();
    let use_vulkan_plt = cfg.gl.enabled && cfg.gl.has_any_vulkan();
    let use_opencl_plt = cfg.gl.enabled && cfg.gl.has_any_opencl();
    let use_gfx_plt = use_gles_plt || use_vulkan_plt || use_opencl_plt;

    let mut app_exec_ranges: Vec<ElfAddrRange> = Vec::with_capacity(16);
    let mut batch_to_hook: HashMap<(libc::dev_t, libc::ino_t), ElfHookRole> = HashMap::new();
    let self_ids = SELF_DEV_INO.get().copied();

    {
        let mut segs_guard = lock_or_recover(&HOOKED_ELF_SEGMENTS);
        let hooked_segs = segs_guard.get_or_insert_with(HashSet::new);

        for entry in exec_lines {
            if let Some((s_dev, s_ino)) = self_ids
                && s_ino != 0
                && entry.dev == s_dev
                && entry.inode == s_ino
            {
                continue;
            }

            let role = if is_target_app_elf_path_for_pkg(&entry.path, &cfg.pkg_name) {
                app_exec_ranges.push(ElfAddrRange {
                    start: entry.start,
                    end: entry.end,
                });
                ElfHookRole::AppElf
            } else {
                classify_system_bridge_elf(
                    &entry.path,
                    use_loader_plt,
                    use_syscall_plt,
                    use_prop_or_file,
                )
            };

            if role == ElfHookRole::None {
                continue;
            }

            let seg_id = (entry.dev, entry.inode, entry.offset);
            if !hooked_segs.insert(seg_id) {
                continue;
            }

            batch_to_hook
                .entry((entry.dev, entry.inode))
                .and_modify(|existing| {
                    if role == ElfHookRole::AppElf {
                        *existing = ElfHookRole::AppElf;
                    }
                })
                .or_insert(role);
        }
    }

    // 收集本批需要将 Zygisk staging 回写至 AtomicFnSlot 的同步动作
    let mut staged_sync_closures: Vec<fn()> = Vec::new();

    macro_rules! reg_plt {
        ($dev:expr, $ino:expr, $sym:expr, $hook_fn:expr, $slot:expr) => {{
            let slot_ref = &$slot;
            let hook_void = $hook_fn as *const libc::c_void;
            let target_old = if !slot_ref.is_set() {
                staged_sync_closures.push(|| {
                    // SAFETY: `pltHookCommit` has finished; `hook_fn as *const ()` prevents self-loop storage.
                    unsafe { $slot.sync_from_staging($hook_fn as *const ()) };
                });
                // SAFETY: `MAPS_MTX` is held exclusively for this `pltHookRegister`..`pltHookCommit` batch,
                // so `slot_ref.staging_mut_ptr()` is uncontended until `commit_fn()` finishes.
                unsafe { slot_ref.staging_mut_ptr() }
            } else {
                DISCARD_OLD_SLOT.0.get()
            };
            // SAFETY: `(fns.register_fn)` receives valid C symbol literal and `'static` staging pointer.
            unsafe { (fns.register_fn)($dev, $ino, $sym.as_ptr(), hook_void, target_old) };
        }};
    }

    for ((dev, inode), role) in &batch_to_hook {
        let dev = *dev;
        let inode = *inode;
        let is_app = *role == ElfHookRole::AppElf;

        if use_loader_plt && (is_app || *role == ElfHookRole::SysLoader) {
            reg_plt!(dev, inode, c"dlopen", hook_dlopen, ORIG_DLOPEN);
            reg_plt!(
                dev,
                inode,
                c"android_dlopen_ext",
                hook_android_dlopen_ext,
                ORIG_ANDROID_DLOPEN_EXT
            );
        }
        if is_app && (use_gfx_plt || use_file_plt) {
            reg_plt!(dev, inode, c"dlsym", hook_dlsym_all, ORIG_DLSYM);
        }

        if is_app || *role == ElfHookRole::SysFullCore {
            if use_prop_plt {
                reg_plt!(
                    dev,
                    inode,
                    c"__system_property_find",
                    hook_system_property_find,
                    ORIG_SYSTEM_PROPERTY_FIND
                );
                reg_plt!(
                    dev,
                    inode,
                    c"__system_property_read_callback",
                    hook_system_property_read_callback,
                    ORIG_SYSTEM_PROPERTY_READ_CALLBACK
                );
                reg_plt!(
                    dev,
                    inode,
                    c"__system_property_read",
                    hook_system_property_read,
                    ORIG_SYSTEM_PROPERTY_READ
                );
                reg_plt!(
                    dev,
                    inode,
                    c"__system_property_get",
                    hook_system_property_get,
                    ORIG_SYSTEM_PROPERTY_GET
                );
                reg_plt!(
                    dev,
                    inode,
                    c"__system_property_foreach",
                    hook_system_property_foreach,
                    ORIG_SYSTEM_PROPERTY_FOREACH
                );
                reg_plt!(
                    dev,
                    inode,
                    c"__system_property_find_nth",
                    hook_system_property_find_nth,
                    ORIG_SYSTEM_PROPERTY_FIND_NTH
                );
            }
            if use_popen_plt {
                reg_plt!(dev, inode, c"popen", hook_popen, ORIG_POPEN);
            }
            if use_file_plt {
                reg_plt!(dev, inode, c"open", hook_open, ORIG_OPEN);
                reg_plt!(dev, inode, c"open64", hook_open64, ORIG_OPEN64);
                reg_plt!(dev, inode, c"__open_2", hook_open_2, ORIG_OPEN_2);
                reg_plt!(dev, inode, c"__open64_2", hook_open_2, ORIG_OPEN_2);
                reg_plt!(dev, inode, c"openat", hook_openat, ORIG_OPENAT);
                reg_plt!(dev, inode, c"openat64", hook_openat64, ORIG_OPENAT64);
                reg_plt!(dev, inode, c"__openat_2", hook_openat_2, ORIG_OPENAT_2);
                reg_plt!(
                    dev,
                    inode,
                    c"__openat64_2",
                    hook_openat64_2,
                    ORIG_OPENAT64_2
                );
                reg_plt!(dev, inode, c"fopen", hook_fopen, ORIG_FOPEN);
                reg_plt!(dev, inode, c"fopen64", hook_fopen64, ORIG_FOPEN64);
                reg_plt!(dev, inode, c"fclose", hook_fclose, ORIG_FCLOSE);
                reg_plt!(dev, inode, c"close", hook_close, ORIG_CLOSE);
                reg_plt!(
                    dev,
                    inode,
                    c"android_fdsan_close_with_tag",
                    hook_android_fdsan_close_with_tag,
                    ORIG_FDSAN_CLOSE
                );
                reg_plt!(dev, inode, c"lseek", hook_lseek, ORIG_LSEEK);
                reg_plt!(dev, inode, c"lseek64", hook_lseek64, ORIG_LSEEK64);
                reg_plt!(dev, inode, c"access", hook_access, ORIG_ACCESS);
                reg_plt!(dev, inode, c"faccessat", hook_faccessat, ORIG_FACCESSAT);
                reg_plt!(dev, inode, c"stat", hook_stat, ORIG_STAT);
                reg_plt!(dev, inode, c"stat64", hook_stat64, ORIG_STAT64);
                reg_plt!(dev, inode, c"lstat", hook_lstat, ORIG_LSTAT);
                reg_plt!(dev, inode, c"lstat64", hook_lstat64, ORIG_LSTAT64);
                reg_plt!(dev, inode, c"fstatat", hook_fstatat, ORIG_FSTATAT);
                reg_plt!(dev, inode, c"fstatat64", hook_fstatat64, ORIG_FSTATAT64);
                reg_plt!(dev, inode, c"fstat", hook_fstat, ORIG_FSTAT);
                reg_plt!(dev, inode, c"fstat64", hook_fstat64, ORIG_FSTAT64);
                reg_plt!(dev, inode, c"statfs", hook_statfs, ORIG_STATFS);
                reg_plt!(dev, inode, c"statfs64", hook_statfs64, ORIG_STATFS64);
                reg_plt!(dev, inode, c"fstatfs", hook_fstatfs, ORIG_FSTATFS);
                reg_plt!(dev, inode, c"fstatfs64", hook_fstatfs64, ORIG_FSTATFS64);
                reg_plt!(dev, inode, c"readlink", hook_readlink, ORIG_READLINK);
                reg_plt!(dev, inode, c"readlinkat", hook_readlinkat, ORIG_READLINKAT);
            }
        }

        if use_syscall_plt
            && (is_app || matches!(*role, ElfHookRole::SysSyscall | ElfHookRole::SysFullCore))
        {
            if cfg.vfs.enable_mem && cfg.vfs.ram_gb > 0 {
                reg_plt!(dev, inode, c"sysinfo", hook_sysinfo, ORIG_SYSINFO);
            }
            if (cfg.vfs.enable_cpu && cfg.vfs.cpu_cores > 0)
                || (cfg.vfs.enable_mem && cfg.vfs.ram_gb > 0)
            {
                reg_plt!(dev, inode, c"sysconf", hook_sysconf, ORIG_SYSCONF);
            }
            if (cfg.vfs.enable_cpu || cfg.vfs.enable_vfs_nodes)
                && (!cfg.vfs.kernel_release.is_empty() || !cfg.vfs.cpu_arch.is_empty())
            {
                reg_plt!(dev, inode, c"uname", hook_uname, ORIG_UNAME);
            }
        }

        if is_app {
            if use_gles_plt {
                reg_plt!(
                    dev,
                    inode,
                    c"glGetString",
                    hook_glGetString,
                    ORIG_GL_GET_STRING
                );
                reg_plt!(
                    dev,
                    inode,
                    c"eglGetProcAddress",
                    hook_eglGetProcAddress,
                    ORIG_EGL_GET_PROC_ADDRESS
                );
            }
            if use_vulkan_plt {
                reg_plt!(
                    dev,
                    inode,
                    c"vkGetInstanceProcAddr",
                    hook_vkGetInstanceProcAddr,
                    ORIG_VK_GET_INSTANCE_PROC_ADDR
                );
                reg_plt!(
                    dev,
                    inode,
                    c"vkGetPhysicalDeviceProperties",
                    hook_vkGetPhysicalDeviceProperties,
                    ORIG_VK_GET_PHYSICAL_DEVICE_PROPERTIES
                );
                reg_plt!(
                    dev,
                    inode,
                    c"vkGetPhysicalDeviceProperties2",
                    hook_vkGetPhysicalDeviceProperties2,
                    ORIG_VK_GET_PHYSICAL_DEVICE_PROPERTIES2
                );
                reg_plt!(
                    dev,
                    inode,
                    c"vkGetPhysicalDeviceProperties2KHR",
                    hook_vkGetPhysicalDeviceProperties2,
                    ORIG_VK_GET_PHYSICAL_DEVICE_PROPERTIES2
                );
            }
            if use_opencl_plt {
                reg_plt!(
                    dev,
                    inode,
                    c"clGetPlatformInfo",
                    hook_clGetPlatformInfo,
                    ORIG_CL_GET_PLATFORM_INFO
                );
                reg_plt!(
                    dev,
                    inode,
                    c"clGetDeviceInfo",
                    hook_clGetDeviceInfo,
                    ORIG_CL_GET_DEVICE_INFO
                );
            }
        }
    }

    if !batch_to_hook.is_empty() {
        let _ = (fns.commit_fn)();
        for sync_fn in staged_sync_closures {
            sync_fn();
        }
        // 确保 ORIG_DLSYM 类型引用保持与 gles_drm_hook 一致
        let _: Option<PfnDlsym> = ORIG_DLSYM.load();
        let _: Option<PfnLoaderDlsym> = ORIG_LOADER_DLSYM.load();
        let _ = Ordering::Acquire;
    }

    run_direct_got_patches(&app_exec_ranges);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_app_elf_whitelist_rejects_external_and_protected_engines() {
        let pkg = "com.example.game";
        assert!(is_target_app_elf_path_for_pkg(
            "/data/app/~~abc==/com.example.game-xyz==/lib/arm64/libgame.so",
            pkg
        ));
        assert!(is_target_app_elf_path_for_pkg(
            "/data/app/com.example.game-123/base.apk",
            pkg
        ));
        assert!(is_target_app_elf_path_for_pkg(
            "/data/user/0/com.example.game/app_libs/libcustom.so",
            pkg
        ));
        assert!(is_target_app_elf_path_for_pkg(
            "/mnt/expand/uuid-1234/app/~~abcd==/com.example.game-1==/lib/arm64/liba.so",
            pkg
        ));
        // Protected embedded engines must be skipped
        assert!(!is_target_app_elf_path_for_pkg(
            "/data/app/~~abc==/com.example.game-xyz==/lib/arm64/libflutter.so",
            pkg
        ));
        assert!(!is_target_app_elf_path_for_pkg(
            "/data/app/~~abc==/com.example.game-xyz==/lib/arm64/libpairipcore.so",
            pkg
        ));
        // Other packages and system paths must be rejected
        assert!(!is_target_app_elf_path_for_pkg(
            "/data/app/~~abc==/com.google.android.gms-1==/lib/arm64/libgms.so",
            pkg
        ));
        assert!(!is_target_app_elf_path_for_pkg(
            "/vendor/lib64/egl/libGLESv2_adreno.so",
            pkg
        ));
    }

    #[test]
    fn test_system_bridge_elf_classification() {
        assert_eq!(
            classify_system_bridge_elf(
                "/apex/com.android.art/lib64/libnativeloader.so",
                true,
                false,
                false
            ),
            ElfHookRole::SysLoader
        );
        assert_eq!(
            classify_system_bridge_elf("/system/lib64/libandroid_runtime.so", false, true, false),
            ElfHookRole::SysSyscall
        );
        assert_eq!(
            classify_system_bridge_elf("/system/lib64/libandroid_runtime.so", false, true, true),
            ElfHookRole::SysFullCore
        );
        assert_eq!(
            classify_system_bridge_elf("/vendor/lib64/libbase.so", true, true, true),
            ElfHookRole::None
        );
    }
}

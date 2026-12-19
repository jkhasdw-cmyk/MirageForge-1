// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2025-2026 jjh138792
// MirageForge: https://github.com/jjh138792/MirageForge

use crate::mirage_config::{AtomicFnSlot, GpuSpoofMode, ScopedHookGuard, get_cfg};
use crate::mirage_logger::emit_probe;

pub const CL_SUCCESS: libc::c_int = 0;
pub const CL_INVALID_VALUE: libc::c_int = -30;

pub const CL_PLATFORM_VERSION: u32 = 0x0901;
pub const CL_PLATFORM_NAME: u32 = 0x0902;
pub const CL_PLATFORM_VENDOR: u32 = 0x0903;

pub const CL_DEVICE_VENDOR_ID: u32 = 0x1001;
pub const CL_DEVICE_MAX_COMPUTE_UNITS: u32 = 0x1002;
pub const CL_DEVICE_MAX_CLOCK_FREQUENCY: u32 = 0x100C;
pub const CL_DEVICE_NAME: u32 = 0x102B;
pub const CL_DEVICE_VENDOR: u32 = 0x102C;
pub const CL_DRIVER_VERSION: u32 = 0x102D;
pub const CL_DEVICE_VERSION: u32 = 0x102F;

pub type PfnClGetPlatformInfo = unsafe extern "C" fn(
    *mut libc::c_void,
    u32,
    libc::size_t,
    *mut libc::c_void,
    *mut libc::size_t,
) -> libc::c_int;

pub type PfnClGetDeviceInfo = unsafe extern "C" fn(
    *mut libc::c_void,
    u32,
    libc::size_t,
    *mut libc::c_void,
    *mut libc::size_t,
) -> libc::c_int;

pub static ORIG_CL_GET_PLATFORM_INFO: AtomicFnSlot<PfnClGetPlatformInfo> = AtomicFnSlot::new();
pub static ORIG_CL_GET_DEVICE_INFO: AtomicFnSlot<PfnClGetDeviceInfo> = AtomicFnSlot::new();

pub fn init_opencl_symbols() {
    let _ = ORIG_CL_GET_PLATFORM_INFO.clear_if_eq(hook_clGetPlatformInfo as *const ());
    let _ = ORIG_CL_GET_DEVICE_INFO.clear_if_eq(hook_clGetDeviceInfo as *const ());

    ORIG_CL_GET_PLATFORM_INFO.resolve_default(c"clGetPlatformInfo");
    ORIG_CL_GET_DEVICE_INFO.resolve_default(c"clGetDeviceInfo");
}

/// 按 OpenCL 规范安全写出字符串参数（含 `param_value == null` 长度探测与越界防护）。
///
/// # Safety
/// 若 `param_value` 非空，调用方须确保至少可写 `param_value_size` 字节；
/// 若 `param_value_size_ret` 非空，须指向有效的 `size_t`。
unsafe fn write_opencl_cstr_param(
    val: &str,
    param_value_size: libc::size_t,
    param_value: *mut libc::c_void,
    param_value_size_ret: *mut libc::size_t,
) -> libc::c_int {
    let clean = val.split('\0').next().unwrap_or("");
    let needed = clean.len() + 1;
    if !param_value_size_ret.is_null() {
        // SAFETY: caller guarantees `param_value_size_ret` is writable when non-null.
        unsafe { *param_value_size_ret = needed };
    }
    if param_value.is_null() {
        return CL_SUCCESS;
    }
    if param_value_size == 0 {
        return CL_INVALID_VALUE;
    }
    // SAFETY: `param_value` is non-null with capacity `param_value_size` bytes per OpenCL spec.
    let dst = unsafe { std::slice::from_raw_parts_mut(param_value.cast::<u8>(), param_value_size) };
    let copy_len = clean.len().min(param_value_size - 1);
    dst[..copy_len].copy_from_slice(&clean.as_bytes()[..copy_len]);
    dst[copy_len] = 0;
    CL_SUCCESS
}

/// # Safety
/// 若 `param_value` 非空，调用方须确保至少可写 `param_value_size` 字节；
/// 若 `param_value_size_ret` 非空，须指向有效的 `size_t`。
unsafe fn write_opencl_u32_param(
    val: u32,
    param_value_size: libc::size_t,
    param_value: *mut libc::c_void,
    param_value_size_ret: *mut libc::size_t,
) -> libc::c_int {
    let needed = std::mem::size_of::<u32>();
    if !param_value_size_ret.is_null() {
        // SAFETY: caller guarantees `param_value_size_ret` is writable when non-null.
        unsafe { *param_value_size_ret = needed };
    }
    if param_value.is_null() {
        return CL_SUCCESS;
    }
    if param_value_size < needed {
        return CL_INVALID_VALUE;
    }
    // SAFETY: `param_value` is non-null and has at least `size_of::<u32>()` bytes; `write_unaligned` handles arbitrary alignment safely.
    unsafe { std::ptr::write_unaligned(param_value.cast::<u32>(), val) };
    CL_SUCCESS
}

/// # Safety
/// Must adhere to OpenCL `clGetPlatformInfo` C ABI pointer validity invariants.
pub unsafe extern "C" fn hook_clGetPlatformInfo(
    platform: *mut libc::c_void,
    param_name: u32,
    param_value_size: libc::size_t,
    param_value: *mut libc::c_void,
    param_value_size_ret: *mut libc::size_t,
) -> libc::c_int {
    let real_ret = if let Some(orig) = ORIG_CL_GET_PLATFORM_INFO.load() {
        // SAFETY: `orig` is the resolved host `clGetPlatformInfo` symbol.
        unsafe {
            orig(
                platform,
                param_name,
                param_value_size,
                param_value,
                param_value_size_ret,
            )
        }
    } else {
        CL_INVALID_VALUE
    };

    if real_ret != CL_SUCCESS {
        return real_ret;
    }
    let Some(cfg) = get_cfg() else {
        return real_ret;
    };
    if !cfg.gl.enabled || !cfg.gl.has_any_opencl() {
        return real_ret;
    }
    let guard = ScopedHookGuard::new();
    if !guard.entered() {
        return real_ret;
    }

    match param_name {
        CL_PLATFORM_NAME if !cfg.gl.ocl_platform_name.is_empty() => {
            emit_probe(
                "OPENCL",
                "clGetPlatformInfo(NAME)",
                &cfg.gl.ocl_platform_name,
            );
            // SAFETY: caller buffer invariants match OpenCL `clGetPlatformInfo`.
            unsafe {
                write_opencl_cstr_param(
                    &cfg.gl.ocl_platform_name,
                    param_value_size,
                    param_value,
                    param_value_size_ret,
                )
            }
        }
        CL_PLATFORM_VENDOR if !cfg.gl.ocl_vendor.is_empty() => {
            emit_probe("OPENCL", "clGetPlatformInfo(VENDOR)", &cfg.gl.ocl_vendor);
            // SAFETY: caller buffer invariants match OpenCL `clGetPlatformInfo`.
            unsafe {
                write_opencl_cstr_param(
                    &cfg.gl.ocl_vendor,
                    param_value_size,
                    param_value,
                    param_value_size_ret,
                )
            }
        }
        CL_PLATFORM_VERSION
            if cfg.gl.gpu_mode == GpuSpoofMode::Full && !cfg.gl.ocl_version.is_empty() =>
        {
            emit_probe("OPENCL", "clGetPlatformInfo(VERSION)", &cfg.gl.ocl_version);
            // SAFETY: caller buffer invariants match OpenCL `clGetPlatformInfo`.
            unsafe {
                write_opencl_cstr_param(
                    &cfg.gl.ocl_version,
                    param_value_size,
                    param_value,
                    param_value_size_ret,
                )
            }
        }
        _ => real_ret,
    }
}

/// # Safety
/// Must adhere to OpenCL `clGetDeviceInfo` C ABI pointer validity invariants.
pub unsafe extern "C" fn hook_clGetDeviceInfo(
    device: *mut libc::c_void,
    param_name: u32,
    param_value_size: libc::size_t,
    param_value: *mut libc::c_void,
    param_value_size_ret: *mut libc::size_t,
) -> libc::c_int {
    let real_ret = if let Some(orig) = ORIG_CL_GET_DEVICE_INFO.load() {
        // SAFETY: `orig` is the resolved host `clGetDeviceInfo` symbol.
        unsafe {
            orig(
                device,
                param_name,
                param_value_size,
                param_value,
                param_value_size_ret,
            )
        }
    } else {
        CL_INVALID_VALUE
    };

    if real_ret != CL_SUCCESS {
        return real_ret;
    }
    let Some(cfg) = get_cfg() else {
        return real_ret;
    };
    if !cfg.gl.enabled || !cfg.gl.has_any_opencl() {
        return real_ret;
    }
    let guard = ScopedHookGuard::new();
    if !guard.entered() {
        return real_ret;
    }

    let is_full = cfg.gl.gpu_mode == GpuSpoofMode::Full;

    match param_name {
        CL_DEVICE_NAME if !cfg.gl.ocl_device_name.is_empty() => {
            emit_probe("OPENCL", "clGetDeviceInfo(NAME)", &cfg.gl.ocl_device_name);
            // SAFETY: caller buffer invariants match OpenCL `clGetDeviceInfo`.
            unsafe {
                write_opencl_cstr_param(
                    &cfg.gl.ocl_device_name,
                    param_value_size,
                    param_value,
                    param_value_size_ret,
                )
            }
        }
        CL_DEVICE_VENDOR if !cfg.gl.ocl_vendor.is_empty() => {
            emit_probe("OPENCL", "clGetDeviceInfo(VENDOR)", &cfg.gl.ocl_vendor);
            // SAFETY: caller buffer invariants match OpenCL `clGetDeviceInfo`.
            unsafe {
                write_opencl_cstr_param(
                    &cfg.gl.ocl_vendor,
                    param_value_size,
                    param_value,
                    param_value_size_ret,
                )
            }
        }
        CL_DEVICE_VERSION if is_full && !cfg.gl.ocl_version.is_empty() => {
            emit_probe("OPENCL", "clGetDeviceInfo(VERSION)", &cfg.gl.ocl_version);
            // SAFETY: caller buffer invariants match OpenCL `clGetDeviceInfo`.
            unsafe {
                write_opencl_cstr_param(
                    &cfg.gl.ocl_version,
                    param_value_size,
                    param_value,
                    param_value_size_ret,
                )
            }
        }
        CL_DRIVER_VERSION if is_full && !cfg.gl.ocl_driver_version.is_empty() => {
            emit_probe(
                "OPENCL",
                "clGetDeviceInfo(DRIVER_VERSION)",
                &cfg.gl.ocl_driver_version,
            );
            // SAFETY: caller buffer invariants match OpenCL `clGetDeviceInfo`.
            unsafe {
                write_opencl_cstr_param(
                    &cfg.gl.ocl_driver_version,
                    param_value_size,
                    param_value,
                    param_value_size_ret,
                )
            }
        }
        CL_DEVICE_VENDOR_ID if is_full && cfg.gl.ocl_vendor_id != 0 => {
            emit_probe(
                "OPENCL",
                "clGetDeviceInfo(VENDOR_ID)",
                &format!("0x{:x}", cfg.gl.ocl_vendor_id),
            );
            // SAFETY: caller buffer invariants match OpenCL `clGetDeviceInfo`.
            unsafe {
                write_opencl_u32_param(
                    cfg.gl.ocl_vendor_id,
                    param_value_size,
                    param_value,
                    param_value_size_ret,
                )
            }
        }
        CL_DEVICE_MAX_COMPUTE_UNITS if is_full && cfg.gl.ocl_compute_units != 0 => {
            emit_probe(
                "OPENCL",
                "clGetDeviceInfo(MAX_COMPUTE_UNITS)",
                &cfg.gl.ocl_compute_units.to_string(),
            );
            // SAFETY: caller buffer invariants match OpenCL `clGetDeviceInfo`.
            unsafe {
                write_opencl_u32_param(
                    cfg.gl.ocl_compute_units,
                    param_value_size,
                    param_value,
                    param_value_size_ret,
                )
            }
        }
        CL_DEVICE_MAX_CLOCK_FREQUENCY if is_full && cfg.gl.ocl_max_clock_mhz != 0 => {
            emit_probe(
                "OPENCL",
                "clGetDeviceInfo(MAX_CLOCK_FREQ)",
                &cfg.gl.ocl_max_clock_mhz.to_string(),
            );
            // SAFETY: caller buffer invariants match OpenCL `clGetDeviceInfo`.
            unsafe {
                write_opencl_u32_param(
                    cfg.gl.ocl_max_clock_mhz,
                    param_value_size,
                    param_value,
                    param_value_size_ret,
                )
            }
        }
        _ => real_ret,
    }
}

// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2025-2026 jjh138792
// MirageForge: https://github.com/jjh138792/MirageForge

use crate::mirage_config::{
    AtomicFnSlot, GpuSpoofMode, ScopedHookGuard, get_cfg, get_on_vulkan_prop_hit,
};
use crate::mirage_logger::emit_probe;
use std::ffi::CStr;
use std::sync::atomic::{AtomicBool, Ordering};

pub const VK_MAX_PHYSICAL_DEVICE_NAME_SIZE: usize = 256;
pub const VK_MAX_DRIVER_NAME_SIZE: usize = 256;
pub const VK_MAX_DRIVER_INFO_SIZE: usize = 256;
pub const VK_UUID_SIZE: usize = 16;
pub const VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_DRIVER_PROPERTIES: i32 = 1_000_196_000;

#[repr(C)]
pub struct VkBaseOutStructureCompat {
    pub s_type: i32,
    pub p_next: *mut VkBaseOutStructureCompat,
}

#[repr(C)]
pub struct VkPhysicalDeviceDriverPropertiesCompat {
    pub s_type: i32,
    pub p_next: *mut libc::c_void,
    pub driver_id: u32,
    pub driver_name: [libc::c_char; VK_MAX_DRIVER_NAME_SIZE],
    pub driver_info: [libc::c_char; VK_MAX_DRIVER_INFO_SIZE],
    pub conformance_version: [u8; 4],
}

#[repr(C)]
pub struct VkPhysicalDevicePropertiesCompat {
    pub api_version: u32,
    pub driver_version: u32,
    pub vendor_id: u32,
    pub device_id: u32,
    pub device_type: u32,
    pub device_name: [libc::c_char; VK_MAX_PHYSICAL_DEVICE_NAME_SIZE],
    pub pipeline_cache_uuid: [u8; VK_UUID_SIZE],
}

#[repr(C)]
pub struct VkPhysicalDeviceProperties2Compat {
    pub s_type: i32,
    pub p_next: *mut libc::c_void,
    pub properties: VkPhysicalDevicePropertiesCompat,
}

pub type PfnVkGetInstanceProcAddr =
    unsafe extern "C" fn(*mut libc::c_void, *const libc::c_char) -> *const libc::c_void;
pub type PfnVkGetPhysicalDeviceProperties =
    unsafe extern "C" fn(*mut libc::c_void, *mut VkPhysicalDevicePropertiesCompat);
pub type PfnVkGetPhysicalDeviceProperties2 =
    unsafe extern "C" fn(*mut libc::c_void, *mut VkPhysicalDeviceProperties2Compat);

pub static ORIG_VK_GET_INSTANCE_PROC_ADDR: AtomicFnSlot<PfnVkGetInstanceProcAddr> =
    AtomicFnSlot::new();
pub static ORIG_VK_GET_PHYSICAL_DEVICE_PROPERTIES: AtomicFnSlot<PfnVkGetPhysicalDeviceProperties> =
    AtomicFnSlot::new();
pub static ORIG_VK_GET_PHYSICAL_DEVICE_PROPERTIES2: AtomicFnSlot<
    PfnVkGetPhysicalDeviceProperties2,
> = AtomicFnSlot::new();

static VULKAN_HIT_DISPATCHED: AtomicBool = AtomicBool::new(false);

pub fn init_vulkan_hal_symbols() {
    let _ = ORIG_VK_GET_INSTANCE_PROC_ADDR.clear_if_eq(hook_vkGetInstanceProcAddr as *const ());
    let _ = ORIG_VK_GET_PHYSICAL_DEVICE_PROPERTIES
        .clear_if_eq(hook_vkGetPhysicalDeviceProperties as *const ());
    let _ = ORIG_VK_GET_PHYSICAL_DEVICE_PROPERTIES2
        .clear_if_eq(hook_vkGetPhysicalDeviceProperties2 as *const ());

    ORIG_VK_GET_INSTANCE_PROC_ADDR.resolve_default(c"vkGetInstanceProcAddr");
    ORIG_VK_GET_PHYSICAL_DEVICE_PROPERTIES.resolve_default(c"vkGetPhysicalDeviceProperties");
    ORIG_VK_GET_PHYSICAL_DEVICE_PROPERTIES2.resolve_default(c"vkGetPhysicalDeviceProperties2");
}

#[inline]
pub const fn resolve_vk_driver_id(vendor_id: u32) -> u32 {
    match vendor_id {
        0x5143 => 8,  // VK_DRIVER_ID_QUALCOMM_PROPRIETARY
        0x13B5 => 9,  // VK_DRIVER_ID_ARM_PROPRIETARY
        0x1010 => 7,  // VK_DRIVER_ID_IMAGINATION_PROPRIETARY
        0x144D => 19, // VK_DRIVER_ID_SAMSUNG_PROPRIETARY
        _ => 0,
    }
}

fn write_fixed_c_buf(dst: &mut [libc::c_char], value: &str) {
    if dst.is_empty() {
        return;
    }
    dst.fill(0);
    let clean = value.split('\0').next().unwrap_or("");
    let copy_len = clean.len().min(dst.len() - 1);
    for (i, &b) in clean.as_bytes()[..copy_len].iter().enumerate() {
        dst[i] = b as libc::c_char;
    }
    dst[copy_len] = 0;
}

pub fn spoof_vulkan_props_struct(props: &mut VkPhysicalDevicePropertiesCompat) {
    let Some(cfg) = get_cfg() else {
        return;
    };
    if !cfg.gl.enabled || !cfg.gl.has_any_vulkan() {
        return;
    }

    if !cfg.gl.vk_device_name.is_empty() {
        write_fixed_c_buf(&mut props.device_name, &cfg.gl.vk_device_name);
    }

    if cfg.gl.gpu_mode == GpuSpoofMode::Full {
        if cfg.gl.vk_api_version_packed != 0 && props.api_version != 0 {
            props.api_version = props.api_version.min(cfg.gl.vk_api_version_packed);
        } else if cfg.gl.vk_api_version_packed != 0 {
            props.api_version = cfg.gl.vk_api_version_packed;
        }
        if cfg.gl.vk_vendor_id != 0 {
            props.vendor_id = cfg.gl.vk_vendor_id;
        }
        if cfg.gl.vk_device_id != 0 {
            props.device_id = cfg.gl.vk_device_id;
        }
        if cfg.gl.vk_driver_version_packed != 0 {
            props.driver_version = cfg.gl.vk_driver_version_packed;
        }
    }

    let detail = if !cfg.gl.vk_device_name.is_empty() {
        format!("{} [{}]", cfg.gl.vk_device_name, cfg.gl.gpu_mode.as_str())
    } else {
        format!(
            "vendor=0x{:04x} device=0x{:04x} [{}]",
            props.vendor_id,
            props.device_id,
            cfg.gl.gpu_mode.as_str()
        )
    };
    emit_probe("VULKAN", "VkPhysicalDeviceProperties.deviceName", &detail);

    if !VULKAN_HIT_DISPATCHED.swap(true, Ordering::AcqRel)
        && let Some(cb) = get_on_vulkan_prop_hit()
    {
        cb();
    }
}

/// 沿 `pNext` 链表安全检查并修改 `VkPhysicalDeviceDriverProperties`，
/// 最多遍历 16 个节点防止外部损坏链表导致死循环。
///
/// # Safety
/// `p_next` 若非空，必须指向调用方有效写入的 Vulkan `VkBaseOutStructure` 链表节点。
pub unsafe fn spoof_vulkan_pnext_chain(mut p_next: *mut libc::c_void) {
    let Some(cfg) = get_cfg() else {
        return;
    };
    if !cfg.gl.enabled || cfg.gl.gpu_mode != GpuSpoofMode::Full {
        return;
    }

    for _ in 0..16 {
        if p_next.is_null() {
            break;
        }
        // SAFETY: caller guarantees `p_next` is a valid non-null Vulkan extension structure header.
        let hdr = unsafe { &mut *(p_next.cast::<VkBaseOutStructureCompat>()) };
        if hdr.s_type == VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_DRIVER_PROPERTIES {
            // SAFETY: when `s_type == VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_DRIVER_PROPERTIES`, Vulkan ABI
            // defines the node layout as `VkPhysicalDeviceDriverProperties`.
            let drv = unsafe { &mut *(p_next.cast::<VkPhysicalDeviceDriverPropertiesCompat>()) };
            let target_driver_id = resolve_vk_driver_id(cfg.gl.vk_vendor_id);
            if target_driver_id != 0 {
                drv.driver_id = target_driver_id;
            }
            if !cfg.gl.vk_driver_name.is_empty() {
                write_fixed_c_buf(&mut drv.driver_name, &cfg.gl.vk_driver_name);
                emit_probe(
                    "VULKAN",
                    "VkPhysicalDeviceDriverProperties.driverName",
                    &cfg.gl.vk_driver_name,
                );
            }
            if !cfg.gl.vk_driver_info.is_empty() {
                write_fixed_c_buf(&mut drv.driver_info, &cfg.gl.vk_driver_info);
                emit_probe(
                    "VULKAN",
                    "VkPhysicalDeviceDriverProperties.driverInfo",
                    &cfg.gl.vk_driver_info,
                );
            }
        }
        p_next = hdr.p_next.cast();
    }
}

/// # Safety
/// Must adhere to Vulkan `vkGetPhysicalDeviceProperties` C ABI pointer validity invariants.
pub unsafe extern "C" fn hook_vkGetPhysicalDeviceProperties(
    phys_dev: *mut libc::c_void,
    props: *mut VkPhysicalDevicePropertiesCompat,
) {
    crate::jvm_art_engine::try_lazy_spoof_display_modes();
    if let Some(orig) = ORIG_VK_GET_PHYSICAL_DEVICE_PROPERTIES.load() {
        // SAFETY: `orig` is resolved host `vkGetPhysicalDeviceProperties`.
        unsafe { orig(phys_dev, props) };
    }
    if props.is_null() {
        return;
    }
    let guard = ScopedHookGuard::new();
    if !guard.entered() {
        return;
    }
    // SAFETY: `props` is non-null caller buffer populated by `orig`.
    let props_ref = unsafe { &mut *props };
    spoof_vulkan_props_struct(props_ref);
}

/// # Safety
/// Must adhere to Vulkan `vkGetPhysicalDeviceProperties2` C ABI pointer and `pNext` invariants.
pub unsafe extern "C" fn hook_vkGetPhysicalDeviceProperties2(
    phys_dev: *mut libc::c_void,
    props2: *mut VkPhysicalDeviceProperties2Compat,
) {
    crate::jvm_art_engine::try_lazy_spoof_display_modes();
    if let Some(orig) = ORIG_VK_GET_PHYSICAL_DEVICE_PROPERTIES2.load() {
        // SAFETY: `orig` is resolved host `vkGetPhysicalDeviceProperties2`.
        unsafe { orig(phys_dev, props2) };
    }
    if props2.is_null() {
        return;
    }
    let guard = ScopedHookGuard::new();
    if !guard.entered() {
        return;
    }
    // SAFETY: `props2` is non-null caller `VkPhysicalDeviceProperties2` buffer populated by `orig`.
    let props2_ref = unsafe { &mut *props2 };
    spoof_vulkan_props_struct(&mut props2_ref.properties);
    // SAFETY: `props2_ref.p_next` points to caller's Vulkan pNext extension chain.
    unsafe { spoof_vulkan_pnext_chain(props2_ref.p_next) };
}

/// # Safety
/// Must adhere to Vulkan `vkGetInstanceProcAddr` C ABI (`p_name` null or valid C string).
pub unsafe extern "C" fn hook_vkGetInstanceProcAddr(
    instance: *mut libc::c_void,
    p_name: *const libc::c_char,
) -> *const libc::c_void {
    crate::jvm_art_engine::try_lazy_spoof_display_modes();
    if !ORIG_VK_GET_INSTANCE_PROC_ADDR.is_set() {
        ORIG_VK_GET_INSTANCE_PROC_ADDR.resolve_default(c"vkGetInstanceProcAddr");
    }

    let real_fn = if let Some(orig) = ORIG_VK_GET_INSTANCE_PROC_ADDR.load() {
        // SAFETY: `orig` is resolved host `vkGetInstanceProcAddr`.
        unsafe { orig(instance, p_name) }
    } else {
        std::ptr::null()
    };

    if p_name.is_null() {
        return real_fn;
    }
    let Some(cfg) = get_cfg() else {
        return real_fn;
    };
    if !cfg.gl.enabled || !cfg.gl.has_any_vulkan() {
        return real_fn;
    }

    // SAFETY: `p_name` is non-null C string per Vulkan `vkGetInstanceProcAddr` contract.
    let name_bytes = unsafe { CStr::from_ptr(p_name) }.to_bytes();
    match name_bytes {
        b"vkGetInstanceProcAddr" => {
            if !real_fn.is_null() {
                ORIG_VK_GET_INSTANCE_PROC_ADDR.store_raw_if_not_hook(
                    real_fn.cast::<()>().cast_mut(),
                    hook_vkGetInstanceProcAddr as *const (),
                );
            }
            hook_vkGetInstanceProcAddr as *const libc::c_void
        }
        b"vkGetPhysicalDeviceProperties" => {
            if !real_fn.is_null() {
                ORIG_VK_GET_PHYSICAL_DEVICE_PROPERTIES.store_raw_if_not_hook(
                    real_fn.cast::<()>().cast_mut(),
                    hook_vkGetPhysicalDeviceProperties as *const (),
                );
            }
            hook_vkGetPhysicalDeviceProperties as *const libc::c_void
        }
        b"vkGetPhysicalDeviceProperties2" | b"vkGetPhysicalDeviceProperties2KHR" => {
            if !real_fn.is_null() {
                ORIG_VK_GET_PHYSICAL_DEVICE_PROPERTIES2.store_raw_if_not_hook(
                    real_fn.cast::<()>().cast_mut(),
                    hook_vkGetPhysicalDeviceProperties2 as *const (),
                );
            }
            hook_vkGetPhysicalDeviceProperties2 as *const libc::c_void
        }
        _ => real_fn,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_resolve_vk_driver_id_mapping() {
        assert_eq!(resolve_vk_driver_id(0x5143), 8);
        assert_eq!(resolve_vk_driver_id(0x13B5), 9);
        assert_eq!(resolve_vk_driver_id(0x1010), 7);
        assert_eq!(resolve_vk_driver_id(0x144D), 19);
        assert_eq!(resolve_vk_driver_id(0x9999), 0);
    }
}

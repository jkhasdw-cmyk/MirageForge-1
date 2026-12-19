// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2025-2026 jjh138792
// MirageForge: https://github.com/jjh138792/MirageForge

use crate::models::{
    sanitize_gpu_mode, sanitize_process_rules, sanitize_process_scope, sanitize_prop_mode,
    sanitize_refresh_rate, AppRoute, DeviceTemplate,
};

fn parse_fingerprint_type_tags(fp: &str) -> Option<(&str, &str)> {
    let trimmed = fp.trim();
    let colon_pos = trimmed.rfind(':')?;
    let tail = &trimmed[colon_pos + 1..];
    let (b_type, b_tags) = tail.split_once('/')?;
    let bt = b_type.trim();
    let tg = b_tags.trim();
    if bt.is_empty() || tg.is_empty() {
        return None;
    }
    Some((bt, tg))
}

pub fn compile_modular_conf(tpl: &DeviceTemplate, route: &AppRoute) -> String {
    let mut lines: Vec<String> = Vec::with_capacity(160);

    // 仅用于模板结构化表单字段：空字符串不输出（严格 0 改动）
    let push_kv = |out: &mut Vec<String>, k: &str, v: &str| {
        let kt = k.trim();
        let vt = v.trim();
        if !kt.is_empty() && !vt.is_empty() {
            out.push(format!("{}={}", kt, vt));
        }
    };

    let prop_mode = if route.build {
        sanitize_prop_mode(&route.prop_mode)
    } else {
        "hook".into()
    };
    let gpu_mode = if route.gl {
        sanitize_gpu_mode(&route.gpu_mode)
    } else {
        "safe".into()
    };
    let process_scope = sanitize_process_scope(&route.process_scope);
    let process_rules = sanitize_process_rules(&route.process_rules);

    let any_vfs = route.cpu || route.mem || route.vfs_nodes;
    let effective_fps = sanitize_refresh_rate(route.refresh_rate);
    let enable_hdr = (route.build || route.gl) && route.hdr_spoof;

    // 1. 模块级总控元数据
    push_kv(&mut lines, "META:ENABLE_BUILD", if route.build { "1" } else { "0" });
    push_kv(&mut lines, "META:PROP_MODE", &prop_mode);
    push_kv(
        &mut lines,
        "META:ENABLE_COW_PROP",
        if route.build && prop_mode == "cow" { "1" } else { "0" },
    );
    push_kv(&mut lines, "META:ENABLE_GL", if route.gl { "1" } else { "0" });
    if route.gl {
        push_kv(&mut lines, "META:GPU_MODE", &gpu_mode);
    }
    push_kv(&mut lines, "META:ENABLE_HDR", if enable_hdr { "1" } else { "0" });
    push_kv(&mut lines, "META:ENABLE_VFS", if any_vfs { "1" } else { "0" });
    push_kv(&mut lines, "META:ENABLE_CPU", if route.cpu { "1" } else { "0" });
    push_kv(&mut lines, "META:ENABLE_MEM", if route.mem { "1" } else { "0" });
    push_kv(&mut lines, "META:ENABLE_VFS_NODES", if route.vfs_nodes { "1" } else { "0" });
    push_kv(&mut lines, "META:ENABLE_MOUNT_NS", if any_vfs && route.mount_ns { "1" } else { "0" });
    push_kv(
        &mut lines,
        "META:MOUNT_NS_SKIP_DYNAMIC_PROP",
        if route.mount_ns_skip_dynamic_prop { "1" } else { "0" },
    );
    push_kv(
        &mut lines,
        "META:VFS_PASSTHROUGH_CPUFREQ",
        if route.vfs_passthrough_cpufreq { "1" } else { "0" },
    );
    push_kv(&mut lines, "META:ENABLE_PROBE", if route.probe { "1" } else { "0" });
    push_kv(
        &mut lines,
        "META:FORCE_SPOOF_SDK",
        if route.build && route.sdk_spoof { "1" } else { "0" },
    );
    push_kv(&mut lines, "META:PROCESS_SCOPE", &process_scope);
    if process_scope == "custom" && !process_rules.is_empty() {
        push_kv(&mut lines, "META:PROCESS_RULES", &process_rules);
    }
    if (route.build || route.gl) && effective_fps >= 90 {
        push_kv(&mut lines, "META:REFRESH_RATE", &effective_fps.to_string());
    }

    // 2. OpenGL ES / Vulkan / OpenCL 三大独立渲染计算段（仅输出用户显式填写的字段）
    if route.gl {
        push_kv(&mut lines, "GLES:VENDOR", &tpl.gl_vendor);
        push_kv(&mut lines, "GLES:RENDERER", &tpl.gl_renderer);
        push_kv(&mut lines, "GLES:VERSION", &tpl.gl_version);
        if effective_fps >= 90 {
            push_kv(&mut lines, "GLES:REFRESH_RATE", &effective_fps.to_string());
        }

        push_kv(&mut lines, "VULKAN:DEVICE_NAME", &tpl.vk_device_name);
        push_kv(&mut lines, "VULKAN:VENDOR_ID", &tpl.vk_vendor_id);
        push_kv(&mut lines, "VULKAN:DEVICE_ID", &tpl.vk_device_id);
        push_kv(&mut lines, "VULKAN:API_VERSION", &tpl.vk_api_version);
        push_kv(&mut lines, "VULKAN:DRIVER_VERSION", &tpl.vk_driver_version);
        push_kv(&mut lines, "VULKAN:DRIVER_NAME", &tpl.vk_driver_name);
        push_kv(&mut lines, "VULKAN:DRIVER_INFO", &tpl.vk_driver_info);

        push_kv(&mut lines, "OPENCL:DEVICE_NAME", &tpl.ocl_device_name);
        push_kv(&mut lines, "OPENCL:VENDOR", &tpl.ocl_vendor);
        push_kv(&mut lines, "OPENCL:PLATFORM_NAME", &tpl.ocl_platform_name);
        push_kv(&mut lines, "OPENCL:VERSION", &tpl.ocl_version);
        push_kv(&mut lines, "OPENCL:DRIVER_VERSION", &tpl.ocl_driver_version);
        push_kv(&mut lines, "OPENCL:VENDOR_ID", &tpl.ocl_vendor_id);
        if tpl.ocl_compute_units > 0 {
            push_kv(&mut lines, "OPENCL:COMPUTE_UNITS", &tpl.ocl_compute_units.to_string());
        }
        if tpl.ocl_max_clock_mhz > 0 {
            push_kv(&mut lines, "OPENCL:MAX_CLOCK_MHZ", &tpl.ocl_max_clock_mhz.to_string());
        }
    }

    // 3. 硬件与文件节点拓扑模块（支持单应用局部覆写；未填 / 0 绝不塞默认假值）
    let ram_gb = route
        .overrides
        .ram_gb
        .filter(|&v| v > 0)
        .unwrap_or(tpl.ram_gb);
    let cpu_cores = route
        .overrides
        .cpu_cores
        .filter(|&v| v > 0)
        .unwrap_or(tpl.cpu_cores);

    if route.cpu || route.vfs_nodes {
        push_kv(&mut lines, "VFS:CPU_HARDWARE", &tpl.cpu_hardware);
        if cpu_cores > 0 {
            push_kv(&mut lines, "VFS:CPU_CORES", &cpu_cores.to_string());
        }
        if tpl.cpu_max_freq > 0 {
            push_kv(&mut lines, "VFS:CPU_MAX_FREQ", &tpl.cpu_max_freq.to_string());
        }
        push_kv(&mut lines, "VFS:CPU_CLUSTERS", &tpl.cpu_clusters);
        push_kv(&mut lines, "VFS:SOC_ID", &tpl.soc_id);
        push_kv(&mut lines, "VFS:SOC_MACHINE", &tpl.soc_machine);
        push_kv(&mut lines, "VFS:KERNEL_RELEASE", &tpl.kernel_release);
        push_kv(&mut lines, "VFS:KERNEL_VERSION", &tpl.kernel_version);
    }

    if route.mem {
        if ram_gb > 0 {
            push_kv(&mut lines, "VFS:RAM_GB", &ram_gb.to_string());
        }
        push_kv(&mut lines, "VFS:DDR_TYPE", &tpl.ddr_type);
        push_kv(&mut lines, "VFS:DDR_VENDOR", &tpl.ddr_vendor);
    }

    // 4. 系统属性与 Java Build 反射表（严格仅输出模板实际填写的字段 + 原样自定义属性池）
    if route.build {
        push_kv(&mut lines, "BUILD:MODEL", &tpl.model);
        push_kv(&mut lines, "BUILD:BRAND", &tpl.brand);
        push_kv(&mut lines, "BUILD:MANUFACTURER", &tpl.manufacturer);
        push_kv(&mut lines, "BUILD:DEVICE", &tpl.device);
        push_kv(&mut lines, "BUILD:PRODUCT", &tpl.product);
        push_kv(&mut lines, "BUILD:HARDWARE", &tpl.hardware);
        push_kv(&mut lines, "BUILD:BOARD", &tpl.board);
        push_kv(&mut lines, "BUILD:BOOTLOADER", &tpl.bootloader);
        push_kv(&mut lines, "BUILD:SOC_MANUFACTURER", &tpl.soc_manufacturer);
        push_kv(&mut lines, "BUILD:SOC_MODEL", &tpl.soc_model);
        push_kv(&mut lines, "BUILD:ID", &tpl.build_id);
        push_kv(&mut lines, "BUILD:DISPLAY", &tpl.display_id);
        push_kv(&mut lines, "BUILD:HOST", &tpl.build_host);
        push_kv(&mut lines, "BUILD:USER", &tpl.build_user);
        push_kv(&mut lines, "BUILD:FINGERPRINT", &tpl.fingerprint);

        if let Some((b_type, b_tags)) = parse_fingerprint_type_tags(&tpl.fingerprint) {
            push_kv(&mut lines, "BUILD:TYPE", b_type);
            push_kv(&mut lines, "BUILD:TAGS", b_tags);
            push_kv(&mut lines, "ro.build.type", b_type);
            push_kv(&mut lines, "ro.build.tags", b_tags);
        }

        if let Ok(bt_ms) = tpl.build_time.trim().parse::<i64>() {
            if bt_ms > 0 {
                push_kv(&mut lines, "BUILD:TIME", &bt_ms.to_string());
                push_kv(&mut lines, "ro.build.date.utc", &(bt_ms / 1000).to_string());
            }
        }

        // 仅当用户填写了 SUPPORTED_ABIS 时按实际列表推导 64/32 位 ABI
        let abi_list: Vec<&str> = tpl
            .supported_abis
            .split(',')
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
            .collect();
        if !abi_list.is_empty() {
            let abis_joined = abi_list.join(",");
            let abis_64: Vec<&str> = abi_list
                .iter()
                .copied()
                .filter(|a| a.contains("64"))
                .collect();
            let abis_32: Vec<&str> = abi_list
                .iter()
                .copied()
                .filter(|a| !a.contains("64"))
                .collect();

            push_kv(&mut lines, "BUILD:SUPPORTED_ABIS", &abis_joined);
            push_kv(&mut lines, "ro.product.cpu.abi", abi_list[0]);
            push_kv(&mut lines, "ro.product.cpu.abilist", &abis_joined);
            if !abis_64.is_empty() {
                let s64 = abis_64.join(",");
                push_kv(&mut lines, "BUILD:SUPPORTED_64_BIT_ABIS", &s64);
                push_kv(&mut lines, "ro.product.cpu.abilist64", &s64);
            }
            if !abis_32.is_empty() {
                let s32 = abis_32.join(",");
                push_kv(&mut lines, "BUILD:SUPPORTED_32_BIT_ABIS", &s32);
                push_kv(&mut lines, "ro.product.cpu.abilist32", &s32);
            }
        }

        push_kv(&mut lines, "VERSION:INCREMENTAL", &tpl.incremental);
        push_kv(&mut lines, "VERSION:SECURITY_PATCH", &tpl.security_patch);
        if route.sdk_spoof {
            if !tpl.sdk_int.trim().is_empty() {
                push_kv(&mut lines, "VERSION:CODENAME", "REL");
                push_kv(&mut lines, "VERSION:PREVIEW_SDK_INT", "0");
                push_kv(&mut lines, "VERSION:SDK_INT", &tpl.sdk_int);
                push_kv(&mut lines, "VERSION:DEVICE_INITIAL_SDK_INT", &tpl.sdk_int);
            }
            push_kv(&mut lines, "VERSION:RELEASE", &tpl.release);
        }

        for part in &["", "system.", "vendor.", "odm.", "product.", "system_ext."] {
            push_kv(&mut lines, &format!("ro.product.{}model", part), &tpl.model);
            push_kv(&mut lines, &format!("ro.product.{}brand", part), &tpl.brand);
            push_kv(&mut lines, &format!("ro.product.{}manufacturer", part), &tpl.manufacturer);
            push_kv(&mut lines, &format!("ro.product.{}device", part), &tpl.device);
            push_kv(&mut lines, &format!("ro.product.{}name", part), &tpl.product);
            push_kv(&mut lines, &format!("ro.{}build.id", part), &tpl.build_id);
            push_kv(&mut lines, &format!("ro.{}build.display.id", part), &tpl.display_id);
            push_kv(&mut lines, &format!("ro.{}build.version.incremental", part), &tpl.incremental);
            push_kv(&mut lines, &format!("ro.{}build.fingerprint", part), &tpl.fingerprint);
        }
        push_kv(&mut lines, "ro.product.build.id", &tpl.build_id);
        push_kv(&mut lines, "ro.product.build.fingerprint", &tpl.fingerprint);
        push_kv(&mut lines, "ro.product.build.version.incremental", &tpl.incremental);
        push_kv(&mut lines, "ro.build.product", &tpl.device);
        push_kv(&mut lines, "ro.product.board", &tpl.board);
        push_kv(&mut lines, "ro.board.platform", &tpl.board);
        push_kv(&mut lines, "ro.hardware", &tpl.hardware);
        push_kv(&mut lines, "ro.boot.hardware", &tpl.hardware);
        push_kv(&mut lines, "ro.bootloader", &tpl.bootloader);
        push_kv(&mut lines, "ro.boot.bootloader", &tpl.bootloader);
        push_kv(&mut lines, "ro.soc.manufacturer", &tpl.soc_manufacturer);
        push_kv(&mut lines, "ro.soc.model", &tpl.soc_model);
        push_kv(&mut lines, "ro.build.host", &tpl.build_host);
        push_kv(&mut lines, "ro.build.user", &tpl.build_user);
        push_kv(&mut lines, "ro.build.version.security_patch", &tpl.security_patch);
        push_kv(&mut lines, "ro.vendor.build.security_patch", &tpl.security_patch);

        if route.mem {
            let ddr_type = tpl.ddr_type.trim();
            let ddr_vendor = tpl.ddr_vendor.trim();
            if ram_gb > 0 {
                let ram_str = format!("{}GB", ram_gb);
                let ram_mb_str = (ram_gb * 1024).to_string();
                push_kv(&mut lines, "ro.boot.ddr_size", &ram_str);
                push_kv(&mut lines, "ro.boot.ramsize", &ram_str);
                push_kv(&mut lines, "ro.boot.memsize", &ram_str);
                push_kv(&mut lines, "ro.vendor.hw.ram", &ram_str);
                push_kv(&mut lines, "ro.product.ram", &ram_str);
                push_kv(&mut lines, "ro.config.ram_size", &ram_mb_str);
                push_kv(&mut lines, "ro.sys.ram_size", &ram_str);
                push_kv(&mut lines, "persist.sys.ram_size", &ram_str);

                if !ddr_vendor.is_empty() && !ddr_type.is_empty() {
                    let ddr_full = format!("{},{},{}", ram_str, ddr_vendor, ddr_type);
                    push_kv(&mut lines, "ro.boot.hardware.ddr", &ddr_full);
                    push_kv(&mut lines, "ro.boot.ddr_info", &ddr_full);
                    push_kv(&mut lines, "ro.hardware.ddr", &ddr_full);
                }
            }
            if !ddr_type.is_empty() {
                push_kv(&mut lines, "ro.boot.ddr_type", ddr_type);
            }
        }

        if route.sdk_spoof {
            for part in &["", "system.", "vendor.", "odm.", "product.", "system_ext."] {
                push_kv(&mut lines, &format!("ro.{}build.version.release", part), &tpl.release);
                push_kv(&mut lines, &format!("ro.{}build.version.sdk", part), &tpl.sdk_int);
            }
        }

        // 自定义属性池（模板 CUSTOM_PROPS + 单应用局部覆写）：
        // 严格豁免「空/0不输出」策略，原样保留用户编写的所有 key=value（如 ro.debuggable=0）
        let append_custom_block = |out: &mut Vec<String>, block: &str| {
            for raw in block.lines() {
                let tr = raw.trim();
                if tr.is_empty() || tr.starts_with('#') {
                    continue;
                }
                if let Some(eq) = tr.find('=') {
                    let k = tr[..eq].trim();
                    if k.is_empty() || k.contains("lcd_density") || k.ends_with(".dpi") {
                        continue;
                    }
                    if !route.sdk_spoof
                        && (k.contains("build.version.sdk")
                            || k.contains("build.version.release")
                            || k.contains("first_api_level")
                            || k.contains("preview_sdk")
                            || k.contains("version.codename"))
                    {
                        continue;
                    }
                    out.push(tr.to_string());
                }
            }
        };

        append_custom_block(&mut lines, &tpl.custom_props);
        if !route.overrides.custom_props.is_empty() {
            append_custom_block(&mut lines, &route.overrides.custom_props);
        }
    }

    lines.join("\n") + "\n"
}

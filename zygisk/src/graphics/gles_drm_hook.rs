// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2025-2026 jjh138792
// MirageForge: https://github.com/jjh138792/MirageForge

use crate::mirage_config::{AtomicFnSlot, GpuSpoofMode, ScopedHookGuard, get_cfg, lock_or_recover};
use crate::mirage_logger::emit_probe;
use jni::JNIEnv;
use jni::objects::JString;
use jni::strings::JNIString;
use jni::sys::{JNINativeMethod, jclass, jint, jobject, jstring};
use std::ffi::{CStr, CString};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, OnceLock};
use zygisk_api::api::{V4, ZygiskApi};

pub type GLenum = libc::c_uint;
pub type GLubyte = libc::c_uchar;

pub const GL_VENDOR: GLenum = 0x1F00;
pub const GL_RENDERER: GLenum = 0x1F01;
pub const GL_VERSION: GLenum = 0x1F02;
pub const GL_SHADING_LANGUAGE_VERSION: GLenum = 0x8B8C;

pub type PfnGlGetString = unsafe extern "C" fn(GLenum) -> *const GLubyte;
pub type PfnEglGetProcAddress = unsafe extern "C" fn(*const libc::c_char) -> *const libc::c_void;
pub type PfnLoaderDlsym = unsafe extern "C" fn(
    *mut libc::c_void,
    *const libc::c_char,
    *const libc::c_void,
) -> *const libc::c_void;
pub type PfnDlsym =
    unsafe extern "C" fn(*mut libc::c_void, *const libc::c_char) -> *const libc::c_void;

pub type PfnJavaStaticGlGetString =
    unsafe extern "system" fn(*mut jni::sys::JNIEnv, jclass, jint) -> jstring;
pub type PfnJavaInstanceGlGetString =
    unsafe extern "system" fn(*mut jni::sys::JNIEnv, jobject, jint) -> jstring;

pub static ORIG_GL_GET_STRING: AtomicFnSlot<PfnGlGetString> = AtomicFnSlot::new();
pub static ORIG_EGL_GET_PROC_ADDRESS: AtomicFnSlot<PfnEglGetProcAddress> = AtomicFnSlot::new();
pub static ORIG_LOADER_DLSYM: AtomicFnSlot<PfnLoaderDlsym> = AtomicFnSlot::new();
pub static ORIG_DLSYM: AtomicFnSlot<PfnDlsym> = AtomicFnSlot::new();

static ORIG_JAVA_GLES10_GET_STRING: AtomicFnSlot<PfnJavaStaticGlGetString> = AtomicFnSlot::new();
static ORIG_JAVA_GLES20_GET_STRING: AtomicFnSlot<PfnJavaStaticGlGetString> = AtomicFnSlot::new();
static ORIG_JAVA_GLIMPL_GET_STRING: AtomicFnSlot<PfnJavaInstanceGlGetString> = AtomicFnSlot::new();
pub static JAVA_GLES_HOOKED: AtomicBool = AtomicBool::new(false);

struct GlesStaticCstrs {
    vendor: CString,
    renderer: CString,
    version: CString,
    glsl: CString,
}

static GLES_STATIC_CSTRS: OnceLock<GlesStaticCstrs> = OnceLock::new();
static GL_SYNTH_VER_CACHE: Mutex<Option<Vec<&'static CStr>>> = Mutex::new(None);

fn to_nul_safe_cstring(s: &str) -> CString {
    let clean = s.split('\0').next().unwrap_or("");
    CString::new(clean).unwrap_or_default()
}

fn get_gles_static_cstrs() -> Option<&'static GlesStaticCstrs> {
    if let Some(c) = GLES_STATIC_CSTRS.get() {
        return Some(c);
    }
    let cfg = get_cfg()?;
    let cstrs = GlesStaticCstrs {
        vendor: to_nul_safe_cstring(&cfg.gl.gl_vendor),
        renderer: to_nul_safe_cstring(&cfg.gl.gl_renderer),
        version: to_nul_safe_cstring(&cfg.gl.gl_version),
        glsl: to_nul_safe_cstring(&cfg.gl.gl_glsl_version),
    };
    let _ = GLES_STATIC_CSTRS.set(cstrs);
    GLES_STATIC_CSTRS.get()
}

fn raw_dlsym_no_hook(handle: *mut libc::c_void, sym: &CStr) -> *const libc::c_void {
    if let Some(f) = ORIG_LOADER_DLSYM.load() {
        // SAFETY: Bionic's `__loader_dlsym(handle, sym, caller_addr)` requires 3 arguments; passing
        // `raw_dlsym_no_hook` as `caller_addr` provides a valid address inside the caller namespace.
        let p = unsafe {
            f(
                handle,
                sym.as_ptr(),
                raw_dlsym_no_hook as *const libc::c_void,
            )
        };
        if !p.is_null() {
            return p;
        }
    }
    if let Some(f) = ORIG_DLSYM.load() {
        // SAFETY: `ORIG_DLSYM` holds the genuine `dlsym` function pointer.
        let p = unsafe { f(handle, sym.as_ptr()) };
        if !p.is_null() {
            return p;
        }
    }
    // SAFETY: fallback to libc `dlsym` when not yet cached.
    unsafe { libc::dlsym(handle, sym.as_ptr()) }
}

pub fn init_gles_drm_symbols() {
    let _ = ORIG_GL_GET_STRING.clear_if_eq(hook_glGetString as *const ());
    let _ = ORIG_EGL_GET_PROC_ADDRESS.clear_if_eq(hook_eglGetProcAddress as *const ());

    ORIG_LOADER_DLSYM.resolve_default(c"__loader_dlsym");
    ORIG_DLSYM.resolve_default(c"dlsym");

    if !ORIG_GL_GET_STRING.is_set() {
        let p = raw_dlsym_no_hook(libc::RTLD_DEFAULT, c"glGetString");
        ORIG_GL_GET_STRING
            .store_raw_if_not_hook(p.cast::<()>().cast_mut(), hook_glGetString as *const ());
    }
    if !ORIG_EGL_GET_PROC_ADDRESS.is_set() {
        let p = raw_dlsym_no_hook(libc::RTLD_DEFAULT, c"eglGetProcAddress");
        ORIG_EGL_GET_PROC_ADDRESS.store_raw_if_not_hook(
            p.cast::<()>().cast_mut(),
            hook_eglGetProcAddress as *const (),
        );
    }
}

pub fn ensure_gles_symbols_loaded() {
    let _ = ORIG_GL_GET_STRING.clear_if_eq(hook_glGetString as *const ());
    let _ = ORIG_EGL_GET_PROC_ADDRESS.clear_if_eq(hook_eglGetProcAddress as *const ());

    if !ORIG_LOADER_DLSYM.is_set() {
        ORIG_LOADER_DLSYM.resolve_default(c"__loader_dlsym");
    }
    if !ORIG_DLSYM.is_set() {
        ORIG_DLSYM.resolve_default(c"dlsym");
    }

    if !ORIG_GL_GET_STRING.is_set() {
        // SAFETY: probing already-loaded `libGLESv2.so` with `RTLD_NOLOAD` is read-only.
        let h =
            unsafe { libc::dlopen(c"libGLESv2.so".as_ptr(), libc::RTLD_NOW | libc::RTLD_NOLOAD) };
        let handle = if !h.is_null() { h } else { libc::RTLD_DEFAULT };
        let p = raw_dlsym_no_hook(handle, c"glGetString");
        ORIG_GL_GET_STRING
            .store_raw_if_not_hook(p.cast::<()>().cast_mut(), hook_glGetString as *const ());
    }

    if !ORIG_EGL_GET_PROC_ADDRESS.is_set() {
        // SAFETY: probing already-loaded `libEGL.so` with `RTLD_NOLOAD` is read-only.
        let h = unsafe { libc::dlopen(c"libEGL.so".as_ptr(), libc::RTLD_NOW | libc::RTLD_NOLOAD) };
        let handle = if !h.is_null() { h } else { libc::RTLD_DEFAULT };
        let p = raw_dlsym_no_hook(handle, c"eglGetProcAddress");
        ORIG_EGL_GET_PROC_ADDRESS.store_raw_if_not_hook(
            p.cast::<()>().cast_mut(),
            hook_eglGetProcAddress as *const (),
        );
    }
}

/// 保留宿主真实 `"OpenGL ES X.Y"` 版本主次号，仅将空格后驱动后缀替换为目标配置，
/// 避免将系统真实支持的 GLES 版本虚标过高/过低引发渲染器校验异常。
pub fn synthesize_safe_gl_version_string(real_ver: &str, cfg_ver: &str) -> String {
    let real_prefix = if let Some(rest) = real_ver.strip_prefix("OpenGL ES ") {
        let ver_tok = rest.split_whitespace().next().unwrap_or("");
        if !ver_tok.is_empty() && ver_tok.as_bytes()[0].is_ascii_digit() {
            Some(format!("OpenGL ES {ver_tok}"))
        } else {
            None
        }
    } else {
        None
    };

    let Some(prefix) = real_prefix else {
        return cfg_ver.to_string();
    };

    let cfg_suffix = if let Some(rest) = cfg_ver.strip_prefix("OpenGL ES ") {
        let mut split = rest.splitn(2, char::is_whitespace);
        let first = split.next().unwrap_or("");
        if !first.is_empty() && first.as_bytes()[0].is_ascii_digit() {
            split.next().unwrap_or("").trim_start()
        } else {
            rest.trim_start()
        }
    } else {
        cfg_ver.trim()
    };

    if cfg_suffix.is_empty() {
        prefix
    } else {
        format!("{prefix} {cfg_suffix}")
    }
}

fn synthesize_safe_gl_version_cstr(real_ver: &str, cfg_ver: &str) -> Option<&'static CStr> {
    let synth = synthesize_safe_gl_version_string(real_ver, cfg_ver);
    let cstr = to_nul_safe_cstring(&synth);
    let mut guard = lock_or_recover(&GL_SYNTH_VER_CACHE);
    let vec = guard.get_or_insert_with(Vec::new);
    for &existing in vec.iter() {
        if existing.to_bytes() == cstr.as_bytes() {
            return Some(existing);
        }
    }
    if vec.len() < 16 {
        let leaked: &'static CStr = Box::leak(cstr.into_boxed_c_str());
        vec.push(leaked);
        return Some(leaked);
    }
    get_gles_static_cstrs().map(|s| s.version.as_c_str())
}

/// # Safety
/// Must adhere to OpenGL ES `glGetString` C ABI.
pub unsafe extern "C" fn hook_glGetString(name: GLenum) -> *const GLubyte {
    crate::jvm_art_engine::try_lazy_spoof_display_modes();
    ensure_gles_symbols_loaded();

    let real_ret = if let Some(orig) = ORIG_GL_GET_STRING.load() {
        // SAFETY: `orig` is the resolved host `glGetString` symbol (verified `!= hook_glGetString`).
        unsafe { orig(name) }
    } else {
        std::ptr::null()
    };

    let Some(cfg) = get_cfg() else {
        return real_ret;
    };
    if !cfg.gl.enabled || !cfg.gl.has_any_gles() {
        return real_ret;
    }
    let guard = ScopedHookGuard::new();
    if !guard.entered() {
        return real_ret;
    }
    let Some(cstrs) = get_gles_static_cstrs() else {
        return real_ret;
    };

    match name {
        GL_VENDOR if !cfg.gl.gl_vendor.is_empty() => {
            emit_probe("GLES", "glGetString(GL_VENDOR)", &cfg.gl.gl_vendor);
            cstrs.vendor.as_ptr().cast()
        }
        GL_RENDERER if !cfg.gl.gl_renderer.is_empty() => {
            emit_probe("GLES", "glGetString(GL_RENDERER)", &cfg.gl.gl_renderer);
            cstrs.renderer.as_ptr().cast()
        }
        GL_VERSION if !cfg.gl.gl_version.is_empty() => {
            let real_ver = if real_ret.is_null() {
                ""
            } else {
                // SAFETY: `glGetString(GL_VERSION)` returns a static NUL-terminated ASCII string from GL driver.
                unsafe { CStr::from_ptr(real_ret.cast()) }
                    .to_str()
                    .unwrap_or("")
            };
            if let Some(syn) = synthesize_safe_gl_version_cstr(real_ver, &cfg.gl.gl_version) {
                emit_probe(
                    "GLES",
                    "glGetString(GL_VERSION)",
                    syn.to_str().unwrap_or(&cfg.gl.gl_version),
                );
                syn.as_ptr().cast()
            } else {
                real_ret
            }
        }
        GL_SHADING_LANGUAGE_VERSION
            if cfg.gl.gpu_mode == GpuSpoofMode::Full && !cfg.gl.gl_glsl_version.is_empty() =>
        {
            emit_probe(
                "GLES",
                "glGetString(GL_SHADING_LANGUAGE_VERSION)",
                &cfg.gl.gl_glsl_version,
            );
            cstrs.glsl.as_ptr().cast()
        }
        _ => real_ret,
    }
}

/// # Safety
/// `procname` must be null or a valid NUL-terminated C string per EGL ABI.
pub unsafe extern "C" fn hook_eglGetProcAddress(
    procname: *const libc::c_char,
) -> *const libc::c_void {
    crate::jvm_art_engine::try_lazy_spoof_display_modes();
    ensure_gles_symbols_loaded();

    let real_ptr = if let Some(orig) = ORIG_EGL_GET_PROC_ADDRESS.load() {
        // SAFETY: `orig` is the resolved host `eglGetProcAddress` implementation.
        unsafe { orig(procname) }
    } else {
        std::ptr::null()
    };

    if procname.is_null() {
        return real_ptr;
    }
    let Some(cfg) = get_cfg() else {
        return real_ptr;
    };
    if !cfg.gl.enabled || !cfg.gl.has_any_gles() {
        return real_ptr;
    }

    // SAFETY: `procname` is non-null and expected to be a valid NUL-terminated C string per EGL spec.
    let name_bytes = unsafe { CStr::from_ptr(procname) }.to_bytes();
    if name_bytes == b"glGetString" {
        if !real_ptr.is_null() {
            ORIG_GL_GET_STRING.store_raw_if_not_hook(
                real_ptr.cast::<()>().cast_mut(),
                hook_glGetString as *const (),
            );
        }
        let guard = ScopedHookGuard::new();
        if guard.entered() {
            emit_probe("GLES", "eglGetProcAddress", "glGetString");
        }
        return hook_glGetString as *const libc::c_void;
    }

    real_ptr
}

fn spoof_java_gl_get_string_common(
    raw_env: *mut jni::sys::JNIEnv,
    real_jstr: jstring,
    name: jint,
) -> jstring {
    crate::jvm_art_engine::try_lazy_spoof_display_modes();

    if raw_env.is_null() {
        return real_jstr;
    }
    let Some(cfg) = get_cfg() else {
        return real_jstr;
    };
    if !cfg.gl.enabled || !cfg.gl.has_any_gles() {
        return real_jstr;
    }
    let guard = ScopedHookGuard::new();
    if !guard.entered() {
        return real_jstr;
    }

    let gl_enum = name as GLenum;
    let target_static: Option<(&str, &str)> = match gl_enum {
        GL_VENDOR if !cfg.gl.gl_vendor.is_empty() => {
            Some(("glGetString(GL_VENDOR)", cfg.gl.gl_vendor.as_str()))
        }
        GL_RENDERER if !cfg.gl.gl_renderer.is_empty() => {
            Some(("glGetString(GL_RENDERER)", cfg.gl.gl_renderer.as_str()))
        }
        GL_SHADING_LANGUAGE_VERSION
            if cfg.gl.gpu_mode == GpuSpoofMode::Full && !cfg.gl.gl_glsl_version.is_empty() =>
        {
            Some((
                "glGetString(GL_SHADING_LANGUAGE_VERSION)",
                cfg.gl.gl_glsl_version.as_str(),
            ))
        }
        _ => None,
    };

    // SAFETY: `raw_env` is the active thread's `JNIEnv*` passed into the JNI method by ART.
    let Ok(mut env) = (unsafe { JNIEnv::from_raw(raw_env) }) else {
        return real_jstr;
    };

    if let Some((probe_key, spoof_val)) = target_static {
        if let Ok(new_s) = env.new_string(spoof_val) {
            emit_probe("GLES_JNI", probe_key, spoof_val);
            return new_s.into_raw();
        }
        if env.exception_check().unwrap_or(false) {
            let _ = env.exception_clear();
        }
        return real_jstr;
    }

    if gl_enum == GL_VERSION && !cfg.gl.gl_version.is_empty() {
        let real_ver = if !real_jstr.is_null() {
            // SAFETY: `real_jstr` is a valid Java String local reference returned by original `glGetString`.
            let jstr_ref = unsafe { JString::from_raw(real_jstr) };
            let extracted = env
                .get_string(&jstr_ref)
                .map(|js| js.to_string_lossy().into_owned())
                .unwrap_or_default();
            if env.exception_check().unwrap_or(false) {
                let _ = env.exception_clear();
            }
            extracted
        } else {
            String::new()
        };
        let synth = synthesize_safe_gl_version_string(&real_ver, &cfg.gl.gl_version);
        if let Ok(new_s) = env.new_string(&synth) {
            emit_probe("GLES_JNI", "glGetString(GL_VERSION)", &synth);
            return new_s.into_raw();
        }
        if env.exception_check().unwrap_or(false) {
            let _ = env.exception_clear();
        }
    }

    real_jstr
}

extern "system" fn hook_java_gles10_get_string(
    env: *mut jni::sys::JNIEnv,
    cls: jclass,
    name: jint,
) -> jstring {
    let real_jstr = if let Some(orig) = ORIG_JAVA_GLES10_GET_STRING.load() {
        // SAFETY: `orig` is the original JNI method pointer saved by Zygisk `hookJniNativeMethods`.
        unsafe { orig(env, cls, name) }
    } else {
        std::ptr::null_mut()
    };
    spoof_java_gl_get_string_common(env, real_jstr, name)
}

extern "system" fn hook_java_gles20_get_string(
    env: *mut jni::sys::JNIEnv,
    cls: jclass,
    name: jint,
) -> jstring {
    let real_jstr = if let Some(orig) = ORIG_JAVA_GLES20_GET_STRING.load() {
        // SAFETY: `orig` is the original JNI method pointer saved by Zygisk `hookJniNativeMethods`.
        unsafe { orig(env, cls, name) }
    } else {
        std::ptr::null_mut()
    };
    spoof_java_gl_get_string_common(env, real_jstr, name)
}

extern "system" fn hook_java_glimpl_get_string(
    env: *mut jni::sys::JNIEnv,
    thiz: jobject,
    name: jint,
) -> jstring {
    let real_jstr = if let Some(orig) = ORIG_JAVA_GLIMPL_GET_STRING.load() {
        // SAFETY: `orig` is the original JNI method pointer saved by Zygisk `hookJniNativeMethods`.
        unsafe { orig(env, thiz, name) }
    } else {
        std::ptr::null_mut()
    };
    spoof_java_gl_get_string_common(env, real_jstr, name)
}

fn hook_single_java_gl_method<F: Copy>(
    api: &mut ZygiskApi<'_, V4>,
    env: &mut JNIEnv<'_>,
    class_name: &str,
    method_name: &'static CStr,
    method_sig: &'static CStr,
    hook_fn_ptr: *const libc::c_void,
    orig_slot: &AtomicFnSlot<F>,
) -> bool {
    let mut methods = [JNINativeMethod {
        name: method_name.as_ptr().cast_mut(),
        signature: method_sig.as_ptr().cast_mut(),
        fnPtr: hook_fn_ptr.cast_mut(),
    }];
    let jni_cls = JNIString::from(class_name);
    // SAFETY: `env` is the active ART thread's valid `JNIEnv`, `jni_cls` is a Modified UTF-8
    // descriptor, and `methods[0]` matches the `extern "system"` signature at `hook_fn_ptr`.
    unsafe {
        let env_clone = env.unsafe_clone();
        api.hook_jni_native_methods(env_clone, jni_cls, &mut methods);
    }
    if env.exception_check().unwrap_or(false) {
        let _ = env.exception_clear();
    }
    let resolved = methods[0].fnPtr;
    if !resolved.is_null() && !std::ptr::eq(resolved.cast_const(), hook_fn_ptr) {
        orig_slot.store_raw_if_not_hook(resolved.cast(), hook_fn_ptr.cast());
        true
    } else {
        false
    }
}

pub fn install_java_gles_hooks(api: &mut ZygiskApi<'_, V4>, env: &mut JNIEnv<'_>) -> bool {
    let Some(cfg) = get_cfg() else {
        return false;
    };
    if !cfg.gl.enabled || !cfg.gl.has_any_gles() {
        return false;
    }
    if JAVA_GLES_HOOKED.load(Ordering::Acquire) {
        return true;
    }

    let mut hooked = 0u32;
    if hook_single_java_gl_method(
        api,
        env,
        "android/opengl/GLES10",
        c"glGetString",
        c"(I)Ljava/lang/String;",
        hook_java_gles10_get_string as *const libc::c_void,
        &ORIG_JAVA_GLES10_GET_STRING,
    ) {
        hooked += 1;
    }
    if hook_single_java_gl_method(
        api,
        env,
        "android/opengl/GLES20",
        c"glGetString",
        c"(I)Ljava/lang/String;",
        hook_java_gles20_get_string as *const libc::c_void,
        &ORIG_JAVA_GLES20_GET_STRING,
    ) {
        hooked += 1;
    }
    if hook_single_java_gl_method(
        api,
        env,
        "com/google/android/gles_jni/GLImpl",
        c"glGetString",
        c"(I)Ljava/lang/String;",
        hook_java_glimpl_get_string as *const libc::c_void,
        &ORIG_JAVA_GLIMPL_GET_STRING,
    ) {
        hooked += 1;
    }

    if hooked > 0 {
        JAVA_GLES_HOOKED.store(true, Ordering::Release);
        emit_probe(
            "GLES_JNI",
            "install_java_gles_hooks",
            &format!("hooked={hooked}"),
        );
        true
    } else {
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_synthesize_safe_gl_version_preserves_host_major_minor() {
        assert_eq!(
            synthesize_safe_gl_version_string(
                "OpenGL ES 3.1 Mesa 23.0",
                "OpenGL ES 3.2 V@0740.0 (GIT@123)"
            ),
            "OpenGL ES 3.1 V@0740.0 (GIT@123)"
        );
        assert_eq!(
            synthesize_safe_gl_version_string("", "OpenGL ES 3.2 V@0740.0"),
            "OpenGL ES 3.2 V@0740.0"
        );
        assert_eq!(
            synthesize_safe_gl_version_string("OpenGL ES 3.2 build 1.15", "V@0615.0"),
            "OpenGL ES 3.2 V@0615.0"
        );
    }
}

// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2025-2026 jjh138792
// MirageForge: https://github.com/jjh138792/MirageForge

use crate::mirage_config::{ErrnoRestorer, get_cfg, get_errno, lock_or_recover, set_errno};
use log::{Level, LevelFilter, Log, Metadata, Record};
use std::cell::UnsafeCell;
use std::collections::HashSet;
use std::ffi::CStr;
use std::os::fd::{AsRawFd, OwnedFd, RawFd};
use std::sync::atomic::{AtomicBool, AtomicI32, AtomicI64, AtomicU8, AtomicUsize, Ordering};
use std::sync::{Mutex, Once, OnceLock};

pub const PROBE_LOG_PATH: &str = "/data/adb/mirage_forge/probe_events.log";
pub const CRASH_LOG_PATH: &str = "/data/adb/mirage_forge/crash_events.log";
pub const FLIGHT_LOG_PATH: &str = "/data/adb/mirage_forge/flight_log.jsonl";

pub const ANDROID_LOG_DEBUG: libc::c_int = 3;
pub const ANDROID_LOG_INFO: libc::c_int = 4;
pub const ANDROID_LOG_WARN: libc::c_int = 5;
pub const ANDROID_LOG_ERROR: libc::c_int = 6;

#[cfg(target_os = "android")]
#[link(name = "log")]
unsafe extern "C" {
    fn __android_log_write(
        prio: libc::c_int,
        tag: *const libc::c_char,
        text: *const libc::c_char,
    ) -> libc::c_int;
}

static PROBE_LOG_FD_OWNED: OnceLock<OwnedFd> = OnceLock::new();
static PROBE_LOG_FD_RAW: AtomicI32 = AtomicI32::new(-1);
static SESSION_START_MONO_MS: AtomicI64 = AtomicI64::new(0);
static PROBE_DEDUP: Mutex<Option<HashSet<u64>>> = Mutex::new(None);
static LOGGER_INIT_ONCE: Once = Once::new();

struct MirageLogcatLogger;

static MIRAGE_LOGCAT_LOGGER: MirageLogcatLogger = MirageLogcatLogger;

impl Log for MirageLogcatLogger {
    fn enabled(&self, _metadata: &Metadata) -> bool {
        true
    }

    fn log(&self, record: &Record) {
        let prio = match record.level() {
            Level::Error => ANDROID_LOG_ERROR,
            Level::Warn => ANDROID_LOG_WARN,
            Level::Info => ANDROID_LOG_INFO,
            Level::Debug | Level::Trace => ANDROID_LOG_DEBUG,
        };
        let msg = format!("{}", record.args());
        android_log_print_str(prio, &msg);
    }

    fn flush(&self) {}
}

pub fn init_logger() {
    LOGGER_INIT_ONCE.call_once(|| {
        let _ = log::set_logger(&MIRAGE_LOGCAT_LOGGER);
        log::set_max_level(LevelFilter::Info);
    });
}

pub fn set_probe_log_fd(fd: OwnedFd) {
    let raw = fd.as_raw_fd();
    if PROBE_LOG_FD_OWNED.set(fd).is_ok() {
        PROBE_LOG_FD_RAW.store(raw, Ordering::Release);
    }
}

#[inline]
pub fn get_probe_log_fd() -> RawFd {
    PROBE_LOG_FD_RAW.load(Ordering::Acquire)
}

pub fn set_session_start_mono_ms(ms: i64) {
    SESSION_START_MONO_MS.store(ms, Ordering::Release);
}

#[allow(
    clippy::useless_conversion,
    reason = "time_t and c_long are i32 on 32-bit Android ABIs and i64 on 64-bit ABIs"
)]
pub fn flight_now_epoch_ms() -> i64 {
    let mut ts = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: `ts` is a valid aligned mutable `libc::timespec` on the stack.
    let rc = unsafe { libc::clock_gettime(libc::CLOCK_REALTIME, &mut ts) };
    if rc != 0 {
        // SAFETY: `time(null)` accepts null pointer and reads current epoch seconds.
        let secs = unsafe { libc::time(std::ptr::null_mut()) };
        return i64::from(secs).saturating_mul(1000);
    }
    i64::from(ts.tv_sec)
        .saturating_mul(1000)
        .saturating_add(i64::from(ts.tv_nsec) / 1_000_000)
}

#[allow(
    clippy::useless_conversion,
    reason = "c_long in timespec is i32 on 32-bit Android ABIs and i64 on 64-bit ABIs"
)]
pub fn flight_monotonic_ms() -> i64 {
    let mut ts = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: `ts` is a valid aligned mutable `libc::timespec` on the stack.
    let rc = unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut ts) };
    if rc != 0 {
        return 0;
    }
    i64::from(ts.tv_sec)
        .saturating_mul(1000)
        .saturating_add(i64::from(ts.tv_nsec) / 1_000_000)
}

pub fn flight_elapsed_ms() -> u32 {
    let start = SESSION_START_MONO_MS.load(Ordering::Acquire);
    if start <= 0 {
        return 0;
    }
    let d = flight_monotonic_ms().saturating_sub(start);
    if d < 0 {
        0
    } else if d > 600_000 {
        600_000
    } else {
        d as u32
    }
}

pub fn sanitize_flight_field(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for c in input.chars() {
        match c {
            '\n' | '\r' | '\t' => out.push(' '),
            '|' => out.push('/'),
            c if (c as u32) >= 0x20 => out.push(c),
            _ => {}
        }
    }
    out
}

pub fn android_log_print_str(prio: libc::c_int, text: &str) {
    let _errno_guard = ErrnoRestorer::new();
    #[cfg(target_os = "android")]
    {
        let clean = if text.as_bytes().contains(&0) {
            text.replace('\0', " ")
        } else {
            text.to_string()
        };
        if let Ok(c_text) = std::ffi::CString::new(clean) {
            let tag = c"MirageForge";
            // SAFETY: `tag` and `c_text` are valid NUL-terminated C strings for the call duration.
            unsafe {
                __android_log_write(prio, tag.as_ptr(), c_text.as_ptr());
            }
        }
    }
    #[cfg(not(target_os = "android"))]
    {
        let _ = (prio, text);
    }
}

// ============================================================================
// 调用栈回溯（仅常规非信号上下文使用，严禁在信号处理器内调用）
// ============================================================================
#[repr(C)]
struct BacktraceState {
    frames: [usize; 12],
    count: usize,
    limit: usize,
}

#[allow(non_camel_case_types)]
type _Unwind_Context = libc::c_void;

#[cfg(target_arch = "arm")]
#[allow(non_camel_case_types)]
type _Unwind_Word = usize;

#[cfg(not(target_arch = "arm"))]
unsafe extern "C" {
    fn _Unwind_Backtrace(
        trace: extern "C" fn(*mut _Unwind_Context, *mut libc::c_void) -> libc::c_int,
        arg: *mut libc::c_void,
    ) -> libc::c_int;
    fn _Unwind_GetIP(ctx: *mut _Unwind_Context) -> usize;
}

#[cfg(target_arch = "arm")]
unsafe extern "C" {
    fn _Unwind_Backtrace(
        trace: extern "C" fn(*mut _Unwind_Context, *mut libc::c_void) -> libc::c_int,
        arg: *mut libc::c_void,
    ) -> libc::c_int;
    fn _Unwind_VRS_Get(
        context: *mut _Unwind_Context,
        regclass: libc::c_int,
        regno: u32,
        representation: libc::c_int,
        valuep: *mut _Unwind_Word,
    ) -> libc::c_int;
}

#[inline]
unsafe fn unwind_get_ip(ctx: *mut _Unwind_Context) -> usize {
    #[cfg(target_arch = "arm")]
    {
        let mut ip: _Unwind_Word = 0;
        // SAFETY: `ctx` is an opaque valid unwind context provided by `_Unwind_Backtrace`,
        // regclass 0 (`_UVRSC_CORE`), regno 15 (PC), representation 0 (`_UVRSD_UINT32`).
        unsafe {
            _Unwind_VRS_Get(ctx, 0, 15, 0, &mut ip);
        }
        ip & !1usize
    }
    #[cfg(not(target_arch = "arm"))]
    {
        // SAFETY: `ctx` is an opaque valid unwind context provided by `_Unwind_Backtrace`.
        unsafe { _Unwind_GetIP(ctx) }
    }
}

extern "C" fn unwind_callback(ctx: *mut _Unwind_Context, arg: *mut libc::c_void) -> libc::c_int {
    if ctx.is_null() || arg.is_null() {
        return 5; // _URC_END_OF_STACK
    }
    // SAFETY: `arg` points to stack-allocated `BacktraceState` inside `capture_caller_chain`.
    let state = unsafe { &mut *(arg as *mut BacktraceState) };
    // SAFETY: `ctx` is guaranteed non-null and valid during `_Unwind_Backtrace` callback.
    let pc = unsafe { unwind_get_ip(ctx) };
    if pc != 0 {
        if state.count >= state.limit || state.count >= state.frames.len() {
            return 5; // _URC_END_OF_STACK
        }
        state.frames[state.count] = pc;
        state.count += 1;
    }
    0 // _URC_NO_REASON
}

pub fn capture_caller_chain(skip_frames: usize, max_frames: usize) -> String {
    let _errno_guard = ErrnoRestorer::new();
    const MAX_CAP: usize = 12;
    let total_to_cap = MAX_CAP.min(skip_frames.saturating_add(max_frames));
    let mut state = BacktraceState {
        frames: [0usize; MAX_CAP],
        count: 0,
        limit: total_to_cap,
    };

    // SAFETY: `unwind_callback` and `&mut state` outlive `_Unwind_Backtrace` on the current stack.
    unsafe {
        _Unwind_Backtrace(
            unwind_callback,
            (&mut state as *mut BacktraceState).cast::<libc::c_void>(),
        );
    }

    let mut res = String::new();
    let count = state.count.min(MAX_CAP);
    for &addr in state.frames.iter().take(count).skip(skip_frames) {
        // SAFETY: `Dl_info` is a C POD struct zero-initialized before passing to `dladdr`.
        let mut info: libc::Dl_info = unsafe { std::mem::zeroed() };
        // SAFETY: `addr` is an instruction pointer captured from stack unwinding, `info` is valid.
        let ok = unsafe { libc::dladdr(addr as *const libc::c_void, &mut info) };
        if ok != 0 && !info.dli_fname.is_null() {
            // SAFETY: `dli_fname` is non-null and guaranteed NUL-terminated by `dladdr`.
            let fname = unsafe { CStr::from_ptr(info.dli_fname) }.to_string_lossy();
            if fname.contains("mirage_forge") {
                continue;
            }
            let lib_name = fname.rsplit('/').next().unwrap_or(&fname);
            let rel_pc = addr.saturating_sub(info.dli_fbase as usize);

            if !res.is_empty() {
                res.push_str(" <- ");
            }
            if !info.dli_sname.is_null() {
                // SAFETY: `dli_sname` is non-null and guaranteed NUL-terminated by `dladdr`.
                let sname = unsafe { CStr::from_ptr(info.dli_sname) }.to_string_lossy();
                let sym_off = addr.saturating_sub(info.dli_saddr as usize);
                res.push_str(&format!("{lib_name}!{sname}+0x{sym_off:x}"));
            } else {
                res.push_str(&format!("{lib_name}+0x{rel_pc:x}"));
            }
        }
    }

    if res.is_empty() {
        "app_runtime".to_string()
    } else {
        res
    }
}

pub fn write_direct_log_raw(prio: libc::c_int, buf: &[u8], mirror_logcat: bool) {
    let _errno_guard = ErrnoRestorer::new();
    if mirror_logcat && !buf.is_empty() {
        let s = String::from_utf8_lossy(buf);
        android_log_print_str(prio, s.trim_end_matches('\n'));
    }
    let sock = get_probe_log_fd();
    if sock >= 0 && !buf.is_empty() {
        // SAFETY: `sock` is an open exempted socket/fd and `buf` is valid for `buf.len()` bytes.
        let sent = unsafe {
            libc::send(
                sock,
                buf.as_ptr().cast(),
                buf.len(),
                libc::MSG_DONTWAIT | libc::MSG_NOSIGNAL,
            )
        };
        if sent < 0 {
            let err = get_errno();
            if err == libc::ENOTSOCK || err == libc::EBADF {
                // SAFETY: fallback `write` to `sock` when fd is not a socket.
                let _ = unsafe { libc::write(sock, buf.as_ptr().cast(), buf.len()) };
            }
        }
    }
}

pub fn write_direct_log_line(prio: libc::c_int, line: &str) {
    let _errno_guard = ErrnoRestorer::new();
    let mut with_nl = String::with_capacity(line.len() + 1);
    with_nl.push_str(line);
    with_nl.push('\n');
    write_direct_log_raw(prio, with_nl.as_bytes(), true);
}

#[allow(clippy::too_many_arguments)]
pub fn emit_flight_event_pipe(
    phase: &str,
    level: &str,
    domain: &str,
    action: &str,
    target: &str,
    result: &str,
    err_no: i32,
    detail: &str,
    stack: &str,
) {
    if get_probe_log_fd() < 0 {
        return;
    }
    let _errno_guard = ErrnoRestorer::new();
    let line = format!(
        "[FLIGHT_EV]|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}\n",
        flight_elapsed_ms(),
        phase,
        level,
        domain,
        action,
        sanitize_flight_field(target),
        sanitize_flight_field(result),
        err_no,
        sanitize_flight_field(detail),
        sanitize_flight_field(stack)
    );
    write_direct_log_raw(ANDROID_LOG_DEBUG, line.as_bytes(), false);
}

#[inline]
fn hash_probe_domain_key(domain: &str, key: &str) -> u64 {
    let mut hash: u64 = 14_695_981_039_346_656_037u64;
    for &b in domain.as_bytes() {
        hash ^= u64::from(b);
        hash = hash.wrapping_mul(1_099_511_628_211u64);
    }
    hash ^= u64::from(b':');
    hash = hash.wrapping_mul(1_099_511_628_211u64);
    for &b in key.as_bytes() {
        hash ^= u64::from(b);
        hash = hash.wrapping_mul(1_099_511_628_211u64);
    }
    hash
}

pub fn emit_probe(domain: &str, key: &str, val: &str) {
    let Some(cfg) = get_cfg() else {
        return;
    };
    if !cfg.probe.enabled {
        return;
    }
    let _errno_guard = ErrnoRestorer::new();

    let h = hash_probe_domain_key(domain, key);

    let should_log = {
        let mut guard = lock_or_recover(&PROBE_DEDUP);
        let set = guard.get_or_insert_with(HashSet::new);
        set.len() < 1500 && set.insert(h)
    };
    if !should_log {
        return;
    }

    let stack = capture_caller_chain(2, 4);
    let line = format!(
        "[PROBE][{}][{}] {} => {} @@ {}",
        cfg.pkg_name, domain, key, val, stack
    );
    write_direct_log_line(ANDROID_LOG_WARN, &line);
}

// ============================================================================
// 100% 异步信号安全 (Async-Signal-Safe) Native 崩溃捕获
// 绝不分配堆内存、不持 Mutex、不调用 dladdr/_Unwind_Backtrace/logcat
// ============================================================================
const SEGV_ACCERR_CODE: libc::c_int = 2;

struct CrashSigactionSlot {
    ready: AtomicBool,
    sa: UnsafeCell<libc::sigaction>,
}

// SAFETY: `sa` is written strictly once before `ready.store(true, Release)`, and only read in the
// signal handler after `ready.load(Acquire)` is observed true.
unsafe impl Sync for CrashSigactionSlot {}

impl CrashSigactionSlot {
    const fn empty() -> Self {
        Self {
            ready: AtomicBool::new(false),
            // SAFETY: `libc::sigaction` is a C ABI struct of integer/pointer fields; all-zero is
            // valid as an unpopulated placeholder until written before `ready` becomes `true`.
            sa: UnsafeCell::new(unsafe { std::mem::zeroed() }),
        }
    }
}

static OLD_SIGSEGV: CrashSigactionSlot = CrashSigactionSlot::empty();
static OLD_SIGABRT: CrashSigactionSlot = CrashSigactionSlot::empty();
static OLD_SIGBUS: CrashSigactionSlot = CrashSigactionSlot::empty();
static OLD_SIGILL: CrashSigactionSlot = CrashSigactionSlot::empty();
static OLD_SIGFPE: CrashSigactionSlot = CrashSigactionSlot::empty();

static CRASH_VIA_SIGCHAIN: AtomicBool = AtomicBool::new(false);
static CRASH_HANDLER_TID: AtomicI32 = AtomicI32::new(0);

const CRASH_PKG_CAP: usize = 128;
static CRASH_PKG_BYTES: [AtomicU8; CRASH_PKG_CAP] = [const { AtomicU8::new(0) }; CRASH_PKG_CAP];
static CRASH_PKG_LEN: AtomicUsize = AtomicUsize::new(0);

fn get_old_crash_slot(sig: libc::c_int) -> Option<&'static CrashSigactionSlot> {
    match sig {
        libc::SIGSEGV => Some(&OLD_SIGSEGV),
        libc::SIGABRT => Some(&OLD_SIGABRT),
        libc::SIGBUS => Some(&OLD_SIGBUS),
        libc::SIGILL => Some(&OLD_SIGILL),
        libc::SIGFPE => Some(&OLD_SIGFPE),
        _ => None,
    }
}

const fn crash_sig_name(sig: libc::c_int) -> &'static [u8] {
    match sig {
        libc::SIGSEGV => b"SIGSEGV",
        libc::SIGABRT => b"SIGABRT",
        libc::SIGBUS => b"SIGBUS",
        libc::SIGILL => b"SIGILL",
        libc::SIGFPE => b"SIGFPE",
        _ => b"SIGNAL",
    }
}

pub struct AsyncSafeBuf<'a> {
    buf: &'a mut [u8],
    pos: usize,
}

impl<'a> AsyncSafeBuf<'a> {
    pub fn new(buf: &'a mut [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.buf[..self.pos]
    }

    #[inline]
    pub fn put_byte(&mut self, b: u8) {
        if self.pos + 1 < self.buf.len() {
            self.buf[self.pos] = b;
            self.pos += 1;
        }
    }

    pub fn put_bytes(&mut self, s: &[u8]) {
        for &b in s {
            if b == 0 || self.pos + 1 >= self.buf.len() {
                break;
            }
            self.buf[self.pos] = b;
            self.pos += 1;
        }
    }

    pub fn put_dec(&mut self, v: i32) {
        if v < 0 {
            self.put_byte(b'-');
            let uv = (-(v as i64)) as u32;
            self.put_udec(uv);
        } else {
            self.put_udec(v as u32);
        }
    }

    pub fn put_udec(&mut self, mut v: u32) {
        let mut tmp = [0u8; 16];
        let mut n = 0usize;
        loop {
            tmp[n] = b'0' + (v % 10) as u8;
            n += 1;
            v /= 10;
            if v == 0 || n >= tmp.len() {
                break;
            }
        }
        while n > 0 {
            n -= 1;
            self.put_byte(tmp[n]);
        }
    }

    pub fn put_hex(&mut self, mut v: usize) {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        self.put_bytes(b"0x");
        let mut tmp = [0u8; 20];
        let mut n = 0usize;
        loop {
            tmp[n] = HEX[v & 0xF];
            n += 1;
            v >>= 4;
            if v == 0 || n >= tmp.len() {
                break;
            }
        }
        while n > 0 {
            n -= 1;
            self.put_byte(tmp[n]);
        }
    }
}

unsafe fn forward_crash_signal(
    sig: libc::c_int,
    info: *mut libc::siginfo_t,
    ucontext: *mut libc::c_void,
    slot: Option<&'static CrashSigactionSlot>,
) {
    if let Some(s) = slot
        && s.ready.load(Ordering::Acquire)
    {
        // SAFETY: `s.ready` was observed true with Acquire, so `s.sa` was fully written before
        // installation and is read-only hereafter.
        let prev = unsafe { &*s.sa.get() };
        let handler_val = prev.sa_sigaction;
        if (prev.sa_flags & libc::SA_SIGINFO) != 0 && handler_val != 0 {
            // SAFETY: `prev.sa_flags` has `SA_SIGINFO` and `handler_val` is non-null, matching
            // POSIX 3-argument signal handler signature.
            let fn_ptr: extern "C" fn(libc::c_int, *mut libc::siginfo_t, *mut libc::c_void) =
                unsafe { std::mem::transmute(handler_val) };
            fn_ptr(sig, info, ucontext);
            return;
        }
        if handler_val != 0 && handler_val != libc::SIG_DFL && handler_val != libc::SIG_IGN {
            // SAFETY: `handler_val` is a valid non-DFL/non-IGN 1-argument signal handler address.
            let fn_ptr: extern "C" fn(libc::c_int) = unsafe { std::mem::transmute(handler_val) };
            fn_ptr(sig);
            return;
        }
    }
    // SAFETY: restoring default handler and re-raising `sig` using async-signal-safe libc calls.
    unsafe {
        libc::signal(sig, libc::SIG_DFL);
        libc::raise(sig);
    }
}

extern "C" fn mirage_crash_signal_handler(
    sig: libc::c_int,
    info: *mut libc::siginfo_t,
    ucontext: *mut libc::c_void,
) {
    let saved_errno = get_errno();
    let prev_slot = get_old_crash_slot(sig);

    // SAFETY: if `info` is non-null, kernel/sigchain guarantees it points to a valid `siginfo_t`.
    let (si_code, fault_addr) = if let Some(inf) = unsafe { info.as_ref() } {
        // SAFETY: `si_addr()` reads the `siginfo_t` fault address field.
        let addr = unsafe { inf.si_addr() } as usize;
        (inf.si_code, addr)
    } else {
        (0, 0usize)
    };

    if !CRASH_VIA_SIGCHAIN.load(Ordering::Acquire)
        && sig == libc::SIGSEGV
        && !info.is_null()
        && (fault_addr < 0x1000 || (si_code == SEGV_ACCERR_CODE && (fault_addr & 0xFFF) == 0))
    {
        set_errno(saved_errno);
        // SAFETY: forwarding ART implicit null-check/safepoint SIGSEGV to previous handler.
        unsafe { forward_crash_signal(sig, info, ucontext, prev_slot) };
        return;
    }

    // SAFETY: `SYS_gettid` is async-signal-safe and returns the current thread ID.
    let cur_tid = unsafe { libc::syscall(libc::SYS_gettid) as i32 };
    let prev_tid = CRASH_HANDLER_TID.load(Ordering::Acquire);
    if prev_tid != 0 && prev_tid == cur_tid {
        // SAFETY: preventing same-thread re-entrant crash handler loop by resetting to SIG_DFL and re-raising.
        unsafe {
            libc::signal(sig, libc::SIG_DFL);
            libc::raise(sig);
        }
        return;
    }
    let claimed_logger = CRASH_HANDLER_TID
        .compare_exchange(0, cur_tid, Ordering::AcqRel, Ordering::Acquire)
        .is_ok();
    if !claimed_logger {
        // Another thread is concurrently inside the crash logger (e.g. recoverable ART/V8 SIGSEGV);
        // forward straight to the original handler without killing the process.
        set_errno(saved_errno);
        unsafe { forward_crash_signal(sig, info, ucontext, prev_slot) };
        return;
    }

    let mut crash_buf = [0u8; 512];
    let mut b = AsyncSafeBuf::new(&mut crash_buf);

    b.put_bytes(b"[PENDING_CRASH][");
    let pkg_len = CRASH_PKG_LEN.load(Ordering::Acquire).min(CRASH_PKG_CAP - 1);
    for slot in CRASH_PKG_BYTES.iter().take(pkg_len) {
        let ch = slot.load(Ordering::Relaxed);
        if ch == 0 {
            break;
        }
        b.put_byte(ch);
    }
    b.put_bytes(b"][");
    b.put_bytes(crash_sig_name(sig));
    b.put_bytes(b"] code=");
    b.put_dec(si_code);
    b.put_bytes(b" fault_addr=");
    b.put_hex(fault_addr);

    #[cfg(all(target_os = "android", target_arch = "aarch64"))]
    if !ucontext.is_null() {
        // SAFETY: kernel passes a valid `ucontext_t*` as the 3rd argument for `SA_SIGINFO`.
        let uc = unsafe { &*(ucontext as *const libc::ucontext_t) };
        b.put_bytes(b" pc=");
        b.put_hex(uc.uc_mcontext.pc as usize);
        b.put_bytes(b" sp=");
        b.put_hex(uc.uc_mcontext.sp as usize);
        b.put_bytes(b" lr=");
        b.put_hex(uc.uc_mcontext.regs[30] as usize);
    }

    #[cfg(all(target_os = "android", target_arch = "arm"))]
    if !ucontext.is_null() {
        // SAFETY: kernel passes a valid `ucontext_t*` as the 3rd argument for `SA_SIGINFO`.
        let uc = unsafe { &*(ucontext as *const libc::ucontext_t) };
        b.put_bytes(b" pc=");
        b.put_hex(uc.uc_mcontext.arm_pc as usize);
        b.put_bytes(b" sp=");
        b.put_hex(uc.uc_mcontext.arm_sp as usize);
        b.put_bytes(b" lr=");
        b.put_hex(uc.uc_mcontext.arm_lr as usize);
    }

    #[cfg(all(target_os = "android", target_arch = "x86_64"))]
    if !ucontext.is_null() {
        // SAFETY: kernel passes a valid `ucontext_t*` as the 3rd argument for `SA_SIGINFO`.
        let uc = unsafe { &*(ucontext as *const libc::ucontext_t) };
        b.put_bytes(b" pc=");
        b.put_hex(uc.uc_mcontext.gregs[libc::REG_RIP as usize] as usize);
        b.put_bytes(b" sp=");
        b.put_hex(uc.uc_mcontext.gregs[libc::REG_RSP as usize] as usize);
    }

    #[cfg(all(target_os = "android", target_arch = "x86"))]
    if !ucontext.is_null() {
        // SAFETY: kernel passes a valid `ucontext_t*` as the 3rd argument for `SA_SIGINFO`.
        let uc = unsafe { &*(ucontext as *const libc::ucontext_t) };
        b.put_bytes(b" pc=");
        b.put_hex(uc.uc_mcontext.gregs[libc::REG_EIP as usize] as usize);
        b.put_bytes(b" sp=");
        b.put_hex(uc.uc_mcontext.gregs[libc::REG_ESP as usize] as usize);
    }

    b.put_bytes(b" | Stack: raw_regs(async_safe)\n");

    let slice = b.as_bytes();
    let sock = PROBE_LOG_FD_RAW.load(Ordering::Acquire);
    if sock >= 0 && !slice.is_empty() {
        let len = slice.len();
        // SAFETY: `send` with `MSG_DONTWAIT | MSG_NOSIGNAL` is async-signal-safe and `slice` is stack-owned.
        let sent = unsafe {
            libc::send(
                sock,
                slice.as_ptr().cast(),
                len,
                libc::MSG_DONTWAIT | libc::MSG_NOSIGNAL,
            )
        };
        if sent < 0 {
            let err = get_errno();
            if err == libc::ENOTSOCK || err == libc::EBADF {
                // SAFETY: `write` is async-signal-safe fallback when `sock` is a pipe/file fd.
                let _ = unsafe { libc::write(sock, slice.as_ptr().cast(), len) };
            }
        }
    }

    CRASH_HANDLER_TID.store(0, Ordering::Release);
    set_errno(saved_errno);
    // SAFETY: chaining to the original signal handler captured during registration.
    unsafe { forward_crash_signal(sig, info, ucontext, prev_slot) };
}

type PfnSigaction =
    unsafe extern "C" fn(libc::c_int, *const libc::sigaction, *mut libc::sigaction) -> libc::c_int;

pub fn install_crash_signal_logger(pkg: &str) {
    let bytes = pkg.as_bytes();
    let copy_len = bytes.len().min(CRASH_PKG_CAP - 1);
    for (i, &b) in bytes.iter().take(copy_len).enumerate() {
        CRASH_PKG_BYTES[i].store(b, Ordering::Relaxed);
    }
    CRASH_PKG_BYTES[copy_len].store(0, Ordering::Relaxed);
    CRASH_PKG_LEN.store(copy_len, Ordering::Release);

    // SAFETY: probing whether ART's `libsigchain.so` is already loaded in process without triggering load.
    let sc_h = unsafe {
        libc::dlopen(
            c"libsigchain.so".as_ptr(),
            libc::RTLD_NOW | libc::RTLD_NOLOAD,
        )
    };
    let sc_sym = if !sc_h.is_null() {
        // SAFETY: `sc_h` is a valid loaded library handle from `dlopen(RTLD_NOLOAD)`.
        unsafe { libc::dlsym(sc_h, c"sigaction".as_ptr()) }
    } else {
        std::ptr::null_mut()
    };

    let fn_sa: PfnSigaction = if !sc_sym.is_null() {
        CRASH_VIA_SIGCHAIN.store(true, Ordering::Release);
        // SAFETY: `libsigchain.so`'s `sigaction` symbol conforms to POSIX `sigaction` C ABI.
        unsafe { std::mem::transmute::<*mut libc::c_void, PfnSigaction>(sc_sym) }
    } else {
        CRASH_VIA_SIGCHAIN.store(false, Ordering::Release);
        libc::sigaction
    };

    // SAFETY: `libc::sigaction` is a C ABI struct initialized cleanly via `zeroed()` and `sigemptyset()`.
    let mut sa: libc::sigaction = unsafe { std::mem::zeroed() };
    sa.sa_sigaction = mirage_crash_signal_handler as *const () as libc::sighandler_t;
    // SAFETY: `&mut sa.sa_mask` is a valid `sigset_t` inside `sa`.
    unsafe { libc::sigemptyset(&mut sa.sa_mask) };
    sa.sa_flags = libc::SA_SIGINFO | libc::SA_ONSTACK;

    for sig in [
        libc::SIGSEGV,
        libc::SIGABRT,
        libc::SIGBUS,
        libc::SIGILL,
        libc::SIGFPE,
    ] {
        if let Some(slot) = get_old_crash_slot(sig) {
            // SAFETY: `slot.sa` is exclusively written here before `slot.ready` is set to true,
            // and `sa` is a valid `libc::sigaction` structure.
            let rc = unsafe { fn_sa(sig, &sa, slot.sa.get()) };
            if rc == 0 {
                slot.ready.store(true, Ordering::Release);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_sanitize_flight_field() {
        assert_eq!(sanitize_flight_field("a|b\nc\td\r"), "a/b c d ");
        assert_eq!(sanitize_flight_field("ok\x01test"), "oktest");
    }

    #[test]
    fn test_async_safe_buf() {
        let mut raw = [0u8; 64];
        let mut b = AsyncSafeBuf::new(&mut raw);
        b.put_bytes(b"sig=");
        b.put_dec(-11);
        b.put_bytes(b" addr=");
        b.put_hex(0xdeadbeef);
        assert_eq!(b.as_bytes(), b"sig=-11 addr=0xdeadbeef");
    }

    #[test]
    fn test_hash_probe_domain_key_matches_fnv1a() {
        assert_eq!(
            hash_probe_domain_key("GLES", "GL_VENDOR"),
            crate::mirage_config::hash_str("GLES:GL_VENDOR")
        );
        assert_eq!(
            hash_probe_domain_key("", "ro.product.model"),
            crate::mirage_config::hash_str(":ro.product.model")
        );
    }
}

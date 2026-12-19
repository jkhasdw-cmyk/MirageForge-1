// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2025-2026 jjh138792
// MirageForge: https://github.com/jjh138792/MirageForge

use crate::mirage_config::ErrnoRestorer;
use std::collections::HashSet;
use std::ffi::CStr;
use std::sync::atomic::{AtomicBool, AtomicPtr, Ordering};
use std::sync::{Mutex, TryLockError};

pub struct GotPatchSpec {
    pub symbol: &'static CStr,
    pub replacement: *const (),
    pub orig_slot: Option<&'static AtomicPtr<()>>,
}

#[derive(Debug, Clone, Copy)]
pub struct ElfAddrRange {
    pub start: usize,
    pub end: usize,
}

const DT_NULL: usize = 0;
const DT_PLTRELSZ: usize = 2;
const DT_STRTAB: usize = 5;
const DT_SYMTAB: usize = 6;
const DT_RELA: usize = 7;
const DT_RELASZ: usize = 8;
const DT_REL: usize = 17;
const DT_RELSZ: usize = 18;
const DT_PLTREL: usize = 20;
const DT_JMPREL: usize = 23;

const PF_X: u32 = 1 << 0;
const PF_W: u32 = 1 << 1;
const PF_R: u32 = 1 << 2;

#[cfg(target_pointer_width = "64")]
#[repr(C)]
struct ElfDyn {
    d_tag: i64,
    d_val: u64,
}

#[cfg(target_pointer_width = "32")]
#[repr(C)]
struct ElfDyn {
    d_tag: i32,
    d_val: u32,
}

#[cfg(target_pointer_width = "64")]
#[repr(C)]
struct ElfSym {
    st_name: u32,
    st_info: u8,
    st_other: u8,
    st_shndx: u16,
    st_value: u64,
    st_size: u64,
}

#[cfg(target_pointer_width = "32")]
#[repr(C)]
struct ElfSym {
    st_name: u32,
    st_value: u32,
    st_size: u32,
    st_info: u8,
    st_other: u8,
    st_shndx: u16,
}

#[cfg(target_pointer_width = "64")]
#[repr(C)]
struct ElfRela {
    r_offset: u64,
    r_info: u64,
    r_addend: i64,
}

#[cfg(target_pointer_width = "32")]
#[repr(C)]
struct ElfRela {
    r_offset: u32,
    r_info: u32,
    r_addend: i32,
}

#[cfg(target_pointer_width = "64")]
#[repr(C)]
struct ElfRel {
    r_offset: u64,
    r_info: u64,
}

#[cfg(target_pointer_width = "32")]
#[repr(C)]
struct ElfRel {
    r_offset: u32,
    r_info: u32,
}

static DIRECT_GOT_BASES: Mutex<Option<HashSet<usize>>> = Mutex::new(None);
static DIRECT_GOT_RESCAN_PENDING: AtomicBool = AtomicBool::new(false);
static GOT_MPROTECT_MTX: Mutex<()> = Mutex::new(());

pub fn direct_got_bases_count() -> u32 {
    match DIRECT_GOT_BASES.lock() {
        Ok(g) => g.as_ref().map(|s| s.len() as u32).unwrap_or(0),
        Err(p) => p.into_inner().as_ref().map(|s| s.len() as u32).unwrap_or(0),
    }
}

/// 基于内存中已有的 PT_GNU_RELRO / PT_LOAD 推算槽位原始页权限，零文件 I/O。
unsafe fn infer_slot_prot_from_phdr(
    info: &libc::dl_phdr_info,
    slot_addr: usize,
    page_sz: usize,
) -> libc::c_int {
    if info.dlpi_phdr.is_null() || info.dlpi_phnum == 0 {
        return libc::PROT_READ | libc::PROT_WRITE;
    }
    let base = info.dlpi_addr as usize;
    // SAFETY: `info.dlpi_phdr` and `info.dlpi_phnum` are provided by `dl_iterate_phdr` and point
    // to a valid array of `dlpi_phnum` `ElfW(Phdr)` entries in memory.
    let phdrs = unsafe { std::slice::from_raw_parts(info.dlpi_phdr, info.dlpi_phnum as usize) };

    for ph in phdrs {
        if ph.p_type == libc::PT_GNU_RELRO {
            let rs = base.wrapping_add(ph.p_vaddr as usize) & !(page_sz - 1);
            let re = base
                .wrapping_add(ph.p_vaddr as usize)
                .wrapping_add(ph.p_memsz as usize)
                .wrapping_add(page_sz - 1)
                & !(page_sz - 1);
            if slot_addr >= rs && slot_addr < re {
                return libc::PROT_READ;
            }
        }
    }
    for ph in phdrs {
        if ph.p_type == libc::PT_LOAD {
            let ls = base.wrapping_add(ph.p_vaddr as usize);
            let le = ls.wrapping_add(ph.p_memsz as usize);
            if slot_addr >= ls && slot_addr < le {
                let mut p = 0;
                if (ph.p_flags & PF_R) != 0 {
                    p |= libc::PROT_READ;
                }
                if (ph.p_flags & PF_W) != 0 {
                    p |= libc::PROT_WRITE;
                }
                if (ph.p_flags & PF_X) != 0 {
                    p |= libc::PROT_EXEC;
                }
                return if p != 0 {
                    p
                } else {
                    libc::PROT_READ | libc::PROT_WRITE
                };
            }
        }
    }
    libc::PROT_READ | libc::PROT_WRITE
}

unsafe fn write_got_slot_fast(
    info: &libc::dl_phdr_info,
    slot_addr: usize,
    replacement: *const (),
    orig_slot: Option<&'static AtomicPtr<()>>,
    page_sz: usize,
) -> bool {
    if slot_addr == 0 || replacement.is_null() {
        return false;
    }
    if !slot_addr.is_multiple_of(std::mem::align_of::<AtomicPtr<()>>()) {
        return false;
    }
    // SAFETY: `slot_addr` comes from a validated GOT/PLT relocation (`r_offset` + `base`) inside
    // an active ELF segment in `dl_iterate_phdr`, aligned to pointer size. `AtomicPtr<()>` has
    // identical layout and alignment to a pointer slot.
    let slot_atomic = unsafe { &*(slot_addr as *const AtomicPtr<()>) };
    let cur = slot_atomic.load(Ordering::Acquire);
    let rep_mut = replacement.cast_mut();
    if cur == rep_mut {
        return false;
    }

    if let Some(orig) = orig_slot
        && !cur.is_null()
    {
        let _ = orig.compare_exchange(
            std::ptr::null_mut(),
            cur,
            Ordering::Release,
            Ordering::Acquire,
        );
    }

    let page_start = slot_addr & !(page_sz - 1);
    // SAFETY: `info` is the valid phdr descriptor for this loaded ELF.
    let orig_prot = unsafe { infer_slot_prot_from_phdr(info, slot_addr, page_sz) };
    let need_mprotect = (orig_prot & libc::PROT_WRITE) == 0;

    let _mprot_guard = match GOT_MPROTECT_MTX.lock() {
        Ok(g) => g,
        Err(p) => p.into_inner(),
    };

    if need_mprotect {
        // SAFETY: `page_start` is page-aligned and `page_sz` is one system page covering `slot_addr`.
        let rc = unsafe {
            libc::mprotect(
                page_start as *mut libc::c_void,
                page_sz,
                libc::PROT_READ | libc::PROT_WRITE,
            )
        };
        if rc != 0 {
            return false;
        }
    }

    slot_atomic.store(rep_mut, Ordering::Release);

    if need_mprotect {
        // SAFETY: restoring the original page protection inferred from ELF PT_GNU_RELRO/PT_LOAD.
        unsafe {
            libc::mprotect(page_start as *mut libc::c_void, page_sz, orig_prot);
        }
    }
    true
}

#[inline]
const fn is_got_reloc_type(r_type: u32) -> bool {
    #[cfg(target_arch = "aarch64")]
    {
        r_type == 1026 || r_type == 1025 // R_AARCH64_JUMP_SLOT | R_AARCH64_GLOB_DAT
    }
    #[cfg(target_arch = "arm")]
    {
        r_type == 22 || r_type == 21 // R_ARM_JUMP_SLOT | R_ARM_GLOB_DAT
    }
    #[cfg(target_arch = "x86_64")]
    {
        r_type == 7 || r_type == 6 // R_X86_64_JUMP_SLOT | R_X86_64_GLOB_DAT
    }
    #[cfg(target_arch = "x86")]
    {
        r_type == 7 || r_type == 6 // R_386_JMP_SLOT | R_386_GLOB_DAT
    }
    #[cfg(not(any(
        target_arch = "aarch64",
        target_arch = "arm",
        target_arch = "x86_64",
        target_arch = "x86"
    )))]
    {
        let _ = r_type;
        false
    }
}

unsafe fn elf_hits_app_exec_whitelist(
    info: &libc::dl_phdr_info,
    ranges: &[ElfAddrRange],
    page_sz: usize,
) -> bool {
    if ranges.is_empty() || info.dlpi_addr == 0 || info.dlpi_phdr.is_null() {
        return false;
    }
    let base = info.dlpi_addr as usize;
    // SAFETY: `info.dlpi_phdr` and `info.dlpi_phnum` are valid for this loaded ELF object.
    let phdrs = unsafe { std::slice::from_raw_parts(info.dlpi_phdr, info.dlpi_phnum as usize) };
    for ph in phdrs {
        if ph.p_type != libc::PT_LOAD || (ph.p_flags & PF_X) == 0 || ph.p_memsz == 0 {
            continue;
        }
        let seg_start = base.wrapping_add(ph.p_vaddr as usize) & !(page_sz - 1);
        let seg_end = base
            .wrapping_add(ph.p_vaddr as usize)
            .wrapping_add(ph.p_memsz as usize);
        for r in ranges {
            if seg_start < r.end && seg_end > r.start {
                return true;
            }
        }
    }
    false
}

#[inline]
pub fn is_embedded_protected_app_engine_str(name: &str) -> bool {
    name.contains("libflutter") || name.contains("libimpeller") || name.contains("libpairipcore")
}

unsafe fn is_embedded_protected_app_engine(dlpi_name: *const libc::c_char) -> bool {
    if dlpi_name.is_null() {
        return false;
    }
    // SAFETY: `dlpi_name` when non-null is guaranteed NUL-terminated by `dl_iterate_phdr`.
    let name = unsafe { CStr::from_ptr(dlpi_name) }.to_string_lossy();
    is_embedded_protected_app_engine_str(&name)
}

struct DirectGotIterateCtx<'a> {
    specs: &'a [GotPatchSpec],
    app_ranges: &'a [ElfAddrRange],
    page_sz: usize,
    char_mask: [u64; 2],
    patched_slots: u32,
    visited_bases: &'a mut HashSet<usize>,
}

#[inline]
fn mask_has_byte(mask: [u64; 2], c: u8) -> bool {
    if c >= 128 {
        return false;
    }
    ((mask[(c >> 6) as usize] >> (c & 63)) & 1) != 0
}

extern "C" fn direct_got_phdr_cb(
    info_ptr: *mut libc::dl_phdr_info,
    _size: libc::size_t,
    data: *mut libc::c_void,
) -> libc::c_int {
    if info_ptr.is_null() || data.is_null() {
        return 0;
    }
    // SAFETY: `info_ptr` is provided by `dl_iterate_phdr` and `data` points to `DirectGotIterateCtx`
    // residing on the stack of `apply_direct_got_patches_all`.
    let info = unsafe { &*info_ptr };
    // SAFETY: single-threaded synchronous callback from `dl_iterate_phdr`.
    let ctx = unsafe { &mut *(data as *mut DirectGotIterateCtx<'_>) };

    if info.dlpi_addr == 0 || info.dlpi_phdr.is_null() {
        return 0;
    }
    // SAFETY: `info` and `ctx.app_ranges` are valid for the callback duration.
    if !unsafe { elf_hits_app_exec_whitelist(info, ctx.app_ranges, ctx.page_sz) } {
        return 0;
    }
    // SAFETY: `info.dlpi_name` is either null or NUL-terminated.
    if unsafe { is_embedded_protected_app_engine(info.dlpi_name) } {
        return 0;
    }

    let base = info.dlpi_addr as usize;
    if !ctx.visited_bases.insert(base) {
        return 0;
    }

    // SAFETY: `info.dlpi_phdr` has `info.dlpi_phnum` entries.
    let phdrs = unsafe { std::slice::from_raw_parts(info.dlpi_phdr, info.dlpi_phnum as usize) };
    let mut dyn_ptr: *const ElfDyn = std::ptr::null();
    for ph in phdrs {
        if ph.p_type == libc::PT_DYNAMIC {
            dyn_ptr = base.wrapping_add(ph.p_vaddr as usize) as *const ElfDyn;
            break;
        }
    }
    if dyn_ptr.is_null() {
        return 0;
    }

    let mut symtab: *const ElfSym = std::ptr::null();
    let mut strtab: *const u8 = std::ptr::null();
    let mut jmprel: usize = 0;
    let mut pltrelsz: usize = 0;
    #[cfg(target_pointer_width = "64")]
    let mut pltrel_type: usize = DT_RELA;
    #[cfg(target_pointer_width = "32")]
    let mut pltrel_type: usize = DT_REL;
    let mut rela_tbl: usize = 0;
    let mut rela_sz: usize = 0;
    let mut rel_tbl: usize = 0;
    let mut rel_sz: usize = 0;

    let resolve_dyn_ptr = |val: usize| -> usize {
        if val == 0 {
            0
        } else if val >= base {
            val
        } else {
            base.wrapping_add(val)
        }
    };

    for idx in 0..4096usize {
        // SAFETY: iterating `PT_DYNAMIC` entries up to `DT_NULL`.
        let d = unsafe { &*dyn_ptr.add(idx) };
        let tag = d.d_tag as usize;
        if tag == DT_NULL {
            break;
        }
        let val = d.d_val as usize;
        match tag {
            DT_SYMTAB => symtab = resolve_dyn_ptr(val) as *const ElfSym,
            DT_STRTAB => strtab = resolve_dyn_ptr(val) as *const u8,
            DT_JMPREL => jmprel = resolve_dyn_ptr(val),
            DT_PLTRELSZ => pltrelsz = val,
            DT_PLTREL => pltrel_type = val,
            DT_RELA => rela_tbl = resolve_dyn_ptr(val),
            DT_RELASZ => rela_sz = val,
            DT_REL => rel_tbl = resolve_dyn_ptr(val),
            DT_RELSZ => rel_sz = val,
            _ => {}
        }
    }

    if symtab.is_null() || strtab.is_null() {
        return 0;
    }

    let mut try_patch_entry = |sym_idx: u32, r_type: u32, r_offset: usize| {
        if sym_idx == 0 || !is_got_reloc_type(r_type) {
            return;
        }
        // SAFETY: `sym_idx` comes from an in-bounds ELF relocation referencing `DT_SYMTAB` and
        // `st_name` is an offset into `DT_STRTAB`.
        let st_name = unsafe { (*symtab.add(sym_idx as usize)).st_name } as usize;
        // SAFETY: `strtab.add(st_name)` points to a NUL-terminated symbol name in `DT_STRTAB`.
        let name_ptr = unsafe { strtab.add(st_name) };
        // SAFETY: reading the first byte of the NUL-terminated symbol name for fast bitmap filter.
        let c0 = unsafe { *name_ptr };
        if !mask_has_byte(ctx.char_mask, c0) {
            return;
        }
        // SAFETY: `name_ptr` is a valid NUL-terminated ELF dynamic symbol string.
        let sym_cstr = unsafe { CStr::from_ptr(name_ptr.cast()) };
        for spec in ctx.specs {
            if sym_cstr == spec.symbol {
                let slot_addr = base.wrapping_add(r_offset);
                // SAFETY: `slot_addr` is the relocated GOT/PLT entry inside this ELF.
                if unsafe {
                    write_got_slot_fast(
                        info,
                        slot_addr,
                        spec.replacement,
                        spec.orig_slot,
                        ctx.page_sz,
                    )
                } {
                    ctx.patched_slots += 1;
                }
                break;
            }
        }
    };

    let scan_rela = |tbl: usize, sz: usize, try_patch: &mut dyn FnMut(u32, u32, usize)| {
        let elem = std::mem::size_of::<ElfRela>();
        if tbl == 0 || sz < elem {
            return;
        }
        let cnt = sz / elem;
        // SAFETY: `tbl` and `sz` originate from `DT_JMPREL`/`DT_RELA` + `DT_PLTRELSZ`/`DT_RELASZ`.
        let arr = unsafe { std::slice::from_raw_parts(tbl as *const ElfRela, cnt) };
        for ent in arr {
            #[cfg(target_pointer_width = "64")]
            let (sym_idx, r_type) = ((ent.r_info >> 32) as u32, (ent.r_info & 0xFFFF_FFFF) as u32);
            #[cfg(target_pointer_width = "32")]
            let (sym_idx, r_type) = (ent.r_info >> 8, ent.r_info & 0xFF);
            try_patch(sym_idx, r_type, ent.r_offset as usize);
        }
    };

    let scan_rel = |tbl: usize, sz: usize, try_patch: &mut dyn FnMut(u32, u32, usize)| {
        let elem = std::mem::size_of::<ElfRel>();
        if tbl == 0 || sz < elem {
            return;
        }
        let cnt = sz / elem;
        // SAFETY: `tbl` and `sz` originate from `DT_JMPREL`/`DT_REL` + `DT_PLTRELSZ`/`DT_RELSZ`.
        let arr = unsafe { std::slice::from_raw_parts(tbl as *const ElfRel, cnt) };
        for ent in arr {
            #[cfg(target_pointer_width = "64")]
            let (sym_idx, r_type) = ((ent.r_info >> 32) as u32, (ent.r_info & 0xFFFF_FFFF) as u32);
            #[cfg(target_pointer_width = "32")]
            let (sym_idx, r_type) = (ent.r_info >> 8, ent.r_info & 0xFF);
            try_patch(sym_idx, r_type, ent.r_offset as usize);
        }
    };

    if jmprel != 0 && pltrelsz > 0 {
        if pltrel_type == DT_RELA {
            scan_rela(jmprel, pltrelsz, &mut try_patch_entry);
        } else if pltrel_type == DT_REL {
            scan_rel(jmprel, pltrelsz, &mut try_patch_entry);
        }
    }
    if rela_tbl != 0 && rela_sz > 0 {
        scan_rela(rela_tbl, rela_sz, &mut try_patch_entry);
    }
    if rel_tbl != 0 && rel_sz > 0 {
        scan_rel(rel_tbl, rel_sz, &mut try_patch_entry);
    }

    0
}

pub fn apply_direct_got_patches_all(specs: &[GotPatchSpec], app_ranges: &[ElfAddrRange]) -> u32 {
    if specs.is_empty() || app_ranges.is_empty() {
        return 0;
    }
    let _errno_guard = ErrnoRestorer::new();

    let mut guard = match DIRECT_GOT_BASES.try_lock() {
        Ok(g) => g,
        Err(TryLockError::Poisoned(p)) => p.into_inner(),
        Err(TryLockError::WouldBlock) => {
            DIRECT_GOT_RESCAN_PENDING.store(true, Ordering::Release);
            return 0;
        }
    };
    let visited_bases = guard.get_or_insert_with(HashSet::new);

    // SAFETY: `sysconf(_SC_PAGESIZE)` is always safe to call.
    let psz_raw = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
    let page_sz = if psz_raw > 0 && (psz_raw as usize).is_power_of_two() {
        psz_raw as usize
    } else {
        4096
    };

    let mut char_mask = [0u64; 2];
    for spec in specs {
        if let Some(&c0) = spec.symbol.to_bytes().first()
            && c0 < 128
        {
            char_mask[(c0 >> 6) as usize] |= 1u64 << (c0 & 63);
        }
    }

    let mut total_patched = 0u32;
    loop {
        DIRECT_GOT_RESCAN_PENDING.store(false, Ordering::Release);
        let mut ctx = DirectGotIterateCtx {
            specs,
            app_ranges,
            page_sz,
            char_mask,
            patched_slots: 0,
            visited_bases,
        };

        // SAFETY: `direct_got_phdr_cb` is an `extern "C"` callback and `&mut ctx` remains valid on the
        // stack throughout the synchronous `dl_iterate_phdr` traversal.
        unsafe {
            libc::dl_iterate_phdr(
                Some(direct_got_phdr_cb),
                (&mut ctx as *mut DirectGotIterateCtx<'_>).cast(),
            );
        }
        total_patched = total_patched.saturating_add(ctx.patched_slots);
        if !DIRECT_GOT_RESCAN_PENDING.swap(false, Ordering::AcqRel) {
            break;
        }
    }

    total_patched
}

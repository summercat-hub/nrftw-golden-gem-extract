#![allow(non_snake_case, non_camel_case_types, dead_code)]

mod proxy;

use core::ffi::{c_char, c_void, CStr};
use core::ptr;
use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::fs::OpenOptions;
use std::io::Write;
use std::path::PathBuf;
use std::sync::{Mutex, OnceLock};
use std::time::Duration;

// ============================================================================
// Win32 FFI (zero external crates)
// ============================================================================

const DLL_PROCESS_ATTACH: u32 = 1;
const PAGE_EXECUTE_READWRITE: u32 = 0x40;
const MEM_COMMIT: u32 = 0x1000;
const MEM_RESERVE: u32 = 0x2000;
const MEM_FREE: u32 = 0x10000;

#[repr(C)]
struct MEMORY_BASIC_INFORMATION {
    BaseAddress: *mut c_void,
    AllocationBase: *mut c_void,
    AllocationProtect: u32,
    PartitionId: u16,
    _pad: u16,
    RegionSize: usize,
    State: u32,
    Protect: u32,
    Type: u32,
}

#[repr(C)]
struct MODULEINFO {
    lpBaseOfDll: *mut c_void,
    SizeOfImage: u32,
    EntryPoint: *mut c_void,
}

extern "system" {
    fn DisableThreadLibraryCalls(hLibModule: *mut c_void) -> i32;
    fn CreateThread(
        lpThreadAttributes: *mut c_void,
        dwStackSize: usize,
        lpStartAddress: unsafe extern "system" fn(*mut c_void) -> u32,
        lpParameter: *mut c_void,
        dwCreationFlags: u32,
        lpThreadId: *mut u32,
    ) -> *mut c_void;
    fn CloseHandle(hObject: *mut c_void) -> i32;
    fn GetModuleHandleW(lpModuleName: *const u16) -> *mut c_void;
    fn GetModuleFileNameW(hModule: *mut c_void, lpFilename: *mut u16, nSize: u32) -> u32;
    fn GetProcAddress(hModule: *mut c_void, lpProcName: *const u8) -> *mut c_void;
    fn GetCurrentProcess() -> *mut c_void;
    fn GetCurrentProcessId() -> u32;
    fn VirtualProtect(
        lpAddress: *mut c_void,
        dwSize: usize,
        flNewProtect: u32,
        lpflOldProtect: *mut u32,
    ) -> i32;
    fn VirtualAlloc(
        lpAddress: *mut c_void,
        dwSize: usize,
        flAllocationType: u32,
        flProtect: u32,
    ) -> *mut c_void;
    fn VirtualQuery(
        lpAddress: *const c_void,
        lpBuffer: *mut MEMORY_BASIC_INFORMATION,
        dwLength: usize,
    ) -> usize;
    fn FlushInstructionCache(hProcess: *mut c_void, lpBaseAddress: *const c_void, dwSize: usize) -> i32;
}

// ============================================================================
// Logging
// ============================================================================

static LOG_PATH: OnceLock<PathBuf> = OnceLock::new();
static LOG_LOCK: Mutex<()> = Mutex::new(());

fn init_log_path() -> PathBuf {
    let mut buf = [0u16; 1024];
    let len = unsafe { GetModuleFileNameW(ptr::null_mut(), buf.as_mut_ptr(), buf.len() as u32) } as usize;
    let exe = if len > 0 {
        PathBuf::from(String::from_utf16_lossy(&buf[..len]))
    } else {
        PathBuf::from(".")
    };
    let dir = exe.parent().map(|p| p.to_path_buf()).unwrap_or_else(|| PathBuf::from("."));
    dir.join("golden_gem_extract.log")
}

fn log_line(msg: &str) {
    let _g = LOG_LOCK.lock();
    let path = LOG_PATH.get_or_init(init_log_path);
    if let Ok(mut f) = OpenOptions::new().create(true).append(true).open(path) {
        let _ = writeln!(f, "{}", msg);
    }
}

fn reset_log() {
    let _g = LOG_LOCK.lock();
    let path = LOG_PATH.get_or_init(init_log_path);
    let _ = OpenOptions::new().create(true).write(true).truncate(true).open(path);
}

// ============================================================================
// IL2CPP C API types
// ============================================================================

type FnDomainGet = unsafe extern "C" fn() -> *mut c_void;
type FnDomainGetAssemblies = unsafe extern "C" fn(*mut c_void, *mut usize) -> *const *mut c_void;
type FnAssemblyGetImage = unsafe extern "C" fn(*mut c_void) -> *mut c_void;
type FnImageGetName = unsafe extern "C" fn(*mut c_void) -> *const c_char;
type FnClassFromName = unsafe extern "C" fn(*mut c_void, *const c_char, *const c_char) -> *mut c_void;
type FnClassGetParent = unsafe extern "C" fn(*mut c_void) -> *mut c_void;
type FnClassGetMethodFromName = unsafe extern "C" fn(*mut c_void, *const c_char, i32) -> *const c_void;
type FnClassGetFields = unsafe extern "C" fn(*mut c_void, *mut *mut c_void) -> *const c_void;
type FnFieldGetName = unsafe extern "C" fn(*const c_void) -> *const c_char;
type FnFieldGetType = unsafe extern "C" fn(*const c_void) -> *const c_void;
type FnFieldGetOffset = unsafe extern "C" fn(*const c_void) -> usize;
type FnFieldGetFlags = unsafe extern "C" fn(*const c_void) -> i32;
type FnTypeGetName = unsafe extern "C" fn(*const c_void) -> *const c_char;

struct Il2CppApi {
    domain_get: FnDomainGet,
    domain_get_assemblies: FnDomainGetAssemblies,
    assembly_get_image: FnAssemblyGetImage,
    image_get_name: FnImageGetName,
    class_from_name: FnClassFromName,
    class_get_parent: FnClassGetParent,
    class_get_method_from_name: FnClassGetMethodFromName,
    class_get_fields: FnClassGetFields,
    field_get_name: FnFieldGetName,
    field_get_type: FnFieldGetType,
    field_get_offset: FnFieldGetOffset,
    field_get_flags: FnFieldGetFlags,
    type_get_name: FnTypeGetName,
}

unsafe fn get_proc<T>(module: *mut c_void, name: &[u8]) -> Option<T> {
    let p = GetProcAddress(module, name.as_ptr());
    if p.is_null() {
        None
    } else {
        Some(core::mem::transmute_copy(&p))
    }
}

unsafe fn load_il2cpp_api(ga: *mut c_void) -> Option<Il2CppApi> {
    Some(Il2CppApi {
        domain_get: get_proc(ga, b"il2cpp_domain_get\0")?,
        domain_get_assemblies: get_proc(ga, b"il2cpp_domain_get_assemblies\0")?,
        assembly_get_image: get_proc(ga, b"il2cpp_assembly_get_image\0")?,
        image_get_name: get_proc(ga, b"il2cpp_image_get_name\0")?,
        class_from_name: get_proc(ga, b"il2cpp_class_from_name\0")?,
        class_get_parent: get_proc(ga, b"il2cpp_class_get_parent\0")?,
        class_get_method_from_name: get_proc(ga, b"il2cpp_class_get_method_from_name\0")?,
        class_get_fields: get_proc(ga, b"il2cpp_class_get_fields\0")?,
        field_get_name: get_proc(ga, b"il2cpp_field_get_name\0")?,
        field_get_type: get_proc(ga, b"il2cpp_field_get_type\0")?,
        field_get_offset: get_proc(ga, b"il2cpp_field_get_offset\0")?,
        field_get_flags: get_proc(ga, b"il2cpp_field_get_flags\0")?,
        type_get_name: get_proc(ga, b"il2cpp_type_get_name\0")?,
    })
}

// ============================================================================
// Hook state & callbacks
// ============================================================================

// Quantum.ItemRarity enum (verified from GameAssembly.dll Build 37072):
// Common = 0, Rare = 1, Plagued = 2, Unique = 3
const ITEM_RARITY_COMMON: u8 = 0;
const ITEM_RARITY_UNIQUE: u8 = 3;

type FnGetRarity = unsafe extern "C" fn(*mut c_void, u64, *const c_void) -> u8;
type FnCanExtractGem = unsafe extern "C" fn(*mut c_void, u64, *const c_void) -> u8;
type FnGetItemData = unsafe extern "C" fn(*mut c_void, u64, *const c_void) -> *const u8;
type FnIsWeapon = unsafe extern "C" fn(*const u8, *const c_void) -> u8;

static ORIG_GET_RARITY: AtomicUsize = AtomicUsize::new(0);
static ORIG_CAN_EXTRACT_GEM: AtomicUsize = AtomicUsize::new(0);
static ORIG_GET_ITEM_DATA: AtomicUsize = AtomicUsize::new(0);
static ORIG_IS_WEAPON: AtomicUsize = AtomicUsize::new(0);
static ITEM_TYPE_OFFSET: AtomicUsize = AtomicUsize::new(0x20);
static LAST_UI_LOGGED_ENTITY: AtomicU64 = AtomicU64::new(0);
static LAST_CAN_EXTRACT_LOGGED_ENTITY: AtomicU64 = AtomicU64::new(0);

#[inline(always)]
unsafe fn should_treat_as_common_weapon(
    frame: *mut c_void,
    item_entity: u64,
    rarity: u8,
) -> (bool, *const u8) {
    if rarity != ITEM_RARITY_UNIQUE {
        return (false, ptr::null());
    }
    let get_item_data_addr = ORIG_GET_ITEM_DATA.load(Ordering::Acquire);
    let is_weapon_addr = ORIG_IS_WEAPON.load(Ordering::Acquire);
    if get_item_data_addr == 0 || is_weapon_addr == 0 {
        return (false, ptr::null());
    }
    let get_item_data: FnGetItemData = core::mem::transmute(get_item_data_addr);
    let is_weapon: FnIsWeapon = core::mem::transmute(is_weapon_addr);

    let item_data = get_item_data(frame, item_entity, ptr::null());
    if item_data.is_null() {
        return (false, ptr::null());
    }
    let off = ITEM_TYPE_OFFSET.load(Ordering::Acquire);
    let item_type_ptr = item_data.add(off);
    let weapon = is_weapon(item_type_ptr, ptr::null()) != 0;
    (weapon, item_data)
}

unsafe extern "C" fn hooked_get_rarity_sim(
    frame: *mut c_void,
    item_entity: u64,
    method_info: *const c_void,
) -> u8 {
    let orig: FnGetRarity = core::mem::transmute(ORIG_GET_RARITY.load(Ordering::Acquire));
    let rarity = orig(frame, item_entity, method_info);
    let (is_unique_weapon, item_data) = should_treat_as_common_weapon(frame, item_entity, rarity);
    if is_unique_weapon {
        log_line(&format!(
            "[Extract] Unique weapon preserved! entity=0x{:016X} itemData=0x{:X} -> returning Common(0) for TryRemoveGem",
            item_entity, item_data as usize
        ));
        return ITEM_RARITY_COMMON;
    }
    rarity
}

unsafe extern "C" fn hooked_get_rarity_ui(
    frame: *mut c_void,
    item_entity: u64,
    method_info: *const c_void,
) -> u8 {
    let orig: FnGetRarity = core::mem::transmute(ORIG_GET_RARITY.load(Ordering::Acquire));
    let rarity = orig(frame, item_entity, method_info);
    let (is_unique_weapon, item_data) = should_treat_as_common_weapon(frame, item_entity, rarity);
    if is_unique_weapon {
        let prev = LAST_UI_LOGGED_ENTITY.swap(item_entity, Ordering::Relaxed);
        if prev != item_entity {
            log_line(&format!(
                "[UI] Unique weapon recognized in VendorInfuseScreen (entity=0x{:016X} itemData=0x{:X}) -> showing Safe Separate mode",
                item_entity, item_data as usize
            ));
        }
        return ITEM_RARITY_COMMON;
    }
    rarity
}

unsafe extern "C" fn hooked_can_extract_gem(
    frame: *mut c_void,
    item_entity: u64,
    method_info: *const c_void,
) -> u8 {
    let orig_can: FnCanExtractGem = core::mem::transmute(ORIG_CAN_EXTRACT_GEM.load(Ordering::Acquire));
    let native = orig_can(frame, item_entity, method_info);
    if native != 0 {
        return native;
    }
    let orig_rarity: FnGetRarity = core::mem::transmute(ORIG_GET_RARITY.load(Ordering::Acquire));
    let rarity = orig_rarity(frame, item_entity, ptr::null());
    let (is_unique_weapon, item_data) = should_treat_as_common_weapon(frame, item_entity, rarity);
    if is_unique_weapon {
        let prev = LAST_CAN_EXTRACT_LOGGED_ENTITY.swap(item_entity, Ordering::Relaxed);
        if prev != item_entity {
            log_line(&format!(
                "[CanExtractGem] Allowing Unique weapon gem separation (entity=0x{:016X} itemData=0x{:X}) -> returning true(1)",
                item_entity, item_data as usize
            ));
        }
        return 1;
    }
    0
}

// ============================================================================
// PE helpers (.pdata exact function bounds & ±2GB relay allocation)
// ============================================================================

unsafe fn pe_image_size(base: usize) -> Option<usize> {
    let mz = *(base as *const u16);
    if mz != 0x5A4D {
        return None;
    }
    let e_lfanew = *((base + 0x3C) as *const u32) as usize;
    let pe_sig = *((base + e_lfanew) as *const u32);
    if pe_sig != 0x00004550 {
        return None;
    }
    let size_of_image = *((base + e_lfanew + 24 + 56) as *const u32) as usize;
    Some(size_of_image)
}

unsafe fn find_pdata_range(ga_base: usize, fn_addr: usize) -> Option<(usize, usize)> {
    let e_lfanew = *((ga_base + 0x3C) as *const u32) as usize;
    let opt_off = e_lfanew + 24;
    // DataDirectory[3] = IMAGE_DIRECTORY_ENTRY_EXCEPTION (offset 112 + 3*8 = 136 in PE32+)
    let pdata_rva = *((ga_base + opt_off + 112 + 24) as *const u32) as usize;
    let pdata_size = *((ga_base + opt_off + 112 + 28) as *const u32) as usize;
    if pdata_rva == 0 || pdata_size < 12 {
        return None;
    }
    let target_rva = fn_addr.checked_sub(ga_base)? as u32;
    let count = pdata_size / 12;
    let table = (ga_base + pdata_rva) as *const [u32; 3];
    // Binary search RUNTIME_FUNCTION table (sorted by BeginAddress)
    let mut lo = 0usize;
    let mut hi = count;
    while lo < hi {
        let mid = lo + (hi - lo) / 2;
        let entry = *table.add(mid);
        let begin = entry[0];
        let end = entry[1];
        if target_rva < begin {
            hi = mid;
        } else if target_rva >= end {
            lo = mid + 1;
        } else {
            return Some((ga_base + begin as usize, ga_base + end as usize));
        }
    }
    None
}

unsafe fn alloc_near_relay_page(ga_base: usize, ga_size: usize) -> Option<usize> {
    let gran: usize = 0x10000; // 64KB
    let max_dist: usize = 0x7000_0000; // well within ±2GB
    let start_search = (ga_base + ga_size + gran - 1) & !(gran - 1);
    let end_search = ga_base.saturating_add(max_dist);

    // Try above GameAssembly.dll first
    let mut addr = start_search;
    while addr < end_search {
        let mut mbi: MEMORY_BASIC_INFORMATION = core::mem::zeroed();
        let ret = VirtualQuery(
            addr as *const c_void,
            &mut mbi,
            core::mem::size_of::<MEMORY_BASIC_INFORMATION>(),
        );
        if ret == 0 {
            break;
        }
        if mbi.State == MEM_FREE && mbi.RegionSize >= 0x1000 {
            let aligned = ((mbi.BaseAddress as usize) + gran - 1) & !(gran - 1);
            if aligned >= mbi.BaseAddress as usize
                && aligned + 0x1000 <= (mbi.BaseAddress as usize) + mbi.RegionSize
            {
                let p = VirtualAlloc(
                    aligned as *mut c_void,
                    0x1000,
                    MEM_COMMIT | MEM_RESERVE,
                    PAGE_EXECUTE_READWRITE,
                );
                if !p.is_null() {
                    return Some(p as usize);
                }
            }
        }
        let next = (mbi.BaseAddress as usize).saturating_add(mbi.RegionSize.max(gran));
        if next <= addr {
            break;
        }
        addr = next;
    }

    // Fallback: try below GameAssembly.dll
    let low_limit = ga_base.saturating_sub(max_dist).max(0x1000_0000);
    let mut cur = ga_base & !(gran - 1);
    while cur > low_limit + gran {
        cur -= gran;
        let mut mbi: MEMORY_BASIC_INFORMATION = core::mem::zeroed();
        let ret = VirtualQuery(
            cur as *const c_void,
            &mut mbi,
            core::mem::size_of::<MEMORY_BASIC_INFORMATION>(),
        );
        if ret == 0 {
            break;
        }
        if mbi.State == MEM_FREE && mbi.RegionSize >= 0x1000 {
            let p = VirtualAlloc(
                cur as *mut c_void,
                0x1000,
                MEM_COMMIT | MEM_RESERVE,
                PAGE_EXECUTE_READWRITE,
            );
            if !p.is_null() {
                return Some(p as usize);
            }
        }
    }
    None
}

unsafe fn write_jmp_relay(slot: usize, target: usize) {
    // ff 25 00 00 00 00 <8-byte target>
    let dst = slot as *mut u8;
    *dst.add(0) = 0xFF;
    *dst.add(1) = 0x25;
    *dst.add(2) = 0x00;
    *dst.add(3) = 0x00;
    *dst.add(4) = 0x00;
    *dst.add(5) = 0x00;
    ptr::write_unaligned(dst.add(6) as *mut u64, target as u64);
    FlushInstructionCache(GetCurrentProcess(), dst as *const c_void, 14);
}

unsafe fn find_e8_calls_to(fn_begin: usize, fn_end: usize, target_addr: usize) -> Vec<usize> {
    let mut hits = Vec::new();
    if fn_end <= fn_begin + 5 {
        return hits;
    }
    let slice = core::slice::from_raw_parts(fn_begin as *const u8, fn_end - fn_begin);
    for i in 0..=(slice.len() - 5) {
        if slice[i] == 0xE8 {
            let rel = i32::from_le_bytes([slice[i + 1], slice[i + 2], slice[i + 3], slice[i + 4]]);
            let call_ip = fn_begin + i;
            let dest = ((call_ip + 5) as isize).wrapping_add(rel as isize) as usize;
            if dest == target_addr {
                hits.push(call_ip);
            }
        }
    }
    hits
}

unsafe fn patch_e8_call(call_ip: usize, new_target: usize) -> Result<(), String> {
    let next_ip = call_ip + 5;
    let delta = (new_target as isize) - (next_ip as isize);
    if delta < i32::MIN as isize || delta > i32::MAX as isize {
        return Err(format!("delta 0x{:X} out of rel32 range", delta));
    }
    let disp_ptr = (call_ip + 1) as *mut c_void;
    let mut old_prot: u32 = 0;
    if VirtualProtect(disp_ptr, 4, PAGE_EXECUTE_READWRITE, &mut old_prot) == 0 {
        return Err("VirtualProtect(RWX) failed".to_string());
    }
    ptr::write_unaligned(disp_ptr as *mut i32, delta as i32);
    let mut tmp: u32 = 0;
    VirtualProtect(disp_ptr, 4, old_prot, &mut tmp);
    FlushInstructionCache(GetCurrentProcess(), call_ip as *const c_void, 5);
    Ok(())
}

// ============================================================================
// Method & field resolution helpers
// ============================================================================

unsafe fn resolve_method_ptr(
    api: &Il2CppApi,
    img: *mut c_void,
    ns: &[u8],
    cls_name: &[u8],
    method_name: &[u8],
    arg_count: i32,
    ga_base: usize,
    ga_size: usize,
) -> Result<usize, String> {
    let klass = (api.class_from_name)(
        img,
        ns.as_ptr() as *const c_char,
        cls_name.as_ptr() as *const c_char,
    );
    if klass.is_null() {
        return Err(format!(
            "class not found: {}.{}",
            CStr::from_ptr(ns.as_ptr() as *const c_char).to_string_lossy(),
            CStr::from_ptr(cls_name.as_ptr() as *const c_char).to_string_lossy()
        ));
    }
    let minfo = (api.class_get_method_from_name)(klass, method_name.as_ptr() as *const c_char, arg_count);
    if minfo.is_null() {
        return Err(format!(
            "method not found: {}.{}::{}({})",
            CStr::from_ptr(ns.as_ptr() as *const c_char).to_string_lossy(),
            CStr::from_ptr(cls_name.as_ptr() as *const c_char).to_string_lossy(),
            CStr::from_ptr(method_name.as_ptr() as *const c_char).to_string_lossy(),
            arg_count
        ));
    }
    let p0 = *(minfo as *const usize);
    if p0 >= ga_base && p0 < ga_base + ga_size {
        return Ok(p0);
    }
    let p1 = *((minfo as usize + 8) as *const usize);
    if p1 >= ga_base && p1 < ga_base + ga_size {
        return Ok(p1);
    }
    Err(format!(
        "methodPointer outside GameAssembly: p0=0x{:X}, p1=0x{:X}",
        p0, p1
    ))
}

unsafe fn resolve_hero_item_type_offset(api: &Il2CppApi, quantum_img: *mut c_void) -> Option<usize> {
    let mut klass = (api.class_from_name)(
        quantum_img,
        b"Quantum\0".as_ptr() as *const c_char,
        b"HeroItemData\0".as_ptr() as *const c_char,
    );
    while !klass.is_null() {
        let mut iter: *mut c_void = ptr::null_mut();
        loop {
            let f = (api.class_get_fields)(klass, &mut iter);
            if f.is_null() {
                break;
            }
            // Skip static fields (FIELD_ATTRIBUTE_STATIC = 0x10)
            if ((api.field_get_flags)(f) & 0x10) != 0 {
                continue;
            }
            let ftype = (api.field_get_type)(f);
            if !ftype.is_null() {
                let tname_ptr = (api.type_get_name)(ftype);
                if !tname_ptr.is_null() {
                    let tname = CStr::from_ptr(tname_ptr).to_string_lossy();
                    if tname == "Quantum.ItemType" || tname.ends_with(".ItemType") {
                        let fname = CStr::from_ptr((api.field_get_name)(f)).to_string_lossy();
                        let off = (api.field_get_offset)(f);
                        log_line(&format!(
                            "[Inspect] Found ItemType field '{}' (type={}) at HeroItemData+0x{:X}",
                            fname, tname, off
                        ));
                        return Some(off);
                    }
                }
            }
        }
        klass = (api.class_get_parent)(klass);
    }
    None
}

// ============================================================================
// Main initialization worker thread
// ============================================================================

unsafe extern "system" fn init_thread(_param: *mut c_void) -> u32 {
    reset_log();
    log_line(&format!(
        "=== Golden Weapon Safe Gem Extract (v1.1.0) PID={} ===",
        GetCurrentProcessId()
    ));

    // 1. Wait for GameAssembly.dll
    let ga_name: Vec<u16> = "GameAssembly.dll\0".encode_utf16().collect();
    let mut ga: *mut c_void = ptr::null_mut();
    for _ in 0..600 {
        ga = GetModuleHandleW(ga_name.as_ptr());
        if !ga.is_null() {
            break;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    if ga.is_null() {
        log_line("[ERROR] Timed out waiting for GameAssembly.dll");
        return 1;
    }

    let ga_base = ga as usize;
    let ga_size = match pe_image_size(ga_base) {
        Some(s) => s,
        None => {
            log_line("[ERROR] Failed to parse GameAssembly.dll PE header");
            return 1;
        }
    };
    log_line(&format!(
        "[Env] GameAssembly.dll base=0x{:X} size=0x{:X}",
        ga_base, ga_size
    ));

    let api = match load_il2cpp_api(ga) {
        Some(a) => a,
        None => {
            log_line("[ERROR] Missing required il2cpp_* exports in GameAssembly.dll");
            return 1;
        }
    };

    // 2. Wait for IL2CPP domain & core game assemblies
    let mut img_quantum: *mut c_void = ptr::null_mut();
    let mut img_forsaken: *mut c_void = ptr::null_mut();

    for _ in 0..600 {
        let dom = (api.domain_get)();
        if !dom.is_null() {
            let mut count: usize = 0;
            let asms = (api.domain_get_assemblies)(dom, &mut count);
            if !asms.is_null() && count > 0 {
                for i in 0..count {
                    let asm = *asms.add(i);
                    if asm.is_null() {
                        continue;
                    }
                    let img = (api.assembly_get_image)(asm);
                    if img.is_null() {
                        continue;
                    }
                    let nptr = (api.image_get_name)(img);
                    if nptr.is_null() {
                        continue;
                    }
                    let name = CStr::from_ptr(nptr).to_string_lossy();
                    if name == "moon.quantum.forsaken.dll" {
                        img_quantum = img;
                    } else if name == "__forsaken.dll" {
                        img_forsaken = img;
                    }
                }
                if !img_quantum.is_null() && !img_forsaken.is_null() {
                    log_line(&format!(
                        "[IL2CPP] Domain ready (assemblies={}) quantum=0x{:X} forsaken=0x{:X}",
                        count, img_quantum as usize, img_forsaken as usize
                    ));
                    break;
                }
            }
        }
        std::thread::sleep(Duration::from_millis(100));
    }

    if img_quantum.is_null() || img_forsaken.is_null() {
        log_line("[ERROR] Timed out waiting for game assemblies");
        return 1;
    }

    // 3. Resolve helper functions
    let get_rarity = match resolve_method_ptr(
        &api, img_quantum, b"Quantum\0", b"ItemsAPI\0", b"GetRarity\0", 2, ga_base, ga_size,
    ) {
        Ok(p) => p,
        Err(e) => { log_line(&format!("[ERROR] {}", e)); return 1; }
    };
    let can_extract_gem = match resolve_method_ptr(
        &api, img_quantum, b"Quantum\0", b"VendorAPI\0", b"CanExtractGem\0", 2, ga_base, ga_size,
    ) {
        Ok(p) => p,
        Err(e) => { log_line(&format!("[ERROR] {}", e)); return 1; }
    };
    let get_item_data = match resolve_method_ptr(
        &api, img_quantum, b"Quantum\0", b"ItemsAPI\0", b"GetItemData\0", 2, ga_base, ga_size,
    ) {
        Ok(p) => p,
        Err(e) => { log_line(&format!("[ERROR] {}", e)); return 1; }
    };
    let is_weapon = match resolve_method_ptr(
        &api, img_quantum, b"Quantum\0", b"ItemTypeExtensions\0", b"IsWeapon\0", 1, ga_base, ga_size,
    ) {
        Ok(p) => p,
        Err(e) => { log_line(&format!("[ERROR] {}", e)); return 1; }
    };

    ORIG_GET_RARITY.store(get_rarity, Ordering::Release);
    ORIG_CAN_EXTRACT_GEM.store(can_extract_gem, Ordering::Release);
    ORIG_GET_ITEM_DATA.store(get_item_data, Ordering::Release);
    ORIG_IS_WEAPON.store(is_weapon, Ordering::Release);

    if let Some(off) = resolve_hero_item_type_offset(&api, img_quantum) {
        ITEM_TYPE_OFFSET.store(off, Ordering::Release);
    } else {
        log_line("[WARN] HeroItemData.ItemType field not found by reflection; using verified offset 0x20");
        ITEM_TYPE_OFFSET.store(0x20, Ordering::Release);
    }

    log_line(&format!(
        "[Resolve] GetRarity=RVA 0x{:X}, CanExtractGem=RVA 0x{:X}, GetItemData=RVA 0x{:X}, IsWeapon=RVA 0x{:X}",
        get_rarity - ga_base,
        can_extract_gem - ga_base,
        get_item_data - ga_base,
        is_weapon - ga_base
    ));

    // 4. Resolve the surgical target call sites (4 GetRarity + 3 CanExtractGem = 7 sites)
    #[derive(Clone, Copy)]
    enum HookKind {
        RaritySim,
        RarityUi,
        CanExtractGem,
    }

    struct TargetSpec {
        label: &'static str,
        img: *mut c_void,
        ns: &'static [u8],
        cls: &'static [u8],
        method: &'static [u8],
        args: i32,
        callee: usize,
        callee_name: &'static str,
        kind: HookKind,
    }

    let specs = [
        TargetSpec {
            label: "VendorAPI::RequestExtractGem",
            img: img_quantum,
            ns: b"Quantum\0",
            cls: b"VendorAPI\0",
            method: b"RequestExtractGem\0",
            args: 4,
            callee: get_rarity,
            callee_name: "GetRarity",
            kind: HookKind::RaritySim,
        },
        TargetSpec {
            label: "VendorAPI::RequestExtractGem",
            img: img_quantum,
            ns: b"Quantum\0",
            cls: b"VendorAPI\0",
            method: b"RequestExtractGem\0",
            args: 4,
            callee: can_extract_gem,
            callee_name: "CanExtractGem",
            kind: HookKind::CanExtractGem,
        },
        TargetSpec {
            label: "VendorInfuseScreen::OnUpdateActiveScreen",
            img: img_forsaken,
            ns: b"Moon.Forsaken\0",
            cls: b"VendorInfuseScreen\0",
            method: b"OnUpdateActiveScreen\0",
            args: 1,
            callee: get_rarity,
            callee_name: "GetRarity",
            kind: HookKind::RarityUi,
        },
        TargetSpec {
            label: "VendorInfuseScreen::OnUpdateActiveScreen",
            img: img_forsaken,
            ns: b"Moon.Forsaken\0",
            cls: b"VendorInfuseScreen\0",
            method: b"OnUpdateActiveScreen\0",
            args: 1,
            callee: can_extract_gem,
            callee_name: "CanExtractGem",
            kind: HookKind::CanExtractGem,
        },
        TargetSpec {
            label: "VendorInfuseScreen::SelectGem",
            img: img_forsaken,
            ns: b"Moon.Forsaken\0",
            cls: b"VendorInfuseScreen\0",
            method: b"SelectGem\0",
            args: 1,
            callee: get_rarity,
            callee_name: "GetRarity",
            kind: HookKind::RarityUi,
        },
        TargetSpec {
            label: "VendorInfuseScreen::StartStateGemManipulation",
            img: img_forsaken,
            ns: b"Moon.Forsaken\0",
            cls: b"VendorInfuseScreen\0",
            method: b"StartStateGemManipulation\0",
            args: 1,
            callee: get_rarity,
            callee_name: "GetRarity",
            kind: HookKind::RarityUi,
        },
        TargetSpec {
            label: "VendorInfuseScreen::StartStateGemManipulation",
            img: img_forsaken,
            ns: b"Moon.Forsaken\0",
            cls: b"VendorInfuseScreen\0",
            method: b"StartStateGemManipulation\0",
            args: 1,
            callee: can_extract_gem,
            callee_name: "CanExtractGem",
            kind: HookKind::CanExtractGem,
        },
    ];

    // Pre-validate EVERY site BEFORE patching a single byte!
    let mut planned: Vec<(&'static str, &'static str, usize, HookKind)> = Vec::new();
    for s in &specs {
        let fn_addr = match resolve_method_ptr(&api, s.img, s.ns, s.cls, s.method, s.args, ga_base, ga_size) {
            Ok(p) => p,
            Err(e) => {
                log_line(&format!("[ERROR] {}: {} -> aborting safely (vanilla untouched)", s.label, e));
                return 1;
            }
        };
        let (begin, end) = match find_pdata_range(ga_base, fn_addr) {
            Some(r) => r,
            None => {
                log_line(&format!(
                    "[ERROR] {}: no .pdata range for RVA 0x{:X} -> aborting safely",
                    s.label,
                    fn_addr - ga_base
                ));
                return 1;
            }
        };
        let hits = find_e8_calls_to(begin, end, s.callee);
        log_line(&format!(
            "[Scan] {} [RVA 0x{:X}..0x{:X}] -> {} {} call site(s)",
            s.label,
            begin - ga_base,
            end - ga_base,
            hits.len(),
            s.callee_name
        ));
        if hits.len() != 1 {
            log_line(&format!(
                "[ERROR] Expected exactly 1 {} call in {}, found {} -> aborting safely (vanilla untouched)",
                s.callee_name,
                s.label,
                hits.len()
            ));
            return 1;
        }
        planned.push((s.label, s.callee_name, hits[0], s.kind));
    }

    // 5. Allocate ±2GB executable relay page and install 3 jump relays
    let relay_page = match alloc_near_relay_page(ga_base, ga_size) {
        Some(p) => p,
        None => {
            log_line("[ERROR] Failed to allocate executable relay page within ±2GB of GameAssembly.dll");
            return 1;
        }
    };
    let relay_sim = relay_page;
    let relay_ui = relay_page + 0x20;
    let relay_can_extract = relay_page + 0x40;
    write_jmp_relay(relay_sim, hooked_get_rarity_sim as *const () as usize);
    write_jmp_relay(relay_ui, hooked_get_rarity_ui as *const () as usize);
    write_jmp_relay(relay_can_extract, hooked_can_extract_gem as *const () as usize);
    log_line(&format!(
        "[Relay] Allocated relay page at 0x{:X} (sim=0x{:X}, ui=0x{:X}, canExtract=0x{:X})",
        relay_page, relay_sim, relay_ui, relay_can_extract
    ));

    // 6. Patch all 7 call sites atomically
    for (label, callee_name, call_ip, kind) in &planned {
        let target_relay = match kind {
            HookKind::RaritySim => relay_sim,
            HookKind::RarityUi => relay_ui,
            HookKind::CanExtractGem => relay_can_extract,
        };
        match patch_e8_call(*call_ip, target_relay) {
            Ok(()) => {
                log_line(&format!(
                    "[Patch] OK {} ({}) call at RVA 0x{:X} -> relay 0x{:X}",
                    label,
                    callee_name,
                    call_ip - ga_base,
                    target_relay
                ));
            }
            Err(e) => {
                log_line(&format!("[ERROR] Failed patching {} ({}): {}", label, callee_name, e));
                return 1;
            }
        }
    }

    log_line("[READY] Golden Weapon Safe Gem Extract v1.1.0 active! (7/7 sites patched, gold cost untouched)");
    0
}

// ============================================================================
// DllMain
// ============================================================================

fn is_target_game_process() -> bool {
    let mut buf = [0u16; 1024];
    let len = unsafe { GetModuleFileNameW(ptr::null_mut(), buf.as_mut_ptr(), buf.len() as u32) } as usize;
    if len == 0 {
        return false;
    }
    let exe = String::from_utf16_lossy(&buf[..len]).to_ascii_lowercase();
    exe.ends_with("norestforthewicked.exe")
}

#[no_mangle]
pub unsafe extern "system" fn DllMain(
    hinst: *mut c_void,
    reason: u32,
    _reserved: *mut c_void,
) -> i32 {
    if reason == DLL_PROCESS_ATTACH {
        DisableThreadLibraryCalls(hinst);
        if !proxy::init_real_winhttp() {
            return 0;
        }
        if is_target_game_process() {
            let h = CreateThread(ptr::null_mut(), 0, init_thread, ptr::null_mut(), 0, ptr::null_mut());
            if !h.is_null() {
                CloseHandle(h);
            }
        }
    }
    1
}

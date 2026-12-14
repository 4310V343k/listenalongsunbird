use std::{
    ffi::c_void,
    ptr, slice,
    sync::atomic::{AtomicPtr, Ordering},
};

#[repr(C)]
pub struct SunbirdApi {
    version: u32,
    context: usize,
    log: unsafe extern "C" fn(usize, u32, *const u8, usize),
    hook: unsafe extern "C" fn(usize, *mut c_void, *mut c_void, *mut *mut c_void) -> i32,
}

impl SunbirdApi {
    fn log(&self, level: u32, msg: &str) {
        unsafe { (self.log)(self.context, level, msg.as_ptr(), msg.len()) };
    }
}

#[link(name = "kernel32")]
unsafe extern "system" {
    fn GetModuleHandleW(name: *const u16) -> *mut u8;
}

#[repr(C)]
struct SyncArgs {
    slice_ptr: usize,
    slice_len: usize,
    flag_ptr: *mut u8,
}

type PollFn = unsafe extern "C" fn(*mut u8, *mut u8, *mut u8);
type SyncFn = unsafe extern "C" fn(*mut c_void, usize, *mut SyncArgs, usize) -> *mut c_void;

static ORIG_HTTP: AtomicPtr<c_void> = AtomicPtr::new(ptr::null_mut());
static ORIG_SYNC: AtomicPtr<c_void> = AtomicPtr::new(ptr::null_mut());

unsafe extern "C" fn detour_http(out_poll: *mut u8, state: *mut u8, waker: *mut u8) {
    let orig: PollFn = unsafe { std::mem::transmute(ORIG_HTTP.load(Ordering::Acquire)) };
    unsafe { orig(out_poll, state, waker) };

    if !out_poll.is_null() {
        let tag = unsafe { out_poll.cast::<u64>().read() };
        if tag != 0xFFFF_FFFF_FFFF_FFFE {
            let status_ptr = unsafe { out_poll.cast::<u16>().add(52) };
            if unsafe { status_ptr.read() } == 403 {
                unsafe { status_ptr.write(200) }; // nuh uh
            }
        }
    }
}

unsafe extern "C" fn detour_sync(
    sret: *mut c_void,
    arg2: usize,
    args: *mut SyncArgs,
    arg4: usize,
) -> *mut c_void {
    unsafe {
        if !args.is_null() && !(*args).flag_ptr.is_null() {
            *(*args).flag_ptr = 1; // is_premium = true
        }
        let orig: SyncFn = std::mem::transmute(ORIG_SYNC.load(Ordering::Acquire));
        orig(sret, arg2, args, arg4)
    }
}

unsafe fn text_range(base: *const u8) -> (usize, usize) {
    unsafe {
        let e_lfanew = base.add(0x3C).cast::<u32>().read_unaligned() as usize;
        let nt = base.add(e_lfanew);
        let num_sec = nt.add(0x06).cast::<u16>().read_unaligned() as usize;
        let opt_size = nt.add(0x14).cast::<u16>().read_unaligned() as usize;
        let sec_hdr = nt.add(0x18 + opt_size);

        for i in 0..num_sec {
            let s = sec_hdr.add(i * 40);
            if slice::from_raw_parts(s, 5) == b".text" {
                let vsize = s.add(0x08).cast::<u32>().read_unaligned() as usize;
                let vaddr = s.add(0x0C).cast::<u32>().read_unaligned() as usize;
                return (vaddr, vsize);
            }
        }
        (0, 0)
    }
}

fn resolve_call(base: *const u8, call_site: *const u8) -> usize {
    let rel = unsafe { call_site.add(1).cast::<i32>().read_unaligned() } as isize;
    let target = (call_site as isize).wrapping_add(5).wrapping_add(rel) as usize;
    target.wrapping_sub(base as usize)
}

unsafe fn find_rvas(base: *const u8) -> Option<[usize; 2]> {
    let (text_vaddr, text_vsize) = unsafe { text_range(base) };
    if text_vsize == 0 {
        return None;
    }
    let text = unsafe { slice::from_raw_parts(base.add(text_vaddr), text_vsize) };

    // 1. RVA_HTTP_POLL: перед `cmp r13w, 191h` (401) стоит вызов `call RVA_HTTP_POLL`
    const PAT_HTTP_MARKER: &[u8] = &[0x66, 0x41, 0x81, 0xFD, 0x91, 0x01, 0x0F, 0x84];
    let marker_pos = text.windows(PAT_HTTP_MARKER.len()).position(|w| w == PAT_HTTP_MARKER)?;
    let search_start = marker_pos.saturating_sub(450);
    let mut http_rva = None;
    for i in search_start..marker_pos {
        if text[i] == 0xE8 && text.get(i + 5..i + 10) == Some(&[0x90, 0x48, 0x8B, 0x9D, 0xB0]) {
            let cand = resolve_call(base, unsafe { text.as_ptr().add(i) });
            if cand >= text_vaddr && cand < text_vaddr + text_vsize {
                http_rva = Some(cand);
                break;
            }
        }
    }

    // 2. RVA_SYNC_CALL: после проверки JSON string (0x8000000000000003) стоит вызов `call RVA_SYNC_CALL`
    const PAT_JSON_STR: &[u8] = &[0x48, 0xB9, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x80];
    let mut sync_rva = None;
    for (pos, w) in text.windows(PAT_JSON_STR.len()).enumerate() {
        if w == PAT_JSON_STR {
            let end = (pos + 160).min(text.len().saturating_sub(10));
            for i in pos..end {
                if text[i] == 0xE8 && text.get(i + 5..i + 9) == Some(&[0x90, 0x48, 0x8B, 0x85]) {
                    let cand = resolve_call(base, unsafe { text.as_ptr().add(i) });
                    if cand >= text_vaddr && cand + 8 <= text_vaddr + text_vsize {
                        let fn_bytes = unsafe { slice::from_raw_parts(base.add(cand), 8) };
                        if fn_bytes == [0x56, 0x48, 0x83, 0xEC, 0x30, 0x4D, 0x89, 0xC1] {
                            sync_rva = Some(cand);
                            break;
                        }
                    }
                }
            }
            if sync_rva.is_some() {
                break;
            }
        }
    }

    Some([http_rva?, sync_rva?])
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn sunbird_native_init(api: *const SunbirdApi) -> i32 {
    let Some(api) = (unsafe { api.as_ref() }) else { return 1 };
    if api.version != 1 { return 2; }

    let base = unsafe { GetModuleHandleW(ptr::null()) };
    if base.is_null() { return 3; }

    let Some(rvas) = (unsafe { find_rvas(base) }) else {
        api.log(0, "Failed to locate Spotify hooks");
        return 4;
    };

    unsafe {
        let http_ptr = base.add(rvas[0]) as *mut c_void;
        let sync_ptr = base.add(rvas[1]) as *mut c_void;

        if (api.hook)(api.context, http_ptr, detour_http as *mut c_void, ORIG_HTTP.as_ptr()) != 0 {
            api.log(0, "Failed to hook HTTP_POLL");
            return 5;
        }
        if (api.hook)(api.context, sync_ptr, detour_sync as *mut c_void, ORIG_SYNC.as_ptr()) != 0 {
            api.log(0, "Failed to hook SYNC_CALL");
            return 6;
        }
    }

    api.log(2, &format!("Spotify Listen Along active (+0x{:x}, +0x{:x})", rvas[0], rvas[1]));
    0
}

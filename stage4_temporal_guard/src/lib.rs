// Generation-tagged handle guard.
//
// C++ owns the buffers; the Rust side keeps a fixed 256-slot table mapping a
// handle {slot, generation, len} to a live pointer. Free or realloc bumps the
// slot's generation, so an old handle fails with PARSE_STALE_HANDLE before
// any dereference. The table lives in Rust so the check and the dereference
// sit on the same side of the boundary.
//
// Known gaps: one global Mutex serialises lookups, the 32-bit generation wraps
// after 2^32 reuses of a slot, and any raw pointer escaping through another
// API bypasses the table. See docs/RESEARCH_NOTES.md.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, OnceLock};

use rust_core::{
    parse_in_place, Field, ParseResult, StrSlice, PARSE_BAD_ARGUMENT, PARSE_LIMIT_EXCEEDED,
    PARSE_OK, PARSE_STALE_HANDLE,
};

pub const MAX_SLOTS: usize = 256;

#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct CSbHandle {
    pub slot: u32,
    pub generation: u32,
    pub len: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct CSbSlice4 {
    pub off: u32,
    pub len: u32,
    pub present: u8,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct CSbField4 {
    pub name: CSbSlice4,
    pub value: CSbSlice4,
}

#[repr(C)]
pub struct CSbOut4 {
    pub status: i32,
    pub method: CSbSlice4,
    pub target: CSbSlice4,
    pub has_query: u8,
    pub query_off: u32,
    pub query_len: u32,
    pub headers: *mut CSbField4,
    pub header_count: u32,
    pub params: *mut CSbField4,
    pub param_count: u32,
    pub finds: *mut CSbSlice4,
    pub find_count: u32,
}

/// One slot of the table. `active` distinguishes a free slot from a live one.
struct Slot {
    ptr: *mut u8,
    cap: usize,
    len: usize,
    generation: u32,
    active: bool,
}

// SAFETY: access to the table is serialised by TABLE's Mutex; the pointer is
// only dereferenced while the lock is held and the slot is checked live.
unsafe impl Send for Slot {}

struct Table {
    slots: Vec<Slot>,
}

impl Table {
    fn new() -> Self {
        let mut slots = Vec::with_capacity(MAX_SLOTS);
        for _ in 0..MAX_SLOTS {
            slots.push(Slot { ptr: std::ptr::null_mut(), cap: 0, len: 0, generation: 0, active: false });
        }
        Table { slots }
    }

    /// Register `ptr[0..len]` (allocation size `cap`) in a free slot. Returns
    /// the new handle, or `PARSE_LIMIT_EXCEEDED` if all slots are live.
    fn insert(&mut self, ptr: *mut u8, cap: usize, len: usize) -> Result<CSbHandle, i32> {
        for (i, s) in self.slots.iter_mut().enumerate() {
            if !s.active {
                // 0 never matches: a zeroed handle must not resolve to slot 0.
                s.generation = s.generation.wrapping_add(1);
                if s.generation == 0 {
                    s.generation = 1;
                }
                s.ptr = ptr;
                s.cap = cap;
                s.len = len;
                s.active = true;
                return Ok(CSbHandle { slot: i as u32, generation: s.generation, len: len as u32 });
            }
        }
        Err(PARSE_LIMIT_EXCEEDED)
    }

    /// Validate handle generation and bounds against the live slot. Returns the
    /// slot index, or an error status.
    fn resolve(&self, h: &CSbHandle) -> Result<usize, i32> {
        let idx = h.slot as usize;
        if idx >= self.slots.len() {
            return Err(PARSE_STALE_HANDLE);
        }
        let s = &self.slots[idx];
        if !s.active || s.generation != h.generation || h.generation == 0 {
            return Err(PARSE_STALE_HANDLE);
        }
        if h.len as usize > s.len || s.len > s.cap {
            return Err(PARSE_BAD_ARGUMENT); // len out of sync with the live buffer
        }
        Ok(idx)
    }

    /// Retires the slot and bumps its generation. The buffer stays with C++.
    fn invalidate(&mut self, h: &CSbHandle) -> Result<(), i32> {
        let idx = self.resolve(h)?;
        let s = &mut self.slots[idx];
        s.active = false;
        s.generation = s.generation.wrapping_add(1);
        if s.generation == 0 {
            s.generation = 1;
        }
        s.ptr = std::ptr::null_mut();
        s.len = 0;
        s.cap = 0;
        Ok(())
    }

}

fn table() -> &'static Mutex<Table> {
    static TABLE: OnceLock<Mutex<Table>> = OnceLock::new();
    TABLE.get_or_init(|| Mutex::new(Table::new()))
}

static PARSE_CALLS: AtomicU64 = AtomicU64::new(0);
static STALE_REJECTIONS: AtomicU64 = AtomicU64::new(0);

#[no_mangle]
pub extern "C" fn sb4_stats(out_calls: *mut u64, out_stale: *mut u64) {
    if !out_calls.is_null() {
        unsafe { *out_calls = PARSE_CALLS.load(Ordering::Relaxed) };
    }
    if !out_stale.is_null() {
        unsafe { *out_stale = STALE_REJECTIONS.load(Ordering::Relaxed) };
    }
}

/// Register an existing C++-owned buffer and return its handle.
///
/// # Safety
/// `ptr` must stay valid (not reallocated or freed) until `sb4_invalidate`.
#[no_mangle]
pub unsafe extern "C" fn sb4_register(ptr: *mut u8, cap: usize, len: usize, out: *mut CSbHandle) -> i32 {
    if out.is_null() || ptr.is_null() || len > cap || cap > u32::MAX as usize {
        return PARSE_BAD_ARGUMENT;
    }
    match table().lock() {
        Ok(mut t) => match t.insert(ptr, cap, len) {
            Ok(h) => {
                *out = h;
                0
            }
            Err(st) => st,
        },
        Err(_) => PARSE_BAD_ARGUMENT,
    }
}

/// Tell the table that the slot's pointer was reallocated to `new_ptr` with
/// `new_cap`, invalidating every handle issued before this call. This is the
/// operation that catches a Stage 2(a)-style UAF after `realloc`.
///
/// # Safety
/// `new_ptr` must be the result of reallocating the registered buffer.
#[no_mangle]
pub unsafe extern "C" fn sb4_realloc(
    old: *const CSbHandle,
    new_ptr: *mut u8,
    new_cap: usize,
    new_len: usize,
    out: *mut CSbHandle,
) -> i32 {
    if old.is_null() || out.is_null() || new_ptr.is_null() || new_len > new_cap {
        return PARSE_BAD_ARGUMENT;
    }
    let old_h = *old;
    let mut t = match table().lock() {
        Ok(t) => t,
        Err(_) => return PARSE_BAD_ARGUMENT,
    };
    // Retire the old generation (even if the address happens to be identical).
    let idx = match t.resolve(&old_h) {
        Ok(i) => i,
        Err(st) => return st,
    };
    {
        let s = &mut t.slots[idx];
        s.generation = s.generation.wrapping_add(1);
        if s.generation == 0 {
            s.generation = 1;
        }
        s.ptr = new_ptr;
        s.cap = new_cap;
        s.len = new_len;
        s.active = true;
        *out = CSbHandle { slot: idx as u32, generation: s.generation, len: new_len as u32 };
    }
    0
}

/// Retire a handle. Any subsequent call with it fails with PARSE_STALE_HANDLE.
///
/// # Safety
/// `h` must be a pointer to a handle previously issued for this slot.
#[no_mangle]
pub unsafe extern "C" fn sb4_invalidate(h: *const CSbHandle) -> i32 {
    if h.is_null() {
        return PARSE_BAD_ARGUMENT;
    }
    match table().lock() {
        Ok(mut t) => match t.invalidate(&*h) {
            Ok(()) => 0,
            Err(st) => st,
        },
        Err(_) => PARSE_BAD_ARGUMENT,
    }
}

/// Return the current length for a live handle, or `PARSE_STALE_HANDLE`.
///
/// # Safety
/// `h` must point to a handle (or a copy of one) issued by this library.
#[no_mangle]
pub unsafe extern "C" fn sb4_handle_len(h: *const CSbHandle, out_len: *mut u32) -> i32 {
    if h.is_null() || out_len.is_null() {
        return PARSE_BAD_ARGUMENT;
    }
    let hh = &*h;
    match table().lock() {
        Ok(t) => match t.resolve(hh) {
            Ok(idx) => {
                *out_len = t.slots[idx].len as u32;
                0
            }
            Err(st) => {
                STALE_REJECTIONS.fetch_add(1, Ordering::Relaxed);
                st
            }
        },
        Err(_) => PARSE_BAD_ARGUMENT,
    }
}

fn slice4(s: StrSlice) -> CSbSlice4 {
    CSbSlice4 { off: s.off, len: s.len, present: s.present }
}

fn field4(f: &Field) -> CSbField4 {
    CSbField4 { name: slice4(f.name), value: slice4(f.value) }
}

fn leak_boxed<T>(v: Vec<T>) -> (*mut T, u32) {
    if v.is_empty() {
        return (std::ptr::null_mut(), 0);
    }
    let len = v.len() as u32;
    (Box::into_raw(v.into_boxed_slice()) as *mut T, len)
}

unsafe fn reclaim_boxed<T>(ptr: *mut T, len: u32) {
    if !ptr.is_null() && len > 0 {
        drop(Box::from_raw(std::ptr::slice_from_raw_parts_mut(ptr, len as usize)));
    }
}

/// Parse the buffer referenced by `h` in place. `h.len` may be <= the slot's
/// registered length; a larger value or a stale generation returns an error
/// without dereferencing anything.
///
/// # Safety
/// `h` must point to a handle (or copy) issued by this library, `needle`
/// must be null or valid for `needle_len` bytes, `out` valid for writes.
#[no_mangle]
pub unsafe extern "C" fn sb4_parse(
    h: *const CSbHandle,
    needle: *const u8,
    needle_len: usize,
    out: *mut CSbOut4,
) -> i32 {
    if h.is_null() || out.is_null() || (needle.is_null() && needle_len != 0) {
        return PARSE_BAD_ARGUMENT;
    }
    let head = &mut *out;
    *head = CSbOut4 {
        status: PARSE_BAD_ARGUMENT,
        method: CSbSlice4 { off: 0, len: 0, present: 0 },
        target: CSbSlice4 { off: 0, len: 0, present: 0 },
        has_query: 0,
        query_off: 0,
        query_len: 0,
        headers: std::ptr::null_mut(),
        header_count: 0,
        params: std::ptr::null_mut(),
        param_count: 0,
        finds: std::ptr::null_mut(),
        find_count: 0,
    };
    let handle = *h;
    PARSE_CALLS.fetch_add(1, Ordering::Relaxed);

    // Resolve under the lock, then release before parsing. Safe only because
    // this prototype is single-threaded; a concurrent version would need a
    // per-slot refcount or epoch guard held across the parse.
    let (ptr, len): (*mut u8, usize) = {
        let t = match table().lock() {
            Ok(t) => t,
            Err(_) => return PARSE_BAD_ARGUMENT,
        };
        match t.resolve(&handle) {
            Ok(idx) => {
                let s = &t.slots[idx];
                (s.ptr, handle.len as usize)
            }
            Err(st) => {
                STALE_REJECTIONS.fetch_add(1, Ordering::Relaxed);
                head.status = st;
                return st;
            }
        }
    };

    let input: &mut [u8] = if len == 0 { &mut [] } else { std::slice::from_raw_parts_mut(ptr, len) };
    let nd: &[u8] = if needle_len == 0 { &[] } else { std::slice::from_raw_parts(needle, needle_len) };
    let r: ParseResult = parse_in_place(input, nd);
    head.status = r.status;
    if r.status != PARSE_OK {
        return r.status;
    }
    head.method = slice4(r.method);
    head.target = slice4(r.target);
    head.has_query = r.has_query;
    head.query_off = r.query_off;
    head.query_len = r.query_len;

    let headers: Vec<CSbField4> = r.headers.iter().map(field4).collect();
    let (hp, hl) = leak_boxed(headers);
    head.headers = hp;
    head.header_count = hl;
    let params: Vec<CSbField4> = r.params.iter().map(field4).collect();
    let (pp, pl) = leak_boxed(params);
    head.params = pp;
    head.param_count = pl;
    let finds: Vec<CSbSlice4> = r.finds.iter().map(|s| slice4(*s)).collect();
    let (fp, fl) = leak_boxed(finds);
    head.finds = fp;
    head.find_count = fl;

    r.status
}

/// Free the arrays inside `out`. Safe on zeroed or already-freed structs.
///
/// # Safety
/// `out` must be null or point to an `SbOut4` filled by `sb4_parse`.
#[no_mangle]
pub unsafe extern "C" fn sb4_out_free(out: *mut CSbOut4) {
    if out.is_null() {
        return;
    }
    let o = &mut *out;
    reclaim_boxed(o.headers, o.header_count);
    reclaim_boxed(o.params, o.param_count);
    reclaim_boxed(o.finds, o.find_count);
    o.headers = std::ptr::null_mut();
    o.header_count = 0;
    o.params = std::ptr::null_mut();
    o.param_count = 0;
    o.finds = std::ptr::null_mut();
    o.find_count = 0;
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    // Tests share the process-wide slot table, so they run one at a time.
    static TEST_LOCK: Mutex<()> = Mutex::new(());

    #[test]
    fn stale_after_invalidate() {
        let _guard = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let mut buf = b"GET / HTTP/1.1\r\n\r\n".to_vec();
        let mut h = CSbHandle { slot: 0, generation: 0, len: 0 };
        let st = unsafe { sb4_register(buf.as_mut_ptr(), buf.capacity(), buf.len(), &mut h) };
        assert_eq!(st, 0);
        let mut out: CSbOut4 = unsafe { std::mem::zeroed() };
        let st = unsafe { sb4_parse(&h, std::ptr::null(), 0, &mut out) };
        assert_eq!(st, PARSE_OK);
        unsafe { sb4_out_free(&mut out) };
        assert_eq!(unsafe { sb4_invalidate(&h) }, 0);
        let st = unsafe { sb4_parse(&h, std::ptr::null(), 0, &mut out) };
        assert_eq!(st, PARSE_STALE_HANDLE);
        // A different generation on the same slot is also rejected.
        let bad = CSbHandle { slot: h.slot, generation: h.generation.wrapping_add(2), len: h.len };
        assert_eq!(unsafe { sb4_parse(&bad, std::ptr::null(), 0, &mut out) }, PARSE_STALE_HANDLE);
    }

    #[test]
    fn realloc_invalidates_old_handle() {
        let _guard = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let mut buf = b"GET /a HTTP/1.1\r\nHost: x\r\n\r\n".to_vec();
        let mut h = CSbHandle { slot: 0, generation: 0, len: 0 };
        assert_eq!(unsafe { sb4_register(buf.as_mut_ptr(), buf.capacity(), buf.len(), &mut h) }, 0);
        // Simulate C++ reallocating into a new buffer.
        let mut buf2 = b"GET /b HTTP/1.1\r\nHost: y\r\n\r\n".to_vec();
        let mut h2 = CSbHandle { slot: 0, generation: 0, len: 0 };
        assert_eq!(
            unsafe { sb4_realloc(&h, buf2.as_mut_ptr(), buf2.capacity(), buf2.len(), &mut h2) },
            0
        );
        let mut out: CSbOut4 = unsafe { std::mem::zeroed() };
        assert_eq!(unsafe { sb4_parse(&h, std::ptr::null(), 0, &mut out) }, PARSE_STALE_HANDLE);
        assert_eq!(unsafe { sb4_parse(&h2, std::ptr::null(), 0, &mut out) }, PARSE_OK);
        unsafe { sb4_out_free(&mut out) };
        unsafe { sb4_invalidate(&h2) };
    }

    #[test]
    fn oversized_len_is_rejected() {
        let _guard = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let mut buf = b"GET / HTTP/1.1\r\n\r\n".to_vec();
        let mut h = CSbHandle { slot: 0, generation: 0, len: 0 };
        assert_eq!(unsafe { sb4_register(buf.as_mut_ptr(), buf.capacity(), buf.len(), &mut h) }, 0);
        let bad = CSbHandle { slot: h.slot, generation: h.generation, len: 9999 };
        let mut out: CSbOut4 = unsafe { std::mem::zeroed() };
        assert_eq!(unsafe { sb4_parse(&bad, std::ptr::null(), 0, &mut out) }, PARSE_BAD_ARGUMENT);
        unsafe { sb4_invalidate(&h) };
    }

    #[test]
    fn slot_exhaustion() {
        let _guard = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let mut buf = b"GET / HTTP/1.1\r\n\r\n".to_vec();
        let mut handles = Vec::new();
        for _ in 0..MAX_SLOTS {
            let mut h = CSbHandle { slot: 0, generation: 0, len: 0 };
            let last = unsafe { sb4_register(buf.as_mut_ptr(), buf.capacity(), buf.len(), &mut h) };
            assert_eq!(last, 0);
            handles.push(h);
        }
        let mut extra = CSbHandle { slot: 0, generation: 0, len: 0 };
        assert_eq!(
            unsafe { sb4_register(buf.as_mut_ptr(), buf.capacity(), buf.len(), &mut extra) },
            PARSE_LIMIT_EXCEEDED
        );
        for h in &handles {
            unsafe { sb4_invalidate(h) };
        }
        // Slot reuse after invalidation works and issues a new generation.
        let mut fresh = CSbHandle { slot: 0, generation: 0, len: 0 };
        assert_eq!(unsafe { sb4_register(buf.as_mut_ptr(), buf.capacity(), buf.len(), &mut fresh) }, 0);
        assert_ne!(fresh.generation, handles[0].generation);
        unsafe { sb4_invalidate(&fresh) };
    }
}

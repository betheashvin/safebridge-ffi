// Raw `extern "C"` boundary. C++ owns the input buffer; Rust receives a raw
// (ptr, len) pair and trusts it. Returned arrays are Rust boxed slices that
// must be released with sb_out_free / sb_owned_fields_free, not std::free.
// The bug demos in bug_repros/ use the view helpers below; sb_parse_in_place
// itself is safe for valid arguments.

use std::slice;

use rust_core::{
    parse_in_place, Field, ParseResult, StrSlice, PARSE_BAD_ARGUMENT, PARSE_INTERNAL_PANIC,
};

/// C mirror of `rust_core::StrSlice`. Layout matches `SbSlice` in
/// `include/safe_http_ffi.h`.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct CSbSlice {
    pub off: u32,
    pub len: u32,
    pub present: u8,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct CSbField {
    pub name: CSbSlice,
    pub value: CSbSlice,
}

/// C mirror of `SbOut`.
#[repr(C)]
pub struct CSbOut {
    pub status: i32,
    pub method: CSbSlice,
    pub target: CSbSlice,
    pub has_query: u8,
    pub query_off: u32,
    pub query_len: u32,
    pub headers: *mut CSbField,
    pub header_count: u32,
    pub query: *mut CSbField,
    pub query_count: u32,
    pub finds: *mut CSbSlice,
    pub find_count: u32,
}

/// Raw borrowed view handed to C++. Nothing ties `ptr` to the buffer lifetime.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct CSbBorrowedView {
    pub ptr: *const u8,
    pub len: usize,
}

impl CSbSlice {
    fn null() -> Self {
        CSbSlice { off: 0, len: 0, present: 0 }
    }
    fn from(s: StrSlice) -> Self {
        CSbSlice { off: s.off, len: s.len, present: s.present }
    }
}

fn field_to_c(f: &Field) -> CSbField {
    CSbField { name: CSbSlice::from(f.name), value: CSbSlice::from(f.value) }
}

/// Hands a Vec to C as a boxed slice with the exact allocation layout, so C
/// can carry just (ptr, len) and reclaim_boxed can rebuild it. Vec::from_raw_parts
/// would need the capacity, which is not available on the C side.
fn leak_boxed<T>(v: Vec<T>) -> (*mut T, usize) {
    if v.is_empty() {
        return (std::ptr::null_mut(), 0);
    }
    let boxed: Box<[T]> = v.into_boxed_slice();
    let len = boxed.len();
    (Box::into_raw(boxed) as *mut T, len)
}

/// Reclaim a pointer produced by `leak_boxed` using the Rust global allocator.
unsafe fn reclaim_boxed<T>(ptr: *mut T, len: usize) {
    if ptr.is_null() || len == 0 {
        return;
    }
    drop(Box::from_raw(std::ptr::slice_from_raw_parts_mut(ptr, len)));
}

/// Parse `buf[0..len]` in place. `needle` may be null when `needle_len == 0`.
/// On success `out` owns three Rust-allocated arrays; release them with
/// `sb_out_free`.
///
/// # Safety
/// `buf` must be valid for reads and writes of `len` bytes; `needle` valid
/// for reads of `needle_len` bytes; `out` valid for writes.
#[no_mangle]
pub unsafe extern "C" fn sb_parse_in_place(
    buf: *mut u8,
    len: usize,
    needle: *const u8,
    needle_len: usize,
    out: *mut CSbOut,
) -> i32 {
    if out.is_null() {
        return PARSE_BAD_ARGUMENT;
    }
    let head = &mut *out;
    *head = CSbOut {
        status: PARSE_BAD_ARGUMENT,
        method: CSbSlice::null(),
        target: CSbSlice::null(),
        has_query: 0,
        query_off: 0,
        query_len: 0,
        headers: std::ptr::null_mut(),
        header_count: 0,
        query: std::ptr::null_mut(),
        query_count: 0,
        finds: std::ptr::null_mut(),
        find_count: 0,
    };
    if len > u32::MAX as usize || (buf.is_null() && len != 0) || (needle.is_null() && needle_len != 0) {
        return PARSE_BAD_ARGUMENT;
    }
    // Zero-length inputs must not call from_raw_parts on a null pointer, so
    // empty slices are constructed explicitly.
    let input: &mut [u8] = if len == 0 { &mut [] } else { slice::from_raw_parts_mut(buf, len) };
    let query_needle: &[u8] =
        if needle_len == 0 { &[] } else { slice::from_raw_parts(needle, needle_len) };

    let r: ParseResult = parse_in_place(input, query_needle);
    head.status = r.status;
    head.method = CSbSlice::from(r.method);
    head.target = CSbSlice::from(r.target);
    head.has_query = r.has_query;
    head.query_off = r.query_off;
    head.query_len = r.query_len;
    if r.status != rust_core::PARSE_OK {
        return r.status;
    }

    let (hp, hl) = leak_boxed(r.headers.iter().map(field_to_c).collect::<Vec<_>>());
    head.headers = hp;
    head.header_count = hl as u32;
    let (qp, ql) = leak_boxed(r.params.iter().map(field_to_c).collect::<Vec<_>>());
    head.query = qp;
    head.query_count = ql as u32;
    let finds: Vec<CSbSlice> = r.finds.iter().map(|s| CSbSlice::from(*s)).collect();
    let (fp, fl) = leak_boxed(finds);
    head.finds = fp;
    head.find_count = fl as u32;
    r.status
}

/// Free the Rust-allocated arrays inside `out` and reset it. Safe to call
/// twice or on a zeroed `SbOut`.
///
/// # Safety
/// `out` must be null or point to a live `SbOut` produced by `sb_parse_in_place`.
#[no_mangle]
pub unsafe extern "C" fn sb_out_free(out: *mut CSbOut) {
    if out.is_null() {
        return;
    }
    let o = &mut *out;
    reclaim_boxed(o.headers, o.header_count as usize);
    reclaim_boxed(o.query, o.query_count as usize);
    reclaim_boxed(o.finds, o.find_count as usize);
    o.headers = std::ptr::null_mut();
    o.header_count = 0;
    o.query = std::ptr::null_mut();
    o.query_count = 0;
    o.finds = std::ptr::null_mut();
    o.find_count = 0;
}

/// Turn an offset/length slice inside `base` into a raw borrowed pointer.
///
/// # Safety
/// `base` must point to the buffer the slice was computed against.
#[no_mangle]
pub unsafe extern "C" fn sb_slice_view(base: *const u8, sl: *const CSbSlice, out: *mut CSbBorrowedView) -> i32 {
    if sl.is_null() || out.is_null() {
        return PARSE_BAD_ARGUMENT;
    }
    let s = *sl;
    if s.present == 0 {
        *out = CSbBorrowedView { ptr: std::ptr::null(), len: 0 };
        return 0;
    }
    if base.is_null() {
        return PARSE_BAD_ARGUMENT;
    }
    *out = CSbBorrowedView { ptr: base.add(s.off as usize), len: s.len as usize };
    0
}

/// Compare a borrowed view against `needle`. Reads view bytes only when the
/// lengths match.
///
/// # Safety
/// `view.ptr` must be valid for `view.len` bytes for the duration of the call.
#[no_mangle]
pub unsafe extern "C" fn sb_view_equals(view: *const CSbBorrowedView, needle: *const u8, needle_len: usize) -> i32 {
    if view.is_null() || (needle.is_null() && needle_len != 0) {
        return 0;
    }
    let v = &*view;
    if v.len != needle_len || v.len == 0 {
        return if v.len == needle_len { 1 } else { 0 };
    }
    let hay = slice::from_raw_parts(v.ptr, v.len);
    let nd = slice::from_raw_parts(needle, needle_len);
    if hay == nd { 1 } else { 0 }
}

/// Sum of all bytes in a borrowed view. Reads every byte unconditionally.
///
/// # Safety
/// `view.ptr` must be valid for `view.len` bytes for the duration of the call.
#[no_mangle]
pub unsafe extern "C" fn sb_view_checksum(view: *const CSbBorrowedView) -> u64 {
    if view.is_null() {
        return 0;
    }
    let v = &*view;
    if v.len == 0 || v.ptr.is_null() {
        return 0;
    }
    let bytes = slice::from_raw_parts(v.ptr, v.len);
    let mut sum: u64 = 0;
    for &b in bytes {
        sum = sum.wrapping_mul(31).wrapping_add(b as u64);
    }
    sum
}

// Bug-repro helpers. Not used by the normal parse path.

/// Rust-allocated array owned by the caller until sb_owned_fields_free.
#[repr(C)]
pub struct CSbOwnedFields {
    pub fields: *mut CSbField,
    pub count: u32,
}

/// Allocate a Rust boxed slice of `n` trivial header entries and hand
/// ownership to the caller. The matching release is `sb_owned_fields_free`;
/// calling `std::free` on `owned->fields` is a bug (see bug_repros/repro_c).
///
/// # Safety
/// `out` must be valid for writes; `n` should be small.
#[no_mangle]
pub unsafe extern "C" fn sb_fields_alloc(n: u32, out: *mut CSbOwnedFields) -> i32 {
    if out.is_null() {
        return PARSE_BAD_ARGUMENT;
    }
    let fields: Vec<CSbField> = (0..n)
        .map(|i| CSbField {
            name: CSbSlice { off: i, len: 1, present: 1 },
            value: CSbSlice { off: i * 2, len: 2, present: 1 },
        })
        .collect();
    let (ptr, len) = leak_boxed(fields);
    *out = CSbOwnedFields { fields: ptr, count: len as u32 };
    0
}

/// Reclaim an array produced by `sb_fields_alloc` using the Rust global
/// allocator.
///
/// # Safety
/// `owned` must point to a live `SbOwnedFields` that has not been freed.
#[no_mangle]
pub unsafe extern "C" fn sb_owned_fields_free(owned: *mut CSbOwnedFields) {
    if owned.is_null() {
        return;
    }
    let o = &mut *owned;
    reclaim_boxed(o.fields, o.count as usize);
    o.fields = std::ptr::null_mut();
    o.count = 0;
}

/// Panic in an `extern "C"` function with no containment. The runtime aborts
/// when the panic tries to unwind past the C ABI boundary.
#[no_mangle]
pub extern "C" fn sb_repro_panic_uncontained() -> i32 {
    panic!("safebridge: intentional panic in extern \"C\" function without catch_unwind");
}

/// Panic contained with `catch_unwind`; returns `SB_PARSE_INTERNAL_PANIC`
/// instead of unwinding into C++.
#[no_mangle]
pub extern "C" fn sb_repro_panic_contained() -> i32 {
    let r = std::panic::catch_unwind(|| -> i32 {
        panic!("safebridge: intentional panic contained by catch_unwind");
    });
    match r {
        Ok(_) => 0,
        Err(_) => PARSE_INTERNAL_PANIC,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rust_core::PARSE_OK;

    // These exercise the normal (non-bug) path of the raw FFI functions.
    // They are written to be valid under Miri as well as native ASan: every
    // pointer is derived from a live Rust allocation, and every out-pointer
    // comes from `Box::into_raw`.
    #[test]
    fn parse_and_free_roundtrip() {
        let mut buf = b"GET /items?page=3 HTTP/1.1\r\nHost: shop\r\n\r\n".to_vec();
        let mut out: CSbOut = unsafe { std::mem::zeroed() };
        let st = unsafe { sb_parse_in_place(buf.as_mut_ptr(), buf.len(), std::ptr::null(), 0, &mut out) };
        assert_eq!(st, PARSE_OK);
        assert_eq!(out.status, PARSE_OK);
        assert_eq!(out.header_count, 1);
        assert_eq!(out.query_count, 1);
        unsafe { sb_out_free(&mut out) };
        assert!(out.headers.is_null() && out.header_count == 0);
        // Freeing again is a no-op.
        unsafe { sb_out_free(&mut out) };
    }

    #[test]
    fn slice_view_and_checksum() {
        let mut buf = b"GET /x HTTP/1.1\r\n\r\n".to_vec();
        let mut out: CSbOut = unsafe { std::mem::zeroed() };
        let st = unsafe { sb_parse_in_place(buf.as_mut_ptr(), buf.len(), std::ptr::null(), 0, &mut out) };
        assert_eq!(st, PARSE_OK);
        let mut view = CSbBorrowedView { ptr: std::ptr::null(), len: 0 };
        assert_eq!(unsafe { sb_slice_view(buf.as_ptr(), &out.method, &mut view) }, 0);
        assert_eq!(view.len, 3);
        assert_eq!(unsafe { sb_view_equals(&view, b"GET".as_ptr(), 3) }, 1);
        assert_eq!(unsafe { sb_view_equals(&view, b"PUT".as_ptr(), 3) }, 0);
        let _ = unsafe { sb_view_checksum(&view) };
        // Absent slice -> null view, equals only on zero length.
        let mut absent = CSbBorrowedView { ptr: std::ptr::null(), len: 0 };
        let sl = CSbSlice { off: 0, len: 0, present: 0 };
        assert_eq!(unsafe { sb_slice_view(buf.as_ptr(), &sl, &mut absent) }, 0);
        assert_eq!(absent.len, 0);
        unsafe { sb_out_free(&mut out) };
    }

    #[test]
    fn fields_alloc_and_free() {
        let mut owned = CSbOwnedFields { fields: std::ptr::null_mut(), count: 0 };
        assert_eq!(unsafe { sb_fields_alloc(8, &mut owned) }, 0);
        assert_eq!(owned.count, 8);
        assert!(!owned.fields.is_null());
        unsafe { sb_owned_fields_free(&mut owned) };
        assert!(owned.fields.is_null() && owned.count == 0);
    }

    #[test]
    fn contained_panic_returns_code() {
        assert_eq!(sb_repro_panic_contained(), PARSE_INTERNAL_PANIC);
    }

    // The two tests below intentionally trigger UB through the raw boundary.
    // They are `#[ignore]` so normal `cargo test` and `cargo miri test` skip
    // them; scripts/run_all.sh runs them with `-- --ignored` and records Miri's
    // diagnostic. They reproduce bug classes (a) and (b) from Rust, showing
    // that Miri flags the boundary misuse even though it is written in Rust.

    #[test]
    #[ignore = "intentional UB: use-after-free through SbBorrowedView"]
    fn ub_use_after_free_after_drop() {
        let mut buf = b"GET /orders/42 HTTP/1.1\r\nHost: shop.example\r\n\r\n".to_vec();
        let ptr = buf.as_mut_ptr();
        let len = buf.len();
        let mut out: CSbOut = unsafe { std::mem::zeroed() };
        let st = unsafe { sb_parse_in_place(ptr, len, std::ptr::null(), 0, &mut out) };
        assert_eq!(st, PARSE_OK);
        let mut view = CSbBorrowedView { ptr: std::ptr::null(), len: 0 };
        assert_eq!(unsafe { sb_slice_view(ptr, &out.method, &mut view) }, 0);
        unsafe { sb_out_free(&mut out) };
        drop(buf);  // frees the allocation the view points into
        // Reading through the stale view is a use-after-free.
        let _ = unsafe { sb_view_checksum(&view) };
    }

    #[test]
    #[ignore = "intentional UB: length larger than the allocation"]
    fn ub_over_read_via_oversized_len() {
        let mut buf = b"GET /items?page=3 HTTP/1.1\r\n\r\n".to_vec();
        let ptr = buf.as_mut_ptr();
        let len = buf.len();
        let mut out: CSbOut = unsafe { std::mem::zeroed() };
        let st = unsafe { sb_parse_in_place(ptr, len, std::ptr::null(), 0, &mut out) };
        assert_eq!(st, PARSE_OK);
        let mut view = CSbBorrowedView { ptr: std::ptr::null(), len: 0 };
        assert_eq!(unsafe { sb_slice_view(ptr, &out.target, &mut view) }, 0);
        unsafe { sb_out_free(&mut out) };
        view.len = 4096;  // far past the 35-byte Vec
        let _ = unsafe { sb_view_checksum(&view) };
        drop(buf);
    }
}


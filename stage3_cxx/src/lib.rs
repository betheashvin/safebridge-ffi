// Safe FFI boundary defined with #[cxx::bridge].
//
// Compared with Stage 2:
//   * Slices cross as rust::Slice for the call only. A shared struct cannot
//     hold a borrowed Rust reference (fields must be 'static), so C++ cannot
//     keep a pointer into the input buffer after the call returns.
//   * rust::Vec output is owned by its C++ destructor, which frees via Rust's
//     allocator. There is no manual free to call twice or with the wrong
//     allocator.
//   * A panic is caught by cxx's prevent_unwind guard and aborts with a
//     message instead of unwinding into C++. Result<T, String> becomes a
//     std::exception in C++.
//
// What cxx does not fix: a rust::Slice is still built from a C++ pointer plus
// an independent length, so a wrong length still over-reads (Stage 2b).

#[cxx::bridge(namespace = "sb::cxx")]
mod ffi {
    #[derive(Debug, Clone, Copy)]
    struct SliceOut {
        off: u32,
        len: u32,
        present: u8,
    }

    #[derive(Debug, Clone, Copy)]
    struct FieldOut {
        name: SliceOut,
        value: SliceOut,
    }

    #[derive(Debug, Clone, Copy)]
    struct FindOut {
        off: u32,
        len: u32,
    }

    #[derive(Debug)]
    struct ParseOut {
        status: i32,
        method: SliceOut,
        target: SliceOut,
        has_query: u8,
        query_off: u32,
        query_len: u32,
        headers: Vec<FieldOut>,
        params: Vec<FieldOut>,
        finds: Vec<FindOut>,
    }

    extern "Rust" {
        /// Parse `input` in place. `needle` is searched in the header block.
        /// Both slices are valid only for the duration of this call.
        fn parse_request(input: &mut [u8], needle: &[u8]) -> ParseOut;

        /// Returns Err for non-empty input; cxx translates Err into a
        /// C++ `std::exception` carrying the message.
        fn checked_len(input: &[u8]) -> Result<u32>;

        /// Panics on purpose. cxx's unwind guard turns this into a
        /// deterministic abort; it never unwinds into C++.
        fn panic_uncontained() -> u32;
    }
}

use rust_core::{
    parse_in_place, Field, ParseResult, StrSlice, PARSE_OK,
};

fn to_cxx_slice(s: StrSlice) -> ffi::SliceOut {
    ffi::SliceOut { off: s.off, len: s.len, present: s.present }
}

fn to_cxx_field(f: &Field) -> ffi::FieldOut {
    ffi::FieldOut { name: to_cxx_slice(f.name), value: to_cxx_slice(f.value) }
}

fn parse_request(input: &mut [u8], needle: &[u8]) -> ffi::ParseOut {
    let r: ParseResult = parse_in_place(input, needle);
    if r.status != PARSE_OK {
        return ffi::ParseOut {
            status: r.status,
            method: ffi::SliceOut { off: 0, len: 0, present: 0 },
            target: ffi::SliceOut { off: 0, len: 0, present: 0 },
            has_query: 0,
            query_off: 0,
            query_len: 0,
            headers: Vec::new(),
            params: Vec::new(),
            finds: Vec::new(),
        };
    }
    ffi::ParseOut {
        status: r.status,
        method: to_cxx_slice(r.method),
        target: to_cxx_slice(r.target),
        has_query: r.has_query,
        query_off: r.query_off,
        query_len: r.query_len,
        headers: r.headers.iter().map(to_cxx_field).collect(),
        params: r.params.iter().map(to_cxx_field).collect(),
        finds: r.finds.iter().map(|s| ffi::FindOut { off: s.off, len: s.len }).collect(),
    }
}

fn checked_len(input: &[u8]) -> Result<u32, String> {
    if input.is_empty() {
        return Err("empty input".to_string());
    }
    u32::try_from(input.len()).map_err(|_| "input too large".to_string())
}

fn panic_uncontained() -> u32 {
    panic!("safebridge: intentional panic inside cxx bridge function");
}

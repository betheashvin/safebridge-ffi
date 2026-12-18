// INTENTIONALLY DOES NOT COMPILE.
//
// Stage 2(a) bug class: C++ keeps a borrowed pointer into the input buffer
// after the call returns. The cxx bridge makes the equivalent API fail the
// Rust borrow checker at compile time:
//
//   * A #[cxx::bridge] shared struct has no lifetime parameters. A borrowed
//     slice field must therefore be `&'static [u8]` (cxx maps it to
//     `rust::Slice<const uint8_t>` on the C++ side).
//   * A parse function that borrows from its `&[u8]` input and stores that
//     borrow in the shared struct cannot satisfy `'static`.
//   * So "return a view into the caller's buffer attached to the result"
//     cannot be written. The bridge forces the result to either own its bytes
//     (`Vec<u8>`, `String`) or return offsets into the caller's buffer, which
//     is what Stage 3 does (`SliceOut { off, len, present }`).
//
// scripts/run_all.sh builds this crate and records the compiler error.
//
// Compiler output (rustc stable, lines as in this file):
//   error: lifetime may not live long enough
//     --> src/lib.rs:43:32
//      |
//   42 | fn parse_with_borrow(input: &[u8]) -> ffi::BorrowedOut {
//      |                       - let's call the lifetime of this reference `'1`
//   43 |     ffi::BorrowedOut { method: input, status: 0 }
//      |                              ^^^^^ this usage requires that `'1` must outlive `'static`

#[cxx::bridge(namespace = "cf")]
mod ffi {
    struct BorrowedOut {
        // cxx accepts this field only with a 'static lifetime (no lifetime
        // parameters allowed in shared structs).
        method: &'static [u8],
        status: i32,
    }

    extern "Rust" {
        fn parse_with_borrow(input: &[u8]) -> BorrowedOut;
    }
}

fn parse_with_borrow(input: &[u8]) -> ffi::BorrowedOut {
    ffi::BorrowedOut { method: input, status: 0 }
}

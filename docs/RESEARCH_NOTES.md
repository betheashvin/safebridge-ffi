# safebridge-ffi: research notes

## Problem

Moving a C++ codebase to Rust one function at a time means the two languages
talk across an FFI boundary: Rust exports `extern "C"` functions, C++ calls
them and links a staticlib. Rust's guarantees stop at that line. A raw pointer
and a length cross from C++ into Rust, and if C++ passes a freed pointer or a
length larger than the buffer, Rust will read whatever it was told is valid.

This repo measures two things:

1. Incremental safe integration. A raw `extern "C"` boundary is easy to write
   and easy to get wrong. Typed bridges like `cxx` move part of the contract
   into types (`rust::Slice`, `rust::Vec`, `Result<T, String>`). Which of the
   boundary bugs do those types actually remove, and which are left to the
   caller?
2. Temporal memory safety. Use-after-free and over-read are lifetime and
   bounds errors. A handle of the form `{slot, generation, len}` is the
   smallest thing that turns them into error returns: keep the buffers in a
   table, bump a counter when a slot is freed or moved, reject old handles.

The test target is one parser contract used in all four stages: an HTTP/1.1
request line, headers and query parameters, about 300 to 500 lines of code
per implementation, no external dependencies, heap buffers, in-place query
decoding, slices as (offset, length) pairs.

## Stages and bug model

Contract headers are `common_cpp/safe_http_contract.h` (status codes 0 to 9)
and `common_cpp/safe_http_model.h` (grammar and output model). Status codes and
output are identical across stages.

| Stage | Parser | What crosses the boundary |
|---|---|---|
| 1 `stage1_cpp` | C++17 | `char*`, `size_t`; result is pointers into the buffer |
| 2 `stage2_naive_ffi` | Rust via raw C ABI | `(u8* buf, len)`; result is offset/length slices plus Rust-allocated arrays freed by `sb_out_free` |
| 3 `stage3_cxx` | Rust via `#[cxx::bridge]` | `rust::Slice<u8>` for the call; result is `rust::Vec<FieldOut>`, freed by its C++ destructor |
| 4 `stage4_temporal_guard` | Rust via handle table | `{slot, generation, len}`; Rust resolves it to a pointer after checking slot and generation; arrays freed by `sb4_out_free` |

The four bug classes, all in `stage2_naive_ffi/bug_repros/stage2_bug_repros.cpp`
and each behind its own command-line mode:

- (a) Use-after-free across the boundary. C++ asks Rust for a borrowed view
  (`SbBorrowedView { ptr, len }`), frees or reallocates the buffer, then uses
  the view. The C type has no lifetime, so it compiles.
- (b) Pointer and length out of sync. `len` larger than the allocation makes
  Rust's `slice::from_raw_parts` build a slice past the end. The read happens
  inside Rust.
- (c) Ownership ambiguity. Rust returns an array (`SbOwnedFields`). Nothing in
  the C struct says who frees it or with which allocator: passing a Rust
  allocation to `std::free` is an allocator mismatch, and calling
  `sb_out_free` twice is a double free (reproduced in `results/bug_repro_c.log`).
- (d) Panic unwinding across `extern "C"`. A Rust panic that tries to leave an
  `extern "C"` function aborts the process. `catch_unwind` can turn it into an
  error code instead.

Stage 4 addresses (a) and (b) only. Its result arrays are still Rust
allocations returned as raw pointers in `Sb4Out` and released manually with
`sb4_out_free` (calling it twice on the same struct is safe because it zeroes
the fields, but `std::free` on a returned pointer or freeing a copied struct is
still possible), so (c) is unchanged. Its `extern "C"` functions have no
`catch_unwind`, so a panic crossing the boundary aborts the process as in
Stage 2(d).

Scope: single-threaded, strict parser, caps of 4096 bytes per query field,
1024 headers, 4096 params. Input is bytes, not UTF-8. The fuzzers and parity
test cover malformed and binary input. The bug repros cover misuse of the
boundary that well-formed wire data never reaches.

## Results

Everything below comes from `results/`, produced by
`FUZZ_ITERS=500000 BENCH_ITERS=100000 LIBFUZZER_SECONDS=60 bash scripts/run_all.sh`
on WSL2 Ubuntu 24.04, g++ 13.3.0, rustc 1.100.1, nightly 1.102.0, miri 0.1.0,
clang++ 18.1.3, 4-core i3-1005G1.

### Checks

| Check | Result | Log |
|---|---|---|
| Build debug (ASan+UBSan C++, nightly Rust `-Zsanitizer=address -Zbuild-std`) and release | PASS | `results/build.log` |
| Rust unit tests (`rust_core` 5, `stage2` 4 plus 2 ignored, `stage4` 4) | PASS | `results/rust_unit_tests.log` |
| Stage 1 tests, release and ASan+UBSan | PASS | `results/stage1_tests_*.log` |
| Parity, 57 fixtures x 4 stages | PASS, 0 mismatches (26 OK, 31 error) | `results/parity_*.log` |
| Stage 2(a) under ASan | `heap-use-after-free`, top frame `sb_view_checksum` (Rust) | `results/bug_repro_a.log` |
| Stage 2(b) under ASan | `heap-buffer-overflow`, top frame in Rust | `results/bug_repro_b.log` |
| Stage 2(c) under ASan | `attempting double-free` | `results/bug_repro_c.log` |
| Stage 2(d) uncontained panic | exit 134, `panic in a function that cannot unwind` | `results/bug_repro_d_abort.log` |
| Stage 2(d) contained panic | exit 0, returns 9 (`SB_PARSE_INTERNAL_PANIC`) | `results/bug_repro_d_catch.log` |
| Stage 4 stale-handle test, release and ASan+UBSan | PASS, 0 sanitizer errors (`parse_calls=9 stale_rejections=7`) | `results/stage4_stale_*.log` |
| Stage 4(b) oversized len rejected | PASS: `stage4_stale_test` sets `bogus.len = 4096` on a 30-byte buffer and expects `SB_PARSE_BAD_ARGUMENT`; Rust unit test `oversized_len_is_rejected` (len 9999 over an 18-byte `Vec`) passes | `results/stage4_stale_*.log`, `results/rust_unit_tests.log`, `results/miri.log` |
| Miri on `rust_core`, `stage2`, `stage4` | PASS, 5 + 4 + 4 tests, 0 UB | `results/miri.log` |
| Miri on the two ignored Stage 2 UB demos | rejected: dangling reference (use-after-free); dangling reference beyond allocation | `results/miri_ub_demos.log` |
| Mutation fuzzer, 500,000 inputs, 4 stages each | 0 mismatches, 0 crashes, 222,866,111 bytes, 336,071 OK / 163,929 error, corpus 1,024, 20.6 s | `results/fuzz.log` |
| libFuzzer, clang 18, 60 s, 57-seed corpus | 128,024 executions, 1,281 new units, 0 crashes, 0 artifacts | `results/fuzz_libfuzzer.log` |
| Benchmark, release, 100,000 iterations per cell | see below | `results/benchmark.txt` |
| `cxx` compile-fail | rejected, `lifetime may not live long enough` | `results/compile_fail.log` |
| `cargo-fuzz` | NOT RUN, not installed; clang++ libFuzzer target used instead | `results/run_status.txt` |

### Unsafe and boundary counts

From `scripts/count_unsafe.py`. `#[cfg(test)]` modules, test binaries and
`bug_repros` are excluded.

| Rust crate | total lines | code lines | `unsafe fn` | lines with `unsafe` | `unsafe {}` blocks | `extern "C"` fns | cxx bridge fns |
|---|---:|---:|---:|---:|---:|---:|---:|
| `rust_core` | 376 | 326 | 0 | 0 | 0 | 0 | 0 |
| `stage2_naive_ffi` | 302 | 222 | 8 | 8 | 0 | 9 | 0 |
| `stage3_cxx` | 115 | 81 | 0 | 0 | 0 | 0 | 3 |
| `stage4_temporal_guard` | 392 | 307 | 7 | 9 | 2 | 7 | 0 |

Stage 2 has the smallest wrapper and the most raw boundary functions. Its C
header carries no lifetime or ownership information. Stage 3 has no `unsafe`
in its own source because cxx generates the glue; that generated glue is not
counted. Stage 4's `unsafe` lines are its seven `unsafe fn` signatures and two
`unsafe {}` blocks in `sb4_stats`; the table checks are safe Rust.

### Benchmark

Release build, 100,000 iterations per cell, one fresh process per cell pinned
to one CPU. Timed loop per iteration: copy the request into a scratch buffer
(the parse decodes in place), parse, copy into the `Parsed` model. p50 and
p99 in ns after subtracting the measured cost of the two `clock_gettime` calls
(17 to 24 ns). Allocation calls count C++ `operator new` plus Rust allocator
calls.

| Stage | small p50 / p99 | small ops/s | small allocs | medium p50 / p99 | medium ops/s | medium allocs | large p50 / p99 | large ops/s | large allocs | peak RSS kB (max) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| stage1_cpp | 409 / 843 | 1,920,921 | 700,000 | 3,544 / 7,984 | 250,580 | 1,400,000 | 22,527 / 73,441 | 35,057 | 2,000,000 | 4,480 |
| stage2_naive_ffi | 453 / 851 | 1,842,020 | 600,000 | 3,839 / 7,639 | 231,365 | 1,200,000 | 34,440 / 147,967 | 22,184 | 1,800,000 | 4,608 |
| stage3_cxx | 512 / 1,087 | 1,641,876 | 600,000 | 3,943 / 9,621 | 175,529 | 1,200,000 | 34,312 / 126,384 | 22,905 | 1,800,000 | 4,736 |
| stage4_temporal_guard | 503 / 936 | 1,553,724 | 600,000 | 3,937 / 9,490 | 223,291 | 1,200,000 | 34,383 / 134,353 | 21,515 | 1,800,000 | 4,608 |
| stage4_pooled | 758 / 1,105 | 1,111,015 | 400,000 | 3,593 / 8,037 | 237,299 | 1,000,000 | 30,538 / 113,704 | 25,168 | 1,600,000 | 4,736 |

Sizes: small 112 bytes, medium 1,467 bytes, large 10,271 bytes.

Notes on the numbers:

- Allocation counts are the stable signal. They were identical in every
  run. Stage 1 allocates 700k/1.4M/2.0M times per 100k parses: three `Parsed`
  vectors plus growth of the C++ parser's own `std::vector<RawField>`. Rust
  stages do 600k/1.2M/1.8M (the `Parsed` vectors plus one boxed array per
  result). `stage4_pooled` skips building `Parsed` in the benchmark, so its
  lower count is not a like-for-like comparison.
- Latency is noisy on this laptop (up to ~1.5x run-to-run variance, with the
  stage order flipping across repeated runs of the same binary). On the 10 KB
  input, all three Rust stages sit ~50% behind C++ in this run (34.3–34.4 us
  vs. 22.5 us) despite 200k fewer allocations, though I haven't isolated
  whether that comes from CPU scaling or actual cost in `rust_core` (e.g.,
  bounds checks or slice decoding). I wouldn't claim any stage is faster than
  another from this data—only that the guard's per-parse register, invalidate,
  and lookup didn't show a regression above the noise.
- `stage4_pooled` registered one handle and reused it, skipping both the two
  table writes and `Parsed` construction. Its p50 was lower than stage 4 on
  medium and large (3,593 vs 3,937 ns, 30,538 vs 34,383 ns) but higher on
  small (758 vs 503 ns), which points to measurement noise on the small input
  rather than a real speedup.
- Peak RSS is flat, 4.4 to 4.7 MB. The slot table is 256 entries, roughly
  12 KB, and does not show at this scale.

### Sanitizer and Miri excerpts

Stage 2(a), from `results/bug_repro_a.log`:

```
=== stage2 bug repro [a]: use-after-free: C++ frees buffer while Rust holds a borrowed view ===
obtained borrowed view: len=3
using stale view (Rust will read the freed buffer)...
==762==ERROR: AddressSanitizer: heap-use-after-free on address 0x504000000010 ...
READ of size 1 at 0x504000000010 thread T0
    #0 ... in sb_view_checksum (.../stage2_bug_repros+...)
    #1 ... in repro_a stage2_naive_ffi/bug_repros/stage2_bug_repros.cpp:61
...
0x504000000010 is located 0 bytes inside of 47-byte region [0x504000000010,0x50400000003f)
freed by thread T0 here:
    #0 ... in free ../../../../src/libsanitizer/asan/asan_malloc_linux.cpp:52
```

The top frame is inside Rust, not C++. It is only reported because the Rust
staticlib is built with nightly `-Zsanitizer=address` and `-Zbuild-std`. With
only the C++ side instrumented, ASan would see the allocation and free
interception but not the load in Rust.

Stage 4 runs the same sequence (register, parse, free, realloc, present the
old handle) and gets `SB_PARSE_STALE_HANDLE` with no sanitizer report
(`results/stage4_stale_debug.log`):

```
stage4 stats: parse_calls=9 stale_rejections=7
stage4 stale-handle tests: all passed (0 sanitizer errors)
```

Miri catches the same two Stage 2 bugs when a Rust test drives the boundary
(`results/miri_ub_demos.log`):

```
test tests::ub_use_after_free_after_drop ... error: Undefined Behavior:
  constructing invalid value of type &[u8]: encountered a dangling reference (use-after-free)
   --> stage2_naive_ffi/src/lib.rs:229:17
   ...
            0: sb_view_checksum
                at stage2_naive_ffi/src/lib.rs:229:17: 229:52

test tests::ub_over_read_via_oversized_len ... error: Undefined Behavior:
  constructing invalid value of type &[u8]: encountered a dangling reference
  (going beyond the bounds of its allocation)
```

This is the same source line ASan flags. The raw `extern "C"` signature is
unsound no matter which language calls it. The normal Miri run, without
`--ignored`, is clean.

## What actually went wrong, and limits


Toolchain: I built and ran everything in WSL2 Ubuntu 24.04 (`g++ 13.3.0`,
`rustc 1.100.1`, nightly `1.102.0` via `rustup`). Since I didn't use `sudo`
to install system `clang`, I unpacked `clang-18` and its runtime/dev libs
with `apt-get download` + `dpkg-deb -x` into `~/opt/clang18` and set
`LD_LIBRARY_PATH` in `scripts/clang_env.sh`. `cargo-fuzz` isn't installed
here and is marked `NOT RUN`.

Nightly and ASan. Rust-side ASan needs nightly with `-Zsanitizer=address
-Zbuild-std`. The first build rebuilds std and took about 6 minutes here.
Every rebuild after that is seconds. The nightly channel download timed out
once and worked on retry.

cxx build plumbing. `cxx-build` writes `safebridge_stage3/src/lib.rs.h`,
`lib.rs.cc` and `rust/cxx.h` under `$CARGO_TARGET_DIR/cxxbridge`. The debug
build invokes cargo with `--target` and `-Zbuild-std`, which moves the same
files to `build/target-debug/x86_64-unknown-linux-gnu/cxxbridge`; release
keeps them at `build/target-release/cxxbridge`. The C++ wrapper includes the
generated header, so `scripts/build.sh` picks a different `-I` path per mode.
The generated `.cc` is compiled by `cxx-build` into the staticlib; the final
link is a plain g++ command. The first link attempt failed with undefined
`slicePtr` and `sb4_*` symbols because I passed only the first staticlib in a
bash array (`$all_rust` instead of `"${all_rust[@]}"`). That was my script
bug, not cxx.

Ownership in raw FFI. My first Stage 2 free function rebuilt a `Vec` from
(ptr, count). `Vec::from_raw_parts` needs the original capacity, which the C
struct does not carry, so that is only sound if the capacity happens to equal
the length. The fix was to hand C a `Box<[T]>` (`into_boxed_slice`), whose
allocation layout is exactly length, so (ptr, len) is the whole allocation
identity. The C header cannot express that rule.

cxx does not check lengths. `rust::Slice<const uint8_t>` is constructed in C++
from a pointer and a length. cxx stops a borrow from outliving the call (the
compile-fail crate shows a shared struct field must be `'static`), and
`rust::Vec` removes the manual free, but a wrong length still over-reads. That
is the gap Stage 4 targets.

Stage 4 details. The table is a `static OnceLock<Mutex<Table>>` on the Rust
side; C++ only talks through the `sb4_*` functions. A single global mutex
serialises lookups. `sb4_parse` resolves the pointer under the lock and
releases it before parsing, which is safe here only because nothing else can
invalidate the slot during the parse. A second thread doing `sb4_realloc`
would race with the parse, so a concurrent version needs per-slot atomics or
a refcount held across the call, and that would change the cost. Generations
are 32-bit and wrap after 2^32 reuses of a slot; 0 is skipped so a zeroed
handle never matches. The table has 256 fixed slots and never grows; the 257th
live buffer gets `SB_PARSE_LIMIT_EXCEEDED`. A handle with a valid generation
but a length smaller than the registered one is accepted on purpose (prefix
parse); only a larger length is rejected. Any raw pointer handed out by
another API would bypass the table entirely.

Tests that share static state. The Stage 4 unit tests all use the global slot
table, and `cargo test` runs tests in parallel. One test's slot exhaustion
invalidated another's handle. They now hold a `TEST_LOCK` mutex.

Script bug with `set -e`. `run_all.sh` starts with `set -uo pipefail`. The
repro section used `set +e` around expected-failure commands and then `set -e`
afterwards, which turns errexit on for the rest of the script. The first
expected-failure Miri demo then made the script exit 1 right after the Miri
step, with no error printed. Removing the `set +e`/`set -e` pairs fixed it.

Allocation counting. `-Wl,--wrap=malloc` catches Rust's allocator calls but
not C++ `operator new`, which lives in libstdc++. The benchmark therefore
overrides global `operator new` and `delete` and forwards to
`__real_malloc`/`__real_free`. Stage 1 showed zero allocations until that was
done.

Miri scope. Miri interprets Rust code and cannot run the C++-linked binaries
or follow a call through `extern "C"` into C++. It covers the unit tests in
`rust_core`, `stage2` and `stage4`. The Stage 2 UB demos are written as Rust
tests that call the same unsafe functions a C++ caller would, with
`#[ignore]` so a normal run skips them and `run_all.sh` opts in explicitly.
Miri does not exercise the C++ side at all; ASan does.

Left out. No thread-safe table. No arena-based benchmark, so the FFI and
table cost stays buried under allocator traffic. No `trybuild` test for the
compile-fail crate; `run_all.sh` just runs cargo and checks the error text. No
static checker for (ptr, len) pairs.

## Open questions

1. Static checking of (ptr, len) pairs. Could a clang tool flag every
   `extern "C"` function that takes a pointer and a length with no buffer-size
   parameter, or returns a pointer into a caller buffer? The Stage 2 header is
   a small test corpus. The Miri demos are the dynamic version of this check.
2. Thread-safe handles. Per-slot atomics or an epoch guard held across the
   parse, then measure against the mutex and against Stage 3. Also measure on
   a pool of large buffers where the lookup is amortised.
3. Real codebase. Replace a parser in an existing C++ project with a (ptr, len)
   API and count how many call sites need a handle wrapper.
4. Non-allocation-bound workload. A parser writing into a caller-provided
   arena would make the FFI and handle costs visible; this benchmark cannot
   resolve them.
5. Reproducible compile-fail. A `trybuild` test so the negative case runs in
   CI, plus a positive example using the offsets-based `SliceOut` instead.

## Reproduce

```bash
# WSL2 Ubuntu 24.04, g++ 13, stable + nightly Rust (rust-src, miri),
# clang++ with libFuzzer or ~/opt/clang18 (see scripts/clang_env.sh)
FUZZ_ITERS=500000 BENCH_ITERS=100000 LIBFUZZER_SECONDS=60 bash scripts/run_all.sh
```

All numbers above are copied from `results/benchmark.txt`,
`results/fuzz.log`, `results/fuzz_libfuzzer.log`, `results/miri.log`,
`results/miri_ub_demos.log`, `results/unsafe_counts.txt`,
`results/run_status.txt` and `results/bug_repro_*.log`.

# safebridge-ffi

Four versions of the same small HTTP/1.1 request parser: pure C++17, raw
`extern "C"` calls into Rust, a `cxx` bridge, and a generation-tagged handle
guard. The point is to see which memory bugs survive when C++ calls Rust
across an FFI boundary, which tools prevent them, and what the safe version
costs.

The parser reads a request line, headers and query parameters. It works on a
caller-owned heap buffer, decodes the query in place, and returns slices as
(offset, length) pairs. Every version returns byte-identical output, checked
on 57 fixtures and 500,000 fuzzed inputs.

## The four stages

| Stage | How C++ reaches Rust | unsafe in Rust src | Stage 2 bug classes | p50 ns small / medium / large |
|---|---|---|---|---|
| 1 `stage1_cpp` | none, pure C++ baseline | n/a | reference | 409 / 3,544 / 22,527 |
| 2 `stage2_naive_ffi` | raw `extern "C"`, manual free | 8 `unsafe fn`, 9 boundary fns | all four reproduce | 453 / 3,839 / 34,440 |
| 3 `stage3_cxx` | `#[cxx::bridge]`, `rust::Slice`, `rust::Vec` | 0, 3 bridge fns | (a) compile error, (c) no manual free, (d) panic aborts; (b) still over-reads | 512 / 3,943 / 34,312 |
| 4 `stage4_temporal_guard` | `{slot, generation, len}` handle, checked lookup | 7 `unsafe fn`, 2 `unsafe {}`, 7 boundary fns | (a) returns `STALE_HANDLE`, (b) returns `BAD_ARGUMENT` | 503 / 3,937 / 34,383 |

Stage 2 bug classes: (a) use-after-free across the boundary, (b) pointer and
length out of sync, (c) double free because ownership is unclear, (d) Rust
panic unwinding into C++.

The benchmark also has a `stage4_pooled` variant (one handle reused across
parses). Full p99, throughput, allocation and RSS numbers for every variant
are in `results/benchmark.txt`.

## Run it

Needs WSL2 or Linux with g++ 13+, stable Rust, and nightly Rust with
`rust-src` and `miri`. clang++ with libFuzzer is optional; `scripts/clang_env.sh`
finds a system install or `~/opt/clang18`.

```bash
bash scripts/run_all.sh          # build, tests, sanitizer repros, Miri, fuzz, benchmark, counts
FUZZ_ITERS=20000 BENCH_ITERS=5000 LIBFUZZER_SECONDS=15 bash scripts/run_all.sh   # quick run
bash scripts/build.sh all        # build only
```

Outputs go to `results/`. `results/run_status.txt` lists every check as PASS,
FAIL or NOT RUN with the reason. `cargo-fuzz` is not installed here and is
listed as NOT RUN; the clang++ libFuzzer target covers coverage-guided
fuzzing.

## What it showed

- ASan catches all four Stage 2 bugs. The use-after-free and the over-read
  fault inside Rust (`sb_view_checksum`), so the Rust staticlib has to be built
  with `-Zsanitizer=address` (nightly) for ASan to instrument the load.
- Miri rejects the same two Stage 2 scenarios when the boundary is driven from
  a Rust test. That is expected: the raw `extern "C"` signature is unsound
  whatever language calls it.
- `cxx` removes the use-after-free at compile time (a shared struct cannot
  hold a borrow tied to the call's input) and removes the manual free by
  giving returned arrays a `rust::Vec` destructor. It does not check that a
  length matches the allocation.
- The Stage 4 handle guard turns the Stage 2(a) sequence into a clean
  `SB_PARSE_STALE_HANDLE` with no sanitizer report. Its per-parse
  register/invalidate cost is not distinguishable from noise on this 4-core
  laptop: benchmark numbers vary about 1.5x between runs and the stage order
  changes, so no latency claim is made. Allocation counts do not vary.
- 500,000 mutation-fuzz inputs and 128,024 libFuzzer inputs across all four
  stages: no output mismatches, no crashes.

Details, raw log excerpts, what broke on the way, and open questions are in
[docs/RESEARCH_NOTES.md](docs/RESEARCH_NOTES.md).

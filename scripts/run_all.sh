#!/usr/bin/env bash
# Builds all four stages (debug with ASan+UBSan and release), runs the tests,
# sanitizer repros, Miri, fuzzers and benchmark, and writes results/.
# Env: FUZZ_ITERS (default 200000), BENCH_ITERS (100000), LIBFUZZER_SECONDS
# (45), FUZZ_SEED (20261217), SKIP_BUILD=1 to reuse build/.
set -uo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

export PATH="$HOME/.cargo/bin:$PATH"
export CARGO_HOME="${CARGO_HOME:-$HOME/.cargo}"
export RUSTUP_HOME="${RUSTUP_HOME:-$HOME/.rustup}"

FUZZ_ITERS="${FUZZ_ITERS:-200000}"
BENCH_ITERS="${BENCH_ITERS:-100000}"
FUZZ_SEED="${FUZZ_SEED:-20261217}"
LIBFUZZER_SECONDS="${LIBFUZZER_SECONDS:-45}"
RES="$ROOT/results"
mkdir -p "$RES" build

STATUS="$RES/run_status.txt"
: > "$STATUS"
status() {  # status <check> <PASS|FAIL|SKIPPED> <detail>
  printf "%-34s %-8s %s\n" "$1" "$2" "$3" | tee -a "$STATUS"
}

{
  echo "== safebridge-ffi run_all: $(date -u +%Y-%m-%dT%H:%M:%SZ) =="
  echo "kernel:  $(uname -a)"
  echo "g++:     $(g++ --version | head -1)"
  echo "rustc:   $(rustc --version 2>&1)"
  echo "cargo:   $(cargo --version 2>&1)"
  echo "nightly: $(rustup run nightly rustc --version 2>&1)"
  echo "python:  $(python3 --version 2>&1)"
  echo "cpu:     $(nproc) cores; $(grep -m1 'model name' /proc/cpuinfo 2>/dev/null | cut -d: -f2- | sed 's/^ //')"
  # shellcheck disable=SC1091
  . "$ROOT/scripts/clang_env.sh" 2>/dev/null || true
  clang_path="$(clang_find 2>/dev/null || true)"
  if [ -n "$clang_path" ]; then
    echo "clang:   $clang_path -- $("$clang_path" --version | head -1)"
  else
    echo "clang:   NOT INSTALLED"
  fi
  echo "cargo-fuzz: $(command -v cargo-fuzz >/dev/null 2>&1 && cargo-fuzz --version || echo 'NOT INSTALLED')"
  echo "miri:    $(cargo +nightly miri --version 2>/dev/null || echo 'NOT INSTALLED')"
} > "$RES/environment.txt" 2>&1
. "$ROOT/scripts/clang_env.sh" 2>/dev/null || true
cat "$RES/environment.txt"

if [ "${SKIP_BUILD:-0}" != "1" ]; then
  if bash scripts/build.sh all > "$RES/build.log" 2>&1; then
    status "build (debug+release)" PASS "results/build.log"
  else
    status "build (debug+release)" FAIL "see results/build.log"
    exit 1
  fi
else
  status "build (debug+release)" "SKIPPED" "SKIP_BUILD=1"
fi

if cargo test --offline --target-dir "$ROOT/build/target-tests" > "$RES/rust_unit_tests.log" 2>&1; then
  summary=$(grep -E '^test result:' "$RES/rust_unit_tests.log" | tr '\n' ' ')
  status "rust unit tests" PASS "$summary"
else
  status "rust unit tests" FAIL "see results/rust_unit_tests.log"
fi

run_expect_ok() {  # run_expect_ok <name> <log> <cmd...>
  local name="$1" log="$2"; shift 2
  "$@" > "$log" 2>&1
  local rc=$?
  if [ $rc -eq 0 ]; then
    status "$name" PASS "$(tail -1 "$log" | cut -c1-80)"
  else
    status "$name" FAIL "exit=$rc; see $log"
  fi
}

run_expect_ok "stage1 tests (release)" "$RES/stage1_tests_release.log" ./build/bin-release/stage1_tests
run_expect_ok "stage1 tests (ASan+UBSan)" "$RES/stage1_tests_debug.log" ./build/bin-debug/stage1_tests
run_expect_ok "parity tests (release)" "$RES/parity_release.log" ./build/bin-release/parity_tests
run_expect_ok "parity tests (ASan+UBSan)" "$RES/parity_debug.log" ./build/bin-debug/parity_tests

# Stage 2 bug repros: the failures are the expected result.
echo "== stage2 bug repros (ASan+UBSan) ==" > "$RES/bug_repros.log"
repro_ok=1
run_repro() {  # run_repro <mode> <expect> <pattern>
  local mode="$1" expect="$2" pattern="$3" out="$RES/bug_repro_${1//-/_}.log"
  ./build/bin-debug/stage2_bug_repros "$mode" > "$out" 2>&1
  local rc=$?
  echo "--- repro $mode: exit=$rc (expected: $expect) ---" | tee -a "$RES/bug_repros.log"
  if grep -qE "$pattern" "$out"; then
    echo "VERIFIED: $(grep -m1 -E "$pattern" "$out")" | tee -a "$RES/bug_repros.log"
  else
    echo "NOT VERIFIED: pattern [$pattern] not found in $out" | tee -a "$RES/bug_repros.log"
    repro_ok=0
  fi
  echo >> "$RES/bug_repros.log"
}

run_repro a "nonzero (ASan)" 'ERROR: AddressSanitizer: heap-use-after-free'
run_repro b "nonzero (ASan)" 'ERROR: AddressSanitizer: heap-buffer-overflow'
run_repro c "nonzero (ASan)" 'ERROR: AddressSanitizer: attempting double-free'

./build/bin-debug/stage2_bug_repros d-abort > "$RES/bug_repro_d_abort.log" 2>&1
rc_da=$?
if [ "$rc_da" -eq 134 ] && grep -q 'panic in a function that cannot unwind' "$RES/bug_repro_d_abort.log"; then
  echo "--- repro d-abort: exit=$rc_da (expected: 134 SIGABRT) ---" | tee -a "$RES/bug_repros.log"
  echo "VERIFIED: $(grep -m1 'panic in a function that cannot unwind' "$RES/bug_repro_d_abort.log")" | tee -a "$RES/bug_repros.log"
  echo >> "$RES/bug_repros.log"
else
  echo "NOT VERIFIED: d-abort exit=$rc_da" | tee -a "$RES/bug_repros.log"
  repro_ok=0
fi
run_repro d-catch "0" 'returned 9'

if [ "$repro_ok" = 1 ]; then
  status "stage2 bug repros (ASan+UBSan)" PASS "a:UAF b:over-read c:double-free d:abort d:catch"
else
  status "stage2 bug repros (ASan+UBSan)" FAIL "see results/bug_repros.log"
fi

run_expect_ok "stage4 stale-handle (release)" "$RES/stage4_stale_release.log" ./build/bin-release/stage4_stale_test
run_expect_ok "stage4 stale-handle (ASan+UBSan)" "$RES/stage4_stale_debug.log" ./build/bin-debug/stage4_stale_test

{
  echo "## Stage 2(a) use-after-free: ASan excerpt (from build/bin-debug/stage2_bug_repros a)"
  sed -n '1,16p' "$RES/bug_repro_a.log"
  echo
  echo "## Stage 4: same scenario, clean rejection under ASan+UBSan"
  echo "(from build/bin-debug/stage4_stale_test)"
  cat "$RES/stage4_stale_debug.log" 2>/dev/null || true
} > "$RES/sanitizer_excerpt.txt"

# Miri covers the Rust crates' unit tests. It cannot see through the C++ FFI,
# so the two #[ignore]d tests in stage2 replay the boundary misuse from Rust
# and are expected to be rejected.
if cargo +nightly miri --version >/dev/null 2>&1; then
  (
    rc_m=0
    for pkg in rust_core safebridge_stage2 safebridge_stage4; do
      echo "=== miri: $pkg ==="
      CARGO_TARGET_DIR="$ROOT/build/target-miri" MIRIFLAGS="-Zmiri-disable-isolation" \
        cargo +nightly miri test -p "$pkg" --offline 2>&1 || rc_m=1
    done
    exit $rc_m
  ) > "$RES/miri.log" 2>&1
  if [ $? -eq 0 ]; then
    status "miri (rust_core, stage2, stage4)" PASS "$(grep -E '^test result:' "$RES/miri.log" | tr '\n' ' ' | cut -c1-120)"
  else
    status "miri (rust_core, stage2, stage4)" FAIL "see results/miri.log"
  fi
  (
    for t in ub_use_after_free_after_drop ub_over_read_via_oversized_len; do
      echo "=== miri --ignored: safebridge_stage2::$t (expected to fail) ==="
      CARGO_TARGET_DIR="$ROOT/build/target-miri" MIRIFLAGS="-Zmiri-disable-isolation" \
        cargo +nightly miri test -p safebridge_stage2 --offline -- --ignored "$t" 2>&1
      echo "exit=$?"
    done
  ) > "$RES/miri_ub_demos.log" 2>&1
  ub_uaf=$(grep -c 'dangling reference (use-after-free)' "$RES/miri_ub_demos.log" || true)
  ub_oob=$(grep -c 'going beyond the bounds of its allocation' "$RES/miri_ub_demos.log" || true)
  if [ "$ub_uaf" -ge 1 ] && [ "$ub_oob" -ge 1 ]; then
    status "miri UB demos rejected (expected)" PASS "dangling reference (use-after-free); going beyond the bounds of its allocation"
  else
    status "miri UB demos rejected (expected)" FAIL "uaf=$ub_uaf oob=$ub_oob; see results/miri_ub_demos.log"
  fi
else
  echo "NOT RUN (Miri: cargo-miri is not installed; run 'rustup +nightly component add miri')" >> "$STATUS"
fi

(
  echo "# command: ./build/bin-debug/fuzz_target $FUZZ_ITERS $FUZZ_SEED"
  /usr/bin/time -f "wall_s=%e maxrss_kb=%M exit=%x" \
    ./build/bin-debug/fuzz_target "$FUZZ_ITERS" "$FUZZ_SEED" 2>&1
  exit $?
) > "$RES/fuzz.log" 2>&1
if [ $? -eq 0 ] && grep -q 'mismatches=0' "$RES/fuzz.log"; then
  status "fuzz (mutation, ASan both sides)" PASS "$(grep -m1 '^fuzz:' "$RES/fuzz.log")"
else
  status "fuzz (mutation, ASan both sides)" FAIL "see results/fuzz.log"
fi

if [ -x ./build/bin-debug/fuzz_libfuzzer ]; then
  rm -rf fuzz_corpus build/fuzz_artifacts
  mkdir -p fuzz_corpus build/fuzz_artifacts
  ./build/bin-debug/dump_corpus fuzz_corpus > "$RES/fuzz_libfuzzer.log" 2>&1
  echo "# command: ./build/bin-debug/fuzz_libfuzzer fuzz_corpus -max_total_time=$LIBFUZZER_SECONDS -max_len=16384 -print_final_stats=1 -artifact_prefix=build/fuzz_artifacts/" >> "$RES/fuzz_libfuzzer.log"
  ./build/bin-debug/fuzz_libfuzzer fuzz_corpus \
      -max_total_time="$LIBFUZZER_SECONDS" -max_len=16384 -print_final_stats=1 \
      -artifact_prefix=build/fuzz_artifacts/ >> "$RES/fuzz_libfuzzer.log" 2>&1
  lf_rc=$?
  artifacts=$(ls build/fuzz_artifacts 2>/dev/null | wc -l)
  echo "exit=$lf_rc artifacts=$artifacts" >> "$RES/fuzz_libfuzzer.log"
  if [ "$lf_rc" -eq 0 ] && [ "$artifacts" -eq 0 ]; then
    line=$(grep -E '^stat::number_of_executed_units|^stat::new_units_added' "$RES/fuzz_libfuzzer.log" | tr '\n' ' ')
    status "fuzz (libFuzzer, clang, ASan)" PASS "${line:-exit=0}"
  else
    status "fuzz (libFuzzer, clang, ASan)" FAIL "exit=$lf_rc artifacts=$artifacts; see results/fuzz_libfuzzer.log"
  fi
else
  echo "NOT RUN (libFuzzer: no clang++ with -fsanitize=fuzzer runtime found; see scripts/clang_env.sh)" >> "$STATUS"
fi

{
  echo "# command: ./build/bin-release/bench all $BENCH_ITERS"
  echo "# host_cpu=$(grep -m1 'model name' /proc/cpuinfo 2>/dev/null | cut -d: -f2- | sed 's/^ //')"
  ./build/bin-release/bench all "$BENCH_ITERS" 2>&1
} > "$RES/benchmark.txt"
if grep -q 'RESULT stage=stage4_pooled size=large' "$RES/benchmark.txt"; then
  status "benchmark (release, $BENCH_ITERS iters)" PASS "results/benchmark.txt"
else
  status "benchmark (release, $BENCH_ITERS iters)" FAIL "see results/benchmark.txt"
fi

( cd stage3_cxx/compile_fail && CARGO_TARGET_DIR="$ROOT/build/target-compile-fail" cargo build --offline ) > "$RES/compile_fail.log" 2>&1
cf_rc=$?
if [ "$cf_rc" -ne 0 ] && grep -q 'lifetime may not live long enough' "$RES/compile_fail.log"; then
  status "cxx compile-fail (borrowed return)" PASS "rejected as expected (exit=$cf_rc)"
else
  status "cxx compile-fail (borrowed return)" FAIL "unexpected build result exit=$cf_rc"
fi

python3 scripts/count_unsafe.py > "$RES/unsafe_counts.txt" 2>&1 && status "count_unsafe.py" PASS "results/unsafe_counts.txt" || status "count_unsafe.py" FAIL "see results/unsafe_counts.txt"

# cargo-fuzz is the only suite member not installed here; the clang++ libFuzzer
# target above runs the same harness.
if ! command -v cargo-fuzz >/dev/null 2>&1; then
  echo "NOT RUN (cargo-fuzz is not installed; the clang++ libFuzzer target is used instead)" >> "$STATUS"
fi

echo
echo "== run_all complete: see results/run_status.txt =="
cat "$STATUS"

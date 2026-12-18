#!/usr/bin/env bash
# Builds the C++ objects and Rust staticlibs for all stages, plus the tests,
# bug repros, fuzzers and benchmark:
#   scripts/build.sh debug    ASan+UBSan on both sides (-O1); also builds the clang++ libFuzzer target
#   scripts/build.sh release  -O2 C++, release Rust staticlibs
#   scripts/build.sh all      both; artifacts go under build/
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

export PATH="$HOME/.cargo/bin:$PATH"
export CARGO_HOME="${CARGO_HOME:-$HOME/.cargo}"
export RUSTUP_HOME="${RUSTUP_HOME:-$HOME/.rustup}"
mkdir -p "$ROOT/build"

MODE="${1:-all}"
HOST_TARGET="x86_64-unknown-linux-gnu"
CXX="${CXX:-g++}"

build_rust_debug() {
  echo "[build] Rust staticlibs with ASan (nightly -Zsanitizer=address, -Zbuild-std)"
  local target_dir="$ROOT/build/target-debug"
  mkdir -p "$target_dir"
  # cxx-build reads this to instrument the generated C++ glue too.
  export SAFEBRIDGE_SANITIZE=1
  export RUSTFLAGS="-Zsanitizer=address"
  # Offline first; retry online if the registry cache is cold.
  if ! cargo +nightly build --release -Zbuild-std --target "$HOST_TARGET" \
       --target-dir "$target_dir" --manifest-path "$ROOT/Cargo.toml" --offline 2>"$ROOT/build/rust-debug.err"; then
    cargo +nightly build --release -Zbuild-std --target "$HOST_TARGET" \
       --target-dir "$target_dir" --manifest-path "$ROOT/Cargo.toml"
  fi
  unset SAFEBRIDGE_SANITIZE RUSTFLAGS
}

build_rust_release() {
  echo "[build] Rust staticlibs (release)"
  local target_dir="$ROOT/build/target-release"
  mkdir -p "$target_dir"
  unset SAFEBRIDGE_SANITIZE RUSTFLAGS
  if ! cargo build --release --target-dir "$target_dir" --manifest-path "$ROOT/Cargo.toml" --offline 2>"$ROOT/build/rust-release.err"; then
    cargo build --release --target-dir "$target_dir" --manifest-path "$ROOT/Cargo.toml"
  fi
}

cpp_flags() {
  local mode="$1"
  if [ "$mode" = "debug" ]; then
    echo "-std=c++17 -g -O1 -fno-omit-frame-pointer -fsanitize=address,undefined -fno-sanitize-recover=all -Wall -Wextra -Wno-unused-parameter"
  else
    echo "-std=c++17 -O2 -DNDEBUG -Wall -Wextra -Wno-unused-parameter"
  fi
}

rust_lib_dir() {
  local mode="$1"
  if [ "$mode" = "debug" ]; then
    echo "$ROOT/build/target-debug/$HOST_TARGET/release"
  else
    echo "$ROOT/build/target-release/release"
  fi
}

rust_cxxbridge_dir() {
  local mode="$1"
  # With --target (debug build), cxxbridge lands under the triple directory.
  if [ "$mode" = "debug" ]; then
    echo "$ROOT/build/target-debug/$HOST_TARGET"
  else
    echo "$ROOT/build/target-release"
  fi
}

compile() {  # compile <mode> <out.o> <src.cpp> [flags...]
  local mode="$1" out="$2" src="$3"
  shift 3
  mkdir -p "$(dirname "$out")"
  local flags
  flags="$(cpp_flags "$mode")"
  # shellcheck disable=SC2086
  "$CXX" $flags "$@" -c "$src" -o "$out"
}

link() {  # link <mode> <out_bin> <objs...> -- <libs...>
  local mode="$1" out="$2"
  shift 2
  local objs=() libs=() seen_libs=0
  for a in "$@"; do
    if [ "$a" = "--" ]; then seen_libs=1; continue; fi
    if [ "$seen_libs" = 1 ]; then libs+=("$a"); else objs+=("$a"); fi
  done
  mkdir -p "$(dirname "$out")"
  local flags
  flags="$(cpp_flags "$mode")"
  local extra=()
  # bench counts Rust allocator calls with --wrap (C++ operator new is
  # overridden in bench.cpp because --wrap does not affect libstdc++).
  case "$out" in
    */bench) extra=(-Wl,--wrap=malloc -Wl,--wrap=calloc -Wl,--wrap=realloc -Wl,--wrap=free) ;;
  esac
  # shellcheck disable=SC2086
  "$CXX" $flags "${objs[@]}" -o "$out" "${libs[@]}" "${extra[@]}" -lpthread -ldl -lm
}

build_mode() {
  local mode="$1"
  local obj="$ROOT/build/obj-$mode"
  local bin="$ROOT/build/bin-$mode"
  local rlib rinc
  rlib="$(rust_lib_dir "$mode")"
  rinc="$(rust_cxxbridge_dir "$mode")"
  mkdir -p "$obj" "$bin"

  echo "[build] C++ objects ($mode)"
  compile "$mode" "$obj/stage1_safe_http.o" stage1_cpp/src/safe_http.cpp -Icommon_cpp -Istage1_cpp/include
  compile "$mode" "$obj/stage1_backend.o" stage1_cpp/src/stage1_backend.cpp -Icommon_cpp -Istage1_cpp/include
  compile "$mode" "$obj/stage2_backend.o" stage2_naive_ffi/src/stage2_backend.cpp -Icommon_cpp -Istage2_naive_ffi/include
  compile "$mode" "$obj/stage3_backend.o" stage3_cxx/src/stage3_backend.cpp -Icommon_cpp -I"$rinc/cxxbridge"
  compile "$mode" "$obj/stage4_backend.o" stage4_temporal_guard/src/stage4_backend.cpp -Icommon_cpp -Istage4_temporal_guard/include

  local all_backends=(
    "$obj/stage1_safe_http.o" "$obj/stage1_backend.o"
    "$obj/stage2_backend.o" "$obj/stage3_backend.o" "$obj/stage4_backend.o"
  )
  local all_rust=(
    "$rlib/libsafebridge_stage2.a" "$rlib/libsafebridge_stage3.a" "$rlib/libsafebridge_stage4.a"
  )

  echo "[build] stage1 unit tests ($mode)"
  compile "$mode" "$obj/stage1_tests_main.o" stage1_cpp/src/stage1_tests_main.cpp -Icommon_cpp -Istage1_cpp/include
  link "$mode" "$bin/stage1_tests" "$obj/stage1_safe_http.o" "$obj/stage1_backend.o" "$obj/stage1_tests_main.o" --

  echo "[build] parity tests ($mode)"
  compile "$mode" "$obj/parity_tests.o" tests/parity_tests.cpp \
    -Icommon_cpp -Istage1_cpp/include -Istage2_naive_ffi/include -Istage4_temporal_guard/include -I"$rinc/cxxbridge"
  link "$mode" "$bin/parity_tests" "${all_backends[@]}" "$obj/parity_tests.o" -- "${all_rust[@]}"

  echo "[build] stage2 bug repros ($mode)"
  compile "$mode" "$obj/stage2_bug_repros.o" stage2_naive_ffi/bug_repros/stage2_bug_repros.cpp \
    -Icommon_cpp -Istage2_naive_ffi/include
  link "$mode" "$bin/stage2_bug_repros" "$obj/stage2_bug_repros.o" -- "$rlib/libsafebridge_stage2.a"

  echo "[build] stage4 stale-handle tests ($mode)"
  compile "$mode" "$obj/stage4_stale_test.o" stage4_temporal_guard/tests/stage4_stale_test.cpp \
    -Icommon_cpp -Istage4_temporal_guard/include
  link "$mode" "$bin/stage4_stale_test" "$obj/stage4_stale_test.o" -- "$rlib/libsafebridge_stage4.a"

  echo "[build] fuzz target ($mode)"
  compile "$mode" "$obj/fuzz_target.o" tests/fuzz_target.cpp \
    -Icommon_cpp -Itests -Istage1_cpp/include -Istage2_naive_ffi/include -Istage4_temporal_guard/include -I"$rinc/cxxbridge"
  link "$mode" "$bin/fuzz_target" "${all_backends[@]}" "$obj/fuzz_target.o" -- "${all_rust[@]}"

  echo "[build] benchmark ($mode)"
  compile "$mode" "$obj/bench.o" bench/bench.cpp \
    -Icommon_cpp -Istage1_cpp/include -Istage2_naive_ffi/include -Istage4_temporal_guard/include -I"$rinc/cxxbridge"
  link "$mode" "$bin/bench" "${all_backends[@]}" "$obj/bench.o" -- "${all_rust[@]}"

  echo "[build] corpus dumper ($mode)"
  compile "$mode" "$obj/dump_corpus.o" tests/dump_corpus.cpp -Icommon_cpp -Itests
  link "$mode" "$bin/dump_corpus" "$obj/dump_corpus.o" --

  if [ "$mode" = "debug" ]; then
    build_libfuzzer "$obj" "$bin" "$rinc" "${all_rust[@]}"
  fi
}

# libFuzzer target: clang++ with the fuzzer runtime, linked against the
# ASan-instrumented Rust staticlibs from build_rust_debug. Skipped if absent.
build_libfuzzer() {
  local obj="$1" bin="$2" rinc="$3"
  shift 3
  local rust_libs=("$@")
  local fuzz_bin="$bin/fuzz_libfuzzer"
  rm -f "$fuzz_bin"
  # shellcheck disable=SC1091
  source "$ROOT/scripts/clang_env.sh"
  local clang
  if ! clang="$(clang_find)"; then
    echo "[build] libFuzzer target SKIPPED (no clang++ found; see scripts/clang_env.sh)"
    return 0
  fi
  if ! clang_has_fuzzer "$clang"; then
    echo "[build] libFuzzer target SKIPPED ($clang has no -fsanitize=fuzzer runtime)"
    return 0
  fi
  echo "[build] libFuzzer target (clang: $clang)"
  local fuzz_flags="-std=c++17 -g -O1 -fno-omit-frame-pointer -fsanitize=fuzzer,address,undefined -fno-sanitize-recover=all -Wall -Wextra -Wno-unused-parameter"
  # Compile the C++ sources directly with clang so the whole C++ side uses
  # clang's sanitizer runtimes; link the ASan-instrumented Rust staticlibs.
  # shellcheck disable=SC2086
  "$clang" $fuzz_flags \
    tests/fuzz_libfuzzer.cpp \
    stage1_cpp/src/safe_http.cpp stage1_cpp/src/stage1_backend.cpp \
    stage2_naive_ffi/src/stage2_backend.cpp stage3_cxx/src/stage3_backend.cpp \
    stage4_temporal_guard/src/stage4_backend.cpp \
    -Icommon_cpp -Istage1_cpp/include -Istage2_naive_ffi/include \
    -Istage4_temporal_guard/include -I"$rinc/cxxbridge" \
    "${rust_libs[@]}" -lpthread -ldl -lm -o "$fuzz_bin" 2>"$ROOT/build/libfuzzer-build.err" || {
      echo "[build] libFuzzer link FAILED (see build/libfuzzer-build.err)"; tail -5 "$ROOT/build/libfuzzer-build.err" >&2; return 1; }
  echo "$clang" > "$ROOT/build/libfuzzer-clang.txt"
  "$clang" --version | head -1 >> "$ROOT/build/libfuzzer-clang.txt"
}

case "$MODE" in
  debug)
    build_rust_debug
    build_mode debug
    ;;
  release)
    build_rust_release
    build_mode release
    ;;
  all)
    build_rust_debug
    build_rust_release
    build_mode debug
    build_mode release
    ;;
  *)
    echo "usage: scripts/build.sh [debug|release|all]" >&2
    exit 64
    ;;
esac

echo "[build] done: $MODE"

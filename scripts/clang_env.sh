#!/usr/bin/env bash
# Locates a clang++ with a libFuzzer runtime, in order:
#   1. $CLANGXX if set and executable
#   2. clang++ on PATH
#   3. ~/opt/clang18/usr/bin/clang++-18 (Ubuntu clang-18 debs extracted with
#      dpkg-deb -x; needs the LD_LIBRARY_PATH set below)
clang_find() {
  if [ -n "${CLANGXX:-}" ] && [ -x "${CLANGXX}" ]; then
    echo "${CLANGXX}"
    return 0
  fi
  if command -v clang++ >/dev/null 2>&1; then
    command -v clang++
    return 0
  fi
  local local_clang="$HOME/opt/clang18/usr/bin/clang++-18"
  if [ -x "$local_clang" ]; then
    export LD_LIBRARY_PATH="$HOME/opt/clang18/usr/lib/x86_64-linux-gnu:$HOME/opt/clang18/usr/lib/llvm-18/lib${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
    export PATH="$HOME/opt/clang18/usr/bin:$PATH"
    echo "$local_clang"
    return 0
  fi
  return 1
}

# Probes whether the compiler can link -fsanitize=fuzzer.
clang_has_fuzzer() {
  local clang="$1"
  local probe="/tmp/sb_fuzzer_probe_$$.cpp"
  printf 'extern "C" int LLVMFuzzerTestOneInput(const unsigned char*, unsigned long){return 0;}\n' > "$probe"
  if "$clang" -fsanitize=fuzzer "$probe" -o "${probe%.cpp}" >/dev/null 2>&1; then
    rm -f "${probe%.cpp}" "$probe"
    return 0
  fi
  rm -f "$probe"
  return 1
}

// tests/fuzz_libfuzzer.cpp — libFuzzer harness for safebridge-ffi.
//
// Built with clang++ 18 (-fsanitize=fuzzer,address,undefined) against the
// ASan-instrumented Rust staticlibs. Every input is run through all four
// stage backends (each on its own copy, since parsing decodes in place) and
// the serialized results are compared. A divergence or any sanitizer finding
// anywhere in C++ or Rust aborts the fuzzer and writes the artifact.
//
// Corpus layout: the first byte selects the header-search needle
// (0 = none, 1..5 = entries of kNeedles); the rest is the request bytes.
//
// Run:  build/bin-clang/fuzz_libfuzzer [corpus_dir] [libFuzzer flags...]
// Seed corpus (written by scripts/build.sh): fuzz_corpus/*

#include <cstdint>
#include <cstdio>
#include <cstring>
#include <memory>
#include <string>
#include <vector>

#include "safe_http_backend.h"

namespace {

const char* const kNeedles[] = {"", "Set-Cookie: ", "HTTP", "\r\n", "a=1", "Host:"};

std::vector<std::unique_ptr<sb::ParseBackend>>* g_backends = nullptr;

}  // namespace

extern "C" int LLVMFuzzerInitialize(int* argc, char*** argv) {
  (void)argc;
  (void)argv;
  g_backends = new std::vector<std::unique_ptr<sb::ParseBackend>>();
  g_backends->push_back(sb::make_stage1_backend());
  g_backends->push_back(sb::make_stage2_backend());
  g_backends->push_back(sb::make_stage3_backend());
  g_backends->push_back(sb::make_stage4_backend());
  for (auto& b : *g_backends) {
    if (!b) {
      std::fprintf(stderr, "fuzz_libfuzzer: backend init failed\n");
      std::abort();
    }
  }
  return 0;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (size == 0 || !g_backends) return 0;
  const size_t needle_idx = data[0] % (sizeof(kNeedles) / sizeof(kNeedles[0]));
  const char* needle = kNeedles[needle_idx];
  const size_t needle_len = std::strlen(needle);
  const char* wire = reinterpret_cast<const char*>(data + 1);
  const size_t wire_len = size - 1;

  std::vector<char> scratch(wire_len ? wire_len : 1);
  std::string baseline;
  for (size_t k = 0; k < g_backends->size(); ++k) {
    if (wire_len) std::memcpy(scratch.data(), wire, wire_len);
    sb::Parsed out = (*g_backends)[k]->parse(scratch.data(), wire_len, needle, needle_len);
    std::string ser = sb::serialize(scratch.data(), out);
    if (k == 0) {
      baseline = std::move(ser);
    } else if (ser != baseline) {
      std::fprintf(stderr, "FUZZ PARITY MISMATCH stage1 vs %s\n  stage1: %s\n  %s: %s\n",
                   (*g_backends)[k]->name(), baseline.c_str(), (*g_backends)[k]->name(),
                   ser.c_str());
      std::abort();
    }
  }
  return 0;
}

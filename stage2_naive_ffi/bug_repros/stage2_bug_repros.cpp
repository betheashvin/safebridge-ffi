// Four cross-language failure modes at a raw extern "C" boundary. Each is
// selected by a command-line mode; the normal Stage 2 tests never run them.
//
//   stage2_bug_repros a        use-after-free across the boundary
//   stage2_bug_repros b        length/bounds mismatch -> over-read in Rust
//   stage2_bug_repros c        ownership ambiguity -> double free
//   stage2_bug_repros d-abort  Rust panic escaping extern "C" (uncontained)
//   stage2_bug_repros d-catch  Rust panic contained by catch_unwind
//
// Build with ASan+UBSan on both sides (scripts/build.sh). Expected results:
// a/b/c exit non-zero with an ASan report, d-abort exits 134 (SIGABRT),
// d-catch exits 0 and returns 9 (SB_PARSE_INTERNAL_PANIC).

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>

#include "safe_http_ffi.h"

namespace {

void banner(const char* mode, const char* what) {
  std::printf("=== stage2 bug repro [%s]: %s ===\n", mode, what);
  std::fflush(stdout);
}

// (a) C++ asks Rust for a borrowed view, frees the buffer and reallocates a
// different one. The view is just {ptr, len} with no lifetime, so using it
// reads freed memory.
int repro_a() {
  banner("a", "use-after-free: C++ frees buffer while Rust holds a borrowed view");
  const char* wire = "GET /orders/42 HTTP/1.1\r\nHost: shop.example\r\n\r\n";
  size_t n = std::strlen(wire);
  uint8_t* buf = static_cast<uint8_t*>(std::malloc(n));
  std::memcpy(buf, wire, n);

  SbOut out;
  std::memset(&out, 0, sizeof(out));
  int32_t st = sb_parse_in_place(buf, n, nullptr, 0, &out);
  if (st != SB_PARSE_OK) {
    std::fprintf(stderr, "unexpected parse status %d\n", st);
    return 2;
  }
  SbBorrowedView method_view;
  sb_slice_view(buf, &out.method, &method_view);
  std::printf("obtained borrowed view: len=%zu\n", method_view.len);
  sb_out_free(&out);

  // Buffer is freed and the memory is reused for a new request of equal size.
  std::free(buf);
  uint8_t* next = static_cast<uint8_t*>(std::malloc(n));
  std::string replacement = "POST /other HTTP/1.1\r\nHost: x\r\n\r\n";
  replacement.resize(n, ' ');  // pad to the original request's length
  std::memcpy(next, replacement.data(), n);
  (void)next;

  // The stale view still compiles and type-checks; Rust reads the freed buffer.
  std::printf("using stale view (Rust will read the freed buffer)...\n");
  std::fflush(stdout);
  uint64_t sum = sb_view_checksum(&method_view);
  std::printf("checksum=%llu\n", static_cast<unsigned long long>(sum));
  std::free(next);
  return 0;
}

// (b) ptr and len are independent values. Rust trusts the length and builds a
// slice past the end of the allocation.
int repro_b() {
  banner("b", "length mismatch: view.len exceeds the allocation, Rust over-reads");
  const char* wire = "GET /items?page=3 HTTP/1.1\r\nX-Len: 4096\r\n\r\n";
  size_t n = std::strlen(wire);
  uint8_t* buf = static_cast<uint8_t*>(std::malloc(n));
  std::memcpy(buf, wire, n);

  SbOut out;
  std::memset(&out, 0, sizeof(out));
  int32_t st = sb_parse_in_place(buf, n, nullptr, 0, &out);
  if (st != SB_PARSE_OK) {
    std::free(buf);
    return 2;
  }
  SbBorrowedView view;
  sb_slice_view(buf, &out.target, &view);
  std::printf("buffer=%zu bytes, view.len=%zu; now desynchronising len...\n", n, view.len);
  sb_out_free(&out);

  // A caller that trusts a length field from elsewhere would end up here.
  view.len = 4096;
  std::printf("calling Rust with view.len=%zu over a %zu-byte allocation...\n", view.len, n);
  std::fflush(stdout);
  uint64_t sum = sb_view_checksum(&view);
  std::printf("checksum=%llu\n", static_cast<unsigned long long>(sum));
  std::free(buf);
  return 0;
}

// (c) Rust returns an allocated array; the C struct is a raw pointer and a
// count. C++ copies the handle and both sides free it: sb_owned_fields_free
// drops the Rust Box, then std::free releases the same address again.
int repro_c() {
  banner("c", "ownership ambiguity: Rust frees its Box, C++ frees the same pointer");
  SbOwnedFields owned;
  std::memset(&owned, 0, sizeof(owned));
  sb_fields_alloc(8, &owned);
  std::printf("Rust allocated fields ptr=%p count=%u\n", (void*)owned.fields, owned.count);

  SbOwnedFields stale_copy = owned;  // C++ believes it also owns this pointer
  sb_owned_fields_free(&owned);      // Rust drops the Box
  std::printf("Rust side freed; C++ now frees its copy with std::free...\n");
  std::fflush(stdout);
  std::free(stale_copy.fields);      // double free across the boundary
  std::printf("unreachable on a sanitized build\n");
  return 0;
}

// (d) Rust panic across extern "C".
int repro_d_abort() {
  banner("d-abort", "panic escaping extern \"C\" without catch_unwind -> abort");
  std::printf("calling sb_repro_panic_uncontained()...\n");
  std::fflush(stdout);
  int32_t v = sb_repro_panic_uncontained();
  std::printf("returned %d (expected: process aborts before this line)\n", v);
  return 0;
}

int repro_d_catch() {
  banner("d-catch", "panic contained by catch_unwind -> error code returned");
  std::printf("calling sb_repro_panic_contained()...\n");
  std::fflush(stdout);
  int32_t v = sb_repro_panic_contained();
  std::printf("sb_repro_panic_contained() returned %d (expected %d = SB_PARSE_INTERNAL_PANIC)\n", v,
              SB_PARSE_INTERNAL_PANIC);
  return v == SB_PARSE_INTERNAL_PANIC ? 0 : 1;
}

void usage() {
  std::printf(
      "usage: stage2_bug_repros <mode>\n"
      "  a        use-after-free across the FFI boundary (ASan expected)\n"
      "  b        length/bounds mismatch over-read in Rust (ASan expected)\n"
      "  c        ownership ambiguity double-free (ASan expected)\n"
      "  d-abort  uncontained Rust panic across extern \"C\" (SIGABRT expected)\n"
      "  d-catch  contained Rust panic via catch_unwind (error code 9)\n");
}

}  // namespace

int main(int argc, char** argv) {
  if (argc != 2) {
    usage();
    return 64;
  }
  const char* m = argv[1];
  if (std::strcmp(m, "a") == 0) return repro_a();
  if (std::strcmp(m, "b") == 0) return repro_b();
  if (std::strcmp(m, "c") == 0) return repro_c();
  if (std::strcmp(m, "d-abort") == 0) return repro_d_abort();
  if (std::strcmp(m, "d-catch") == 0) return repro_d_catch();
  usage();
  return 64;
}

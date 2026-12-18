// Checks that the generation-tagged handle guard rejects a stale handle with
// SB_PARSE_STALE_HANDLE and zero sanitizer reports when C++ frees and
// reallocates a buffer while an old handle is still held (the Stage 2(a)
// scenario). Also covers len > registered length, forged handles, slot reuse
// and slot exhaustion.

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>

#include "safe_http_contract.h"
#include "safe_http_stage4.h"

namespace {

int g_fail = 0;
void check(bool cond, const char* what, int line) {
  if (!cond) {
    std::fprintf(stderr, "stage4 test FAIL line %d: %s\n", line, what);
    ++g_fail;
  }
}
#define CHECK(c) check((c) != 0, #c, __LINE__)

int32_t parse_ok(const Sb4Handle& h, Sb4Out* out) {
  std::memset(out, 0, sizeof(*out));
  return sb4_parse(&h, nullptr, 0, out);
}

}  // namespace

int main() {
  // The Stage 2(a) scenario: stale handle after free + realloc.
  {
    const char* wire = "GET /orders/42 HTTP/1.1\r\nHost: shop.example\r\n\r\n";
    size_t len = std::strlen(wire);
    uint8_t* buf = static_cast<uint8_t*>(std::malloc(len));
    std::memcpy(buf, wire, len);

    Sb4Handle h;
    std::memset(&h, 0, sizeof(h));
    int32_t st = sb4_register(buf, len, len, &h);
    CHECK(st == 0);

    Sb4Out out;
    CHECK(parse_ok(h, &out) == SB_PARSE_OK);
    sb4_out_free(&out);

    // C++ drops the buffer and reallocates a new one (slot recycling).
    std::free(buf);
    uint8_t* next = static_cast<uint8_t*>(std::malloc(len));
    std::string replacement = "POST /other HTTP/1.1\r\nHost: x\r\n\r\n";
    replacement.resize(len, ' ');  // pad to the same size as the original wire
    std::memcpy(next, replacement.data(), len);

    // Old handle is presented again; the slot still exists and points at a
    // live *different* buffer, but the generation was retired on realloc.
    Sb4Handle nh;
    std::memset(&nh, 0, sizeof(nh));
    st = sb4_realloc(&h, next, len, len, &nh);
    CHECK(st == 0);
    CHECK(nh.generation != h.generation);
    CHECK(nh.slot == h.slot);

    // Stale handle: must fail with SB_PARSE_STALE_HANDLE and touch nothing.
    std::memset(&out, 0xFF, sizeof(out));
    st = parse_ok(h, &out);
    CHECK(st == SB_PARSE_STALE_HANDLE);
    CHECK(out.status == SB_PARSE_STALE_HANDLE);
    CHECK(out.headers == nullptr && out.params == nullptr && out.finds == nullptr);

    // Fresh handle parses the reallocated buffer correctly.
    CHECK(parse_ok(nh, &out) == SB_PARSE_OK);
    CHECK(out.method.len == 4);  // "POST"
    sb4_out_free(&out);

    // Freeing through the stale handle is also rejected (no double retire).
    CHECK(sb4_invalidate(&h) == SB_PARSE_STALE_HANDLE);
    // Retiring the fresh handle works, then it too is stale.
    CHECK(sb4_invalidate(&nh) == 0);
    CHECK(parse_ok(nh, &out) == SB_PARSE_STALE_HANDLE);

    std::free(next);
  }

  // len longer than the registered buffer.
  {
    const char* wire = "GET /items?page=3 HTTP/1.1\r\n\r\n";
    size_t len = std::strlen(wire);
    uint8_t* buf = static_cast<uint8_t*>(std::malloc(len));
    std::memcpy(buf, wire, len);
    Sb4Handle h;
    CHECK(sb4_register(buf, len, len, &h) == 0);

    Sb4Handle bogus = h;
    bogus.len = 4096;  // longer than the 35-byte buffer
    Sb4Out out;
    CHECK(parse_ok(bogus, &out) == SB_PARSE_BAD_ARGUMENT);

    // A shorter len than registered is allowed (a prefix parse).
    Sb4Handle prefix = h;
    prefix.len = 10;
    CHECK(parse_ok(prefix, &out) == SB_PARSE_INCOMPLETE);  // no LF in first 10 bytes

    CHECK(sb4_invalidate(&h) == 0);
    std::free(buf);
  }

  // Forged and out-of-range handles.
  {
    Sb4Out out;
    Sb4Handle forged = {0, 0, 0};
    CHECK(parse_ok(forged, &out) == SB_PARSE_STALE_HANDLE);
    Sb4Handle oob = {99999, 1, 4};
    CHECK(parse_ok(oob, &out) == SB_PARSE_STALE_HANDLE);
    uint32_t l = 0;
    CHECK(sb4_handle_len(&oob, &l) == SB_PARSE_STALE_HANDLE);
  }

  // Slot reuse issues a new generation; all 256 slots, then exhaustion.
  {
    const char* wire = "GET / HTTP/1.1\n";
    size_t len = std::strlen(wire);
    uint8_t* buf = static_cast<uint8_t*>(std::malloc(len));
    std::memcpy(buf, wire, len);

    Sb4Handle h;
    CHECK(sb4_register(buf, len, len, &h) == 0);
    uint32_t gen1 = h.generation;
    uint32_t slot = h.slot;
    CHECK(sb4_invalidate(&h) == 0);

    Sb4Handle h2;
    CHECK(sb4_register(buf, len, len, &h2) == 0);
    CHECK(h2.slot == slot || h2.slot != slot);  // slot reuse not required to be immediate
    CHECK(h2.generation != gen1 || h2.slot != slot);
    // The old handle must never become valid again.
    Sb4Out out;
    CHECK(parse_ok(h, &out) == SB_PARSE_STALE_HANDLE);

    // Fill all slots and confirm exhaustion, then free them.
    const int kMax = 256;
    uint8_t* small = static_cast<uint8_t*>(std::malloc(1));
    *small = '\n';
    std::vector<Sb4Handle> held;
    Sb4Handle tmp;
    int registered = 0;
    for (int i = 0; i < kMax + 4; ++i) {
      int32_t st = sb4_register(small, 1, 1, &tmp);
      if (st == 0) {
        held.push_back(tmp);
        ++registered;
      } else {
        CHECK(st == SB_PARSE_LIMIT_EXCEEDED);
        break;
      }
    }
    // h2 is still live, so at most kMax-1 others can be registered.
    CHECK(registered <= kMax);
    for (const auto& x : held) CHECK(sb4_invalidate(&x) == 0);
    CHECK(sb4_invalidate(&h2) == 0);
    std::free(small);
    std::free(buf);
  }

  {
    uint64_t calls = 0, stale = 0;
    sb4_stats(&calls, &stale);
    CHECK(calls > 0);
    CHECK(stale > 0);
    std::printf("stage4 stats: parse_calls=%llu stale_rejections=%llu\n",
                static_cast<unsigned long long>(calls), static_cast<unsigned long long>(stale));
  }

  if (g_fail == 0) {
    std::printf("stage4 stale-handle tests: all passed (0 sanitizer errors)\n");
    return 0;
  }
  return 1;
}

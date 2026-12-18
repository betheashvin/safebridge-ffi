// Calls the raw extern "C" staticlib and copies the returned offset/length
// slices into the shared Parsed model. Rust parses `buf` in place; the
// offsets refer to that same buffer.
#include <cstring>
#include <string>

#include "safe_http_backend.h"
#include "safe_http_ffi.h"

namespace sb {
namespace {

class Stage2Backend final : public ParseBackend {
 public:
  Parsed parse(char* buf, size_t len, const char* needle, size_t needle_len) override {
    Parsed p;
    SbOut out;
    std::memset(&out, 0, sizeof(out));
    int32_t st = sb_parse_in_place(reinterpret_cast<uint8_t*>(buf), len,
                                   reinterpret_cast<const uint8_t*>(needle), needle_len, &out);
    p.status = st;
    if (st != SB_PARSE_OK) {
      sb_out_free(&out);
      return p;
    }
    p.method = {out.method.off, out.method.len, out.method.present};
    p.target = {out.target.off, out.target.len, out.target.present};
    p.has_query = out.has_query != 0;
    p.query_off = out.query_off;
    p.query_len = out.query_len;
    p.headers.reserve(out.header_count);
    for (uint32_t i = 0; i < out.header_count; ++i) {
      const SbField& f = out.headers[i];
      p.headers.push_back(FieldOut{{f.name.off, f.name.len, f.name.present},
                                   {f.value.off, f.value.len, f.value.present}});
    }
    p.query.reserve(out.query_count);
    for (uint32_t i = 0; i < out.query_count; ++i) {
      const SbField& f = out.query[i];
      p.query.push_back(FieldOut{{f.name.off, f.name.len, f.name.present},
                                 {f.value.off, f.value.len, f.value.present}});
    }
    p.finds.reserve(out.find_count);
    for (uint32_t i = 0; i < out.find_count; ++i) {
      p.finds.push_back(FindCursor{out.finds[i].off, out.finds[i].len});
    }
    sb_out_free(&out);
    return p;
  }

  const char* name() const override { return "stage2_naive_ffi"; }
};

}  // namespace

std::unique_ptr<ParseBackend> make_stage2_backend() {
  return std::unique_ptr<ParseBackend>(new Stage2Backend());
}

}  // namespace sb

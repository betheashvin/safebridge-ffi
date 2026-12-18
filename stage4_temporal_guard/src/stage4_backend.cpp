// Registers the caller's buffer for one parse, passes only the generation-tagged
// handle into Rust, then invalidates it. This per-parse register/invalidate is
// the guard's worst case; bench.cpp's stage4_pooled variant reuses one handle.
#include <cstring>

#include "safe_http_backend.h"
#include "safe_http_stage4.h"

namespace sb {
namespace {

class Stage4Backend final : public ParseBackend {
 public:
  Parsed parse(char* buf, size_t len, const char* needle, size_t needle_len) override {
    Parsed p;
    uint8_t dummy = 0;
    uint8_t* ptr = reinterpret_cast<uint8_t*>(buf);
    if (ptr == nullptr) ptr = &dummy;

    Sb4Handle h;
    std::memset(&h, 0, sizeof(h));
    int32_t rs = sb4_register(ptr, len, len, &h);
    if (rs != 0) {
      p.status = rs;
      return p;
    }

    Sb4Out out;
    std::memset(&out, 0, sizeof(out));
    int32_t st = sb4_parse(&h, reinterpret_cast<const uint8_t*>(needle), needle_len, &out);
    sb4_invalidate(&h);
    p.status = st;
    if (st != SB_PARSE_OK) {
      sb4_out_free(&out);
      return p;
    }
    p.method = {out.method.off, out.method.len, out.method.present};
    p.target = {out.target.off, out.target.len, out.target.present};
    p.has_query = out.has_query != 0;
    p.query_off = out.query_off;
    p.query_len = out.query_len;
    p.headers.reserve(out.header_count);
    for (uint32_t i = 0; i < out.header_count; ++i) {
      const Sb4Field& f = out.headers[i];
      p.headers.push_back(FieldOut{{f.name.off, f.name.len, f.name.present},
                                   {f.value.off, f.value.len, f.value.present}});
    }
    p.query.reserve(out.param_count);
    for (uint32_t i = 0; i < out.param_count; ++i) {
      const Sb4Field& f = out.params[i];
      p.query.push_back(FieldOut{{f.name.off, f.name.len, f.name.present},
                                 {f.value.off, f.value.len, f.value.present}});
    }
    p.finds.reserve(out.find_count);
    for (uint32_t i = 0; i < out.find_count; ++i) {
      p.finds.push_back(FindCursor{out.finds[i].off, out.finds[i].len});
    }
    sb4_out_free(&out);
    return p;
  }

  const char* name() const override { return "stage4_temporal_guard"; }
};

}  // namespace

std::unique_ptr<ParseBackend> make_stage4_backend() {
  return std::unique_ptr<ParseBackend>(new Stage4Backend());
}

}  // namespace sb

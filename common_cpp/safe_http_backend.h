// Uniform entry point implemented by every stage. The parity test, fuzzer and
// benchmark call only through this interface.

#ifndef SAFE_HTTP_BACKEND_H
#define SAFE_HTTP_BACKEND_H

#include <cstddef>
#include <cstdint>
#include <memory>
#include <string>

#include "safe_http_model.h"

namespace sb {

// `parse` may rewrite the query region of `buf` in place. `needle` (optional)
// is searched in the header block.
class ParseBackend {
 public:
  virtual ~ParseBackend() = default;
  virtual Parsed parse(char* buf, size_t len, const char* needle, size_t needle_len) = 0;
  virtual const char* name() const = 0;
};

std::unique_ptr<ParseBackend> make_stage1_backend();
std::unique_ptr<ParseBackend> make_stage2_backend();
std::unique_ptr<ParseBackend> make_stage3_backend();
std::unique_ptr<ParseBackend> make_stage4_backend();

}  // namespace sb

#endif  // SAFE_HTTP_BACKEND_H

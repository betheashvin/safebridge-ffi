// Baseline C++17 parser: raw pointers and lengths into a caller-owned buffer.
// Query decoding happens in place. The parser returns pointers into `buf`.

#ifndef SAFE_HTTP_H
#define SAFE_HTTP_H

#include <cstddef>
#include <cstdint>
#include <vector>

#include "safe_http_model.h"

namespace sb {

struct RawField {
  const char* name = nullptr;
  size_t name_len = 0;
  const char* value = nullptr;
  size_t value_len = 0;
  bool value_present = false;
};

struct ParseResultCpp {
  int status = 0;
  const char* method = nullptr;
  size_t method_len = 0;
  const char* target = nullptr;
  size_t target_len = 0;
  bool has_query = false;
  size_t query_off = 0;
  size_t query_len = 0;
  std::vector<RawField> headers;
  std::vector<RawField> query;
  std::vector<FindCursor> finds;
};

// `needle` (may be null/0) is searched in the header block only.
int parse_http_request(char* buf, size_t len, const char* needle, size_t needle_len,
                       ParseResultCpp* out);

// Converts the pointer-based result into the shared Parsed model.
Parsed parse_request_stage1(char* buf, size_t len, const char* needle, size_t needle_len);

}  // namespace sb

#endif  // SAFE_HTTP_H

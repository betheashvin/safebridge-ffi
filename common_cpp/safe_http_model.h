// Shared output model for all four stages. A parsed result is a set of
// slices into the caller's buffer: {off, len, present}.
//
// Grammar contract (strict, single request line):
//   request-line := method SP target SP version [CR] LF
//   method       := tchar+ (RFC 9110 token)
//   target       := VCHAR+; first '?' starts the query (query_off is the byte
//                   after '?', query_len is the rest of the target)
//   version      := "HTTP/1." DIGIT
//   header-line  := token ":" OWS value OWS [CR] LF
//   An empty line ends the header block; bytes after it are ignored.
//   Missing LF, a missing colon, an empty field name, or a bad method/target
//   byte returns the matching SB_PARSE_* status (see safe_http_contract.h).
//
// Query contract (split on '&', each piece split on the first '='):
//   '+' decodes to 0x20, %XX to a byte. A bad or truncated escape is
//   SB_PARSE_INVALID_ESCAPE. Leading, trailing, or doubled '&' and an empty
//   key are SB_PARSE_MALFORMED_QUERY. Key or value over 4096 bytes is
//   SB_PARSE_LIMIT_EXCEEDED. A piece without '=' has present=0.

#pragma once

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

#include "safe_http_contract.h"

namespace sb {

struct SliceOut {
  uint32_t off = 0;
  uint32_t len = 0;
  uint8_t present = 0;
};

struct FieldOut {
  SliceOut name;
  SliceOut value;
};

struct FindCursor {
  uint32_t off = 0;
  uint32_t len = 0;
};

struct Parsed {
  int32_t status = 0;
  SliceOut method;
  SliceOut target;
  bool has_query = false;
  uint32_t query_off = 0;
  uint32_t query_len = 0;
  std::vector<FieldOut> headers;
  std::vector<FieldOut> query;
  std::vector<FindCursor> finds;
};

// Canonical text form used by parity checks, the fuzzer and the benchmark.
// Slice bytes are hex-encoded so the output contains no raw control bytes.
inline void append_slice(std::string& s, const char* buf, const SliceOut& sl) {
  s += "(";
  s += std::to_string(sl.off);
  s += ",";
  s += std::to_string(sl.len);
  s += ",";
  if (sl.present == 0) {
    s += "absent";
  } else {
    static const char kHex[] = "0123456789abcdef";
    for (uint32_t i = 0; i < sl.len; ++i) {
      if (i) s += ' ';
      uint8_t c = static_cast<uint8_t>(buf[sl.off + i]);
      s += kHex[c >> 4];
      s += kHex[c & 0xF];
    }
  }
  s += ")";
}

inline std::string serialize(const char* buf, const Parsed& p) {
  std::string s;
  s.reserve(256);
  s += "st=";
  s += std::to_string(p.status);
  s += " m=";
  append_slice(s, buf, p.method);
  s += " t=";
  append_slice(s, buf, p.target);
  s += " q=";
  s += p.has_query ? "1" : "0";
  s += ":";
  s += std::to_string(p.query_off);
  s += ",";
  s += std::to_string(p.query_len);
  s += " h=[";
  for (size_t i = 0; i < p.headers.size(); ++i) {
    if (i) s += ";";
    append_slice(s, buf, p.headers[i].name);
    s += "=";
    append_slice(s, buf, p.headers[i].value);
  }
  s += "] qp=[";
  for (size_t i = 0; i < p.query.size(); ++i) {
    if (i) s += ";";
    append_slice(s, buf, p.query[i].name);
    s += "=";
    append_slice(s, buf, p.query[i].value);
  }
  s += "] f=[";
  for (size_t i = 0; i < p.finds.size(); ++i) {
    if (i) s += ";";
    s += std::to_string(p.finds[i].off);
    s += ",";
    s += std::to_string(p.finds[i].len);
  }
  s += "]";
  return s;
}

}  // namespace sb

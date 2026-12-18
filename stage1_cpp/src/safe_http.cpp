#include "safe_http.h"

#include <cstring>
#include <utility>

#include "safe_http_contract.h"

namespace sb {
namespace {

bool is_tchar(unsigned char b) {
  if ((b >= '0' && b <= '9') || (b >= 'A' && b <= 'Z') || (b >= 'a' && b <= 'z')) return true;
  switch (b) {
    case '!': case '#': case '$': case '%': case '&': case '\'': case '*':
    case '+': case '-': case '.': case '^': case '_': case '`': case '|': case '~':
      return true;
    default:
      return false;
  }
}

bool is_vchar(unsigned char b) { return b >= 0x21 && b <= 0x7E; }
bool is_ows(unsigned char b) { return b == ' ' || b == '\t'; }

int hex_val(unsigned char b, uint8_t* out) {
  if (b >= '0' && b <= '9') { *out = static_cast<uint8_t>(b - '0'); return 1; }
  if (b >= 'a' && b <= 'f') { *out = static_cast<uint8_t>(b - 'a' + 10); return 1; }
  if (b >= 'A' && b <= 'F') { *out = static_cast<uint8_t>(b - 'A' + 10); return 1; }
  return 0;
}

const char* find_byte(const char* buf, size_t from, size_t to, char c) {
  const void* p = std::memchr(buf + from, static_cast<unsigned char>(c), to - from);
  return static_cast<const char*>(p);
}

// Linear scan, no overlap skip: returns the first offset or -1.
long find_subslice(const char* hay, size_t hay_len, const char* needle, size_t needle_len) {
  if (needle_len == 0 || needle_len > hay_len) return -1;
  size_t last = hay_len - needle_len;
  for (size_t i = 0; i <= last; ++i) {
    if (std::memcmp(hay + i, needle, needle_len) == 0) return static_cast<long>(i);
  }
  return -1;
}

bool all_tchar(const char* p, size_t n) {
  for (size_t i = 0; i < n; ++i)
    if (!is_tchar(static_cast<unsigned char>(p[i]))) return false;
  return true;
}

bool all_vchar(const char* p, size_t n) {
  for (size_t i = 0; i < n; ++i)
    if (!is_vchar(static_cast<unsigned char>(p[i]))) return false;
  return true;
}

// Returns decoded length, or -1 on a bad escape. Decoding only shrinks, so
// every byte is written at or before its raw position.
long decode_in_place(char* buf, size_t start, size_t end) {
  size_t r = start, w = start;
  while (r < end) {
    unsigned char b = static_cast<unsigned char>(buf[r]);
    if (b == '+') {
      buf[w++] = ' ';
      ++r;
    } else if (b == '%') {
      if (r + 2 >= end) return -1;
      uint8_t hi, lo;
      if (!hex_val(static_cast<unsigned char>(buf[r + 1]), &hi)) return -1;
      if (!hex_val(static_cast<unsigned char>(buf[r + 2]), &lo)) return -1;
      buf[w++] = static_cast<char>((hi << 4) | lo);
      r += 3;
    } else {
      buf[w++] = static_cast<char>(b);
      ++r;
    }
  }
  return static_cast<long>(w - start);
}

int parse_request_line(const char* buf, size_t line_end, ParseResultCpp* out) {
  const char* sp1 = find_byte(buf, 0, line_end, ' ');
  if (!sp1 || sp1 == buf) return SB_PARSE_MALFORMED_REQUEST;
  size_t sp1_off = static_cast<size_t>(sp1 - buf);
  const char* sp2 = find_byte(buf, sp1_off + 1, line_end, ' ');
  if (!sp2 || sp2 == sp1 + 1) return SB_PARSE_MALFORMED_REQUEST;
  size_t sp2_off = static_cast<size_t>(sp2 - buf);

  size_t method_len = sp1_off;
  size_t target_off = sp1_off + 1;
  size_t target_len = sp2_off - target_off;
  size_t ver_off = sp2_off + 1;
  size_t ver_len = line_end - ver_off;
  const char* ver = buf + ver_off;

  if (!all_tchar(buf, method_len)) return SB_PARSE_MALFORMED_REQUEST;
  if (!all_vchar(buf + target_off, target_len)) return SB_PARSE_MALFORMED_REQUEST;
  if (ver_len != 8 || std::memcmp(ver, "HTTP/1.", 7) != 0 ||
      !(ver[7] >= '0' && ver[7] <= '9'))
    return SB_PARSE_MALFORMED_REQUEST;

  out->method = buf;
  out->method_len = method_len;
  out->target = buf + target_off;
  out->target_len = target_len;

  const char* qmark = find_byte(buf, target_off, target_off + target_len, '?');
  if (qmark) {
    size_t qpos = static_cast<size_t>(qmark - buf);
    out->has_query = true;
    out->query_off = qpos + 1;
    out->query_len = (target_off + target_len) - (qpos + 1);
  } else {
    out->has_query = false;
    out->query_off = 0;
    out->query_len = 0;
  }
  return SB_PARSE_OK;
}

int parse_header_line(const char* buf, size_t line_start, size_t line_end, RawField* out) {
  if (line_end <= line_start) return SB_PARSE_MALFORMED_HEADER;
  const char* colon = find_byte(buf, line_start, line_end, ':');
  if (!colon || colon == buf + line_start) return SB_PARSE_MALFORMED_HEADER;
  size_t colon_off = static_cast<size_t>(colon - buf);
  if (!all_tchar(buf + line_start, colon_off - line_start)) return SB_PARSE_MALFORMED_HEADER;

  size_t vs = colon_off + 1;
  size_t ve = line_end;
  while (vs < ve && is_ows(static_cast<unsigned char>(buf[vs]))) ++vs;
  while (ve > vs && is_ows(static_cast<unsigned char>(buf[ve - 1]))) --ve;
  for (size_t i = vs; i < ve; ++i) {
    unsigned char b = static_cast<unsigned char>(buf[i]);
    if (!(is_vchar(b) || is_ows(b))) return SB_PARSE_MALFORMED_HEADER;
  }
  out->name = buf + line_start;
  out->name_len = colon_off - line_start;
  out->value = buf + vs;
  out->value_len = ve - vs;
  out->value_present = true;
  return SB_PARSE_OK;
}

int parse_query(char* buf, size_t qstart, size_t qend, std::vector<RawField>* params) {
  if (qend < qstart) return SB_PARSE_BAD_ARGUMENT;
  if (qstart == qend) return SB_PARSE_OK;

  size_t i = qstart;
  for (;;) {
    if (i == qend) return SB_PARSE_MALFORMED_QUERY;
    const char* amp = find_byte(buf, i, qend, '&');
    size_t piece_end = amp ? static_cast<size_t>(amp - buf) : qend;
    if (piece_end == i) return SB_PARSE_MALFORMED_QUERY;
    if (params->size() >= SB_MAX_QUERY_PARAMS) return SB_PARSE_LIMIT_EXCEEDED;

    const char* eq = find_byte(buf, i, piece_end, '=');
    size_t eq_off = eq ? static_cast<size_t>(eq - buf) : piece_end;
    size_t key_raw_end = eq_off;
    if (key_raw_end == i) return SB_PARSE_MALFORMED_QUERY;
    if (!all_vchar(buf + i, key_raw_end - i)) return SB_PARSE_MALFORMED_QUERY;
    if (eq && !all_vchar(buf + eq_off + 1, piece_end - (eq_off + 1)))
      return SB_PARSE_MALFORMED_QUERY;

    long key_dec = decode_in_place(buf, i, key_raw_end);
    if (key_dec < 0) return SB_PARSE_INVALID_ESCAPE;
    if (static_cast<size_t>(key_dec) > SB_MAX_QUERY_FIELD) return SB_PARSE_LIMIT_EXCEEDED;

    RawField f;
    f.name = buf + i;
    f.name_len = static_cast<size_t>(key_dec);
    if (eq) {
      long val_dec = decode_in_place(buf, eq_off + 1, piece_end);
      if (val_dec < 0) return SB_PARSE_INVALID_ESCAPE;
      if (static_cast<size_t>(val_dec) > SB_MAX_QUERY_FIELD) return SB_PARSE_LIMIT_EXCEEDED;
      f.value = buf + eq_off + 1;
      f.value_len = static_cast<size_t>(val_dec);
      f.value_present = true;
    } else {
      f.value = nullptr;
      f.value_len = 0;
      f.value_present = false;
    }
    params->push_back(f);

    if (piece_end == qend) break;
    i = piece_end + 1;
  }
  return SB_PARSE_OK;
}

}  // namespace

int parse_http_request(char* buf, size_t len, const char* needle, size_t needle_len,
                       ParseResultCpp* out) {
  *out = ParseResultCpp{};
  if ((!buf && len != 0) || (!needle && needle_len != 0)) {
    out->status = SB_PARSE_BAD_ARGUMENT;
    return out->status;
  }
  if (len > 0xFFFFFFFFu) {
    out->status = SB_PARSE_BAD_ARGUMENT;
    return out->status;
  }

  const char* lf = find_byte(buf, 0, len, '\n');
  if (!lf) {
    out->status = SB_PARSE_INCOMPLETE;
    return out->status;
  }
  size_t lf_off = static_cast<size_t>(lf - buf);
  size_t line_end = (lf_off > 0 && buf[lf_off - 1] == '\r') ? lf_off - 1 : lf_off;

  int st = parse_request_line(buf, line_end, out);
  if (st != SB_PARSE_OK) {
    *out = ParseResultCpp{};
    out->status = st;
    return st;
  }

  size_t header_start = lf_off + 1;
  size_t pos = header_start;
  size_t headers_end = len;
  while (pos < len) {
    const char* lf2 = find_byte(buf, pos, len, '\n');
    if (!lf2) {
      *out = ParseResultCpp{};
      out->status = SB_PARSE_INCOMPLETE;
      return SB_PARSE_INCOMPLETE;
    }
    size_t lf2_off = static_cast<size_t>(lf2 - buf);
    size_t hend = (lf2_off > pos && buf[lf2_off - 1] == '\r') ? lf2_off - 1 : lf2_off;
    if (hend == pos) {
      headers_end = pos;
      break;
    }
    if (out->headers.size() >= SB_MAX_HEADERS) {
      *out = ParseResultCpp{};
      out->status = SB_PARSE_LIMIT_EXCEEDED;
      return SB_PARSE_LIMIT_EXCEEDED;
    }
    RawField f;
    st = parse_header_line(buf, pos, hend, &f);
    if (st != SB_PARSE_OK) {
      *out = ParseResultCpp{};
      out->status = st;
      return st;
    }
    out->headers.push_back(f);
    pos = lf2_off + 1;
  }

  if (out->has_query) {
    st = parse_query(buf, out->query_off, out->query_off + out->query_len, &out->query);
    if (st != SB_PARSE_OK) {
      *out = ParseResultCpp{};
      out->status = st;
      return st;
    }
  }

  if (needle && needle_len > 0) {
    size_t hay_len = headers_end - header_start;
    size_t p = 0;
    for (;;) {
      long rel = find_subslice(buf + header_start + p, hay_len - p, needle, needle_len);
      if (rel < 0) break;
      FindCursor c;
      c.off = static_cast<uint32_t>(header_start + p + static_cast<size_t>(rel));
      c.len = static_cast<uint32_t>(needle_len);
      out->finds.push_back(c);
      p += static_cast<size_t>(rel) + needle_len;
    }
  }

  out->status = SB_PARSE_OK;
  return SB_PARSE_OK;
}

namespace {
SliceOut to_slice(const char* base, const char* p, size_t n, bool present) {
  SliceOut s;
  s.off = present ? static_cast<uint32_t>(p - base) : 0;
  s.len = present ? static_cast<uint32_t>(n) : 0;
  s.present = present ? 1 : 0;
  return s;
}
}  // namespace

Parsed parse_request_stage1(char* buf, size_t len, const char* needle, size_t needle_len) {
  ParseResultCpp raw;
  int st = parse_http_request(buf, len, needle, needle_len, &raw);
  Parsed p;
  p.status = st;
  if (st != SB_PARSE_OK) return p;
  p.method = to_slice(buf, raw.method, raw.method_len, true);
  p.target = to_slice(buf, raw.target, raw.target_len, true);
  p.has_query = raw.has_query;
  p.query_off = static_cast<uint32_t>(raw.query_off);
  p.query_len = static_cast<uint32_t>(raw.query_len);
  // Reserve here as the other wrappers do, so allocation counts are comparable.
  p.headers.reserve(raw.headers.size());
  for (const RawField& f : raw.headers) {
    FieldOut o;
    o.name = to_slice(buf, f.name, f.name_len, true);
    o.value = to_slice(buf, f.value, f.value_len, f.value_present);
    p.headers.push_back(o);
  }
  p.query.reserve(raw.query.size());
  for (const RawField& f : raw.query) {
    FieldOut o;
    o.name = to_slice(buf, f.name, f.name_len, true);
    o.value = to_slice(buf, f.value, f.value_len, f.value_present);
    p.query.push_back(o);
  }
  p.finds = std::move(raw.finds);
  return p;
}

}  // namespace sb

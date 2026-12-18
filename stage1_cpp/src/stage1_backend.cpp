// Stage 1 backend and unit tests for the pointer-based C++ parser.

#include "safe_http.h"
#include "safe_http_backend.h"

#include <cstdio>
#include <cstring>
#include <string>

namespace sb {
namespace {

class Stage1Backend final : public ParseBackend {
 public:
  Parsed parse(char* buf, size_t len, const char* needle, size_t needle_len) override {
    return parse_request_stage1(buf, len, needle, needle_len);
  }
  const char* name() const override { return "stage1_cpp"; }
};

int g_failures = 0;

void check(int cond, const char* what, int line) {
  if (!cond) {
    std::fprintf(stderr, "stage1 test FAIL line %d: %s\n", line, what);
    ++g_failures;
  }
}
#define CHECK(c) check((c) != 0, #c, __LINE__)

// Minimal self-contained tests of the pointer/length C++ parser.
void run_unit_tests() {
  {
    char wire[] = "GET /index.html HTTP/1.1\r\nHost: example.com\r\nX-Empty:\r\n\r\n";
    ParseResultCpp raw;
    int st = parse_http_request(wire, std::strlen(wire), nullptr, 0, &raw);
    CHECK(st == SB_PARSE_OK);
    CHECK(raw.method_len == 3 && std::memcmp(raw.method, "GET", 3) == 0);
    CHECK(raw.target_len == 11 && std::memcmp(raw.target, "/index.html", 11) == 0);
    CHECK(!raw.has_query);
    CHECK(raw.headers.size() == 2);
    CHECK(raw.headers[0].name_len == 4 && std::memcmp(raw.headers[0].name, "Host", 4) == 0);
    CHECK(raw.headers[0].value_len == 11 && std::memcmp(raw.headers[0].value, "example.com", 11) == 0);
    CHECK(raw.headers[1].name_len == 7 && std::memcmp(raw.headers[1].name, "X-Empty", 7) == 0);
    CHECK(raw.headers[1].value_len == 0 && raw.headers[1].value_present);
  }
  {
    char wire[] = "GET /s?q=a+b&x=%41%42&flag&empty= HTTP/1.1\n";
    ParseResultCpp raw;
    int st = parse_http_request(wire, std::strlen(wire), nullptr, 0, &raw);
    CHECK(st == SB_PARSE_OK);
    CHECK(raw.query.size() == 4);
    CHECK(raw.query[0].name_len == 1 && raw.query[0].name[0] == 'q');
    CHECK(raw.query[0].value_len == 3 && std::memcmp(raw.query[0].value, "a b", 3) == 0);
    CHECK(raw.query[1].value_len == 2 && std::memcmp(raw.query[1].value, "AB", 2) == 0);
    CHECK(raw.query[2].name_len == 4 && !raw.query[2].value_present);
    CHECK(raw.query[3].name_len == 5 && raw.query[3].value_present && raw.query[3].value_len == 0);
    // In-place decode leaves the raw bytes rewritten in the caller's buffer.
    CHECK(std::memcmp(wire + raw.query_off, "q=a b&x=AB", 10) == 0);
  }
  {
    // Error paths.
    struct Case { const char* wire; int want; };
    const Case cases[] = {
        {"GET / HTTP/1.1", SB_PARSE_INCOMPLETE},
        {"GET / HTTP/1.1\r\nHost: a", SB_PARSE_INCOMPLETE},
        {"GET  / HTTP/1.1\n", SB_PARSE_MALFORMED_REQUEST},
        {"GET / HTTP/1.1 \n", SB_PARSE_MALFORMED_REQUEST},
        {"G@T / HTTP/1.1\n", SB_PARSE_MALFORMED_REQUEST},
        {"GET / HTTP/2.0\n", SB_PARSE_MALFORMED_REQUEST},
        {"GET / HTTP/1.1\nNoColon\n", SB_PARSE_MALFORMED_HEADER},
        {"GET / HTTP/1.1\n: v\n", SB_PARSE_MALFORMED_HEADER},
        {"GET / HTTP/1.1\nBad Name: v\n", SB_PARSE_MALFORMED_HEADER},
        {"GET /?a=1&&b=2 HTTP/1.1\n", SB_PARSE_MALFORMED_QUERY},
        {"GET /?a=1& HTTP/1.1\n", SB_PARSE_MALFORMED_QUERY},
        {"GET /?&a=1 HTTP/1.1\n", SB_PARSE_MALFORMED_QUERY},
        {"GET /?a=%4 HTTP/1.1\n", SB_PARSE_INVALID_ESCAPE},
        {"GET /?a=%ZZ HTTP/1.1\n", SB_PARSE_INVALID_ESCAPE},
    };
    for (const Case& c : cases) {
      char buf[64];
      size_t n = std::strlen(c.wire);
      std::memcpy(buf, c.wire, n);
      ParseResultCpp raw;
      int st = parse_http_request(buf, n, nullptr, 0, &raw);
      if (st != c.want) {
        std::fprintf(stderr, "stage1 error case mismatch: got %d want %d for [%s]\n", st, c.want, c.wire);
        ++g_failures;
      }
    }
  }
  {
    // Body bytes after the empty line are ignored; header search stops there.
    char wire[] = "GET / HTTP/1.1\r\nSet-Cookie: a=1\r\n\r\nGET /x HTTP/1.1\r\n";
    ParseResultCpp raw;
    int st = parse_http_request(wire, std::strlen(wire), "GET ", 4, &raw);
    CHECK(st == SB_PARSE_OK);
    CHECK(raw.headers.size() == 1);
    CHECK(raw.finds.empty());
  }
  {
    // Find needle occurrences in header region (overlapping not counted).
    char wire[] = "GET / HTTP/1.1\nSet-Cookie: a=1\nSet-Cookie: b=2\n";
    ParseResultCpp raw;
    int st = parse_http_request(wire, std::strlen(wire), "Set-Cookie: ", 12, &raw);
    CHECK(st == SB_PARSE_OK);
    CHECK(raw.finds.size() == 2);
    CHECK(raw.finds[0].off == 15 && raw.finds[1].off == 31);
  }
  {
    // Limit: query field > 4096 bytes.
    std::string wire = "GET /?k=";
    wire.append(SB_MAX_QUERY_FIELD + 1, 'a');
    wire += " HTTP/1.1\n";
    ParseResultCpp raw;
    int st = parse_http_request(&wire[0], wire.size(), nullptr, 0, &raw);
    CHECK(st == SB_PARSE_LIMIT_EXCEEDED);
  }
}

}  // namespace

std::unique_ptr<ParseBackend> make_stage1_backend() {
  return std::unique_ptr<ParseBackend>(new Stage1Backend());
}

int stage1_unit_tests() {
  run_unit_tests();
  return g_failures;
}

}  // namespace sb

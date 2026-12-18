// tests/fixtures.h — hand-written valid and malformed inputs shared by the
// parity test and the fuzzer seed corpus. The seed inputs are copied verbatim
// into the fuzzer and mutated; the parity test runs them all through all four
// stages and requires byte-identical `serialize()` output.

#ifndef SB_TEST_FIXTURES_H
#define SB_TEST_FIXTURES_H

#include <cstddef>
#include <string>
#include <vector>

namespace sb_test {

struct Seed {
  std::string label;
  std::string wire;
  std::string needle;
};

inline std::vector<Seed> seeds() {
  std::vector<Seed> v;
  auto add = [&v](const char* label, const std::string& wire, const char* needle = "") {
    v.push_back(Seed{label, wire, needle});
  };

  // --- valid ---
  add("minimal", "GET / HTTP/1.1\n");
  add("get-crlf", "GET /index.html HTTP/1.1\r\nHost: example.com\r\n\r\n");
  add("headers-ows", "GET /a HTTP/1.1\r\nHost:   example.com  \r\nX: \t v \t \r\n\r\n");
  add("empty-value", "GET /a HTTP/1.1\r\nX-Empty:\r\nX-Blank:   \r\n\r\n");
  add("http10", "GET / HTTP/1.0\r\n\r\n");
  add("http19", "GET / HTTP/1.9\n");
  add("query-simple", "GET /s?q=a+b&x=%41%42&flag&empty= HTTP/1.1\n");
  add("query-empty", "GET /s? HTTP/1.1\n");
  add("query-escapes", "GET /p?a=%2F%3F%26%3D%2B&b=%c3%a9&c=%00 HTTP/1.1\n");
  add("query-multi-eq", "GET /p?k=1&flag&a=b=c HTTP/1.1\n");
  add("query-many", "GET /p?a=1&b=2&c=3&d=4&e=5&f=6&g=7&h=8 HTTP/1.1\n");
  add("path-with-q", "GET /a?b?c=1 HTTP/1.1\n");
  add("body-ignored", "POST /submit HTTP/1.1\r\nContent-Length: 5\r\n\r\nhello");
  add("find-header", "GET / HTTP/1.1\nSet-Cookie: a=1\nSet-Cookie: b=2\n", "Set-Cookie: ");
  add("find-not-in-target", "GET /Set-Cookie:%20 HTTP/1.1\n", "Set-Cookie: ");
  add("find-query-only", "GET /?Set-Cookie:=x HTTP/1.1\n", "Set-Cookie: ");
  add("method-options", "OPTIONS * HTTP/1.1\r\nHost: x\r\n\r\n");
  add("method-custom", "M-SEARCH /x HTTP/1.1\n");
  add("lf-only", "GET /x HTTP/1.1\nA: 1\nB: 2\n");
  add("mixed-line-endings", "GET /x HTTP/1.1\r\nA: 1\nB: 2\r\n");
  add("target-long", "GET /" + std::string(100, 'a') + " HTTP/1.1\n");
  add("query-limit-ok", "GET /?k=" + std::string(4096, 'a') + " HTTP/1.1\n");
  add("query-key-limit-ok", "GET /?" + std::string(4096, 'k') + "=v HTTP/1.1\n");
  add("query-over-limit", "GET /?k=" + std::string(4097, 'a') + " HTTP/1.1\n");
  add("many-headers", [] {
    std::string s = "GET / HTTP/1.1\r\n";
    for (int i = 0; i < 64; ++i) s += "X-H" + std::to_string(i) + ": v" + std::to_string(i) + "\r\n";
    return s + "\r\n";
  }());
  add("embedded-nul", std::string("GET /\x00x HTTP/1.1\n", 17));

  // --- malformed / incomplete ---
  add("empty", "");
  add("no-lf", "GET / HTTP/1.1");
  add("no-lf-header", "GET / HTTP/1.1\r\nHost: a");
  add("double-space", "GET  / HTTP/1.1\n");
  add("trailing-space", "GET / HTTP/1.1 \n");
  add("leading-space", " GET / HTTP/1.1\n");
  add("no-version", "GET /\n");
  add("bad-method-char", "G@T / HTTP/1.1\n");
  add("bad-version", "GET / HTTP/2.0\n");
  add("version-short", "GET / HTTP/1.\n");
  add("header-no-colon", "GET / HTTP/1.1\nNoColon\n");
  add("header-empty-name", "GET / HTTP/1.1\n: v\n");
  add("header-space-name", "GET / HTTP/1.1\nBad Name: v\n");
  add("header-ctl", std::string("GET / HTTP/1.1\nX: a\x01" "b\n", 22));
  add("query-double-amp", "GET /?a=1&&b=2 HTTP/1.1\n");
  add("query-trailing-amp", "GET /?a=1& HTTP/1.1\n");
  add("query-leading-amp", "GET /?&a=1 HTTP/1.1\n");
  add("query-empty-key", "GET /?=v HTTP/1.1\n");
  add("query-bad-escape-short", "GET /?a=%4 HTTP/1.1\n");
  add("query-bad-escape-hex", "GET /?a=%ZZ HTTP/1.1\n");
  add("query-ctl", std::string("GET /?a=\x01 HTTP/1.1\n", 18));
  add("binary", std::string("\x00\x01\x02\xff\xfe\n", 6));
  add("almost-request", "GET / HTTP/1.1\r");
  add("only-cr", "\r");
  add("only-lf", "\n");
  add("crlf-crlf", "\r\n\r\n");
  add("header-after-body", "GET / HTTP/1.1\nA: 1\n\nnot a header\n");
  add("request-no-headers-eof", "GET / HTTP/1.1\r\n");
  add("query-no-request", "?a=1\n");
  add("space-only", "   \n");
  add("tab-in-request", "GET\t/\tHTTP/1.1\n");
  return v;
}

}  // namespace sb_test

#endif  // SB_TEST_FIXTURES_H

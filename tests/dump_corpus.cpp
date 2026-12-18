// tests/dump_corpus.cpp — write the shared fixtures as libFuzzer corpus files.
//
// Usage: dump_corpus <out_dir>
// Each file is: 1 byte (needle index, 0..5) followed by the request bytes.
// The layout matches tests/fuzz_libfuzzer.cpp.

#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <fstream>
#include <string>

#include "fixtures.h"

int main(int argc, char** argv) {
  if (argc != 2) {
    std::fprintf(stderr, "usage: dump_corpus <out_dir>\n");
    return 64;
  }
  const std::string dir = argv[1];
  const char* needles[] = {"", "Set-Cookie: ", "HTTP", "\r\n", "a=1", "Host:"};
  const auto seeds = sb_test::seeds();
  int n = 0;
  for (size_t i = 0; i < seeds.size(); ++i) {
    const auto& s = seeds[i];
    uint8_t needle_idx = 0;
    for (uint8_t k = 0; k < 6; ++k) {
      if (s.needle == needles[k]) {
        needle_idx = k;
        break;
      }
    }
    char name[64];
    std::snprintf(name, sizeof(name), "%s/seed_%03zu.bin", dir.c_str(), i);
    // Skip seeds that are purely empty (libFuzzer ignores zero-length files).
    std::ofstream f(name, std::ios::binary);
    f.put(static_cast<char>(needle_idx));
    f.write(s.wire.data(), static_cast<std::streamsize>(s.wire.size()));
    if (f.good()) ++n;
  }
  std::printf("dump_corpus: wrote %d seed files to %s\n", n, dir.c_str());
  return 0;
}

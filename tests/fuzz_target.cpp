// Deterministic mutation fuzzer. Usage:
//   fuzz_target [iterations=200000] [seed=20261217]
// Each iteration mutates a corpus entry (bit flip, interesting byte, insert,
// delete, truncate, duplicate range, splice, repeat run) and runs the result
// through all four backends on separate copies. A parity mismatch writes
// build/fuzz-crash.bin and exits 1. Built with ASan+UBSan on both sides.
// libFuzzer coverage-guided fuzzing lives in fuzz_libfuzzer.cpp.

#include <algorithm>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <string>
#include <vector>

#include "fixtures.h"
#include "safe_http_backend.h"

namespace {

const uint8_t kInteresting[] = {0x00, 0x0A, 0x0D, 0x20, 0x09, 0x3A, 0x3F, 0x26,
                                0x3D, 0x25, 0x2B, 0x2F, 0x40, 0x7F, 0x80, 0xFF,
                                'G',  'E',  'T',  ' ',  'a',  '9',  '0',  'A'};

// splitmix64; seeded from the CLI so runs are reproducible.
uint64_t g_rng_state = 0x9E3779B97F4A7C15ull;
uint64_t next_rand() {
  uint64_t z = (g_rng_state += 0x9E3779B97F4A7C15ull);
  z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ull;
  z = (z ^ (z >> 27)) * 0x94D049BB133111EBull;
  return z ^ (z >> 31);
}

std::string mutate(const std::vector<std::string>& corpus) {
  const std::string& base = corpus[next_rand() % corpus.size()];
  std::string s = base;
  int rounds = 1 + static_cast<int>(next_rand() % 4);
  for (int r = 0; r < rounds; ++r) {
    switch (next_rand() % 8) {
      case 0:  // bit flip
        if (!s.empty()) s[next_rand() % s.size()] ^= static_cast<char>(1u << (next_rand() % 8));
        break;
      case 1:  // set to interesting byte
        if (!s.empty()) s[next_rand() % s.size()] = static_cast<char>(kInteresting[next_rand() % sizeof(kInteresting)]);
        break;
      case 2:  // insert byte
        if (s.size() < 8192) s.insert(s.begin() + static_cast<long>(next_rand() % (s.size() + 1)), static_cast<char>(kInteresting[next_rand() % sizeof(kInteresting)]));
        break;
      case 3:  // delete byte
        if (!s.empty()) s.erase(s.begin() + static_cast<long>(next_rand() % s.size()));
        break;
      case 4:  // truncate
        if (!s.empty()) s.resize(next_rand() % s.size());
        break;
      case 5: {  // duplicate range
        if (!s.empty() && s.size() < 8192) {
          size_t a = next_rand() % s.size();
          size_t n = 1 + next_rand() % (s.size() - a);
          s.insert(a, s.substr(a, n));
        }
        break;
      }
      case 6: {  // splice in another corpus entry
        const std::string& other = corpus[next_rand() % corpus.size()];
        if (!other.empty()) {
          size_t pos = next_rand() % (s.size() + 1);
          size_t n = 1 + next_rand() % std::min<size_t>(other.size(), 16);
          s.insert(pos, other.substr(0, n));
        }
        break;
      }
      default: {  // repeat a 1-byte run
        if (!s.empty()) {
          char c = s[next_rand() % s.size()];
          size_t pos = next_rand() % (s.size() + 1);
          s.insert(pos, 1 + next_rand() % 32, c);
        }
        break;
      }
    }
    if (s.size() > 16384) s.resize(16384);
  }
  return s;
}

const char* kCrashPath = "build/fuzz-crash.bin";

void dump_crash(const std::string& needle, const std::string& wire) {
  std::ofstream f(kCrashPath, std::ios::binary);
  uint32_t nl = static_cast<uint32_t>(needle.size());
  uint32_t wl = static_cast<uint32_t>(wire.size());
  f.write(reinterpret_cast<const char*>(&nl), 4);
  f.write(needle.data(), nl);
  f.write(reinterpret_cast<const char*>(&wl), 4);
  f.write(wire.data(), wl);
}

}  // namespace

int main(int argc, char** argv) {
  uint64_t iterations = 200000;
  uint64_t seed = 20261217;
  if (argc > 1) iterations = std::strtoull(argv[1], nullptr, 10);
  if (argc > 2) seed = std::strtoull(argv[2], nullptr, 10);

  std::vector<std::unique_ptr<sb::ParseBackend>> backends;
  backends.push_back(sb::make_stage1_backend());
  backends.push_back(sb::make_stage2_backend());
  backends.push_back(sb::make_stage3_backend());
  backends.push_back(sb::make_stage4_backend());
  for (auto& b : backends) {
    if (!b) {
      std::fprintf(stderr, "backend init failed\n");
      return 2;
    }
  }

  std::vector<std::string> corpus;
  for (const auto& s : sb_test::seeds()) corpus.push_back(s.wire);
  const std::vector<std::string> needles = {"", "Set-Cookie: ", "HTTP", "\r\n", "a=1", "Host:"};

  g_rng_state = seed ^ 0x9E3779B97F4A7C15ull;
  next_rand();

  uint64_t status_ok = 0, status_err = 0, mismatches = 0;
  uint64_t total_bytes = 0;
  std::vector<char> scratch;

  for (uint64_t it = 0; it < iterations; ++it) {
    std::string wire = mutate(corpus);
    const std::string& needle = needles[next_rand() % needles.size()];
    total_bytes += wire.size();

    std::string baseline;
    for (size_t k = 0; k < backends.size(); ++k) {
      scratch.assign(wire.begin(), wire.end());
      char dummy = 0;
      char* p = scratch.empty() ? &dummy : scratch.data();
      sb::Parsed out = backends[k]->parse(p, scratch.size(), needle.data(), needle.size());
      std::string ser = sb::serialize(p, out);
      if (k == 0) {
        baseline = ser;
        int st = out.status;
        if (st == SB_PARSE_OK) ++status_ok; else ++status_err;
      } else if (ser != baseline) {
        ++mismatches;
        std::fprintf(stderr, "FUZZ PARITY MISMATCH iter=%llu stage=%s\n  stage1: %s\n  %s: %s\n",
                     static_cast<unsigned long long>(it), backends[k]->name(), baseline.c_str(),
                     backends[k]->name(), ser.c_str());
        dump_crash(needle, wire);
        return 1;
      }
    }
    // Keep inputs that parsed OK (or every 32nd one) to grow the corpus.
    int st = 0;
    std::sscanf(baseline.c_str(), "st=%d", &st);
    if ((st == SB_PARSE_OK || (it % 32) == 0) && wire.size() < 4096 && corpus.size() < 1024) {
      corpus.push_back(wire);
    } else if (corpus.size() >= 1024 && (it % 64) == 0) {
      corpus.erase(corpus.begin() + 52 + static_cast<long>(next_rand() % (corpus.size() - 52)));
    }
  }

  std::printf("fuzz: iterations=%llu seed=%llu bytes=%llu ok=%llu err=%llu mismatches=%llu corpus=%zu\n",
              static_cast<unsigned long long>(iterations), static_cast<unsigned long long>(seed),
              static_cast<unsigned long long>(total_bytes),
              static_cast<unsigned long long>(status_ok), static_cast<unsigned long long>(status_err),
              static_cast<unsigned long long>(mismatches), corpus.size());
  return mismatches == 0 ? 0 : 1;
}

// Runs every fixture through all four stages and requires byte-identical
// serialize() output.

#include <cstdio>
#include <cstring>
#include <string>
#include <vector>

#include "fixtures.h"
#include "safe_http_backend.h"

namespace {

using sb::ParseBackend;
using sb::Parsed;

struct StageSet {
  const char* name;
  std::unique_ptr<ParseBackend> (*make)();
};

const StageSet kStages[] = {
    {"stage1_cpp", &sb::make_stage1_backend},
    {"stage2_naive_ffi", &sb::make_stage2_backend},
    {"stage3_cxx", &sb::make_stage3_backend},
    {"stage4_temporal_guard", &sb::make_stage4_backend},
};

// Each backend may decode in place, so every stage gets its own copy.
std::string run_one(ParseBackend& b, const std::string& wire, const std::string& needle) {
  std::vector<char> buf(wire.begin(), wire.end());
  // Ensure a stable data pointer even for empty input.
  char dummy = 0;
  char* p = buf.empty() ? &dummy : buf.data();
  Parsed out = b.parse(p, buf.size(), needle.data(), needle.size());
  return sb::serialize(p, out);
}

}  // namespace

int main(int argc, char** argv) {
  bool verbose = argc > 1 && std::strcmp(argv[1], "-v") == 0;
  std::vector<std::unique_ptr<ParseBackend>> backends;
  for (const StageSet& s : kStages) {
    backends.push_back(s.make());
    if (!backends.back()) {
      std::fprintf(stderr, "failed to create backend %s\n", s.name);
      return 2;
    }
  }

  const auto& seeds = sb_test::seeds();
  int failures = 0;
  int ok_valid = 0, ok_malformed = 0;
  int status_counts[16] = {0};

  for (size_t si = 0; si < seeds.size(); ++si) {
    const auto& seed = seeds[si];
    std::string baseline = run_one(*backends[0], seed.wire, seed.needle);
    for (size_t k = 1; k < backends.size(); ++k) {
      std::string got = run_one(*backends[k], seed.wire, seed.needle);
      if (got != baseline) {
        ++failures;
        std::fprintf(stderr, "PARITY MISMATCH seed=%s stage=%s\n  stage1: %s\n  %s: %s\n",
                     seed.label.c_str(), backends[k]->name(), baseline.c_str(),
                     backends[k]->name(), got.c_str());
      }
    }
    int st = 0;
    if (std::sscanf(baseline.c_str(), "st=%d", &st) == 1 && st >= 0 && st < 16) status_counts[st]++;
    if (st == SB_PARSE_OK) ++ok_valid; else ++ok_malformed;
    if (verbose) {
      std::printf("[%s] status=%d %s\n", seed.label.c_str(), st, baseline.c_str());
    }
  }
  std::printf("parity: %zu fixtures x %zu stages, mismatches=%d\n", seeds.size(),
              sizeof(kStages) / sizeof(kStages[0]), failures);
  std::printf("fixtures by status: OK=%d non-OK=%d (status histogram:", ok_valid, ok_malformed);
  for (int i = 0; i < 16; ++i)
    if (status_counts[i]) std::printf(" %d:%d", i, status_counts[i]);
  std::printf(")\n");

  // Sanity checks on specific fixtures: the malformed labels must not silently parse OK.
  struct Expect { const char* label; int want; };
  const Expect expects[] = {
      {"minimal", SB_PARSE_OK},
      {"query-simple", SB_PARSE_OK},
      {"query-over-limit", SB_PARSE_LIMIT_EXCEEDED},
      {"no-lf", SB_PARSE_INCOMPLETE},
      {"double-space", SB_PARSE_MALFORMED_REQUEST},
      {"header-no-colon", SB_PARSE_MALFORMED_HEADER},
      {"query-double-amp", SB_PARSE_MALFORMED_QUERY},
      {"query-bad-escape-short", SB_PARSE_INVALID_ESCAPE},
  };
  for (const Expect& e : expects) {
    bool found = false;
    for (const auto& seed : seeds) {
      if (seed.label == e.label) {
        found = true;
        std::string out = run_one(*backends[0], seed.wire, seed.needle);
        int st = -1;
        std::sscanf(out.c_str(), "st=%d", &st);
        if (st != e.want) {
          std::fprintf(stderr, "EXPECT FAIL label=%s got=%d want=%d\n", e.label, st, e.want);
          ++failures;
        }
      }
    }
    if (!found) {
      std::fprintf(stderr, "fixture missing: %s\n", e.label);
      ++failures;
    }
  }

  if (failures == 0) std::printf("parity tests: PASS\n");
  return failures == 0 ? 0 : 1;
}

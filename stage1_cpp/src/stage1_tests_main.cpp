// Standalone Stage 1 test binary: runs the baseline C++ parser unit tests and
// exits non-zero on failure.

#include <cstdio>

namespace sb {
int stage1_unit_tests();
}

int main() {
  int failures = sb::stage1_unit_tests();
  if (failures == 0) std::printf("stage1_cpp unit tests: all passed\n");
  return failures == 0 ? 0 : 1;
}

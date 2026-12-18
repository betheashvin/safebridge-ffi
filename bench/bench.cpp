// Release-mode microbenchmark.
//   bench <stage> <size> <iterations>   one configuration in this process
//   bench all <iterations>              forks one child per (stage, size)
// Stages: stage1 stage2 stage3 stage4 stage4_pooled. Sizes: small, medium, large.
// Timed loop per iteration: copy the wire into a scratch buffer (the parse
// mutates its input in place), parse, materialise Parsed.
// Metrics: p50/p99 with clock_gettime overhead subtracted, mean, ops/s,
// VmHWM of the child, and malloc/calloc/realloc/new call counts and bytes.
// The counters include the harness's Parsed vectors, which are the same for
// every stage; compare the per-stage delta.

#include <algorithm>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <new>
#include <sched.h>
#include <string>
#include <vector>

#include <sys/wait.h>
#include <unistd.h>

#include "safe_http_backend.h"
#include "safe_http_stage4.h"

// Rust's allocator calls malloc/calloc/realloc, intercepted with -Wl,--wrap.
// C++ operator new is not affected by --wrap, so it is overridden below and
// forwards to __real_malloc/__real_free.
extern "C" {
void* __real_malloc(size_t);
void* __real_calloc(size_t, size_t);
void* __real_realloc(void*, size_t);
void __real_free(void*);

static uint64_t g_alloc_calls = 0;
static uint64_t g_alloc_bytes = 0;
static bool g_counting = false;

void* __wrap_malloc(size_t n) {
  if (g_counting) { ++g_alloc_calls; g_alloc_bytes += n; }
  return __real_malloc(n);
}
void* __wrap_calloc(size_t a, size_t b) {
  if (g_counting) { ++g_alloc_calls; g_alloc_bytes += a * b; }
  return __real_calloc(a, b);
}
void* __wrap_realloc(void* p, size_t n) {
  if (g_counting) { ++g_alloc_calls; g_alloc_bytes += n; }
  return __real_realloc(p, n);
}
void __wrap_free(void* p) { __real_free(p); }
}

void* operator new(std::size_t n) {
  if (g_counting) { ++g_alloc_calls; g_alloc_bytes += n; }
  void* p = __real_malloc(n ? n : 1);
  if (!p) throw std::bad_alloc();
  return p;
}
void* operator new[](std::size_t n) { return ::operator new(n); }
void operator delete(void* p) noexcept { __real_free(p); }
void operator delete[](void* p) noexcept { __real_free(p); }
void operator delete(void* p, std::size_t) noexcept { __real_free(p); }
void operator delete[](void* p, std::size_t) noexcept { __real_free(p); }

namespace {

sb::ParseBackend* make(const char* stage) {
  if (std::strcmp(stage, "stage1") == 0) return sb::make_stage1_backend().release();
  if (std::strcmp(stage, "stage2") == 0) return sb::make_stage2_backend().release();
  if (std::strcmp(stage, "stage3") == 0) return sb::make_stage3_backend().release();
  if (std::strcmp(stage, "stage4") == 0) return sb::make_stage4_backend().release();
  return nullptr;
}

std::string make_wire(int size) {
  std::string w = "GET /api/v1/items?page=3&sort=name&filter=active+item&q=%41%42%43";
  if (size >= 1) {
    // ~1.5 KB: 24 headers, 16 extra query params.
    for (int i = 0; i < 16; ++i) w += "&p" + std::to_string(i) + "=value" + std::to_string(i) + "%20x";
    w += " HTTP/1.1\r\n";
    for (int i = 0; i < 24; ++i)
      w += "X-Custom-Header-" + std::to_string(i) + ": some-value-" + std::to_string(i) + " with spaces \r\n";
    w += "Host: bench.example\r\n\r\n";
  } else {
    w += " HTTP/1.1\r\nHost: bench.example\r\nAccept: */*\r\n\r\n";
  }
  if (size >= 2) {
    // ~10 KB: 64 headers and 500 query params.
    std::string big = "POST /api/v1/upload?batch=1";
    for (int i = 0; i < 500; ++i) big += "&k" + std::to_string(i) + "=v" + std::to_string(i);
    big += " HTTP/1.1\r\n";
    for (int i = 0; i < 64; ++i)
      big += "X-Large-Header-" + std::to_string(i) + ": " + std::string(64, 'a' + (i % 26)) + "\r\n";
    big += "Host: bench.example\r\n\r\n";
    w = big;
  }
  return w;
}

int size_index(const char* s) {
  if (std::strcmp(s, "small") == 0) return 0;
  if (std::strcmp(s, "medium") == 0) return 1;
  if (std::strcmp(s, "large") == 0) return 2;
  return -1;
}

long peak_rss_kb() {
  FILE* f = std::fopen("/proc/self/status", "r");
  if (!f) return -1;
  char line[256];
  long kb = -1;
  while (std::fgets(line, sizeof(line), f)) {
    if (std::strncmp(line, "VmHWM:", 6) == 0) {
      std::sscanf(line + 6, "%ld", &kb);
      break;
    }
  }
  std::fclose(f);
  return kb;
}

uint64_t now_ns() {
  struct timespec ts;
  clock_gettime(CLOCK_MONOTONIC, &ts);
  return static_cast<uint64_t>(ts.tv_sec) * 1000000000ull + static_cast<uint64_t>(ts.tv_nsec);
}

// stage4_pooled: registers one buffer once and reuses the handle; only the
// input copy happens per iteration.
struct PooledStage4 {
  uint8_t* buf = nullptr;
  size_t cap = 0;
  Sb4Handle h{};
  bool ok = false;
  bool init(size_t want) {
    cap = want + 64;
    buf = static_cast<uint8_t*>(std::malloc(cap));
    if (!buf) return false;
    std::memset(&h, 0, sizeof(h));
    ok = sb4_register(buf, cap, static_cast<uint32_t>(want), &h) == 0;
    return ok;
  }
  ~PooledStage4() {
    if (ok) sb4_invalidate(&h);
    std::free(buf);
  }
  int run(const char* wire, size_t len) {
    std::memcpy(buf, wire, len);
    Sb4Out out;
    std::memset(&out, 0, sizeof(out));
    int32_t st = sb4_parse(&h, nullptr, 0, &out);
    if (st == SB_PARSE_OK) {
      int r = static_cast<int>(out.header_count + out.param_count);
      sb4_out_free(&out);
      return r;
    }
    return st;
  }
};

void run_one(const char* stage, int size, uint64_t iters) {
  std::string wire = make_wire(size);
  sb::ParseBackend* backend = make(stage);
  PooledStage4 pooled;
  bool is_pooled = std::strcmp(stage, "stage4_pooled") == 0;
  if (is_pooled) {
    if (!pooled.init(wire.size())) {
      std::fprintf(stderr, "pooled init failed\n");
      std::exit(2);
    }
  } else if (!backend) {
    std::fprintf(stderr, "unknown stage %s\n", stage);
    std::exit(2);
  }

  uint64_t warm = std::min<uint64_t>(iters / 10, 2000);
  std::vector<char> scratch(wire.size() + 1);
  uint64_t sink = 0;
  for (uint64_t i = 0; i < warm; ++i) {
    std::memcpy(scratch.data(), wire.data(), wire.size());
    if (is_pooled) {
      sink += static_cast<uint64_t>(pooled.run(wire.data(), wire.size()));
    } else {
      sb::Parsed p = backend->parse(scratch.data(), wire.size(), nullptr, 0);
      sink += static_cast<uint64_t>(p.status) + p.headers.size() + p.query.size();
    }
  }

  // Measured cost of one clock_gettime pair, subtracted from each sample.
  uint64_t ov[101];
  for (int i = 0; i < 101; ++i) {
    uint64_t a = now_ns();
    uint64_t b = now_ns();
    ov[i] = b - a;
  }
  std::sort(ov, ov + 101);
  uint64_t timer_ov = ov[50];

  std::vector<uint64_t> samples(iters);
  g_alloc_calls = 0;
  g_alloc_bytes = 0;
  g_counting = true;
  uint64_t t0 = now_ns();
  for (uint64_t i = 0; i < iters; ++i) {
    uint64_t a = now_ns();
    std::memcpy(scratch.data(), wire.data(), wire.size());
    uint64_t r;
    if (is_pooled) {
      r = static_cast<uint64_t>(pooled.run(wire.data(), wire.size()));
    } else {
      sb::Parsed p = backend->parse(scratch.data(), wire.size(), nullptr, 0);
      r = static_cast<uint64_t>(p.status) + p.headers.size() + p.query.size();
    }
    uint64_t b = now_ns();
    samples[i] = (b - a > timer_ov) ? (b - a - timer_ov) : 0;
    sink += r;
  }
  uint64_t t1 = now_ns();
  g_counting = false;

  std::sort(samples.begin(), samples.end());
  double total_s = static_cast<double>(t1 - t0) / 1e9;
  uint64_t p50 = samples[iters / 2];
  uint64_t p99 = samples[(iters * 99) / 100];
  double mean = 0;
  for (uint64_t s : samples) mean += static_cast<double>(s);
  mean /= static_cast<double>(iters);
  double ops = static_cast<double>(iters) / total_s;
  long rss = peak_rss_kb();

  const char* size_name = size == 0 ? "small" : size == 1 ? "medium" : "large";
  std::printf(
      "RESULT stage=%s size=%s wire_bytes=%zu iters=%llu timer_ov_ns=%llu p50_ns=%llu p99_ns=%llu mean_ns=%.1f "
      "total_s=%.6f ops_per_sec=%.1f peak_rss_kb=%ld alloc_calls=%llu alloc_bytes=%llu sink=%llu\n",
      stage, size_name, wire.size(), static_cast<unsigned long long>(iters),
      static_cast<unsigned long long>(timer_ov),
      static_cast<unsigned long long>(p50), static_cast<unsigned long long>(p99), mean, total_s,
      ops, rss, static_cast<unsigned long long>(g_alloc_calls),
      static_cast<unsigned long long>(g_alloc_bytes), static_cast<unsigned long long>(sink));
  std::fflush(stdout);
  delete backend;
}

}  // namespace

int main(int argc, char** argv) {
  if (argc < 3) {
    std::fprintf(stderr, "usage: bench <stage|all> <iterations>   or   bench <stage> <size> <iterations>\n");
    return 64;
  }
  if (std::strcmp(argv[1], "all") == 0) {
    const char* stages[] = {"stage1", "stage2", "stage3", "stage4", "stage4_pooled"};
    const char* sizes[] = {"small", "medium", "large"};
    for (const char* st : stages) {
      for (const char* sz : sizes) {
        pid_t pid = fork();
        if (pid == 0) {
          // Pinning cuts scheduler noise in p99; the child gets a fresh
          // address space so VmHWM covers only this configuration.
          cpu_set_t set;
          CPU_ZERO(&set);
          CPU_SET(0, &set);
          sched_setaffinity(0, sizeof(set), &set);
          execl("/proc/self/exe", "bench", st, sz, argv[2], static_cast<char*>(nullptr));
          std::perror("execl");
          _exit(127);
        }
        int status = 0;
        waitpid(pid, &status, 0);
        if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
          std::fprintf(stderr, "child failed: stage=%s size=%s status=%d\n", st, sz, status);
          return 1;
        }
      }
    }
    return 0;
  }
  if (argc != 4) {
    std::fprintf(stderr, "usage: bench <stage> <size> <iterations>\n");
    return 64;
  }
  const char* stage = argv[1];
  int size = size_index(argv[2]);
  if (size < 0) {
    std::fprintf(stderr, "unknown size %s\n", argv[2]);
    return 64;
  }
  uint64_t iters = std::strtoull(argv[3], nullptr, 10);
  if (iters == 0) iters = 1;
  run_one(stage, size, iters);
  return 0;
}

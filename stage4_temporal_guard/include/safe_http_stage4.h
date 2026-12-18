/* Stage 4 handle API. C++ registers its buffer with sb4_register and keeps
 * the returned {slot, generation, len} handle. Rust resolves the slot through
 * its table and checks the generation on every call.
 */
#ifndef SAFE_HTTP_STAGE4_H
#define SAFE_HTTP_STAGE4_H

#include <stddef.h>
#include <stdint.h>

#include "safe_http_contract.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef struct Sb4Handle {
  uint32_t slot;
  uint32_t generation;
  uint32_t len;
} Sb4Handle;

typedef struct Sb4Slice {
  uint32_t off;
  uint32_t len;
  uint8_t present;
} Sb4Slice;

typedef struct Sb4Field {
  Sb4Slice name;
  Sb4Slice value;
} Sb4Field;

typedef struct Sb4Out {
  int32_t status;
  Sb4Slice method;
  Sb4Slice target;
  uint8_t has_query;
  uint32_t query_off;
  uint32_t query_len;
  Sb4Field* headers;
  uint32_t header_count;
  Sb4Field* params;
  uint32_t param_count;
  Sb4Slice* finds;
  uint32_t find_count;
} Sb4Out;

/* Register a C++-owned buffer. Returns 0 on success. */
int32_t sb4_register(uint8_t* ptr, size_t cap, size_t len, Sb4Handle* out);

/* Record that the slot's buffer moved to new_ptr/new_cap/new_len. The old
 * handle becomes stale; the new handle is written to `out`. Returns 0 on
 * success, SB_PARSE_STALE_HANDLE if `old` was already stale. */
int32_t sb4_realloc(const Sb4Handle* old, uint8_t* new_ptr, size_t new_cap, size_t new_len,
                    Sb4Handle* out);

/* Retire the handle's slot. */
int32_t sb4_invalidate(const Sb4Handle* h);

/* Current length for a live handle (or SB_PARSE_STALE_HANDLE). */
int32_t sb4_handle_len(const Sb4Handle* h, uint32_t* out_len);

/* Parse the buffer referenced by the handle in place. On stale handle,
 * out->status == SB_PARSE_STALE_HANDLE and no buffer memory is touched. */
int32_t sb4_parse(const Sb4Handle* h, const uint8_t* needle, size_t needle_len, Sb4Out* out);
void sb4_out_free(Sb4Out* out);

void sb4_stats(uint64_t* out_calls, uint64_t* out_stale);

#ifdef __cplusplus
}
#endif

#endif /* SAFE_HTTP_STAGE4_H */

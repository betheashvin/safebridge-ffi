/* Raw extern "C" boundary for Stage 2. Plain C types only: offsets/lengths
 * into the caller's buffer, no lifetimes, no ownership rules beyond comments.
 */
#ifndef SAFE_HTTP_FFI_H
#define SAFE_HTTP_FFI_H

#include <stddef.h>
#include <stdint.h>

#include "safe_http_contract.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef struct SbSlice {
  uint32_t off;
  uint32_t len;
  uint8_t present;
} SbSlice;

typedef struct SbField {
  SbSlice name;
  SbSlice value;
} SbField;

typedef struct SbOut {
  int32_t status;
  SbSlice method;
  SbSlice target;
  uint8_t has_query;
  uint32_t query_off;
  uint32_t query_len;
  SbField* headers;
  uint32_t header_count;
  SbField* query;
  uint32_t query_count;
  SbSlice* finds;
  uint32_t find_count;
} SbOut;

typedef struct SbBorrowedView {
  const uint8_t* ptr;
  size_t len;
} SbBorrowedView;

typedef struct SbOwnedFields {
  SbField* fields;
  uint32_t count;
} SbOwnedFields;

int32_t sb_parse_in_place(uint8_t* buf, size_t len, const uint8_t* needle, size_t needle_len,
                          SbOut* out);
void sb_out_free(SbOut* out);

int32_t sb_slice_view(const uint8_t* base, const SbSlice* sl, SbBorrowedView* out);
int32_t sb_view_equals(const SbBorrowedView* view, const uint8_t* needle, size_t needle_len);
uint64_t sb_view_checksum(const SbBorrowedView* view);

int32_t sb_fields_alloc(uint32_t n, SbOwnedFields* out);
void sb_owned_fields_free(SbOwnedFields* owned);

int32_t sb_repro_panic_uncontained(void);
int32_t sb_repro_panic_contained(void);

#ifdef __cplusplus
}
#endif

#endif /* SAFE_HTTP_FFI_H */

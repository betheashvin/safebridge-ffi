// Stable cross-language contract constants shared verbatim by C++ and Rust.
// Do not reorder: numeric values appear in logs, fixtures and the fuzzer corpus.

#ifndef SAFE_HTTP_CONTRACT_H
#define SAFE_HTTP_CONTRACT_H

#ifdef __cplusplus
extern "C" {
#endif

#define SB_PARSE_OK 0
#define SB_PARSE_INCOMPLETE 1          /* input ends before request-line terminator */
#define SB_PARSE_MALFORMED_REQUEST 2   /* request line violates grammar */
#define SB_PARSE_MALFORMED_HEADER 3    /* header line has no colon / empty name / bad char */
#define SB_PARSE_MALFORMED_QUERY 4     /* empty query piece (leading/trailing/&&) */
#define SB_PARSE_INVALID_ESCAPE 5      /* '%' not followed by two hex digits */
#define SB_PARSE_LIMIT_EXCEEDED 6      /* field longer than SB_MAX_QUERY_FIELD or count overflow */
#define SB_PARSE_BAD_ARGUMENT 7        /* null pointer with non-zero length, odd C-string args */
#define SB_PARSE_STALE_HANDLE 8        /* stage 4 only: handle generation does not match slot */
#define SB_PARSE_INTERNAL_PANIC 9      /* stage 2 contained-panic path (never used for parse errors) */

#define SB_MAX_QUERY_FIELD 4096
#define SB_MAX_HEADERS 1024
#define SB_MAX_QUERY_PARAMS 4096

#ifdef __cplusplus
}
#endif

#endif /* SAFE_HTTP_CONTRACT_H */

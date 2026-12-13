#ifndef IOSFORGE_MACHO_PARSER_H
#define IOSFORGE_MACHO_PARSER_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

typedef enum {
    MI_OK = 0,
    MI_ERR_INVALID_ARG = 1,
    MI_ERR_IO = 2,
    MI_ERR_TOO_LARGE = 3,
    MI_ERR_TRUNCATED = 4,
    MI_ERR_NOT_MACHO = 5,
    MI_ERR_UNSUPPORTED = 6,
    MI_ERR_MALFORMED = 7
} mi_status_t;

typedef struct {
    bool show_header;
    bool show_segments;
    bool show_dylibs;
    bool show_metadata;
    bool show_entitlements; /* prints the full entitlements XML; off by default (can be large) */
} mi_options_t;

typedef struct {
    size_t slice_count;        /* 64-bit Mach-O slices that were inspected */
    size_t signed_slice_count; /* inspected slices that have LC_CODE_SIGNATURE */
    size_t segment_count;      /* LC_SEGMENT_64 commands, all slices */
    size_t dylib_count;        /* LC_*_DYLIB commands (including LC_ID_DYLIB), all slices */
    size_t codedirectory_count;  /* CodeDirectory blobs (primary and alternate), all slices */
    size_t entitlements_count;   /* embedded entitlements XML blobs, all slices */
    bool has_code_signature;   /* true only if EVERY inspected slice is signed */
} mi_summary_t;

/* Returns default options: every section except the (large) entitlements dump. */
mi_options_t mi_default_options(void);

/* Returns a human-readable message for a status code. */
const char *mi_status_string(mi_status_t status);

/*
 * Inspects a Mach-O or Universal (Fat) binary already loaded into memory.
 * - The whole binary is validated first; nothing is written to `out`
 *   unless the result is MI_OK.
 * - `out` may be NULL if only validation and `summary` are desired.
 * - `summary` may be NULL. It is zeroed on entry and only filled on MI_OK.
 */
mi_status_t mi_inspect_buffer(const uint8_t *buf,
                              size_t len,
                              const mi_options_t *opts,
                              FILE *out,
                              mi_summary_t *summary);

/*
 * Code signatures: when LC_CODE_SIGNATURE holds an embedded SuperBlob
 * (magic 0xfade0cc0, big-endian), its CodeDirectory (identifier, team ID,
 * flags, hash type, page size) is listed under Metadata and its entitlements
 * XML is printed with show_entitlements. The contents are only parsed, never
 * verified. A SuperBlob that is truncated or points outside itself makes the
 * whole inspection fail with MI_ERR_TRUNCATED or MI_ERR_MALFORMED; a signature
 * with a different magic is reported as an unrecognized format and still MI_OK.
 */

/*
 * Reads a regular file from disk (at most 256 MiB) and inspects it.
 * Same output and summary rules as mi_inspect_buffer().
 */
mi_status_t mi_inspect_file(const char *path,
                            const mi_options_t *opts,
                            FILE *out,
                            mi_summary_t *summary);

#endif /* IOSFORGE_MACHO_PARSER_H */

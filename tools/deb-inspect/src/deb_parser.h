#ifndef IOSFORGE_DEB_PARSER_H
#define IOSFORGE_DEB_PARSER_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

typedef enum {
    DI_OK = 0,
    DI_ERR_INVALID_ARG = 1,
    DI_ERR_IO = 2,
    DI_ERR_TOO_LARGE = 3,
    DI_ERR_TRUNCATED = 4,
    DI_ERR_NOT_DEB = 5,            /* missing "!<arch>\n" magic */
    DI_ERR_MALFORMED_AR = 6,       /* bad ar header, size, padding or trailing bytes */
    DI_ERR_BAD_DEBIAN_BINARY = 7,  /* debian-binary is not exactly "2.0\n" */
    DI_ERR_MISSING_MEMBER = 8,
    DI_ERR_DUPLICATE_MEMBER = 9,
    DI_ERR_UNEXPECTED_MEMBER = 10, /* unknown member name or members out of order */
    DI_ERR_BAD_TAR = 11,           /* bad USTAR header, checksum, size or unsupported entry */
    DI_ERR_UNSAFE_PATH = 12,       /* "..", absolute path, NUL in path, link or device entry */
    DI_ERR_BAD_CONTROL = 13,       /* control file missing, too large or malformed */
    DI_ERR_INCOMPLETE = 14         /* --strict-rootless: compressed member(s) could not be inspected */
} di_status_t;

typedef struct {
    bool show_members; /* ar member table */
    bool show_control; /* parsed control fields */
    bool strict_rootless; /* rootless policy: Architecture, payload under var/jb; needs uncompressed tars */
} di_options_t;

typedef enum {
    DI_COMP_NONE = 0,
    DI_COMP_GZIP,
    DI_COMP_XZ,
    DI_COMP_ZSTD
} di_compression_t;

typedef struct {
    size_t member_count;              /* ar members (3 for a valid .deb) */
    di_compression_t control_compression;
    di_compression_t data_compression;
    bool control_parsed;              /* true only for an uncompressed control.tar */
    size_t control_entry_count;       /* tar entries in control.tar (0 if compressed) */
    size_t data_entry_count;          /* data.tar entries checked (--strict-rootless, uncompressed only) */
    size_t control_field_count;       /* fields in the control file (0 if not parsed) */
} di_summary_t;

/* Returns default options: every section. */
di_options_t di_default_options(void);

/* Returns a human-readable message for a status code. */
const char *di_status_string(di_status_t status);

/*
 * Validates a .deb already loaded into memory.
 * - The whole archive is validated first; nothing is written to `out`
 *   unless the result is DI_OK.
 * - `opts` may be NULL (all sections). `out` may be NULL (validate only).
 * - `summary` may be NULL. It is zeroed on entry and only filled on DI_OK.
 * - Compressed control.tar.{gz,xz,zst} / data.tar.* members are only checked
 *   for ar framing and the compression magic bytes; they are never decompressed.
 *   With opts->strict_rootless such a package returns DI_ERR_INCOMPLETE (after
 *   everything checkable passed), never DI_OK, so partial inspection is not an approval.
 */
di_status_t di_inspect_buffer(const uint8_t *buf,
                              size_t len,
                              const di_options_t *opts,
                              FILE *out,
                              di_summary_t *summary);

/*
 * Reads a regular file from disk (at most 64 MiB) and validates it.
 * Same output and summary rules as di_inspect_buffer().
 */
di_status_t di_inspect_file(const char *path,
                            const di_options_t *opts,
                            FILE *out,
                            di_summary_t *summary);

#endif /* IOSFORGE_DEB_PARSER_H */

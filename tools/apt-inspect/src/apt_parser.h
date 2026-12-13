#ifndef IOSFORGE_APT_PARSER_H
#define IOSFORGE_APT_PARSER_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

typedef enum {
    AI_OK = 0,
    AI_ERR_INVALID_ARG = 1,
    AI_ERR_IO = 2,
    AI_ERR_TOO_LARGE = 3,
    AI_ERR_TRUNCATED = 4,         /* empty input */
    AI_ERR_MALFORMED = 5,         /* bad Deb822 syntax, control byte, bad field value */
    AI_ERR_MISSING_FIELD = 6,
    AI_ERR_DUPLICATE_FIELD = 7,
    AI_ERR_BAD_SIZE = 8,          /* Size is not a plain non-negative decimal */
    AI_ERR_BAD_SHA256 = 9,        /* not exactly 64 hex characters */
    AI_ERR_UNSAFE_PATH = 10,      /* Filename / index path: "..", absolute, odd bytes */
    AI_ERR_BAD_ARCH = 11,         /* --strict-rootless: not iphoneos-arm64 or all */
    AI_ERR_BAD_DEPENDS = 12,      /* Depends syntax error */
    AI_ERR_DUPLICATE_PACKAGE = 13,
    AI_ERR_UNKNOWN_PACKAGE = 14,  /* --resolve target is not in the file */
    AI_ERR_MISSING_DEP = 15,      /* a reachable dependency has no stanza */
    AI_ERR_CYCLE = 16,            /* dependency cycle among reachable packages */
    AI_ERR_BAD_ENVELOPE = 17      /* malformed OpenPGP clearsigned envelope */
} ai_status_t;

typedef struct {
    bool strict_rootless; /* accept only Architecture iphoneos-arm64 or all */
    const char *resolve;  /* package to resolve, or NULL */
} ai_options_t;

typedef struct {
    size_t package_count;  /* Packages: stanzas */
    size_t resolved_count; /* Packages: length of the install order (0 without resolve) */
    size_t entry_count;    /* Release: SHA256 entries */
    bool clearsigned;      /* Release: OpenPGP clearsigned InRelease envelope seen */
    char detail[256];      /* context for the last error (validated names only) */
} ai_summary_t;

const char *ai_status_string(ai_status_t status);

/*
 * Validates a Debian `Packages` index already loaded into memory (max 32 MiB).
 * - The whole file (and the dependency walk, if requested) is validated first;
 *   nothing is written to `out` unless the result is AI_OK.
 * - `opts`, `out` and `summary` may be NULL. `summary` is zeroed on entry.
 * - Without opts->resolve the package table is printed; with it, the install
 *   order (leaves first) of that package and its reachable dependencies.
 * - Only the first alternative of "a | b" is followed; version constraints are
 *   ignored (no version comparison). Duplicate Package names are rejected.
 */
ai_status_t ai_packages_buffer(const uint8_t *buf, size_t len, const ai_options_t *opts,
                               FILE *out, ai_summary_t *summary);
ai_status_t ai_packages_file(const char *path, const ai_options_t *opts, FILE *out,
                             ai_summary_t *summary);

/*
 * Validates a `Release` or clearsigned `InRelease` file. The OpenPGP signature
 * is only checked for shape; it is NEVER verified cryptographically
 * ("unverified (offline)"). Same output rules as ai_packages_buffer().
 */
ai_status_t ai_release_buffer(const uint8_t *buf, size_t len, FILE *out, ai_summary_t *summary);
ai_status_t ai_release_file(const char *path, FILE *out, ai_summary_t *summary);

#endif /* IOSFORGE_APT_PARSER_H */

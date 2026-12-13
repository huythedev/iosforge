#define _POSIX_C_SOURCE 200809L

#include "deb_parser.h"

#include <errno.h>
#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

/* Safety caps to prevent OOM or pathological parsing on malformed files. */
#define DI_MAX_FILE_SIZE (64U * 1024U * 1024U) /* 64 MiB */
#define DI_MAX_CONTROL_SIZE (1024U * 1024U)    /* control file inside control.tar */
#define DI_MAX_TAR_ENTRIES 1024U
#define DI_MAX_FIELDS 128U

#define DI_AR_MAGIC "!<arch>\n"
#define DI_AR_MAGIC_LEN 8U
#define DI_AR_HEADER_LEN 60U
#define DI_MEMBER_COUNT 3U /* debian-binary, control.tar*, data.tar* */
#define DI_TAR_BLOCK 512U

/* 64-bit file sizes are cast to size_t below; that is only safe on 64-bit hosts. */
_Static_assert(sizeof(size_t) >= sizeof(uint64_t), "deb-inspect needs a 64-bit host");

typedef enum { DI_KIND_BINARY = 0, DI_KIND_CONTROL = 1, DI_KIND_DATA = 2, DI_KIND_UNKNOWN = 3 } di_kind_t;

typedef struct {
    char name[17];
    di_kind_t kind;
    di_compression_t comp;
    size_t data_off;
    size_t size;
} di_member_t;

typedef struct {
    const char *name;
    size_t name_len;
    const char *value;  /* first byte after "Name:" and blanks */
    size_t first_len;   /* length of the first line of the value */
    size_t total_len;   /* value through the end of the last continuation line */
} di_field_t;

typedef struct {
    di_field_t fields[DI_MAX_FIELDS];
    size_t count;
} di_control_t;

typedef struct {
    di_member_t members[DI_MEMBER_COUNT];
    size_t member_count;
    bool control_parsed;
    size_t tar_entries;
    di_control_t control;
} di_info_t;

/* Overflow-safe bounds check for [offset, offset + size) inside [0, total_len). */
static bool di_range_valid(size_t total_len, size_t offset, size_t size) {
    return offset <= total_len && size <= (total_len - offset);
}

di_options_t di_default_options(void) {
    di_options_t opts = { .show_members = true, .show_control = true };
    return opts;
}

const char *di_status_string(di_status_t status) {
    switch (status) {
        case DI_OK:
            return "ok";
        case DI_ERR_INVALID_ARG:
            return "invalid argument";
        case DI_ERR_IO:
            return "file I/O error or not a regular file";
        case DI_ERR_TOO_LARGE:
            return "file exceeds maximum supported inspection size (64 MiB)";
        case DI_ERR_TRUNCATED:
            return "file or archive structure is truncated";
        case DI_ERR_NOT_DEB:
            return "not an ar archive (missing \"!<arch>\" magic)";
        case DI_ERR_MALFORMED_AR:
            return "malformed ar header, size, padding or trailing data";
        case DI_ERR_BAD_DEBIAN_BINARY:
            return "debian-binary member is not exactly \"2.0\\n\"";
        case DI_ERR_MISSING_MEMBER:
            return "required member missing (need debian-binary, control.tar*, data.tar*)";
        case DI_ERR_DUPLICATE_MEMBER:
            return "duplicate member";
        case DI_ERR_UNEXPECTED_MEMBER:
            return "unexpected or out-of-order member";
        case DI_ERR_BAD_TAR:
            return "malformed or unsupported control.tar (USTAR) structure";
        case DI_ERR_UNSAFE_PATH:
            return "unsafe tar entry (path traversal, absolute path, NUL, link or device)";
        case DI_ERR_BAD_CONTROL:
            return "control file missing or malformed";
        default:
            return "unknown error";
    }
}

/* ---------- Small helpers ---------- */

/*
 * Prints `len` bytes of `text`. Control and non-ASCII bytes are printed as \xHH
 * so a crafted package cannot send terminal escape sequences to the screen (CWE-150).
 */
static void di_print_escaped(FILE *out, const char *text, size_t len) {
    for (size_t i = 0; i < len; ++i) {
        unsigned char c = (unsigned char)text[i];
        if (c < 0x20U || c >= 0x7FU) {
            fprintf(out, "\\x%02x", c);
        } else {
            fputc((int)c, out);
        }
    }
}

static const char *di_comp_name(di_compression_t c) {
    switch (c) {
        case DI_COMP_GZIP:
            return "gzip";
        case DI_COMP_XZ:
            return "xz";
        case DI_COMP_ZSTD:
            return "zstd";
        default:
            return "none";
    }
}

/* Decimal field padded with spaces: at least one digit, then only spaces. */
static bool di_parse_dec(const uint8_t *f, size_t n, uint64_t *value) {
    size_t i = 0;
    uint64_t v = 0;
    while (i < n && f[i] >= '0' && f[i] <= '9') {
        v = v * 10U + (uint64_t)(f[i] - '0'); /* n <= 12 digits: cannot overflow */
        ++i;
    }
    if (i == 0) {
        return false;
    }
    for (; i < n; ++i) {
        if (f[i] != ' ') {
            return false;
        }
    }
    *value = v;
    return true;
}

/* Field of digits and spaces only (mtime, uid, gid) or octal digits (mode). */
static bool di_field_chars_ok(const uint8_t *f, size_t n, uint8_t max_digit) {
    for (size_t i = 0; i < n; ++i) {
        if (f[i] != ' ' && (f[i] < '0' || f[i] > max_digit)) {
            return false;
        }
    }
    return true;
}

/* Tar octal field: optional leading spaces, octal digits, then NUL/space padding. */
static bool di_parse_octal(const uint8_t *f, size_t n, uint64_t *value) {
    size_t i = 0;
    uint64_t v = 0;
    while (i < n && f[i] == ' ') {
        ++i;
    }
    size_t digits = 0;
    while (i < n && f[i] >= '0' && f[i] <= '7') {
        v = (v << 3U) | (uint64_t)(f[i] - '0'); /* n <= 12 digits: cannot overflow */
        ++i;
        ++digits;
    }
    if (digits == 0) {
        return false;
    }
    for (; i < n; ++i) {
        if (f[i] != '\0' && f[i] != ' ') {
            return false;
        }
    }
    *value = v;
    return true;
}

static bool di_all_zero(const uint8_t *p, size_t n) {
    for (size_t i = 0; i < n; ++i) {
        if (p[i] != 0) {
            return false;
        }
    }
    return true;
}

static bool di_is_lower_alnum(char c) {
    return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9');
}

static char di_lower(char c) {
    return (c >= 'A' && c <= 'Z') ? (char)(c - 'A' + 'a') : c;
}

/* Case-insensitive equality of two n-byte ASCII strings. */
static bool di_ci_equal(const char *a, const char *b, size_t n) {
    for (size_t i = 0; i < n; ++i) {
        if (di_lower(a[i]) != di_lower(b[i])) {
            return false;
        }
    }
    return true;
}

static bool di_name_equals_ci(const char *a, size_t alen, const char *lit) {
    size_t n = strlen(lit);
    if (alen != n) {
        return false;
    }
    for (size_t i = 0; i < n; ++i) {
        if (di_lower(a[i]) != lit[i]) {
            return false;
        }
    }
    return true;
}

/* ---------- ar container ---------- */

static di_kind_t di_classify(const char *name, di_compression_t *comp) {
    static const struct {
        const char *name;
        di_kind_t kind;
        di_compression_t comp;
    } table[] = {
        { "debian-binary", DI_KIND_BINARY, DI_COMP_NONE },
        { "control.tar", DI_KIND_CONTROL, DI_COMP_NONE },
        { "control.tar.gz", DI_KIND_CONTROL, DI_COMP_GZIP },
        { "control.tar.xz", DI_KIND_CONTROL, DI_COMP_XZ },
        { "control.tar.zst", DI_KIND_CONTROL, DI_COMP_ZSTD },
        { "data.tar", DI_KIND_DATA, DI_COMP_NONE },
        { "data.tar.gz", DI_KIND_DATA, DI_COMP_GZIP },
        { "data.tar.xz", DI_KIND_DATA, DI_COMP_XZ },
        { "data.tar.zst", DI_KIND_DATA, DI_COMP_ZSTD },
    };
    for (size_t i = 0; i < sizeof(table) / sizeof(table[0]); ++i) {
        if (strcmp(name, table[i].name) == 0) {
            *comp = table[i].comp;
            return table[i].kind;
        }
    }
    *comp = DI_COMP_NONE;
    return DI_KIND_UNKNOWN;
}

/* Checks the leading magic bytes of a compressed stream (never decompresses). */
static bool di_compression_magic_ok(const uint8_t *p, size_t n, di_compression_t c) {
    static const uint8_t gz[] = { 0x1f, 0x8b };
    static const uint8_t xz[] = { 0xfd, '7', 'z', 'X', 'Z', 0x00 };
    static const uint8_t zst[] = { 0x28, 0xb5, 0x2f, 0xfd };
    switch (c) {
        case DI_COMP_GZIP:
            return n >= sizeof(gz) && memcmp(p, gz, sizeof(gz)) == 0;
        case DI_COMP_XZ:
            return n >= sizeof(xz) && memcmp(p, xz, sizeof(xz)) == 0;
        case DI_COMP_ZSTD:
            return n >= sizeof(zst) && memcmp(p, zst, sizeof(zst)) == 0;
        default:
            return true;
    }
}

static di_status_t di_parse_ar(const uint8_t *buf, size_t len, di_info_t *info) {
    if (len < DI_AR_MAGIC_LEN || memcmp(buf, DI_AR_MAGIC, DI_AR_MAGIC_LEN) != 0) {
        return len < DI_AR_MAGIC_LEN && memcmp(buf, DI_AR_MAGIC, len) == 0 ? DI_ERR_TRUNCATED
                                                                          : DI_ERR_NOT_DEB;
    }

    bool seen[DI_MEMBER_COUNT] = { false, false, false };
    size_t pos = DI_AR_MAGIC_LEN;

    while (pos < len) {
        if (!di_range_valid(len, pos, DI_AR_HEADER_LEN)) {
            return DI_ERR_TRUNCATED;
        }
        const uint8_t *h = buf + pos;
        /* name[16] mtime[12] uid[6] gid[6] mode[8] size[10] fmag[2] */
        if (h[58] != '`' || h[59] != '\n') {
            return DI_ERR_MALFORMED_AR;
        }
        uint64_t size = 0;
        if (!di_field_chars_ok(h + 16, 12, '9') || !di_field_chars_ok(h + 28, 6, '9') ||
            !di_field_chars_ok(h + 34, 6, '9') || !di_field_chars_ok(h + 40, 8, '7') ||
            !di_parse_dec(h + 48, 10, &size)) {
            return DI_ERR_MALFORMED_AR;
        }

        /* Name: printable, no embedded spaces; trailing spaces and one '/' are padding. */
        size_t nlen = 16;
        while (nlen > 0 && h[nlen - 1] == ' ') {
            --nlen;
        }
        if (nlen > 0 && h[nlen - 1] == '/') {
            --nlen;
        }
        if (nlen == 0) {
            return DI_ERR_MALFORMED_AR;
        }
        for (size_t i = 0; i < nlen; ++i) {
            if (h[i] <= 0x20 || h[i] >= 0x7f) {
                return DI_ERR_MALFORMED_AR;
            }
        }

        size_t data_off = pos + DI_AR_HEADER_LEN;
        if (size > (uint64_t)SIZE_MAX || !di_range_valid(len, data_off, (size_t)size)) {
            return DI_ERR_TRUNCATED;
        }
        size_t next = data_off + (size_t)size;
        if ((size & 1U) != 0) { /* members are padded to an even offset with '\n' */
            if (next >= len) {
                return DI_ERR_TRUNCATED;
            }
            if (buf[next] != '\n') {
                return DI_ERR_MALFORMED_AR;
            }
            ++next;
        }

        char name[17];
        memcpy(name, h, nlen);
        name[nlen] = '\0';
        di_compression_t comp;
        di_kind_t kind = di_classify(name, &comp);
        if (kind == DI_KIND_UNKNOWN) {
            return DI_ERR_UNEXPECTED_MEMBER;
        }
        if (seen[kind]) {
            return DI_ERR_DUPLICATE_MEMBER;
        }
        if (info->member_count >= DI_MEMBER_COUNT || (size_t)kind != info->member_count) {
            return DI_ERR_UNEXPECTED_MEMBER; /* wrong order */
        }
        seen[kind] = true;

        di_member_t *m = &info->members[info->member_count++];
        memcpy(m->name, name, nlen + 1U);
        m->kind = kind;
        m->comp = comp;
        m->data_off = data_off;
        m->size = (size_t)size;
        pos = next;
    }

    return info->member_count == DI_MEMBER_COUNT ? DI_OK : DI_ERR_MISSING_MEMBER;
}

/* ---------- control.tar (USTAR) ---------- */

/* Rejects empty, absolute and ".."-containing paths. */
static bool di_path_safe(const char *p, size_t n) {
    if (n == 0 || p[0] == '/') {
        return false;
    }
    size_t start = 0;
    for (size_t i = 0; i <= n; ++i) {
        if (i == n || p[i] == '/') {
            if (i - start == 2 && p[start] == '.' && p[start + 1] == '.') {
                return false;
            }
            start = i + 1;
        }
    }
    return true;
}

/*
 * Copies a NUL-padded tar name field into `dst` (appending). A NUL followed by
 * non-NUL bytes is a smuggled/embedded NUL and is rejected.
 */
static bool di_tar_text(const uint8_t *f, size_t n, char *dst, size_t *dst_len) {
    size_t l = 0;
    while (l < n && f[l] != '\0') {
        ++l;
    }
    if (!di_all_zero(f + l, n - l)) {
        return false;
    }
    memcpy(dst + *dst_len, f, l);
    *dst_len += l;
    return true;
}

static di_status_t di_parse_control_file(const char *s, size_t n, di_control_t *c);

static di_status_t di_parse_control_tar(const uint8_t *tar, size_t len, di_info_t *info) {
    size_t pos = 0;
    bool found = false;
    const uint8_t *ctl = NULL;
    size_t ctl_len = 0;

    for (;;) {
        if (!di_range_valid(len, pos, DI_TAR_BLOCK)) {
            return DI_ERR_TRUNCATED; /* no end-of-archive marker */
        }
        const uint8_t *b = tar + pos;
        if (di_all_zero(b, DI_TAR_BLOCK)) {
            if (!di_all_zero(tar + pos, len - pos)) {
                return DI_ERR_BAD_TAR; /* data after the end marker */
            }
            break;
        }
        if (info->tar_entries >= DI_MAX_TAR_ENTRIES) {
            return DI_ERR_BAD_TAR;
        }
        ++info->tar_entries;

        /* Header checksum: byte sum with the 8 checksum bytes counted as spaces. */
        uint64_t stored = 0;
        uint32_t sum = 0;
        for (size_t i = 0; i < DI_TAR_BLOCK; ++i) {
            sum += (i >= 148U && i < 156U) ? 0x20U : b[i];
        }
        if (!di_parse_octal(b + 148, 8, &stored) || stored != sum) {
            return DI_ERR_BAD_TAR;
        }
        if (memcmp(b + 257, "ustar", 5) != 0) {
            return DI_ERR_BAD_TAR;
        }

        char path[100 + 1 + 155 + 1];
        size_t plen = 0;
        /* Only POSIX ustar ("ustar\0") uses the prefix field; GNU "ustar  " reuses it. */
        if (b[262] == '\0' && b[345] != '\0') {
            if (!di_tar_text(b + 345, 155, path, &plen)) {
                return DI_ERR_UNSAFE_PATH;
            }
            path[plen++] = '/';
        }
        if (!di_tar_text(b, 100, path, &plen)) {
            return DI_ERR_UNSAFE_PATH;
        }
        path[plen] = '\0';
        if (!di_path_safe(path, plen)) {
            return DI_ERR_UNSAFE_PATH;
        }

        uint64_t size = 0;
        if (!di_parse_octal(b + 124, 12, &size)) {
            return DI_ERR_BAD_TAR;
        }
        uint8_t type = b[156];
        bool is_file = (type == '0' || type == '\0');
        if (type == '1' || type == '2' || type == '3' || type == '4' || type == '6') {
            return DI_ERR_UNSAFE_PATH; /* hard/symbolic link, device, FIFO */
        }
        if (!is_file && type != '5') {
            return DI_ERR_BAD_TAR; /* pax/GNU long-name extensions etc. are not supported */
        }
        if (type == '5' && size != 0) {
            return DI_ERR_BAD_TAR;
        }

        size_t body = pos + DI_TAR_BLOCK;
        if (size > (uint64_t)SIZE_MAX - (DI_TAR_BLOCK - 1U)) {
            return DI_ERR_TRUNCATED;
        }
        size_t padded = ((size_t)size + (DI_TAR_BLOCK - 1U)) & ~(size_t)(DI_TAR_BLOCK - 1U);
        if (!di_range_valid(len, body, padded)) {
            return DI_ERR_TRUNCATED;
        }

        if (is_file && (strcmp(path, "control") == 0 || strcmp(path, "./control") == 0)) {
            if (found) {
                return DI_ERR_BAD_TAR; /* duplicate control */
            }
            found = true;
            ctl = tar + body;
            ctl_len = (size_t)size;
        }
        pos = body + padded;
    }

    if (!found || ctl_len > DI_MAX_CONTROL_SIZE) {
        return DI_ERR_BAD_CONTROL;
    }
    di_status_t st = di_parse_control_file((const char *)ctl, ctl_len, &info->control);
    if (st == DI_OK) {
        info->control_parsed = true;
    }
    return st;
}

/* ---------- Debian control file (RFC-822 style, single stanza) ---------- */

static const di_field_t *di_find_field(const di_control_t *c, const char *lower_name) {
    for (size_t i = 0; i < c->count; ++i) {
        if (di_name_equals_ci(c->fields[i].name, c->fields[i].name_len, lower_name)) {
            return &c->fields[i];
        }
    }
    return NULL;
}

static bool di_package_name_ok(const char *s, size_t n) {
    if (n < 2 || !di_is_lower_alnum(s[0])) {
        return false;
    }
    for (size_t i = 1; i < n; ++i) {
        if (!di_is_lower_alnum(s[i]) && s[i] != '+' && s[i] != '-' && s[i] != '.') {
            return false;
        }
    }
    return true;
}

static bool di_version_ok(const char *s, size_t n) {
    if (n == 0 || s[0] < '0' || s[0] > '9') {
        return false;
    }
    for (size_t i = 0; i < n; ++i) {
        bool alnum = di_is_lower_alnum(di_lower(s[i]));
        if (!alnum && s[i] != '.' && s[i] != '+' && s[i] != '~' && s[i] != ':' && s[i] != '-') {
            return false;
        }
    }
    return true;
}

static bool di_arch_ok(const char *s, size_t n) {
    if (n == 0) {
        return false;
    }
    for (size_t i = 0; i < n; ++i) {
        if (!di_is_lower_alnum(s[i]) && s[i] != '-') {
            return false;
        }
    }
    return true;
}

static di_status_t di_parse_control_file(const char *s, size_t n, di_control_t *c) {
    if (memchr(s, '\0', n) != NULL) {
        return DI_ERR_BAD_CONTROL;
    }
    c->count = 0;
    bool blank_seen = false;
    size_t pos = 0;

    while (pos < n) {
        const char *nl = memchr(s + pos, '\n', n - pos);
        size_t eol = (nl != NULL) ? (size_t)(nl - s) : n;
        const char *line = s + pos;
        size_t ll = eol - pos;
        pos = (nl != NULL) ? eol + 1U : n;

        if (ll == 0) {
            blank_seen = true; /* a second stanza is not valid in a .deb control file */
            continue;
        }
        if (blank_seen) {
            return DI_ERR_BAD_CONTROL;
        }
        if (line[0] == '#') {
            continue;
        }
        if (line[0] == ' ' || line[0] == '\t') {
            if (c->count == 0) {
                return DI_ERR_BAD_CONTROL; /* continuation without a field */
            }
            di_field_t *f = &c->fields[c->count - 1U];
            f->total_len = (size_t)((line + ll) - f->value);
            continue;
        }

        const char *colon = memchr(line, ':', ll);
        if (colon == NULL || colon == line || line[0] == '-') {
            return DI_ERR_BAD_CONTROL;
        }
        size_t name_len = (size_t)(colon - line);
        for (size_t i = 0; i < name_len; ++i) {
            if ((unsigned char)line[i] <= 0x20U || (unsigned char)line[i] >= 0x7fU) {
                return DI_ERR_BAD_CONTROL;
            }
        }
        if (c->count >= DI_MAX_FIELDS) {
            return DI_ERR_BAD_CONTROL;
        }
        for (size_t i = 0; i < c->count; ++i) {
            if (c->fields[i].name_len == name_len && di_ci_equal(c->fields[i].name, line, name_len)) {
                return DI_ERR_BAD_CONTROL; /* duplicate field */
            }
        }

        size_t vs = name_len + 1U;
        while (vs < ll && (line[vs] == ' ' || line[vs] == '\t')) {
            ++vs;
        }
        size_t ve = ll;
        while (ve > vs && (line[ve - 1U] == ' ' || line[ve - 1U] == '\t')) {
            --ve;
        }
        di_field_t *f = &c->fields[c->count++];
        f->name = line;
        f->name_len = name_len;
        f->value = line + vs;
        f->first_len = ve - vs;
        f->total_len = ve - vs;
    }

    static const char *const required[] = { "package", "version", "architecture",
                                            "maintainer", "depends", "description" };
    for (size_t i = 0; i < sizeof(required) / sizeof(required[0]); ++i) {
        const di_field_t *f = di_find_field(c, required[i]);
        if (f == NULL || f->total_len == 0) {
            return DI_ERR_BAD_CONTROL;
        }
    }
    const di_field_t *pkg = di_find_field(c, "package");
    const di_field_t *ver = di_find_field(c, "version");
    const di_field_t *arch = di_find_field(c, "architecture");
    const di_field_t *desc = di_find_field(c, "description");
    if (!di_package_name_ok(pkg->value, pkg->total_len) || !di_version_ok(ver->value, ver->total_len) ||
        !di_arch_ok(arch->value, arch->total_len) || desc->first_len == 0) {
        return DI_ERR_BAD_CONTROL;
    }
    return DI_OK;
}

/* ---------- Validation and printing ---------- */

static di_status_t di_validate(const uint8_t *buf, size_t len, di_info_t *info) {
    memset(info, 0, sizeof(*info));
    di_status_t st = di_parse_ar(buf, len, info);
    if (st != DI_OK) {
        return st;
    }

    const di_member_t *bin = &info->members[0];
    if (bin->size != 4U || memcmp(buf + bin->data_off, "2.0\n", 4) != 0) {
        return DI_ERR_BAD_DEBIAN_BINARY;
    }
    for (size_t i = 1; i < DI_MEMBER_COUNT; ++i) {
        const di_member_t *m = &info->members[i];
        if (!di_compression_magic_ok(buf + m->data_off, m->size, m->comp)) {
            return DI_ERR_MALFORMED_AR;
        }
    }

    const di_member_t *ctl = &info->members[1];
    if (ctl->comp == DI_COMP_NONE) {
        return di_parse_control_tar(buf + ctl->data_off, ctl->size, info);
    }
    return DI_OK;
}

static void di_print_members(FILE *out, const di_info_t *info) {
    fprintf(out, "== Members ==\n");
    for (size_t i = 0; i < info->member_count; ++i) {
        const di_member_t *m = &info->members[i];
        fprintf(out, "  [%zu] ", i);
        di_print_escaped(out, m->name, strlen(m->name));
        fprintf(out, "  offset=%zu size=%zu", m->data_off, m->size);
        if (m->kind != DI_KIND_BINARY) {
            fprintf(out, " compression=%s", di_comp_name(m->comp));
        }
        fputc('\n', out);
    }
}

static void di_print_control(FILE *out, const di_info_t *info) {
    fprintf(out, "== Control ==\n");
    if (!info->control_parsed) {
        fprintf(out, "  %s: compressed (not decompressed offline)\n", info->members[1].name);
        return;
    }
    for (size_t i = 0; i < info->control.count; ++i) {
        const di_field_t *f = &info->control.fields[i];
        fputs("  ", out);
        di_print_escaped(out, f->name, f->name_len);
        fputs(": ", out);
        di_print_escaped(out, f->value, f->first_len);
        fputc('\n', out);
        /* Continuation lines, indented as in the source. */
        size_t p = f->first_len;
        while (p < f->total_len) {
            ++p; /* the '\n' ending the previous line */
            size_t q = p;
            while (q < f->total_len && f->value[q] != '\n') {
                ++q;
            }
            fputs("   ", out); /* raw line keeps its own leading blank */
            di_print_escaped(out, f->value + p, q - p);
            fputc('\n', out);
            p = q;
        }
    }
}

di_status_t di_inspect_buffer(const uint8_t *buf,
                              size_t len,
                              const di_options_t *opts,
                              FILE *out,
                              di_summary_t *summary) {
    if (summary != NULL) {
        memset(summary, 0, sizeof(*summary));
    }
    if (buf == NULL || len == 0) {
        return buf == NULL ? DI_ERR_INVALID_ARG : DI_ERR_TRUNCATED;
    }

    di_info_t *info = (di_info_t *)malloc(sizeof(*info));
    if (info == NULL) {
        return DI_ERR_IO;
    }
    di_status_t st = di_validate(buf, len, info); /* pass 1: nothing printed */
    if (st != DI_OK) {
        free(info);
        return st;
    }

    if (out != NULL) { /* pass 2: print */
        di_options_t o = (opts != NULL) ? *opts : di_default_options();
        if (o.show_members) {
            di_print_members(out, info);
        }
        if (o.show_control) {
            di_print_control(out, info);
        }
        fprintf(out, "Result: valid .deb structure (contents unverified, not decompressed)\n");
    }
    if (summary != NULL) {
        summary->member_count = info->member_count;
        summary->control_compression = info->members[1].comp;
        summary->data_compression = info->members[2].comp;
        summary->control_parsed = info->control_parsed;
        summary->control_entry_count = info->tar_entries;
        summary->control_field_count = info->control_parsed ? info->control.count : 0;
    }
    free(info);
    return DI_OK;
}

/* ---------- File reading ---------- */

static di_status_t di_read_all(int fd, uint8_t *buf, size_t len) {
    size_t done = 0;
    while (done < len) {
        ssize_t n = read(fd, buf + done, len - done);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            return DI_ERR_IO;
        }
        if (n == 0) {
            return DI_ERR_TRUNCATED; /* file shrank while reading */
        }
        done += (size_t)n;
    }
    return DI_OK;
}

di_status_t di_inspect_file(const char *path,
                            const di_options_t *opts,
                            FILE *out,
                            di_summary_t *summary) {
    if (summary != NULL) {
        memset(summary, 0, sizeof(*summary));
    }
    if (path == NULL || path[0] == '\0') {
        return DI_ERR_INVALID_ARG;
    }

    /* O_NONBLOCK: opening a FIFO (named pipe) must not hang waiting for a writer. */
    int fd = open(path, O_RDONLY | O_NONBLOCK);
    if (fd < 0) {
        return DI_ERR_IO;
    }

    struct stat info;
    if (fstat(fd, &info) != 0 || !S_ISREG(info.st_mode) || info.st_size < 0) {
        close(fd);
        return DI_ERR_IO;
    }
    if (info.st_size == 0) {
        close(fd);
        return DI_ERR_TRUNCATED;
    }
    if ((uint64_t)info.st_size > DI_MAX_FILE_SIZE) {
        close(fd);
        return DI_ERR_TOO_LARGE;
    }

    size_t buf_len = (size_t)info.st_size;
    uint8_t *buf = (uint8_t *)malloc(buf_len);
    if (buf == NULL) {
        close(fd);
        return DI_ERR_IO;
    }

    di_status_t status = di_read_all(fd, buf, buf_len);
    close(fd);
    if (status == DI_OK) {
        status = di_inspect_buffer(buf, buf_len, opts, out, summary);
    }
    free(buf);
    return status;
}

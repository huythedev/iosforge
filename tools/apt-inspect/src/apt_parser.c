#define _POSIX_C_SOURCE 200809L

#include "apt_parser.h"

#include <errno.h>
#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

/* Safety caps against OOM or pathological parsing. */
#define AI_MAX_FILE_SIZE (32U * 1024U * 1024U) /* 32 MiB */
#define AI_MAX_PACKAGES 100000U
#define AI_MAX_ENTRIES 100000U
#define AI_MAX_FIELDS 256U
#define AI_MAX_NAME 128U
#define AI_MAX_PATH 1024U

#define AI_PGP_SIGNED "-----BEGIN PGP SIGNED MESSAGE-----"
#define AI_PGP_SIG_BEGIN "-----BEGIN PGP SIGNATURE-----"
#define AI_PGP_SIG_END "-----END PGP SIGNATURE-----"

typedef struct {
    const char *name;
    size_t name_len;
    const char *val;   /* first byte after "Name:" and blanks */
    size_t first_len;  /* length of the first line of the value */
    size_t total_len;  /* value through the end of the last continuation line */
} ai_field_t;

typedef struct {
    ai_field_t f[AI_MAX_FIELDS];
    size_t n;
} ai_stanza_t;

typedef struct {
    const char *name, *ver, *arch, *pre, *deps; /* point into the input buffer */
    size_t name_len, ver_len, arch_len, pre_len, deps_len;
    uint64_t size;
} ai_pkg_t;

typedef struct {
    const char *hash, *path;
    size_t path_len;
    uint64_t size;
} ai_entry_t;

const char *ai_status_string(ai_status_t status) {
    switch (status) {
        case AI_OK: return "ok";
        case AI_ERR_INVALID_ARG: return "invalid argument";
        case AI_ERR_IO: return "file I/O error or not a regular file";
        case AI_ERR_TOO_LARGE: return "file exceeds maximum supported inspection size (32 MiB)";
        case AI_ERR_TRUNCATED: return "file is empty";
        case AI_ERR_MALFORMED: return "malformed Deb822 data (syntax, control byte or bad field value)";
        case AI_ERR_MISSING_FIELD: return "required field missing";
        case AI_ERR_DUPLICATE_FIELD: return "duplicate field";
        case AI_ERR_BAD_SIZE: return "Size is not a plain non-negative decimal integer";
        case AI_ERR_BAD_SHA256: return "SHA256 is not exactly 64 hexadecimal characters";
        case AI_ERR_UNSAFE_PATH: return "unsafe path (absolute, \"..\", empty component or odd bytes)";
        case AI_ERR_BAD_ARCH: return "architecture not allowed by --strict-rootless (need iphoneos-arm64 or all)";
        case AI_ERR_BAD_DEPENDS: return "malformed Depends field";
        case AI_ERR_DUPLICATE_PACKAGE: return "duplicate Package name";
        case AI_ERR_UNKNOWN_PACKAGE: return "package to resolve not found";
        case AI_ERR_MISSING_DEP: return "missing dependency";
        case AI_ERR_CYCLE: return "dependency cycle";
        case AI_ERR_BAD_ENVELOPE: return "malformed OpenPGP clearsigned envelope";
        case AI_ERR_DUPLICATE_ENTRY: return "duplicate path in SHA256 list";
        default: return "unknown error";
    }
}

/* ---------- Small helpers ---------- */

/* Control and non-ASCII bytes print as \xHH so metadata cannot drive the terminal (CWE-150). */
static void ai_print_escaped(FILE *out, const char *text, size_t len) {
    for (size_t i = 0; i < len; ++i) {
        unsigned char c = (unsigned char)text[i];
        if (c < 0x20U || c >= 0x7FU) {
            fprintf(out, "\\x%02x", c);
        } else {
            fputc((int)c, out);
        }
    }
}

/* Detail text only ever receives literals, numbers and already-validated names. */
static void ai_detail(ai_summary_t *sum, size_t stanza, const char *field) {
    (void)snprintf(sum->detail, sizeof(sum->detail), "stanza %zu: field %s", stanza, field);
}

static bool ai_is_ws(char c) { return c == ' ' || c == '\t' || c == '\n'; }

static char ai_lower(char c) { return (c >= 'A' && c <= 'Z') ? (char)(c - 'A' + 'a') : c; }

static bool ai_is_alnum_lc(char c) { return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9'); }

static bool ai_is_alnum(char c) { return ai_is_alnum_lc(ai_lower(c)); }

static bool ai_ci_equal(const char *a, const char *b, size_t n) {
    for (size_t i = 0; i < n; ++i) {
        if (ai_lower(a[i]) != ai_lower(b[i])) {
            return false;
        }
    }
    return true;
}

static bool ai_name_eq_ci(const char *a, size_t alen, const char *lit) {
    return alen == strlen(lit) && ai_ci_equal(a, lit, alen);
}

static size_t ai_line_end(const char *b, size_t len, size_t pos) {
    const char *nl = memchr(b + pos, '\n', len - pos);
    return nl != NULL ? (size_t)(nl - b) : len;
}

/* Only \n and \t (and CR when allowed) are valid control bytes: no NUL, ESC, DEL. */
static bool ai_text_ok(const char *b, size_t len, bool allow_cr) {
    for (size_t i = 0; i < len; ++i) {
        unsigned char c = (unsigned char)b[i];
        if (c != '\n' && c != '\t' && !(allow_cr && c == '\r') && (c < 0x20U || c == 0x7FU)) {
            return false;
        }
    }
    return true;
}

/* Debian policy: at least two chars, [a-z0-9][a-z0-9+.-]*. */
static bool ai_valid_pkgname(const char *s, size_t n) {
    if (n < 2 || n > AI_MAX_NAME || !ai_is_alnum_lc(s[0])) {
        return false;
    }
    for (size_t i = 1; i < n; ++i) {
        if (!ai_is_alnum_lc(s[i]) && s[i] != '+' && s[i] != '.' && s[i] != '-') {
            return false;
        }
    }
    return true;
}

static bool ai_valid_version(const char *s, size_t n) {
    if (n == 0 || n > AI_MAX_NAME) {
        return false;
    }
    for (size_t i = 0; i < n; ++i) {
        if (!ai_is_alnum(s[i]) && strchr(".+~:-", s[i]) == NULL) {
            return false;
        }
    }
    return true;
}

static bool ai_valid_arch(const char *s, size_t n) {
    if (n == 0 || n > 32) {
        return false;
    }
    for (size_t i = 0; i < n; ++i) {
        if (!ai_is_alnum_lc(s[i]) && s[i] != '-') {
            return false;
        }
    }
    return true;
}

static bool ai_valid_component(const char *s, size_t n) {
    if (n == 0 || n > 64) {
        return false;
    }
    for (size_t i = 0; i < n; ++i) {
        if (!ai_is_alnum(s[i]) && strchr("._+-", s[i]) == NULL) {
            return false;
        }
    }
    return true;
}

static bool ai_valid_sha256(const char *s, size_t n) {
    if (n != 64) {
        return false;
    }
    for (size_t i = 0; i < n; ++i) {
        char c = ai_lower(s[i]);
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) {
            return false;
        }
    }
    return true;
}

/* Digits only, 1..15 of them (no sign, no overflow). */
static bool ai_parse_size(const char *s, size_t n, uint64_t *value) {
    if (n == 0 || n > 15) {
        return false;
    }
    uint64_t v = 0;
    for (size_t i = 0; i < n; ++i) {
        if (s[i] < '0' || s[i] > '9') {
            return false;
        }
        v = v * 10U + (uint64_t)(s[i] - '0');
    }
    *value = v;
    return true;
}

/*
 * Safe relative path: printable ASCII without space, '\', '%'; no leading '/',
 * no empty, "." or ".." component (so also no trailing '/').
 */
static bool ai_safe_relpath(const char *s, size_t n) {
    if (n == 0 || n > AI_MAX_PATH || s[0] == '/') {
        return false;
    }
    size_t start = 0;
    for (size_t i = 0; i <= n; ++i) {
        if (i < n) {
            unsigned char c = (unsigned char)s[i];
            if (c <= 0x20U || c >= 0x7FU || c == '\\' || c == '%') {
                return false;
            }
        }
        if (i == n || s[i] == '/') {
            size_t clen = i - start;
            if (clen == 0 || (clen == 1 && s[start] == '.') ||
                (clen == 2 && s[start] == '.' && s[start + 1] == '.')) {
                return false;
            }
            start = i + 1;
        }
    }
    return true;
}

/* Next whitespace-separated token in [s, s+n); false at the end. */
static bool ai_next_token(const char *s, size_t n, size_t *pos, const char **tok, size_t *tlen) {
    size_t p = *pos;
    while (p < n && ai_is_ws(s[p])) {
        ++p;
    }
    if (p >= n) {
        *pos = p;
        return false;
    }
    size_t start = p;
    while (p < n && !ai_is_ws(s[p])) {
        ++p;
    }
    *tok = s + start;
    *tlen = p - start;
    *pos = p;
    return true;
}

/* ---------- Deb822 stanza reader ---------- */

/*
 * Reads the next blank-line-terminated stanza at *pos. *found is false at the end of input.
 * Strict: no comments, no whitespace-only lines, no continuation before the first field.
 */
static ai_status_t ai_read_stanza(const char *b, size_t len, size_t *pos, ai_stanza_t *st, bool *found) {
    size_t p = *pos;
    st->n = 0;
    while (p < len && b[p] == '\n') {
        ++p;
    }
    *found = p < len;
    while (p < len) {
        size_t e = ai_line_end(b, len, p);
        if (e == p) {
            ++p;
            break;
        }
        if (b[p] == ' ' || b[p] == '\t') {
            size_t k = p;
            while (k < e && (b[k] == ' ' || b[k] == '\t')) {
                ++k;
            }
            if (st->n == 0 || k == e) {
                return AI_ERR_MALFORMED;
            }
            ai_field_t *cur = &st->f[st->n - 1];
            cur->total_len = e - (size_t)(cur->val - b);
        } else {
            const char *colon = memchr(b + p, ':', e - p);
            if (colon == NULL || colon == b + p || b[p] == '-' || st->n >= AI_MAX_FIELDS) {
                return AI_ERR_MALFORMED;
            }
            size_t name_len = (size_t)(colon - (b + p));
            for (size_t i = 0; i < name_len; ++i) {
                if ((unsigned char)b[p + i] <= 0x20U || (unsigned char)b[p + i] >= 0x7FU) {
                    return AI_ERR_MALFORMED;
                }
            }
            const char *v = colon + 1;
            const char *ve = b + e;
            while (v < ve && (*v == ' ' || *v == '\t')) {
                ++v;
            }
            while (ve > v && (ve[-1] == ' ' || ve[-1] == '\t')) {
                --ve;
            }
            for (size_t k = 0; k < st->n; ++k) { /* any repeated name, not only queried ones */
                if (st->f[k].name_len == name_len && ai_ci_equal(st->f[k].name, b + p, name_len)) {
                    return AI_ERR_DUPLICATE_FIELD;
                }
            }
            ai_field_t *f = &st->f[st->n++];
            f->name = b + p;
            f->name_len = name_len;
            f->val = v;
            f->first_len = (size_t)(ve - v);
            f->total_len = f->first_len;
        }
        p = e + 1;
    }
    *pos = p > len ? len : p;
    return AI_OK;
}

/* Finds a field case-insensitively; two hits are a duplicate. */
static ai_status_t ai_get(const ai_stanza_t *st, const char *name, const ai_field_t **out) {
    *out = NULL;
    for (size_t i = 0; i < st->n; ++i) {
        if (ai_name_eq_ci(st->f[i].name, st->f[i].name_len, name)) {
            if (*out != NULL) {
                return AI_ERR_DUPLICATE_FIELD;
            }
            *out = &st->f[i];
        }
    }
    return AI_OK;
}

/* Single-line, non-empty field. Optional fields may be absent (*out == NULL). */
static ai_status_t ai_get_line(const ai_stanza_t *st, const char *name, bool required, size_t no,
                               ai_summary_t *sum, const ai_field_t **out) {
    ai_status_t s = ai_get(st, name, out);
    if (s == AI_OK && *out == NULL && required) {
        s = AI_ERR_MISSING_FIELD;
    } else if (s == AI_OK && *out != NULL && ((*out)->first_len == 0 || (*out)->total_len != (*out)->first_len)) {
        s = AI_ERR_MALFORMED;
    }
    if (s != AI_OK) {
        ai_detail(sum, no, name);
    }
    return s;
}

/* ---------- Packages ---------- */

/* Skips one "name[:arch] [(ver)] [[archs]] [<profile>]" atom; sets *name. */
static bool ai_dep_atom(const char *s, size_t n, size_t *pos, const char **name, size_t *nlen) {
    size_t p = *pos;
    while (p < n && ai_is_ws(s[p])) {
        ++p;
    }
    size_t start = p;
    while (p < n && (ai_is_alnum_lc(s[p]) || s[p] == '+' || s[p] == '.' || s[p] == '-')) {
        ++p;
    }
    if (!ai_valid_pkgname(s + start, p - start)) {
        return false;
    }
    *name = s + start;
    *nlen = p - start;
    if (p < n && s[p] == ':') { /* multiarch qualifier such as ":any" */
        size_t q = ++p;
        while (p < n && (ai_is_alnum_lc(s[p]) || s[p] == '-')) {
            ++p;
        }
        if (p == q) {
            return false;
        }
    }
    for (;;) {
        while (p < n && ai_is_ws(s[p])) {
            ++p;
        }
        char close = p >= n ? '\0' : s[p] == '(' ? ')' : s[p] == '[' ? ']' : s[p] == '<' ? '>' : '\0';
        if (close == '\0') {
            break;
        }
        const char *end = memchr(s + p + 1, close, n - p - 1);
        if (end == NULL || end == s + p + 1) {
            return false;
        }
        p = (size_t)(end - s) + 1;
    }
    *pos = p;
    return true;
}

enum { AI_DEP_ITEM = 0, AI_DEP_END = 1, AI_DEP_BAD = 2 };

/* Next comma-separated relation; takes the first alternative of "a | b". */
static int ai_next_dep(const char *s, size_t n, size_t *pos, const char **name, size_t *nlen, size_t *gs,
                       size_t *ge) {
    size_t p = *pos;
    while (p < n && ai_is_ws(s[p])) {
        ++p;
    }
    if (p >= n) {
        *pos = p;
        return AI_DEP_END;
    }
    *gs = p;
    if (!ai_dep_atom(s, n, &p, name, nlen)) {
        return AI_DEP_BAD;
    }
    while (p < n && s[p] == '|') {
        const char *skip;
        size_t skip_len;
        ++p;
        if (!ai_dep_atom(s, n, &p, &skip, &skip_len)) {
            return AI_DEP_BAD;
        }
    }
    *ge = p;
    if (p < n) {
        if (s[p] != ',') {
            return AI_DEP_BAD;
        }
        ++p;
        while (p < n && ai_is_ws(s[p])) {
            ++p;
        }
        if (p >= n) { /* trailing comma */
            return AI_DEP_BAD;
        }
    }
    *pos = p;
    return AI_DEP_ITEM;
}

static bool ai_deps_valid(const char *s, size_t n) {
    size_t pos = 0;
    const char *name;
    size_t nlen, gs, ge;
    int r;
    while ((r = ai_next_dep(s, n, &pos, &name, &nlen, &gs, &ge)) == AI_DEP_ITEM) {
    }
    return r == AI_DEP_END;
}

static int ai_span_cmp(const char *a, size_t al, const char *b, size_t bl) {
    int c = memcmp(a, b, al < bl ? al : bl);
    return c != 0 ? c : (al < bl ? -1 : (al > bl ? 1 : 0));
}

/* Sorted by (name, stanza order): the last stanza of a name is the last element of its run. */
static int ai_pkg_cmp(const void *a, const void *b) {
    const ai_pkg_t *pa = *(const ai_pkg_t *const *)a;
    const ai_pkg_t *pb = *(const ai_pkg_t *const *)b;
    int c = ai_span_cmp(pa->name, pa->name_len, pb->name, pb->name_len);
    return c != 0 ? c : (pa < pb ? -1 : (pa > pb ? 1 : 0));
}

/* Sorted by (name, version, architecture): exact duplicates become neighbours. */
static int ai_pkg_cmp_full(const void *a, const void *b) {
    const ai_pkg_t *pa = *(const ai_pkg_t *const *)a;
    const ai_pkg_t *pb = *(const ai_pkg_t *const *)b;
    int c = ai_span_cmp(pa->name, pa->name_len, pb->name, pb->name_len);
    if (c == 0) {
        c = ai_span_cmp(pa->ver, pa->ver_len, pb->ver, pb->ver_len);
    }
    if (c == 0) {
        c = ai_span_cmp(pa->arch, pa->arch_len, pb->arch, pb->arch_len);
    }
    return c != 0 ? c : (pa < pb ? -1 : (pa > pb ? 1 : 0));
}

/* Returns the LAST stanza with this name (multi-version repos: highest stanza index wins). */
static const ai_pkg_t *ai_lookup(const ai_pkg_t *const *sorted, size_t n, const char *name, size_t nlen) {
    size_t lo = 0, hi = n;
    while (lo < hi) { /* first element whose name is greater than `name` */
        size_t mid = lo + (hi - lo) / 2;
        if (ai_span_cmp(sorted[mid]->name, sorted[mid]->name_len, name, nlen) <= 0) {
            lo = mid + 1;
        } else {
            hi = mid;
        }
    }
    if (lo > 0 && ai_span_cmp(sorted[lo - 1]->name, sorted[lo - 1]->name_len, name, nlen) == 0) {
        return sorted[lo - 1];
    }
    return NULL;
}

typedef struct {
    size_t idx;
    size_t cursor;
    int phase; /* 0 = Pre-Depends, 1 = Depends */
} ai_frame_t;

/*
 * Iterative depth-first search (no recursion, so a long chain cannot overflow the C stack).
 * Writes the dependency order (leaves first; Pre-Depends before Depends, declared order) to `order`.
 */
static ai_status_t ai_resolve(const ai_pkg_t *pkgs, size_t count, const ai_pkg_t *const *sorted,
                              const ai_pkg_t *root, size_t *order, size_t *order_len, ai_summary_t *sum) {
    uint8_t *color = (uint8_t *)calloc(count, 1); /* 0 new, 1 on stack, 2 done */
    ai_frame_t *stack = (ai_frame_t *)malloc(count * sizeof(*stack));
    if (color == NULL || stack == NULL) {
        free(color);
        free(stack);
        return AI_ERR_IO;
    }
    ai_status_t status = AI_OK;
    size_t depth = 0, n_order = 0;
    stack[depth].idx = (size_t)(root - pkgs);
    stack[depth].cursor = 0;
    stack[depth++].phase = 0;
    color[stack[0].idx] = 1;

    while (depth > 0 && status == AI_OK) {
        ai_frame_t *fr = &stack[depth - 1];
        const ai_pkg_t *cur = &pkgs[fr->idx];
        const char *dn;
        size_t dl, gs, ge;
        const char *span = fr->phase == 0 ? cur->pre : cur->deps;
        size_t span_len = fr->phase == 0 ? cur->pre_len : cur->deps_len;
        if (ai_next_dep(span, span_len, &fr->cursor, &dn, &dl, &gs, &ge) != AI_DEP_ITEM) {
            if (fr->phase == 0) { /* both fields were validated in pass 1, so this is AI_DEP_END */
                fr->phase = 1;
                fr->cursor = 0;
                continue;
            }
            color[fr->idx] = 2;
            order[n_order++] = fr->idx;
            --depth;
            continue;
        }
        /* first alternative of "a | b | c" that exists in the index */
        const ai_pkg_t *dep = NULL;
        for (size_t q = gs; dep == NULL && q < ge;) {
            const char *an;
            size_t al;
            if (!ai_dep_atom(span, ge, &q, &an, &al)) {
                break;
            }
            dep = ai_lookup(sorted, count, an, al);
            if (q < ge && span[q] == '|') {
                ++q;
            }
        }
        if (dep == NULL) {
            (void)snprintf(sum->detail, sizeof(sum->detail), "%.*s needs %.*s", (int)cur->name_len, cur->name,
                           (int)dl, dn);
            status = AI_ERR_MISSING_DEP;
            break;
        }
        size_t di = (size_t)(dep - pkgs);
        if (color[di] == 1) {
            size_t k = 0, off = 0;
            while (stack[k].idx != di) {
                ++k;
            }
            for (; k < depth && off < sizeof(sum->detail); ++k) {
                const ai_pkg_t *p = &pkgs[stack[k].idx];
                int w = snprintf(sum->detail + off, sizeof(sum->detail) - off, "%.*s -> ", (int)p->name_len, p->name);
                off += w > 0 ? (size_t)w : 0;
            }
            if (off < sizeof(sum->detail)) {
                (void)snprintf(sum->detail + off, sizeof(sum->detail) - off, "%.*s", (int)dep->name_len, dep->name);
            }
            status = AI_ERR_CYCLE;
        } else if (color[di] == 0) {
            color[di] = 1;
            stack[depth].idx = di;
            stack[depth].cursor = 0;
            stack[depth++].phase = 0;
        }
    }
    free(color);
    free(stack);
    *order_len = n_order;
    return status;
}

static void ai_print_pkg(FILE *out, const ai_pkg_t *p) {
    ai_print_escaped(out, p->name, p->name_len);
    fputc(' ', out);
    ai_print_escaped(out, p->ver, p->ver_len);
    fputc(' ', out);
    ai_print_escaped(out, p->arch, p->arch_len);
    fprintf(out, " %llu\n", (unsigned long long)p->size);
}

ai_status_t ai_packages_buffer(const uint8_t *buf, size_t len, const ai_options_t *opts, FILE *out,
                               ai_summary_t *summary) {
    ai_summary_t local;
    ai_summary_t *sum = summary != NULL ? summary : &local;
    memset(sum, 0, sizeof(*sum));
    if (buf == NULL && len > 0) {
        return AI_ERR_INVALID_ARG;
    }
    if (len == 0) {
        return AI_ERR_TRUNCATED;
    }
    if (len > AI_MAX_FILE_SIZE) {
        return AI_ERR_TOO_LARGE;
    }
    const char *b = (const char *)buf;
    if (!ai_text_ok(b, len, false)) {
        (void)snprintf(sum->detail, sizeof(sum->detail), "NUL, CR or control byte in input");
        return AI_ERR_MALFORMED;
    }
    bool strict = opts != NULL && opts->strict_rootless;
    const char *want = opts != NULL ? opts->resolve : NULL;
    if (want != NULL && !ai_valid_pkgname(want, strlen(want))) {
        return AI_ERR_INVALID_ARG;
    }

    /* Pass 1: validate every stanza, keeping pointers into the input. */
    ai_stanza_t *st = (ai_stanza_t *)malloc(sizeof(*st));
    ai_pkg_t *pkgs = NULL;
    const ai_pkg_t **sorted = NULL;
    size_t *order = NULL;
    size_t cap = 0, count = 0, pos = 0, order_len = 0;
    ai_status_t status = st != NULL ? AI_OK : AI_ERR_IO;
    bool found = true;

    while (status == AI_OK) {
        status = ai_read_stanza(b, len, &pos, st, &found);
        if (status != AI_OK || !found) {
            if (status != AI_OK) {
                ai_detail(sum, count + 1, "(syntax)");
            }
            break;
        }
        size_t no = count + 1;
        const ai_field_t *fp, *fv, *fa, *ff, *fs, *fh, *fd, *fpd, *fm = NULL, *fdesc = NULL;
        if ((status = ai_get_line(st, "Package", true, no, sum, &fp)) != AI_OK ||
            (status = ai_get_line(st, "Version", true, no, sum, &fv)) != AI_OK ||
            (status = ai_get_line(st, "Architecture", true, no, sum, &fa)) != AI_OK ||
            (status = ai_get_line(st, "Filename", true, no, sum, &ff)) != AI_OK ||
            (status = ai_get_line(st, "Size", true, no, sum, &fs)) != AI_OK ||
            (status = ai_get_line(st, "SHA256", true, no, sum, &fh)) != AI_OK ||
            (status = ai_get(st, "Depends", &fd)) != AI_OK || (status = ai_get(st, "Pre-Depends", &fpd)) != AI_OK) {
            break;
        }
        if (strict) { /* M7 contract: rootless packages must carry Maintainer and Description */
            status = ai_get_line(st, "Maintainer", true, no, sum, &fm);
            if (status == AI_OK && (status = ai_get(st, "Description", &fdesc)) == AI_OK &&
                (fdesc == NULL || fdesc->first_len == 0)) {
                ai_detail(sum, no, "Description");
                status = AI_ERR_MISSING_FIELD;
            }
            if (status != AI_OK) {
                break;
            }
        }
        uint64_t size = 0;
        if (!ai_valid_pkgname(fp->val, fp->first_len)) {
            ai_detail(sum, no, "Package");
            status = AI_ERR_MALFORMED;
        } else if (!ai_valid_version(fv->val, fv->first_len)) {
            ai_detail(sum, no, "Version");
            status = AI_ERR_MALFORMED;
        } else if (!ai_valid_arch(fa->val, fa->first_len)) {
            ai_detail(sum, no, "Architecture");
            status = AI_ERR_MALFORMED;
        } else if (strict && !((fa->first_len == 14 && memcmp(fa->val, "iphoneos-arm64", 14) == 0) ||
                               (fa->first_len == 3 && memcmp(fa->val, "all", 3) == 0))) {
            ai_detail(sum, no, "Architecture");
            status = AI_ERR_BAD_ARCH;
        } else if (!ai_safe_relpath(ff->val, ff->first_len)) {
            ai_detail(sum, no, "Filename");
            status = AI_ERR_UNSAFE_PATH;
        } else if (!ai_parse_size(fs->val, fs->first_len, &size)) {
            ai_detail(sum, no, "Size");
            status = AI_ERR_BAD_SIZE;
        } else if (!ai_valid_sha256(fh->val, fh->first_len)) {
            ai_detail(sum, no, "SHA256");
            status = AI_ERR_BAD_SHA256;
        } else if (fd != NULL && (fd->first_len == 0 || !ai_deps_valid(fd->val, fd->total_len))) {
            ai_detail(sum, no, "Depends");
            status = AI_ERR_BAD_DEPENDS;
        } else if (fpd != NULL && (fpd->first_len == 0 || !ai_deps_valid(fpd->val, fpd->total_len))) {
            ai_detail(sum, no, "Pre-Depends");
            status = AI_ERR_BAD_DEPENDS;
        } else if (count >= AI_MAX_PACKAGES) {
            (void)snprintf(sum->detail, sizeof(sum->detail), "more than %u packages", AI_MAX_PACKAGES);
            status = AI_ERR_TOO_LARGE;
        }
        if (status != AI_OK) {
            break;
        }
        if (count == cap) {
            size_t ncap = cap == 0 ? 64 : cap * 2;
            ai_pkg_t *np = (ai_pkg_t *)realloc(pkgs, ncap * sizeof(*np));
            if (np == NULL) {
                status = AI_ERR_IO;
                break;
            }
            pkgs = np;
            cap = ncap;
        }
        ai_pkg_t *p = &pkgs[count++];
        p->name = fp->val;
        p->name_len = fp->first_len;
        p->ver = fv->val;
        p->ver_len = fv->first_len;
        p->arch = fa->val;
        p->arch_len = fa->first_len;
        p->pre = fpd != NULL ? fpd->val : "";
        p->pre_len = fpd != NULL ? fpd->total_len : 0;
        p->deps = fd != NULL ? fd->val : "";
        p->deps_len = fd != NULL ? fd->total_len : 0;
        p->size = size;
    }
    free(st);
    if (status == AI_OK && count == 0) {
        (void)snprintf(sum->detail, sizeof(sum->detail), "no stanzas");
        status = AI_ERR_MALFORMED;
    }

    /* Same name is fine for different (version, architecture); an exact repeat is not. */
    const ai_pkg_t **by_tuple = NULL;
    if (status == AI_OK) {
        sorted = (const ai_pkg_t **)malloc(count * sizeof(*sorted));
        by_tuple = (const ai_pkg_t **)malloc(count * sizeof(*by_tuple));
        order = (size_t *)malloc(count * sizeof(*order));
        if (sorted == NULL || by_tuple == NULL || order == NULL) {
            status = AI_ERR_IO;
        } else {
            for (size_t i = 0; i < count; ++i) {
                sorted[i] = &pkgs[i];
                by_tuple[i] = &pkgs[i];
            }
            qsort(sorted, count, sizeof(*sorted), ai_pkg_cmp);
            qsort(by_tuple, count, sizeof(*by_tuple), ai_pkg_cmp_full);
            for (size_t i = 1; i < count && status == AI_OK; ++i) {
                if (ai_span_cmp(by_tuple[i]->name, by_tuple[i]->name_len, by_tuple[i - 1]->name, by_tuple[i - 1]->name_len) == 0 &&
                    ai_span_cmp(by_tuple[i]->ver, by_tuple[i]->ver_len, by_tuple[i - 1]->ver, by_tuple[i - 1]->ver_len) == 0 &&
                    ai_span_cmp(by_tuple[i]->arch, by_tuple[i]->arch_len, by_tuple[i - 1]->arch, by_tuple[i - 1]->arch_len) == 0) {
                    (void)snprintf(sum->detail, sizeof(sum->detail), "duplicate Package %.*s %.*s", (int)by_tuple[i]->name_len,
                                   by_tuple[i]->name, (int)by_tuple[i]->ver_len, by_tuple[i]->ver);
                    status = AI_ERR_DUPLICATE_PACKAGE;
                }
            }
        }
    }
    free((void *)by_tuple);

    if (status == AI_OK && want != NULL) {
        const ai_pkg_t *root = ai_lookup(sorted, count, want, strlen(want));
        if (root == NULL) {
            (void)snprintf(sum->detail, sizeof(sum->detail), "no package %s", want);
            status = AI_ERR_UNKNOWN_PACKAGE;
        } else {
            status = ai_resolve(pkgs, count, sorted, root, order, &order_len, sum);
        }
    }

    /* Pass 2: everything is valid, so printing cannot reveal a half-parsed file. */
    if (status == AI_OK) {
        sum->package_count = count;
        sum->resolved_count = want != NULL ? order_len : 0;
        if (out != NULL) {
            fprintf(out, "Packages: %zu (strict-rootless %s)\n", count, strict ? "on" : "off");
            if (want != NULL) {
                fprintf(out, "Dependency Order for %s (%zu packages, dependencies before dependents):\n", want, order_len);
                for (size_t i = 0; i < order_len; ++i) {
                    fprintf(out, "  %zu. ", i + 1);
                    ai_print_pkg(out, &pkgs[order[i]]);
                }
            } else {
                for (size_t i = 0; i < count; ++i) {
                    fputs("  ", out);
                    ai_print_pkg(out, &pkgs[i]);
                }
            }
        }
    }
    free(pkgs);
    free((void *)sorted);
    free(order);
    return status;
}

/* ---------- Release / InRelease ---------- */

/* End of a line without its optional CR (CRLF is accepted at armor boundaries). */
static size_t ai_trim_cr(const char *b, size_t s, size_t e) { return (e > s && b[e - 1] == '\r') ? e - 1 : e; }

static bool ai_line_is(const char *b, size_t s, size_t e, const char *lit) {
    size_t n = strlen(lit);
    return e - s == n && memcmp(b + s, lit, n) == 0;
}

/* Non-empty line made only of Base64 characters. */
static bool ai_b64_line(const char *b, size_t s, size_t e) {
    if (s == e) {
        return false;
    }
    for (size_t i = s; i < e; ++i) {
        if (!ai_is_alnum(b[i]) && b[i] != '+' && b[i] != '/' && b[i] != '=') {
            return false;
        }
    }
    return true;
}

/* Consumes "Key: value" armor header lines (non-empty key) up to and including the blank line. */
static bool ai_armor_headers(const char *b, size_t len, size_t *pos) {
    size_t p = *pos;
    while (p < len) {
        size_t e = ai_line_end(b, len, p);
        size_t t = ai_trim_cr(b, p, e);
        if (t == p) {
            *pos = e + 1;
            return true;
        }
        const char *colon = memchr(b + p, ':', t - p);
        if (colon == NULL || colon == b + p) {
            return false;
        }
        for (const char *k = b + p; k < colon; ++k) {
            if ((unsigned char)*k <= 0x20U || (unsigned char)*k >= 0x7FU) {
                return false;
            }
        }
        p = e + 1;
    }
    return false;
}

/*
 * Checks the clearsigned envelope shape (headers, dash-escaped body, armored signature block with a
 * real Base64 payload, no trailing data) and returns the unescaped, CR-stripped body.
 * The signature itself is NOT verified.
 */
static ai_status_t ai_unwrap_clearsign(const char *b, size_t len, char **body, size_t *body_len) {
    size_t p = ai_line_end(b, len, 0);
    if (!ai_line_is(b, 0, ai_trim_cr(b, 0, p), AI_PGP_SIGNED) || p >= len) {
        return AI_ERR_BAD_ENVELOPE;
    }
    ++p;
    if (!ai_armor_headers(b, len, &p)) {
        return AI_ERR_BAD_ENVELOPE;
    }
    char *out = (char *)malloc(len);
    if (out == NULL) {
        return AI_ERR_IO;
    }
    size_t o = 0, e = 0;
    bool sig = false;
    while (p < len) {
        e = ai_line_end(b, len, p);
        size_t t = ai_trim_cr(b, p, e);
        if (ai_line_is(b, p, t, AI_PGP_SIG_BEGIN)) {
            sig = true;
            break;
        }
        size_t s = p;
        if (t > p && b[p] == '-') { /* a leading '-' must be dash-escaped as "- "; the line stays body text */
            if (t - p < 2 || b[p + 1] != ' ') {
                break;
            }
            s = p + 2;
        }
        memcpy(out + o, b + s, t - s);
        o += t - s;
        out[o++] = '\n';
        p = e + 1;
    }
    size_t payload = 0;
    bool end = false;
    if (sig) {
        p = e + 1;
        sig = ai_armor_headers(b, len, &p);
    }
    while (sig && p < len) {
        e = ai_line_end(b, len, p);
        size_t t = ai_trim_cr(b, p, e);
        if (ai_line_is(b, p, t, AI_PGP_SIG_END)) {
            end = true;
            p = e + 1;
            break;
        }
        if (!ai_b64_line(b, p, t)) {
            break;
        }
        payload += b[p] != '=' ? 1U : 0U; /* "=xxxx" checksum and "====" padding lines are not payload */
        p = e + 1;
    }
    while (end && p < len) {
        if (b[p] == '\n') {
            ++p;
        } else if (b[p] == '\r' && p + 1 < len && b[p + 1] == '\n') {
            p += 2;
        } else {
            break;
        }
    }
    if (!sig || !end || payload == 0 || p < len) {
        free(out);
        return AI_ERR_BAD_ENVELOPE;
    }
    *body = out;
    *body_len = o;
    return AI_OK;
}

static int ai_entry_cmp(const void *a, const void *b) {
    const ai_entry_t *ea = *(const ai_entry_t *const *)a;
    const ai_entry_t *eb = *(const ai_entry_t *const *)b;
    return ai_span_cmp(ea->path, ea->path_len, eb->path, eb->path_len);
}

typedef struct {
    ai_field_t origin, suite, archs, comps; /* copies: the stanza buffer is freed before printing */
    bool has_origin;
    ai_entry_t *entries;
    size_t n_entries;
} ai_release_t;

/* Parses one Release stanza; on AI_OK rel->entries is owned by the caller. */
static ai_status_t ai_parse_release_body(const char *b, size_t len, ai_release_t *rel, ai_summary_t *sum) {
    ai_stanza_t *st = (ai_stanza_t *)malloc(sizeof(*st));
    if (st == NULL) {
        return AI_ERR_IO;
    }
    size_t pos = 0;
    bool found = false;
    const ai_field_t *sha = NULL, *org = NULL, *suite = NULL, *archs = NULL, *comps = NULL;
    ai_status_t status = ai_read_stanza(b, len, &pos, st, &found);
    if (status == AI_OK && !found) {
        status = AI_ERR_MALFORMED;
    }
    if (status == AI_OK &&
        ((status = ai_get_line(st, "Origin", false, 1, sum, &org)) != AI_OK ||
         (status = ai_get_line(st, "Suite", true, 1, sum, &suite)) != AI_OK ||
         (status = ai_get_line(st, "Architectures", true, 1, sum, &archs)) != AI_OK ||
         (status = ai_get_line(st, "Components", true, 1, sum, &comps)) != AI_OK ||
         (status = ai_get(st, "SHA256", &sha)) != AI_OK)) {
        /* status already says which field */
    }
    if (status == AI_OK) {
        rel->has_origin = org != NULL;
        if (org != NULL) {
            rel->origin = *org;
        }
        rel->suite = *suite;
        rel->archs = *archs;
        rel->comps = *comps;
    }
    if (status == AI_OK && sha == NULL) {
        (void)snprintf(sum->detail, sizeof(sum->detail), "field SHA256");
        status = AI_ERR_MISSING_FIELD;
    }
    if (status == AI_OK && sha->first_len != 0) {
        status = AI_ERR_MALFORMED;
    }
    const char *tok;
    size_t tlen, tp = 0;
    while (status == AI_OK && ai_next_token(rel->archs.val, rel->archs.first_len, &tp, &tok, &tlen)) {
        status = ai_valid_arch(tok, tlen) ? AI_OK : AI_ERR_MALFORMED;
    }
    for (tp = 0; status == AI_OK && ai_next_token(rel->comps.val, rel->comps.first_len, &tp, &tok, &tlen);) {
        status = ai_valid_component(tok, tlen) ? AI_OK : AI_ERR_MALFORMED;
    }
    if (status != AI_OK && sum->detail[0] == '\0') {
        (void)snprintf(sum->detail, sizeof(sum->detail), "Architectures/Components/SHA256 field");
    }

    /* SHA256: one " <64 hex> <size> <path>" continuation line per index file. */
    if (status == AI_OK) {
        rel->entries = (ai_entry_t *)malloc(AI_MAX_ENTRIES * sizeof(*rel->entries));
        status = rel->entries != NULL ? AI_OK : AI_ERR_IO;
    }
    size_t lp = 0;
    while (status == AI_OK && lp < sha->total_len) {
        const char *ls = sha->val + lp;
        const char *nl = memchr(ls, '\n', sha->total_len - lp);
        size_t ll = nl != NULL ? (size_t)(nl - ls) : sha->total_len - lp;
        lp += ll + 1;
        const char *t[3];
        size_t tl[3], n = 0, p = 0;
        while (n < 4 && ai_next_token(ls, ll, &p, &tok, &tlen)) {
            if (n < 3) {
                t[n] = tok;
                tl[n] = tlen;
            }
            ++n;
        }
        if (n == 0) {
            continue;
        }
        uint64_t size = 0;
        size_t no = rel->n_entries + 1;
        if (n != 3 || rel->n_entries >= AI_MAX_ENTRIES) {
            (void)snprintf(sum->detail, sizeof(sum->detail), "SHA256 entry %zu: expected \"hash size path\"", no);
            status = AI_ERR_MALFORMED;
        } else if (!ai_valid_sha256(t[0], tl[0])) {
            (void)snprintf(sum->detail, sizeof(sum->detail), "SHA256 entry %zu: hash", no);
            status = AI_ERR_BAD_SHA256;
        } else if (!ai_parse_size(t[1], tl[1], &size)) {
            (void)snprintf(sum->detail, sizeof(sum->detail), "SHA256 entry %zu: size", no);
            status = AI_ERR_BAD_SIZE;
        } else if (!ai_safe_relpath(t[2], tl[2])) {
            (void)snprintf(sum->detail, sizeof(sum->detail), "SHA256 entry %zu: path", no);
            status = AI_ERR_UNSAFE_PATH;
        } else {
            ai_entry_t *en = &rel->entries[rel->n_entries++];
            en->hash = t[0];
            en->size = size;
            en->path = t[2];
            en->path_len = tl[2];
        }
    }
    if (status == AI_OK && rel->n_entries == 0) {
        (void)snprintf(sum->detail, sizeof(sum->detail), "SHA256 list is empty");
        status = AI_ERR_MALFORMED;
    }
    if (status == AI_OK) { /* one hash/size per path: sort pointers by path and compare neighbours */
        const ai_entry_t **byp = (const ai_entry_t **)malloc(rel->n_entries * sizeof(*byp));
        if (byp == NULL) {
            status = AI_ERR_IO;
        } else {
            for (size_t i = 0; i < rel->n_entries; ++i) {
                byp[i] = &rel->entries[i];
            }
            qsort(byp, rel->n_entries, sizeof(*byp), ai_entry_cmp);
            for (size_t i = 1; i < rel->n_entries && status == AI_OK; ++i) {
                if (ai_span_cmp(byp[i]->path, byp[i]->path_len, byp[i - 1]->path, byp[i - 1]->path_len) == 0) {
                    (void)snprintf(sum->detail, sizeof(sum->detail), "duplicate path %.*s", (int)byp[i]->path_len,
                                   byp[i]->path);
                    status = AI_ERR_DUPLICATE_ENTRY;
                }
            }
            free((void *)byp);
        }
    }
    if (status == AI_OK) { /* nothing but blank lines may follow the stanza */
        bool more = false;
        status = ai_read_stanza(b, len, &pos, st, &more);
        if (status == AI_OK && more) {
            (void)snprintf(sum->detail, sizeof(sum->detail), "second stanza in Release");
            status = AI_ERR_MALFORMED;
        }
    }
    free(st);
    if (status != AI_OK) {
        free(rel->entries);
        rel->entries = NULL;
    }
    return status;
}

static void ai_print_field(FILE *out, const char *label, const ai_field_t *f, bool set) {
    fprintf(out, "%s: ", label);
    if (set) {
        ai_print_escaped(out, f->val, f->first_len);
    } else {
        fputs("(not set)", out);
    }
    fputc('\n', out);
}

ai_status_t ai_release_buffer(const uint8_t *buf, size_t len, FILE *out, ai_summary_t *summary) {
    ai_summary_t local;
    ai_summary_t *sum = summary != NULL ? summary : &local;
    memset(sum, 0, sizeof(*sum));
    if (buf == NULL && len > 0) {
        return AI_ERR_INVALID_ARG;
    }
    if (len == 0) {
        return AI_ERR_TRUNCATED;
    }
    if (len > AI_MAX_FILE_SIZE) {
        return AI_ERR_TOO_LARGE;
    }
    const char *b = (const char *)buf;
    bool signed_msg = len >= 14 && memcmp(b, "-----BEGIN PGP", 14) == 0;
    if (!ai_text_ok(b, len, signed_msg)) { /* CRLF is only tolerated inside an armored envelope */
        (void)snprintf(sum->detail, sizeof(sum->detail), "NUL, CR or control byte in input");
        return AI_ERR_MALFORMED;
    }

    char *body_copy = NULL;
    size_t blen = len;
    ai_status_t status = AI_OK;
    if (signed_msg) {
        status = ai_unwrap_clearsign(b, len, &body_copy, &blen);
        if (status == AI_OK && !ai_text_ok(body_copy, blen, false)) {
            (void)snprintf(sum->detail, sizeof(sum->detail), "stray CR in signed body");
            status = AI_ERR_MALFORMED;
        } else if (status == AI_OK) {
            b = body_copy;
        } else if (status == AI_ERR_BAD_ENVELOPE) {
            (void)snprintf(sum->detail, sizeof(sum->detail), "clearsigned envelope");
        }
    }
    ai_release_t rel;
    memset(&rel, 0, sizeof(rel));
    if (status == AI_OK) {
        status = ai_parse_release_body(b, blen, &rel, sum);
    }
    if (status == AI_OK) {
        sum->clearsigned = signed_msg;
        sum->entry_count = rel.n_entries;
        if (out != NULL) {
            fprintf(out, "Release: %s\n", signed_msg ? "InRelease (OpenPGP clearsigned)" : "plain Release");
            fprintf(out, "Signature: %s\n",
                    signed_msg ? "present, unverified (offline) - NOT cryptographically verified" : "none");
            ai_print_field(out, "Origin", &rel.origin, rel.has_origin);
            ai_print_field(out, "Suite", &rel.suite, true);
            ai_print_field(out, "Architectures", &rel.archs, true);
            ai_print_field(out, "Components", &rel.comps, true);
            fprintf(out, "SHA256 entries: %zu\n", rel.n_entries);
            for (size_t i = 0; i < rel.n_entries; ++i) {
                fputs("  ", out);
                ai_print_escaped(out, rel.entries[i].path, rel.entries[i].path_len);
                fprintf(out, " %llu sha256:%.64s\n", (unsigned long long)rel.entries[i].size, rel.entries[i].hash);
            }
        }
    }
    free(rel.entries);
    free(body_copy);
    return status;
}

/* ---------- File front ends ---------- */

static ai_status_t ai_read_all(int fd, uint8_t *buf, size_t len) {
    size_t done = 0;
    while (done < len) {
        ssize_t n = read(fd, buf + done, len - done);
        if (n < 0 && errno == EINTR) {
            continue;
        }
        if (n <= 0) {
            return AI_ERR_IO; /* error, or the file shrank while reading */
        }
        done += (size_t)n;
    }
    return AI_OK;
}

/* Loads a regular file (never a FIFO or device). *buf is malloc'd on AI_OK. */
static ai_status_t ai_load(const char *path, uint8_t **buf, size_t *len) {
    *buf = NULL;
    *len = 0;
    if (path == NULL || path[0] == '\0') {
        return AI_ERR_INVALID_ARG;
    }
    /* O_NONBLOCK: opening a FIFO must not hang waiting for a writer. */
    int fd = open(path, O_RDONLY | O_NONBLOCK);
    if (fd < 0) {
        return AI_ERR_IO;
    }
    struct stat info;
    if (fstat(fd, &info) != 0 || !S_ISREG(info.st_mode) || info.st_size < 0) {
        close(fd);
        return AI_ERR_IO;
    }
    if (info.st_size == 0) {
        close(fd);
        return AI_ERR_TRUNCATED;
    }
    if ((uint64_t)info.st_size > AI_MAX_FILE_SIZE) {
        close(fd);
        return AI_ERR_TOO_LARGE;
    }
    size_t n = (size_t)info.st_size;
    uint8_t *p = (uint8_t *)malloc(n);
    if (p == NULL) {
        close(fd);
        return AI_ERR_IO;
    }
    ai_status_t status = ai_read_all(fd, p, n);
    close(fd);
    if (status != AI_OK) {
        free(p);
        return status;
    }
    *buf = p;
    *len = n;
    return AI_OK;
}

ai_status_t ai_packages_file(const char *path, const ai_options_t *opts, FILE *out, ai_summary_t *summary) {
    if (summary != NULL) {
        memset(summary, 0, sizeof(*summary));
    }
    uint8_t *buf;
    size_t len;
    ai_status_t status = ai_load(path, &buf, &len);
    if (status == AI_OK) {
        status = ai_packages_buffer(buf, len, opts, out, summary);
        free(buf);
    }
    return status;
}

ai_status_t ai_release_file(const char *path, FILE *out, ai_summary_t *summary) {
    if (summary != NULL) {
        memset(summary, 0, sizeof(*summary));
    }
    uint8_t *buf;
    size_t len;
    ai_status_t status = ai_load(path, &buf, &len);
    if (status == AI_OK) {
        status = ai_release_buffer(buf, len, out, summary);
        free(buf);
    }
    return status;
}

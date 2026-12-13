#define _POSIX_C_SOURCE 200809L

#include "../src/deb_parser.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static int g_passed = 0;
static int g_failed = 0;

/* ---------- Tiny test framework ---------- */

#define EXPECT_EQ(actual, expected, msg)                                                      \
    do {                                                                                      \
        long long a_ = (long long)(actual);                                                   \
        long long e_ = (long long)(expected);                                                 \
        if (a_ == e_) {                                                                       \
            g_passed++;                                                                       \
        } else {                                                                              \
            fprintf(stderr, "FAIL: %s (expected=%lld, actual=%lld)\n", (msg), e_, a_);        \
            g_failed++;                                                                       \
        }                                                                                     \
    } while (0)

#define EXPECT_TRUE(cond, msg) EXPECT_EQ((cond) ? 1 : 0, 1, msg)

/* Output captured by inspect_capture(). */
static char g_text[32768];

#define EXPECT_CONTAINS(needle, msg) EXPECT_TRUE(strstr(g_text, (needle)) != NULL, msg)
#define EXPECT_NOT_CONTAINS(needle, msg) EXPECT_TRUE(strstr(g_text, (needle)) == NULL, msg)

/* Runs di_inspect_buffer() writing into a temporary file, then loads that text into g_text. */
static di_status_t inspect_capture(const uint8_t *buf, size_t len, const di_options_t *opts,
                                   di_summary_t *summary) {
    g_text[0] = '\0';
    FILE *fp = tmpfile();
    if (fp == NULL) {
        fprintf(stderr, "FAIL: tmpfile() failed\n");
        g_failed++;
        return DI_ERR_IO;
    }
    di_status_t st = di_inspect_buffer(buf, len, opts, fp, summary);
    rewind(fp);
    size_t n = fread(g_text, 1U, sizeof(g_text) - 1U, fp);
    g_text[n] = '\0';
    fclose(fp);
    return st;
}

/* ---------- Fixture builders ---------- */

typedef struct {
    uint8_t data[1536 * 1024]; /* room for a 1 MiB control file */
    size_t len;
} blob_t;

static blob_t g_tar;
static blob_t g_deb;
static blob_t g_data; /* custom data.tar payload; len 0 = empty tar */

static void blob_put(blob_t *b, const void *src, size_t n) {
    if (b->len + n > sizeof(b->data)) {
        fprintf(stderr, "fixture too large\n");
        abort();
    }
    memcpy(b->data + b->len, src, n);
    b->len += n;
}

/* Appends one ar member (60-byte header + data + '\n' pad if odd) to `deb`. */
static void ar_add_raw(blob_t *deb, const char *name, const char *size_text, const void *data, size_t n,
                       char pad) {
    uint8_t h[60];
    memset(h, ' ', sizeof(h));
    memcpy(h, name, strlen(name));
    memcpy(h + 16, "0", 1);
    memcpy(h + 28, "0", 1);
    memcpy(h + 34, "0", 1);
    memcpy(h + 40, "100644", 6);
    memcpy(h + 48, size_text, strlen(size_text));
    h[58] = '`';
    h[59] = '\n';
    blob_put(deb, h, sizeof(h));
    blob_put(deb, data, n);
    if ((n & 1U) != 0) {
        blob_put(deb, &pad, 1);
    }
}

static void ar_add(blob_t *deb, const char *name, const void *data, size_t n) {
    char size_text[16];
    snprintf(size_text, sizeof(size_text), "%zu", n);
    ar_add_raw(deb, name, size_text, data, n, '\n');
}

static void deb_begin(blob_t *deb) {
    deb->len = 0;
    blob_put(deb, "!<arch>\n", 8);
}

static void put_octal(uint8_t *dst, size_t width, uint64_t v) {
    memset(dst, '0', width - 1U);
    dst[width - 1U] = '\0';
    for (size_t i = width - 1U; i > 0 && v != 0; --i) {
        dst[i - 1U] = (uint8_t)('0' + (v & 7U));
        v >>= 3U;
    }
}

static void tar_fix_checksum(uint8_t *h) {
    uint32_t sum = 0;
    memset(h + 148, ' ', 8);
    for (size_t i = 0; i < 512; ++i) {
        sum += h[i];
    }
    put_octal(h + 148, 7, sum);
    h[155] = ' ';
}

/* Appends a USTAR entry; `h` receives a copy of the header block position for tweaking. */
static size_t tar_add(blob_t *tar, const char *name, char type, const char *data, size_t n) {
    uint8_t h[512];
    memset(h, 0, sizeof(h));
    memcpy(h, name, strlen(name));
    put_octal(h + 100, 8, 0644);
    put_octal(h + 108, 8, 0);
    put_octal(h + 116, 8, 0);
    put_octal(h + 124, 12, n);
    put_octal(h + 136, 12, 0);
    h[156] = (uint8_t)type;
    memcpy(h + 257, "ustar\0" "00", 8);
    tar_fix_checksum(h);
    size_t at = tar->len;
    blob_put(tar, h, sizeof(h));
    blob_put(tar, data, n);
    static const uint8_t zeros[512] = { 0 };
    if ((n % 512U) != 0) {
        blob_put(tar, zeros, 512U - (n % 512U));
    }
    return at;
}

static void tar_end(blob_t *tar) {
    static const uint8_t zeros[1024] = { 0 };
    blob_put(tar, zeros, sizeof(zeros));
}

static const char VALID_CONTROL[] =
    "Package: com.example.tweak\n"
    "Version: 1.0-1\n"
    "Architecture: iphoneos-arm64\n"
    "Maintainer: Test <test@example.invalid>\n"
    "Depends: firmware (>= 15.0),\n"
    " mobilesubstrate\n"
    "Description: Synthetic test package\n"
    " Long description line one.\n"
    " .\n"
    " Line two.\n";

/* Builds control.tar containing just ./control with `text`. */
static void make_control_tar(const char *text) {
    g_tar.len = 0;
    tar_add(&g_tar, "./control", '0', text, strlen(text));
    tar_end(&g_tar);
}

/* Builds a .deb: debian-binary + control member + data member. */
static void make_deb(const char *ctl_name, const char *data_name) {
    static const uint8_t gz[] = { 0x1f, 0x8b, 8, 0, 0, 0, 0, 0 };
    static const uint8_t xz[] = { 0xfd, '7', 'z', 'X', 'Z', 0, 0, 0 };
    static const uint8_t zst[] = { 0x28, 0xb5, 0x2f, 0xfd, 0, 0, 0, 0 };
    static const uint8_t plain_tar[1024] = { 0 };
    const char *names[2] = { ctl_name, data_name };
    deb_begin(&g_deb);
    ar_add(&g_deb, "debian-binary", "2.0\n", 4);
    for (int i = 0; i < 2; ++i) {
        const char *nm = names[i];
        size_t l = strlen(nm);
        if (i == 0 && l == strlen("control.tar")) {
            ar_add(&g_deb, nm, g_tar.data, g_tar.len);
        } else if (l >= 3 && strcmp(nm + l - 3, ".gz") == 0) {
            ar_add(&g_deb, nm, gz, sizeof(gz));
        } else if (l >= 3 && strcmp(nm + l - 3, ".xz") == 0) {
            ar_add(&g_deb, nm, xz, sizeof(xz));
        } else if (l >= 4 && strcmp(nm + l - 4, ".zst") == 0) {
            ar_add(&g_deb, nm, zst, sizeof(zst));
        } else if (g_data.len != 0) {
            ar_add(&g_deb, nm, g_data.data, g_data.len);
        } else {
            ar_add(&g_deb, nm, plain_tar, sizeof(plain_tar));
        }
    }
}

static di_status_t check_deb(void) {
    return di_inspect_buffer(g_deb.data, g_deb.len, NULL, NULL, NULL);
}

static void make_valid(void) {
    make_control_tar(VALID_CONTROL);
    make_deb("control.tar", "data.tar");
}

/* ---------- Tests ---------- */

static void test_valid_deb(void) {
    make_valid();
    di_summary_t s;
    di_status_t st = inspect_capture(g_deb.data, g_deb.len, NULL, &s);
    EXPECT_EQ(st, DI_OK, "valid: status OK");
    EXPECT_EQ(s.member_count, 3, "valid: 3 members");
    EXPECT_EQ(s.control_parsed, 1, "valid: control parsed");
    EXPECT_EQ(s.control_field_count, 6, "valid: 6 fields");
    EXPECT_EQ(s.control_entry_count, 1, "valid: 1 tar entry");
    EXPECT_EQ(s.control_compression, DI_COMP_NONE, "valid: control uncompressed");
    EXPECT_CONTAINS("[0] debian-binary", "valid: lists debian-binary");
    EXPECT_CONTAINS("[1] control.tar", "valid: lists control.tar");
    EXPECT_CONTAINS("[2] data.tar", "valid: lists data.tar");
    EXPECT_CONTAINS("Package: com.example.tweak", "valid: Package printed");
    EXPECT_CONTAINS("Version: 1.0-1", "valid: Version printed");
    EXPECT_CONTAINS("Depends: firmware (>= 15.0),\n    mobilesubstrate", "valid: Depends continuation printed");
    EXPECT_CONTAINS("Description: Synthetic test package\n    Long description line one.",
                    "valid: Description continuation printed");
    EXPECT_CONTAINS("Result: valid", "valid: result line");

    /* "control" without "./" is also accepted. */
    g_tar.len = 0;
    tar_add(&g_tar, "control", '0', VALID_CONTROL, strlen(VALID_CONTROL));
    tar_end(&g_tar);
    make_deb("control.tar", "data.tar");
    EXPECT_EQ(check_deb(), DI_OK, "valid: bare 'control' name accepted");

    /* Extra directory entry and md5sums are fine. */
    g_tar.len = 0;
    tar_add(&g_tar, "./", '5', "", 0);
    tar_add(&g_tar, "./md5sums", '0', "d41d8cd98f00b204e9800998ecf8427e  x\n", 37);
    tar_add(&g_tar, "./control", '0', VALID_CONTROL, strlen(VALID_CONTROL));
    tar_end(&g_tar);
    make_deb("control.tar", "data.tar");
    di_summary_t s2;
    EXPECT_EQ(di_inspect_buffer(g_deb.data, g_deb.len, NULL, NULL, &s2), DI_OK, "valid: multi-entry tar");
    EXPECT_EQ(s2.control_entry_count, 3, "valid: 3 tar entries counted");

    /* Case-insensitive field names. */
    make_control_tar("package: foo\nVERSION: 2\narchitecture: all\nMaintainer: m\ndepends: x\nDescription: d\n");
    make_deb("control.tar", "data.tar");
    EXPECT_EQ(check_deb(), DI_OK, "valid: case-insensitive field names");
}

static void test_compressed_members(void) {
    static const char *const exts[3] = { ".gz", ".xz", ".zst" };
    static const di_compression_t comps[3] = { DI_COMP_GZIP, DI_COMP_XZ, DI_COMP_ZSTD };
    make_control_tar(VALID_CONTROL);
    for (int i = 0; i < 3; ++i) {
        char c[32], d[32];
        snprintf(c, sizeof(c), "control.tar%s", exts[i]);
        snprintf(d, sizeof(d), "data.tar%s", exts[2 - i]);
        make_deb(c, d);
        di_summary_t s;
        di_status_t st = inspect_capture(g_deb.data, g_deb.len, NULL, &s);
        EXPECT_EQ(st, DI_OK, "compressed: status OK");
        EXPECT_EQ(s.control_compression, comps[i], "compressed: control compression detected");
        EXPECT_EQ(s.data_compression, comps[2 - i], "compressed: data compression detected");
        EXPECT_EQ(s.control_parsed, 0, "compressed: control not parsed");
        EXPECT_CONTAINS("compressed (not decompressed offline)", "compressed: reported as not decompressed");
        EXPECT_NOT_CONTAINS("Package:", "compressed: no control fields printed");
    }

    /* Wrong compression magic. */
    make_deb("control.tar.gz", "data.tar");
    deb_begin(&g_deb);
    ar_add(&g_deb, "debian-binary", "2.0\n", 4);
    ar_add(&g_deb, "control.tar.gz", "not gzip!", 9);
    ar_add(&g_deb, "data.tar", "", 0);
    EXPECT_EQ(check_deb(), DI_ERR_MALFORMED_AR, "compressed: bad gzip magic rejected");
}

static void test_ar_framing(void) {
    make_valid();
    di_status_t st;

    uint8_t saved = g_deb.data[0];
    g_deb.data[0] = '?';
    st = check_deb();
    EXPECT_EQ(st, DI_ERR_NOT_DEB, "ar: bad magic rejected");
    g_deb.data[0] = saved;

    EXPECT_EQ(di_inspect_buffer(g_deb.data, 5, NULL, NULL, NULL), DI_ERR_TRUNCATED, "ar: short magic truncated");
    EXPECT_EQ(di_inspect_buffer(g_deb.data, 8, NULL, NULL, NULL), DI_ERR_MISSING_MEMBER, "ar: magic only");
    EXPECT_EQ(di_inspect_buffer(g_deb.data, 8 + 30, NULL, NULL, NULL), DI_ERR_TRUNCATED, "ar: partial header");

    /* Bad header terminator (fmag). */
    make_valid();
    g_deb.data[8 + 58] = 'X';
    EXPECT_EQ(check_deb(), DI_ERR_MALFORMED_AR, "ar: bad fmag rejected");

    /* Non-decimal size. */
    make_valid();
    g_deb.data[8 + 48] = 'x';
    EXPECT_EQ(check_deb(), DI_ERR_MALFORMED_AR, "ar: non-decimal size rejected");

    /* Empty size field. */
    make_valid();
    memset(g_deb.data + 8 + 48, ' ', 10);
    EXPECT_EQ(check_deb(), DI_ERR_MALFORMED_AR, "ar: blank size rejected");

    /* Non-printable name byte. */
    make_valid();
    g_deb.data[8 + 3] = 0x01;
    EXPECT_EQ(check_deb(), DI_ERR_MALFORMED_AR, "ar: control byte in name rejected");

    /* Huge size beyond file: must not overflow. */
    make_valid();
    memcpy(g_deb.data + 8 + 48, "9999999999", 10);
    EXPECT_EQ(check_deb(), DI_ERR_TRUNCATED, "ar: oversized member truncated");

    /* Truncated member data. */
    make_valid();
    EXPECT_EQ(di_inspect_buffer(g_deb.data, g_deb.len - 10, NULL, NULL, NULL), DI_ERR_TRUNCATED,
              "ar: truncated last member");

    /* Bad pad byte after odd-sized member (debian-binary is 4 bytes; use odd-sized one). */
    deb_begin(&g_deb);
    ar_add(&g_deb, "debian-binary", "2.0\n", 4);
    make_control_tar(VALID_CONTROL);
    ar_add(&g_deb, "control.tar", g_tar.data, g_tar.len);
    ar_add_raw(&g_deb, "data.tar", "3", "abc", 3, 'X');
    EXPECT_EQ(check_deb(), DI_ERR_MALFORMED_AR, "ar: bad padding byte rejected");

    /* Missing pad byte at end of file. */
    deb_begin(&g_deb);
    ar_add(&g_deb, "debian-binary", "2.0\n", 4);
    ar_add(&g_deb, "control.tar", g_tar.data, g_tar.len);
    ar_add_raw(&g_deb, "data.tar", "3", "abc", 3, '\n');
    EXPECT_EQ(di_inspect_buffer(g_deb.data, g_deb.len - 1U, NULL, NULL, NULL), DI_ERR_TRUNCATED,
              "ar: missing final pad byte truncated");

    /* Trailing garbage after the last member. */
    make_valid();
    blob_put(&g_deb, "junk", 4);
    EXPECT_EQ(check_deb(), DI_ERR_TRUNCATED, "ar: trailing garbage rejected");
    make_valid();
    static const uint8_t junk[64] = { 'j' };
    blob_put(&g_deb, junk, sizeof(junk));
    EXPECT_EQ(check_deb(), DI_ERR_MALFORMED_AR, "ar: trailing full-size garbage rejected");

    EXPECT_EQ(di_inspect_buffer(NULL, 10, NULL, NULL, NULL), DI_ERR_INVALID_ARG, "ar: NULL buffer");
    EXPECT_EQ(di_inspect_buffer(g_deb.data, 0, NULL, NULL, NULL), DI_ERR_TRUNCATED, "ar: zero length");
}

static void test_members(void) {
    make_control_tar(VALID_CONTROL);
    static const uint8_t db[] = { 0 };

    /* Wrong debian-binary content. */
    static const char *const bad_bin[] = { "2.1\n", "2.0", "2.0\n\n", "3.0\n", "" };
    for (size_t i = 0; i < sizeof(bad_bin) / sizeof(bad_bin[0]); ++i) {
        deb_begin(&g_deb);
        ar_add(&g_deb, "debian-binary", bad_bin[i], strlen(bad_bin[i]));
        ar_add(&g_deb, "control.tar", g_tar.data, g_tar.len);
        ar_add(&g_deb, "data.tar", db, 0);
        EXPECT_EQ(check_deb(), DI_ERR_BAD_DEBIAN_BINARY, "members: wrong debian-binary rejected");
    }

    /* Missing data member. */
    deb_begin(&g_deb);
    ar_add(&g_deb, "debian-binary", "2.0\n", 4);
    ar_add(&g_deb, "control.tar", g_tar.data, g_tar.len);
    EXPECT_EQ(check_deb(), DI_ERR_MISSING_MEMBER, "members: missing data.tar");

    /* Missing control member. */
    deb_begin(&g_deb);
    ar_add(&g_deb, "debian-binary", "2.0\n", 4);
    ar_add(&g_deb, "data.tar", db, 0);
    EXPECT_EQ(check_deb(), DI_ERR_UNEXPECTED_MEMBER, "members: data before control rejected");

    /* Missing debian-binary. */
    deb_begin(&g_deb);
    ar_add(&g_deb, "control.tar", g_tar.data, g_tar.len);
    ar_add(&g_deb, "data.tar", db, 0);
    EXPECT_EQ(check_deb(), DI_ERR_UNEXPECTED_MEMBER, "members: control first rejected");

    /* Duplicates. */
    deb_begin(&g_deb);
    ar_add(&g_deb, "debian-binary", "2.0\n", 4);
    ar_add(&g_deb, "control.tar", g_tar.data, g_tar.len);
    ar_add(&g_deb, "control.tar", g_tar.data, g_tar.len);
    ar_add(&g_deb, "data.tar", db, 0);
    EXPECT_EQ(check_deb(), DI_ERR_DUPLICATE_MEMBER, "members: duplicate control.tar");

    deb_begin(&g_deb);
    ar_add(&g_deb, "debian-binary", "2.0\n", 4);
    ar_add(&g_deb, "debian-binary", "2.0\n", 4);
    EXPECT_EQ(check_deb(), DI_ERR_DUPLICATE_MEMBER, "members: duplicate debian-binary");

    deb_begin(&g_deb);
    ar_add(&g_deb, "debian-binary", "2.0\n", 4);
    ar_add(&g_deb, "control.tar", g_tar.data, g_tar.len);
    ar_add(&g_deb, "data.tar", db, 0);
    ar_add(&g_deb, "data.tar.gz", db, 0);
    EXPECT_EQ(check_deb(), DI_ERR_DUPLICATE_MEMBER, "members: data.tar and data.tar.gz");

    /* Unexpected names. */
    deb_begin(&g_deb);
    ar_add(&g_deb, "debian-binary", "2.0\n", 4);
    ar_add(&g_deb, "evil.txt", "x", 1);
    EXPECT_EQ(check_deb(), DI_ERR_UNEXPECTED_MEMBER, "members: unknown member");

    deb_begin(&g_deb);
    ar_add(&g_deb, "debian-binary", "2.0\n", 4);
    ar_add(&g_deb, "control.tar.bz2", db, 0);
    EXPECT_EQ(check_deb(), DI_ERR_UNEXPECTED_MEMBER, "members: unsupported bz2 compression");

    deb_begin(&g_deb);
    ar_add(&g_deb, "debian-binary", "2.0\n", 4);
    ar_add(&g_deb, "control.tar", g_tar.data, g_tar.len);
    ar_add(&g_deb, "data.tar", db, 0);
    ar_add(&g_deb, "_gpgorigin", "x", 1);
    EXPECT_EQ(check_deb(), DI_ERR_UNEXPECTED_MEMBER, "members: 4th member rejected");

    /* GNU-style trailing '/' in names is accepted. */
    deb_begin(&g_deb);
    ar_add(&g_deb, "debian-binary/", "2.0\n", 4);
    ar_add(&g_deb, "control.tar/", g_tar.data, g_tar.len);
    ar_add(&g_deb, "data.tar/", db, 0);
    EXPECT_EQ(check_deb(), DI_OK, "members: trailing slash names accepted");
}

static void test_tar_rejects(void) {
    di_status_t st;

    /* Bad checksum. */
    make_valid();
    /* control.tar data starts after: magic 8 + 3 headers... find via first member sizes */
    size_t ctl_off = 8U + 60U + 4U + 60U; /* debian-binary is 4 bytes (even): no pad */
    g_deb.data[ctl_off + 148] ^= 1U;
    st = check_deb();
    EXPECT_EQ(st, DI_ERR_BAD_TAR, "tar: bad checksum rejected");

    /* Bad magic in header (checksum fixed up so only magic is wrong). */
    g_tar.len = 0;
    size_t at = tar_add(&g_tar, "./control", '0', VALID_CONTROL, strlen(VALID_CONTROL));
    memcpy(g_tar.data + at + 257, "XXXXX", 5);
    tar_fix_checksum(g_tar.data + at);
    tar_end(&g_tar);
    make_deb("control.tar", "data.tar");
    EXPECT_EQ(check_deb(), DI_ERR_BAD_TAR, "tar: bad ustar magic rejected");

    /* Path traversal and unsafe types. */
    static const struct {
        const char *name;
        char type;
        di_status_t expect;
        const char *msg;
    } cases[] = {
        { "../evil", '0', DI_ERR_UNSAFE_PATH, "tar: ../evil rejected" },
        { "a/../../evil", '0', DI_ERR_UNSAFE_PATH, "tar: nested .. rejected" },
        { "./..", '5', DI_ERR_UNSAFE_PATH, "tar: bare .. dir rejected" },
        { "/etc/passwd", '0', DI_ERR_UNSAFE_PATH, "tar: absolute path rejected" },
        { "./lnk", '2', DI_ERR_UNSAFE_PATH, "tar: symlink rejected" },
        { "./hard", '1', DI_ERR_UNSAFE_PATH, "tar: hardlink rejected" },
        { "./chr", '3', DI_ERR_UNSAFE_PATH, "tar: char device rejected" },
        { "./blk", '4', DI_ERR_UNSAFE_PATH, "tar: block device rejected" },
        { "./fifo", '6', DI_ERR_UNSAFE_PATH, "tar: tar FIFO entry rejected" },
        { "./pax", 'x', DI_ERR_BAD_TAR, "tar: pax header unsupported" },
        { "./longname", 'L', DI_ERR_BAD_TAR, "tar: GNU long name unsupported" },
    };
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); ++i) {
        g_tar.len = 0;
        tar_add(&g_tar, cases[i].name, cases[i].type, "", 0);
        tar_add(&g_tar, "./control", '0', VALID_CONTROL, strlen(VALID_CONTROL));
        tar_end(&g_tar);
        make_deb("control.tar", "data.tar");
        EXPECT_EQ(check_deb(), cases[i].expect, cases[i].msg);
    }

    /* Embedded NUL followed by more path bytes. */
    g_tar.len = 0;
    at = tar_add(&g_tar, "./ok", '0', "", 0);
    g_tar.data[at + 4] = '\0';
    g_tar.data[at + 5] = 'x';
    tar_fix_checksum(g_tar.data + at);
    tar_add(&g_tar, "./control", '0', VALID_CONTROL, strlen(VALID_CONTROL));
    tar_end(&g_tar);
    make_deb("control.tar", "data.tar");
    EXPECT_EQ(check_deb(), DI_ERR_UNSAFE_PATH, "tar: embedded NUL in path rejected");

    /* Traversal hidden in the ustar prefix field. */
    g_tar.len = 0;
    at = tar_add(&g_tar, "evil", '0', "", 0);
    memcpy(g_tar.data + at + 345, "../up", 5);
    tar_fix_checksum(g_tar.data + at);
    tar_add(&g_tar, "./control", '0', VALID_CONTROL, strlen(VALID_CONTROL));
    tar_end(&g_tar);
    make_deb("control.tar", "data.tar");
    EXPECT_EQ(check_deb(), DI_ERR_UNSAFE_PATH, "tar: traversal via prefix rejected");

    /* Empty name. */
    g_tar.len = 0;
    at = tar_add(&g_tar, "x", '0', "", 0);
    g_tar.data[at] = '\0';
    tar_fix_checksum(g_tar.data + at);
    tar_end(&g_tar);
    make_deb("control.tar", "data.tar");
    EXPECT_EQ(check_deb(), DI_ERR_UNSAFE_PATH, "tar: empty name rejected");

    /* No control file. */
    g_tar.len = 0;
    tar_add(&g_tar, "./md5sums", '0', "x\n", 2);
    tar_end(&g_tar);
    make_deb("control.tar", "data.tar");
    EXPECT_EQ(check_deb(), DI_ERR_BAD_CONTROL, "tar: no control file");

    /* Duplicate control. */
    g_tar.len = 0;
    tar_add(&g_tar, "./control", '0', VALID_CONTROL, strlen(VALID_CONTROL));
    tar_add(&g_tar, "control", '0', VALID_CONTROL, strlen(VALID_CONTROL));
    tar_end(&g_tar);
    make_deb("control.tar", "data.tar");
    EXPECT_EQ(check_deb(), DI_ERR_BAD_TAR, "tar: duplicate control");

    /* control that is a directory is not a control file. */
    g_tar.len = 0;
    tar_add(&g_tar, "control", '5', "", 0);
    tar_end(&g_tar);
    make_deb("control.tar", "data.tar");
    EXPECT_EQ(check_deb(), DI_ERR_BAD_CONTROL, "tar: control dir is not control file");

    /* Truncated entry data (size claims more than the tar holds). */
    g_tar.len = 0;
    at = tar_add(&g_tar, "./control", '0', "x", 1);
    put_octal(g_tar.data + at + 124, 12, 100000);
    tar_fix_checksum(g_tar.data + at);
    tar_end(&g_tar);
    make_deb("control.tar", "data.tar");
    EXPECT_EQ(check_deb(), DI_ERR_TRUNCATED, "tar: entry larger than archive");

    /* Missing end-of-archive marker. */
    g_tar.len = 0;
    tar_add(&g_tar, "./control", '0', VALID_CONTROL, strlen(VALID_CONTROL));
    make_deb("control.tar", "data.tar");
    EXPECT_EQ(check_deb(), DI_ERR_TRUNCATED, "tar: no end marker");

    /* Data after the end marker. */
    g_tar.len = 0;
    tar_add(&g_tar, "./control", '0', VALID_CONTROL, strlen(VALID_CONTROL));
    tar_end(&g_tar);
    g_tar.data[g_tar.len - 1] = 1;
    make_deb("control.tar", "data.tar");
    EXPECT_EQ(check_deb(), DI_ERR_BAD_TAR, "tar: data after end marker");

    /* Non-octal size. */
    g_tar.len = 0;
    at = tar_add(&g_tar, "./control", '0', "x", 1);
    memcpy(g_tar.data + at + 124, "9999999\0\0\0\0\0", 12);
    tar_fix_checksum(g_tar.data + at);
    tar_end(&g_tar);
    make_deb("control.tar", "data.tar");
    EXPECT_EQ(check_deb(), DI_ERR_BAD_TAR, "tar: non-octal size");

    /* Directory with non-zero size. */
    g_tar.len = 0;
    tar_add(&g_tar, "./d", '5', "", 0);
    at = 0;
    put_octal(g_tar.data + at + 124, 12, 5);
    tar_fix_checksum(g_tar.data + at);
    tar_end(&g_tar);
    make_deb("control.tar", "data.tar");
    EXPECT_EQ(check_deb(), DI_ERR_BAD_TAR, "tar: directory with size");

    /* control.tar shorter than one block / empty. */
    deb_begin(&g_deb);
    ar_add(&g_deb, "debian-binary", "2.0\n", 4);
    ar_add(&g_deb, "control.tar", "short", 5);
    ar_add(&g_deb, "data.tar", "", 0);
    EXPECT_EQ(check_deb(), DI_ERR_TRUNCATED, "tar: shorter than one block");

    /* Oversized control file. */
    g_tar.len = 0;
    at = tar_add(&g_tar, "./control", '0', "x", 1);
    put_octal(g_tar.data + at + 124, 12, 2U * 1024U * 1024U);
    tar_fix_checksum(g_tar.data + at);
    tar_end(&g_tar);
    make_deb("control.tar", "data.tar");
    EXPECT_EQ(check_deb(), DI_ERR_TRUNCATED, "tar: oversized control exceeds archive");
}

static void test_control_rejects(void) {
    static const struct {
        const char *text;
        const char *msg;
    } bad[] = {
        { "Version: 1\nArchitecture: all\nMaintainer: m\nDepends: x\nDescription: d\n", "control: missing Package" },
        { "Package: foo\nArchitecture: all\nMaintainer: m\nDepends: x\nDescription: d\n", "control: missing Version" },
        { "Package: foo\nVersion: 1\nMaintainer: m\nDepends: x\nDescription: d\n", "control: missing Architecture" },
        { "Package: foo\nVersion: 1\nArchitecture: all\nDepends: x\nDescription: d\n", "control: missing Maintainer" },
        { "Package: foo\nVersion: 1\nArchitecture: all\nMaintainer: m\nDepends:\nDescription: d\n",
          "control: empty Depends" },
        { "Package: foo\nVersion: 1\nArchitecture: all\nMaintainer: m\nDepends: x\n", "control: missing Description" },
        { "Package: foo\nVersion: 1\nArchitecture: all\nMaintainer: m\nDepends: x\nDescription:\n long\n",
          "control: empty Description synopsis" },
        { "Package: foo\nVersion: 1\nArchitecture: all\nMaintainer:\nDepends: x\nDescription: d\n",
          "control: empty Maintainer" },
        { "Package: foo\nPackage: bar\nVersion: 1\nArchitecture: all\nMaintainer: m\nDepends: x\nDescription: d\n",
          "control: duplicate field" },
        { "Package: foo\npackage: bar\nVersion: 1\nArchitecture: all\nMaintainer: m\nDepends: x\nDescription: d\n",
          "control: duplicate field (case-insensitive)" },
        { " cont\nPackage: foo\nVersion: 1\nArchitecture: all\nMaintainer: m\nDepends: x\nDescription: d\n",
          "control: leading continuation line" },
        { "Package foo\nVersion: 1\nArchitecture: all\nMaintainer: m\nDepends: x\nDescription: d\n",
          "control: line without colon" },
        { ": x\nPackage: foo\nVersion: 1\nArchitecture: all\nMaintainer: m\nDepends: x\nDescription: d\n",
          "control: empty field name" },
        { "Pack age: foo\nVersion: 1\nArchitecture: all\nMaintainer: m\nDepends: x\nDescription: d\n",
          "control: space in field name" },
        { "Package: foo\nVersion: 1\nArchitecture: all\nMaintainer: m\nDepends: x\nDescription: d\n\n"
          "Package: bar\nVersion: 1\n",
          "control: second stanza" },
        { "Package: foo\nVersion: 1\nArchitecture: all\nMaintainer: m\nDepends: x\nDescription: d\n\nstray\n",
          "control: text after blank line" },
        { "Package: Foo\nVersion: 1\nArchitecture: all\nMaintainer: m\nDepends: x\nDescription: d\n",
          "control: uppercase package name" },
        { "Package: f\nVersion: 1\nArchitecture: all\nMaintainer: m\nDepends: x\nDescription: d\n",
          "control: one-character package name" },
        { "Package: foo bar\nVersion: 1\nArchitecture: all\nMaintainer: m\nDepends: x\nDescription: d\n",
          "control: space in package name" },
        { "Package: foo\nVersion: abc\nArchitecture: all\nMaintainer: m\nDepends: x\nDescription: d\n",
          "control: version not starting with digit" },
        { "Package: foo\nVersion: :1\nArchitecture: all\nMaintainer: m\nDescription: d\n", "control: empty epoch" },
        { "Package: foo\nVersion: a:1\nArchitecture: all\nMaintainer: m\nDescription: d\n", "control: non-numeric epoch" },
        { "Package: foo\nVersion: 1:\nArchitecture: all\nMaintainer: m\nDescription: d\n", "control: empty upstream after epoch" },
        { "Package: foo\nVersion: 1:2:3\nArchitecture: all\nMaintainer: m\nDescription: d\n", "control: colon in upstream" },
        { "Package: foo\nVersion: 1.0-\nArchitecture: all\nMaintainer: m\nDescription: d\n", "control: empty revision" },
        { "Package: foo\nVersion: -1\nArchitecture: all\nMaintainer: m\nDescription: d\n", "control: empty upstream before revision" },
        { "Package: foo\nVersion: 1_0\nArchitecture: all\nMaintainer: m\nDescription: d\n", "control: bad version character" },
        { "Package: foo\nVersion: 1.0-1:2\nArchitecture: all\nMaintainer: m\nDescription: d\n", "control: colon in revision" },
        { "Package: foo\nVersion: 1 2\nArchitecture: all\nMaintainer: m\nDepends: x\nDescription: d\n",
          "control: space in version" },
        { "Package: foo\nVersion: 1\nArchitecture: ARM64\nMaintainer: m\nDepends: x\nDescription: d\n",
          "control: uppercase architecture" },
        { "", "control: empty control file" },
    };
    for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); ++i) {
        make_control_tar(bad[i].text);
        make_deb("control.tar", "data.tar");
        EXPECT_EQ(check_deb(), DI_ERR_BAD_CONTROL, bad[i].msg);
    }

    /* NUL byte inside the control file. */
    g_tar.len = 0;
    char with_nul[sizeof(VALID_CONTROL)];
    memcpy(with_nul, VALID_CONTROL, sizeof(with_nul));
    with_nul[5] = '\0';
    tar_add(&g_tar, "./control", '0', with_nul, sizeof(with_nul) - 1U);
    tar_end(&g_tar);
    make_deb("control.tar", "data.tar");
    EXPECT_EQ(check_deb(), DI_ERR_BAD_CONTROL, "control: NUL byte rejected");

    /* Edge cases that stay valid: no trailing newline, CR-free comment lines, Depends continuation only. */
    make_control_tar("Package: foo\nVersion: 1:2.0~rc1+b1-3\nArchitecture: iphoneos-arm64\nMaintainer: m\n"
                     "# a comment\nDepends:\n dep1,\n dep2\nDescription: d");
    make_deb("control.tar", "data.tar");
    di_summary_t s;
    EXPECT_EQ(di_inspect_buffer(g_deb.data, g_deb.len, NULL, NULL, &s), DI_OK, "control: valid edge cases");
    EXPECT_EQ(s.control_field_count, 6, "control: comment ignored, 6 fields");

    /* More than the supported number of fields. */
    char big[8192];
    size_t n = (size_t)snprintf(big, sizeof(big), "%s", VALID_CONTROL);
    for (int i = 0; i < 130; ++i) {
        n += (size_t)snprintf(big + n, sizeof(big) - n, "X-F%d: v\n", i);
    }
    make_control_tar(big);
    make_deb("control.tar", "data.tar");
    EXPECT_EQ(check_deb(), DI_ERR_BAD_CONTROL, "control: too many fields");
}


static void test_leaf_and_version(void) {
    /* Leaf package (e.g. Procursus base) without Depends is valid. */
    make_control_tar("Package: base\nVersion: 1000\nArchitecture: iphoneos-arm64\nMaintainer: m\nDescription: d\n");
    make_deb("control.tar", "data.tar");
    di_summary_t s;
    EXPECT_EQ(inspect_capture(g_deb.data, g_deb.len, NULL, &s), DI_OK, "leaf: no Depends accepted");
    EXPECT_EQ(s.control_field_count, 5, "leaf: 5 fields");
    EXPECT_CONTAINS("Depends: (none)", "leaf: Depends printed as (none)");

    make_valid();
    EXPECT_EQ(inspect_capture(g_deb.data, g_deb.len, NULL, NULL), DI_OK, "leaf: normal package still valid");
    EXPECT_NOT_CONTAINS("(none)", "leaf: no (none) when Depends present");

    static const char *const good[] = { "1", "1.0", "1:1.0", "0:1", "12:1.2.3+dfsg~rc1-0ubuntu1", "1.0-1-2", "2.0~rc1" };
    for (size_t i = 0; i < sizeof(good) / sizeof(good[0]); ++i) {
        char ctl[160];
        snprintf(ctl, sizeof(ctl), "Package: foo\nVersion: %s\nArchitecture: all\nMaintainer: m\nDescription: d\n", good[i]);
        make_control_tar(ctl);
        make_deb("control.tar", "data.tar");
        EXPECT_EQ(check_deb(), DI_OK, good[i]);
    }
}

static void test_tar_normalization(void) {
    /* A single control entry written in a redundant way is found. */
    g_tar.len = 0;
    tar_add(&g_tar, "././control", '0', VALID_CONTROL, strlen(VALID_CONTROL));
    tar_end(&g_tar);
    make_deb("control.tar", "data.tar");
    EXPECT_EQ(check_deb(), DI_OK, "normalize: ././control accepted");

    /* Duplicates that only differ by redundant "./" and "//". */
    static const char *const second[] = { "control", "././control", "./control/", ".//control" };
    for (size_t i = 0; i < sizeof(second) / sizeof(second[0]); ++i) {
        g_tar.len = 0;
        tar_add(&g_tar, "./control", '0', VALID_CONTROL, strlen(VALID_CONTROL));
        tar_add(&g_tar, second[i], '0', VALID_CONTROL, strlen(VALID_CONTROL));
        tar_end(&g_tar);
        make_deb("control.tar", "data.tar");
        EXPECT_EQ(check_deb(), DI_ERR_BAD_TAR, second[i]);
    }

    /* File/directory collisions. */
    g_tar.len = 0;
    tar_add(&g_tar, "./a", '0', "x", 1);
    tar_add(&g_tar, "a/", '5', "", 0);
    tar_add(&g_tar, "./control", '0', VALID_CONTROL, strlen(VALID_CONTROL));
    tar_end(&g_tar);
    make_deb("control.tar", "data.tar");
    EXPECT_EQ(check_deb(), DI_ERR_BAD_TAR, "normalize: file then dir with same path");

    g_tar.len = 0;
    tar_add(&g_tar, "./a", '0', "x", 1);
    tar_add(&g_tar, ".//a//b", '0', "x", 1);
    tar_add(&g_tar, "./control", '0', VALID_CONTROL, strlen(VALID_CONTROL));
    tar_end(&g_tar);
    make_deb("control.tar", "data.tar");
    EXPECT_EQ(check_deb(), DI_ERR_BAD_TAR, "normalize: file is parent of later entry");

    g_tar.len = 0;
    tar_add(&g_tar, "./a/b", '0', "x", 1);
    tar_add(&g_tar, "./a", '0', "x", 1);
    tar_add(&g_tar, "./control", '0', VALID_CONTROL, strlen(VALID_CONTROL));
    tar_end(&g_tar);
    make_deb("control.tar", "data.tar");
    EXPECT_EQ(check_deb(), DI_ERR_BAD_TAR, "normalize: file replaces earlier parent dir");

    g_tar.len = 0;
    tar_add(&g_tar, "./a", '5', "", 0);
    tar_add(&g_tar, "./a/b", '0', "x", 1);
    tar_add(&g_tar, "./ab", '0', "x", 1);
    tar_add(&g_tar, "./control", '0', VALID_CONTROL, strlen(VALID_CONTROL));
    tar_end(&g_tar);
    make_deb("control.tar", "data.tar");
    EXPECT_EQ(check_deb(), DI_OK, "normalize: dir parent and similar-prefix sibling are fine");

    /* "." as a file. */
    g_tar.len = 0;
    tar_add(&g_tar, "./", '0', "", 0);
    tar_end(&g_tar);
    make_deb("control.tar", "data.tar");
    EXPECT_EQ(check_deb(), DI_ERR_UNSAFE_PATH, "normalize: '.' as a regular file rejected");
}

static void test_tar_framing(void) {
    /* Only one zero end block. */
    g_tar.len = 0;
    tar_add(&g_tar, "./control", '0', VALID_CONTROL, strlen(VALID_CONTROL));
    static const uint8_t zeros[512] = { 0 };
    blob_put(&g_tar, zeros, sizeof(zeros));
    make_deb("control.tar", "data.tar");
    EXPECT_EQ(check_deb(), DI_ERR_TRUNCATED, "framing: single end block rejected");

    /* Bad version bytes. */
    g_tar.len = 0;
    size_t at = tar_add(&g_tar, "./control", '0', VALID_CONTROL, strlen(VALID_CONTROL));
    memcpy(g_tar.data + at + 263, "01", 2);
    tar_fix_checksum(g_tar.data + at);
    tar_end(&g_tar);
    make_deb("control.tar", "data.tar");
    EXPECT_EQ(check_deb(), DI_ERR_BAD_TAR, "framing: bad ustar version rejected");

    /* Mixed POSIX magic with GNU version. */
    g_tar.len = 0;
    at = tar_add(&g_tar, "./control", '0', VALID_CONTROL, strlen(VALID_CONTROL));
    memcpy(g_tar.data + at + 257, "ustar\0 \0", 8);
    tar_fix_checksum(g_tar.data + at);
    tar_end(&g_tar);
    make_deb("control.tar", "data.tar");
    EXPECT_EQ(check_deb(), DI_ERR_BAD_TAR, "framing: mixed magic/version rejected");

    /* GNU "ustar  \0" is what GNU tar writes: accepted. */
    g_tar.len = 0;
    at = tar_add(&g_tar, "./control", '0', VALID_CONTROL, strlen(VALID_CONTROL));
    memcpy(g_tar.data + at + 257, "ustar  \0", 8);
    tar_fix_checksum(g_tar.data + at);
    tar_end(&g_tar);
    make_deb("control.tar", "data.tar");
    EXPECT_EQ(check_deb(), DI_OK, "framing: GNU magic accepted");

    /* Zero block followed by a non-zero tail. */
    g_tar.len = 0;
    tar_add(&g_tar, "./control", '0', VALID_CONTROL, strlen(VALID_CONTROL));
    tar_end(&g_tar);
    blob_put(&g_tar, "x", 1);
    make_deb("control.tar", "data.tar");
    EXPECT_EQ(check_deb(), DI_ERR_BAD_TAR, "framing: junk after end blocks rejected");
}

static char g_ctl_big[1024 * 1024 + 8];

static void test_control_cap(void) {
    /* Pad the control file with continuation lines to an exact size. */
    static const size_t sizes[2] = { 1024U * 1024U, 1024U * 1024U + 1U };
    for (int k = 0; k < 2; ++k) {
        size_t n = strlen(VALID_CONTROL);
        memcpy(g_ctl_big, VALID_CONTROL, n);
        while (n < sizes[k]) {
            size_t take = sizes[k] - n;
            if (take > 64U) {
                take = 64U;
            }
            if (take == 1U) {
                g_ctl_big[n++] = '\n'; /* trailing blank line */
                break;
            }
            g_ctl_big[n] = ' ';
            memset(g_ctl_big + n + 1U, 'x', take - 2U);
            g_ctl_big[n + take - 1U] = '\n';
            n += take;
        }
        g_tar.len = 0;
        tar_add(&g_tar, "./control", '0', g_ctl_big, sizes[k]);
        tar_end(&g_tar);
        make_deb("control.tar", "data.tar");
        EXPECT_EQ(check_deb(), k == 0 ? DI_OK : DI_ERR_BAD_CONTROL,
                  k == 0 ? "cap: control of exactly 1 MiB accepted" : "cap: control of 1 MiB + 1 rejected");
    }
}

static void set_link(size_t at, const char *target) {
    memcpy(g_data.data + at + 157, target, strlen(target));
    tar_fix_checksum(g_data.data + at);
}

static di_status_t check_strict(void) {
    di_options_t o = { .show_members = true, .show_control = true, .strict_rootless = true };
    return inspect_capture(g_deb.data, g_deb.len, &o, NULL);
}

static void strict_control(const char *arch) {
    char ctl[200];
    snprintf(ctl, sizeof(ctl), "Package: foo\nVersion: 1\nArchitecture: %s\nMaintainer: m\nDescription: d\n", arch);
    make_control_tar(ctl);
}

static void test_strict_rootless(void) {
    /* Valid rootless payload, including ancestor dirs, regular file, symlinks and hard link. */
    strict_control("iphoneos-arm64");
    g_data.len = 0;
    tar_add(&g_data, "./", '5', "", 0);
    tar_add(&g_data, "./var/", '5', "", 0);
    tar_add(&g_data, "./var/jb/", '5', "", 0);
    tar_add(&g_data, "./var/jb/usr/bin/", '5', "", 0);
    tar_add(&g_data, "./var/jb/usr/bin/x", '0', "abc", 3);
    size_t at = tar_add(&g_data, "./var/jb/usr/bin/rel", '2', "", 0);
    set_link(at, "x");
    at = tar_add(&g_data, "./var/jb/usr/bin/up", '2', "", 0);
    set_link(at, "../../usr/./bin/x");
    at = tar_add(&g_data, "./var/jb/usr/bin/abs", '2', "", 0);
    set_link(at, "/var/jb/usr/bin/x");
    at = tar_add(&g_data, "./var/jb/usr/bin/hard", '1', "", 0);
    set_link(at, "./var/jb/usr/bin/x");
    tar_end(&g_data);
    make_deb("control.tar", "data.tar");
    di_summary_t s;
    di_options_t o = { .show_members = true, .show_control = true, .strict_rootless = true };
    EXPECT_EQ(inspect_capture(g_deb.data, g_deb.len, &o, &s), DI_OK, "strict: valid rootless package");
    EXPECT_EQ(s.data_entry_count, 9, "strict: 9 payload entries checked");
    EXPECT_CONTAINS("Policy: strict-rootless satisfied", "strict: policy line printed");
    EXPECT_EQ(check_deb(), DI_OK, "strict: same package valid without the flag");

    /* Architecture allowlist. */
    static const struct {
        const char *arch;
        di_status_t strict_expect;
    } archs[] = {
        { "iphoneos-arm64", DI_OK }, { "all", DI_OK }, { "iphoneos-arm", DI_ERR_BAD_CONTROL },
        { "darwin-arm64", DI_ERR_BAD_CONTROL }, { "iphoneos-arm64e", DI_ERR_BAD_CONTROL },
    };
    g_data.len = 0;
    for (size_t i = 0; i < sizeof(archs) / sizeof(archs[0]); ++i) {
        strict_control(archs[i].arch);
        make_deb("control.tar", "data.tar");
        EXPECT_EQ(check_strict(), archs[i].strict_expect, archs[i].arch);
        EXPECT_EQ(check_deb(), DI_OK, "strict: any valid architecture passes without the flag");
    }

    /* Payload path policy. */
    static const struct {
        const char *name;
        char type;
        const char *link;
        di_status_t expect;
        const char *msg;
    } pay[] = {
        { "./usr/bin/x", '0', "", DI_ERR_UNSAFE_PATH, "strict: path outside var/jb rejected" },
        { "./var/jbx/x", '0', "", DI_ERR_UNSAFE_PATH, "strict: var/jbx rejected" },
        { "./var/x", '0', "", DI_ERR_UNSAFE_PATH, "strict: file under var but not var/jb" },
        { "./var/jb", '0', "", DI_ERR_UNSAFE_PATH, "strict: var/jb as a file rejected" },
        { "../var/jb/x", '0', "", DI_ERR_UNSAFE_PATH, "strict: .. rejected" },
        { "./var/jb/../x", '0', "", DI_ERR_UNSAFE_PATH, "strict: .. inside var/jb rejected" },
        { "/var/jb/x", '0', "", DI_ERR_UNSAFE_PATH, "strict: absolute path rejected" },
        { "./etc/", '5', "", DI_ERR_UNSAFE_PATH, "strict: directory outside var/jb rejected" },
        { "./var/jb/l", '2', "/etc/passwd", DI_ERR_UNSAFE_PATH, "strict: absolute symlink outside rejected" },
        { "./var/jb/l", '2', "/var/jbx/a", DI_ERR_UNSAFE_PATH, "strict: absolute symlink to var/jbx rejected" },
        { "./var/jb/l", '2', "/var/jb/../../etc", DI_ERR_UNSAFE_PATH, "strict: absolute symlink with .. escape rejected" },
        { "./var/jb/l", '2', "../x", DI_ERR_UNSAFE_PATH, "strict: relative symlink escaping var/jb rejected" },
        { "./var/jb/a/b/l", '2', "../../../../etc", DI_ERR_UNSAFE_PATH, "strict: deep relative symlink escape rejected" },
        { "./var/jb/l", '2', "../../etc", DI_ERR_UNSAFE_PATH, "strict: symlink above var rejected" },
        { "./var/jb/l", '2', "", DI_ERR_UNSAFE_PATH, "strict: empty symlink target rejected" },
        { "./var/jb/h", '1', "etc/passwd", DI_ERR_UNSAFE_PATH, "strict: hard link outside var/jb rejected" },
        { "./var/jb/h", '1', "../var/jb/x", DI_ERR_UNSAFE_PATH, "strict: hard link with .. rejected" },
        { "./var/jb/h", '1', "/var/jb/x", DI_ERR_UNSAFE_PATH, "strict: absolute hard link rejected" },
        { "./var/jb/d", '3', "", DI_ERR_UNSAFE_PATH, "strict: device rejected" },
        { "./var/jb/p", 'x', "", DI_ERR_BAD_TAR, "strict: pax header unsupported (fail closed)" },
    };
    strict_control("iphoneos-arm64");
    for (size_t i = 0; i < sizeof(pay) / sizeof(pay[0]); ++i) {
        g_data.len = 0;
        at = tar_add(&g_data, pay[i].name, pay[i].type, "", 0);
        if (pay[i].link[0] != '\0') {
            set_link(at, pay[i].link);
        }
        tar_end(&g_data);
        make_deb("control.tar", "data.tar");
        EXPECT_EQ(check_strict(), pay[i].expect, pay[i].msg);
        EXPECT_EQ(strlen(g_text), 0, "strict: nothing printed on policy failure");
        EXPECT_EQ(check_deb(), DI_OK, "strict: data.tar is not inspected without the flag");
    }

    /* Bad checksum in the payload is caught under strict only. */
    g_data.len = 0;
    at = tar_add(&g_data, "./var/jb/x", '0', "", 0);
    g_data.data[at + 148] ^= 1U;
    tar_end(&g_data);
    make_deb("control.tar", "data.tar");
    EXPECT_EQ(check_strict(), DI_ERR_BAD_TAR, "strict: bad payload checksum rejected");

    /* Compressed members: strict can never approve (exit code 3 in the CLI). */
    g_data.len = 0;
    strict_control("iphoneos-arm64");
    static const struct {
        const char *ctl;
        const char *data;
    } comp[] = {
        { "control.tar", "data.tar.gz" }, { "control.tar", "data.tar.xz" }, { "control.tar", "data.tar.zst" },
        { "control.tar.gz", "data.tar" }, { "control.tar.xz", "data.tar" }, { "control.tar.zst", "data.tar" },
        { "control.tar.gz", "data.tar.xz" },
    };
    for (size_t i = 0; i < sizeof(comp) / sizeof(comp[0]); ++i) {
        make_deb(comp[i].ctl, comp[i].data);
        EXPECT_EQ(check_strict(), DI_ERR_INCOMPLETE, "strict: compressed member gives DI_ERR_INCOMPLETE");
        EXPECT_EQ(strlen(g_text), 0, "strict: nothing printed on INCOMPLETE");
        EXPECT_EQ(check_deb(), DI_OK, "strict: compressed members fine without the flag");
    }

    /* A checkable violation wins over INCOMPLETE. */
    strict_control("iphoneos-arm");
    make_deb("control.tar", "data.tar.gz");
    EXPECT_EQ(check_strict(), DI_ERR_BAD_CONTROL, "strict: bad arch beats INCOMPLETE");
    g_data.len = 0;
    tar_add(&g_data, "./etc/x", '0', "", 0);
    tar_end(&g_data);
    strict_control("all");
    make_deb("control.tar.gz", "data.tar");
    EXPECT_EQ(check_strict(), DI_ERR_UNSAFE_PATH, "strict: bad payload beats INCOMPLETE");
    g_data.len = 0;

    /* Strict flag with out == NULL still validates. */
    strict_control("iphoneos-arm");
    make_deb("control.tar", "data.tar");
    EXPECT_EQ(di_inspect_buffer(g_deb.data, g_deb.len, &o, NULL, NULL), DI_ERR_BAD_CONTROL, "strict: out NULL still enforces");
}

static void test_output(void) {
    /* Errors write nothing. */
    make_valid();
    g_deb.data[0] = 'X';
    di_status_t st = inspect_capture(g_deb.data, g_deb.len, NULL, NULL);
    EXPECT_EQ(st, DI_ERR_NOT_DEB, "output: error status");
    EXPECT_EQ(strlen(g_text), 0, "output: nothing written on error");

    /* A late error (bad control) also writes nothing: validation precedes printing. */
    make_control_tar("Package: foo\n");
    make_deb("control.tar", "data.tar");
    st = inspect_capture(g_deb.data, g_deb.len, NULL, NULL);
    EXPECT_EQ(st, DI_ERR_BAD_CONTROL, "output: late error status");
    EXPECT_EQ(strlen(g_text), 0, "output: nothing written on late error");

    /* out == NULL still validates and fills summary. */
    make_valid();
    di_summary_t s;
    memset(&s, 0xff, sizeof(s));
    EXPECT_EQ(di_inspect_buffer(g_deb.data, g_deb.len, NULL, NULL, &s), DI_OK, "output: out NULL ok");
    EXPECT_EQ(s.member_count, 3, "output: summary filled with out NULL");
    memset(&s, 0xff, sizeof(s));
    g_deb.data[0] = 'X';
    EXPECT_EQ(di_inspect_buffer(g_deb.data, g_deb.len, NULL, NULL, &s), DI_ERR_NOT_DEB, "output: bad with out NULL");
    EXPECT_EQ(s.member_count, 0, "output: summary zeroed on error");

    /* Section selection. */
    make_valid();
    di_options_t only_members = { .show_members = true };
    EXPECT_EQ(inspect_capture(g_deb.data, g_deb.len, &only_members, NULL), DI_OK, "output: members only");
    EXPECT_CONTAINS("== Members ==", "output: members section shown");
    EXPECT_NOT_CONTAINS("== Control ==", "output: control section hidden");
    di_options_t only_control = { .show_control = true };
    EXPECT_EQ(inspect_capture(g_deb.data, g_deb.len, &only_control, NULL), DI_OK, "output: control only");
    EXPECT_NOT_CONTAINS("== Members ==", "output: members section hidden");
    EXPECT_CONTAINS("Architecture: iphoneos-arm64", "output: control fields shown");
    di_options_t def = di_default_options();
    EXPECT_EQ(inspect_capture(g_deb.data, g_deb.len, &def, NULL), DI_OK, "output: default options");
    const char *m = strstr(g_text, "== Members ==");
    const char *c = strstr(g_text, "== Control ==");
    EXPECT_TRUE(m != NULL && c != NULL && m < c, "output: members printed before control");

    /* Terminal escape sequences in metadata are neutralized (CWE-150). */
    make_control_tar("Package: foo\nVersion: 1\nArchitecture: all\nMaintainer: evil\x1b[31m<e@x>\n"
                     "Depends: x\nDescription: d\x07\n cont\x1b]0;t\x07\n");
    make_deb("control.tar", "data.tar");
    EXPECT_EQ(inspect_capture(g_deb.data, g_deb.len, NULL, NULL), DI_OK, "output: escape fixture valid");
    EXPECT_TRUE(strchr(g_text, '\x1b') == NULL, "output: no raw ESC byte");
    EXPECT_TRUE(strchr(g_text, '\x07') == NULL, "output: no raw BEL byte");
    EXPECT_CONTAINS("evil\\x1b[31m", "output: ESC printed as \\x1b");
    EXPECT_CONTAINS("cont\\x1b]0;t\\x07", "output: continuation escaped");

    /* Non-ASCII bytes are escaped too. */
    make_control_tar("Package: foo\nVersion: 1\nArchitecture: all\nMaintainer: caf\xc3\xa9\nDepends: x\nDescription: d\n");
    make_deb("control.tar", "data.tar");
    EXPECT_EQ(inspect_capture(g_deb.data, g_deb.len, NULL, NULL), DI_OK, "output: non-ASCII fixture valid");
    EXPECT_CONTAINS("caf\\xc3\\xa9", "output: non-ASCII escaped");
}

static void test_status_strings(void) {
    for (int i = 0; i <= (int)DI_ERR_INCOMPLETE; ++i) {
        const char *s = di_status_string((di_status_t)i);
        EXPECT_TRUE(s != NULL && s[0] != '\0' && strcmp(s, "unknown error") != 0, "status string defined");
    }
    EXPECT_TRUE(strcmp(di_status_string((di_status_t)999), "unknown error") == 0, "unknown status string");
}

static int write_file(const char *path, const void *data, size_t n) {
    FILE *fp = fopen(path, "wb");
    if (fp == NULL) {
        return -1;
    }
    size_t w = fwrite(data, 1U, n, fp);
    int rc = fclose(fp);
    return (w == n && rc == 0) ? 0 : -1;
}

static void test_files(void) {
    char path[96];
    snprintf(path, sizeof(path), "/tmp/di_test_%ld.deb", (long)getpid());

    make_valid();
    EXPECT_EQ(write_file(path, g_deb.data, g_deb.len), 0, "file: fixture written");
    di_summary_t s;
    EXPECT_EQ(di_inspect_file(path, NULL, NULL, &s), DI_OK, "file: valid .deb");
    EXPECT_EQ(s.member_count, 3, "file: member_count == 3");
    unlink(path);

    EXPECT_EQ(write_file(path, "", 0), 0, "file: empty fixture written");
    EXPECT_EQ(di_inspect_file(path, NULL, NULL, NULL), DI_ERR_TRUNCATED, "file: empty file");
    EXPECT_EQ(write_file(path, "hello world, not a deb", 22), 0, "file: junk fixture written");
    EXPECT_EQ(di_inspect_file(path, NULL, NULL, NULL), DI_ERR_NOT_DEB, "file: junk rejected");

    /* 64 MiB cap: a sparse file one byte over the limit is refused without being read. */
    FILE *fp = fopen(path, "wb");
    if (fp != NULL) {
        int trc = ftruncate(fileno(fp), (off_t)(64 * 1024 * 1024 + 1));
        fclose(fp);
        EXPECT_EQ(trc, 0, "file: sparse file created");
        EXPECT_EQ(di_inspect_file(path, NULL, NULL, NULL), DI_ERR_TOO_LARGE, "file: > 64 MiB rejected");
    } else {
        fprintf(stderr, "FAIL: could not create sparse file\n");
        g_failed++;
    }
    unlink(path);

    EXPECT_EQ(di_inspect_file("/tmp", NULL, NULL, NULL), DI_ERR_IO, "file: directory rejected");
    EXPECT_EQ(di_inspect_file("/nonexistent/di_test", NULL, NULL, NULL), DI_ERR_IO, "file: missing file");
    EXPECT_EQ(di_inspect_file("", NULL, NULL, NULL), DI_ERR_INVALID_ARG, "file: empty path");
    EXPECT_EQ(di_inspect_file(NULL, NULL, NULL, NULL), DI_ERR_INVALID_ARG, "file: NULL path");

    /* A FIFO with no writer must be rejected, not hang forever. */
    char fifo[64];
    snprintf(fifo, sizeof(fifo), "/tmp/di_fifo_%ld", (long)getpid());
    unlink(fifo);
    if (mkfifo(fifo, 0600) == 0) {
        EXPECT_EQ(di_inspect_file(fifo, NULL, NULL, NULL), DI_ERR_IO, "file: FIFO rejected without hanging");
        unlink(fifo);
    } else {
        fprintf(stderr, "FAIL: mkfifo failed\n");
        g_failed++;
    }

    /* /dev/null is a non-regular file as well. */
    EXPECT_EQ(di_inspect_file("/dev/null", NULL, NULL, NULL), DI_ERR_IO, "file: character device rejected");
}

int main(void) {
    test_valid_deb();
    test_compressed_members();
    test_ar_framing();
    test_members();
    test_tar_rejects();
    test_control_rejects();
    test_leaf_and_version();
    test_tar_normalization();
    test_tar_framing();
    test_control_cap();
    test_strict_rootless();
    test_output();
    test_status_strings();
    test_files();

    printf("Unit tests complete: %d passed, %d failed\n", g_passed, g_failed);
    return (g_failed == 0) ? 0 : 1;
}

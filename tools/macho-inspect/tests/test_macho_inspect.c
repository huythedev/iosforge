#define _DARWIN_C_SOURCE

#include "../src/macho_parser.h"

#include <libkern/OSByteOrder.h>
#include <mach-o/fat.h>
#include <mach-o/loader.h>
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

/* True if `first` and `second` both appear in the output, `first` earlier. */
static bool appears_before(const char *first, const char *second) {
    const char *a = strstr(g_text, first);
    const char *b = strstr(g_text, second);
    return a != NULL && b != NULL && a < b;
}

/* Runs mi_inspect_buffer() writing into a temporary file, then loads that text into g_text. */
static mi_status_t inspect_capture(const uint8_t *buf, size_t len, const mi_options_t *opts, mi_summary_t *summary) {
    g_text[0] = '\0';
    FILE *fp = tmpfile();
    if (fp == NULL) {
        fprintf(stderr, "FAIL: tmpfile() failed\n");
        g_failed++;
        return MI_ERR_IO;
    }
    mi_status_t st = mi_inspect_buffer(buf, len, opts, fp, summary);
    rewind(fp);
    size_t n = fread(g_text, 1U, sizeof(g_text) - 1U, fp);
    g_text[n] = '\0';
    fclose(fp);
    return st;
}

/* ---------- Fixture builders ---------- */

#define FIXTURE_SIZE 1024U
#define FIXTURE_SIG_OFFSET 768U
#define FIXTURE_SIG_SIZE 64U

typedef struct {
    cpu_type_t cputype;
    cpu_subtype_t cpusubtype;
    uint32_t flags;
    const char *segname;   /* copied as raw bytes */
    size_t segname_len;    /* up to 16, no NUL needed */
    const char *dylib_path;
} macho_spec_t;

static macho_spec_t default_spec(void) {
    macho_spec_t spec = { CPU_TYPE_ARM64, CPU_SUBTYPE_ARM64_ALL, MH_NOUNDEFS | MH_PIE,
                          "__TEXT", 6U, "/usr/lib/libSystem.B.dylib" };
    return spec;
}

static void write_header(uint8_t *buf, cpu_type_t cputype, cpu_subtype_t cpusubtype,
                         uint32_t flags, uint32_t ncmds, uint32_t sizeofcmds) {
    struct mach_header_64 hdr;
    memset(&hdr, 0, sizeof(hdr));
    hdr.magic = MH_MAGIC_64;
    hdr.cputype = cputype;
    hdr.cpusubtype = cpusubtype;
    hdr.filetype = MH_EXECUTE;
    hdr.ncmds = ncmds;
    hdr.sizeofcmds = sizeofcmds;
    hdr.flags = flags;
    memcpy(buf, &hdr, sizeof(hdr));
}

/* Writes a dylib_command plus its path at `dst`; returns the 8-byte-aligned size. */
static size_t write_dylib_cmd(uint8_t *dst, uint32_t cmd, const char *path) {
    size_t size = (sizeof(struct dylib_command) + strlen(path) + 1U + 7U) & ~(size_t)7U;
    struct dylib_command d;
    memset(&d, 0, sizeof(d));
    d.cmd = cmd;
    d.cmdsize = (uint32_t)size;
    d.dylib.name.offset = (uint32_t)sizeof(struct dylib_command);
    d.dylib.compatibility_version = (1U << 16U);
    d.dylib.current_version = (1350U << 16U);
    memset(dst, 0, size);
    memcpy(dst, &d, sizeof(d));
    memcpy(dst + sizeof(d), path, strlen(path) + 1U);
    return size;
}

/*
 * Builds a valid FIXTURE_SIZE-byte 64-bit Mach-O. Load commands are written in the
 * order SEGMENT, CODE_SIGNATURE, LOAD_DYLIB, UUID, BUILD_VERSION on purpose, so tests
 * can check that output is grouped by section instead of following that order.
 */
static void build_macho64(uint8_t *buf, const macho_spec_t *spec) {
    memset(buf, 0, FIXTURE_SIZE);
    size_t off = sizeof(struct mach_header_64);

    struct segment_command_64 seg;
    memset(&seg, 0, sizeof(seg));
    seg.cmd = LC_SEGMENT_64;
    seg.cmdsize = (uint32_t)sizeof(seg);
    memcpy(seg.segname, spec->segname, spec->segname_len);
    seg.vmaddr = 0x100000000ULL;
    seg.vmsize = 0x4000ULL;
    seg.fileoff = 0ULL;
    seg.filesize = 512ULL; /* inside the 1024-byte fixture */
    memcpy(buf + off, &seg, sizeof(seg));
    off += sizeof(seg);

    struct linkedit_data_command sig;
    memset(&sig, 0, sizeof(sig));
    sig.cmd = LC_CODE_SIGNATURE;
    sig.cmdsize = (uint32_t)sizeof(sig);
    sig.dataoff = FIXTURE_SIG_OFFSET;
    sig.datasize = FIXTURE_SIG_SIZE;
    memcpy(buf + off, &sig, sizeof(sig));
    off += sizeof(sig);

    off += write_dylib_cmd(buf + off, LC_LOAD_DYLIB, spec->dylib_path);

    struct uuid_command u;
    memset(&u, 0, sizeof(u));
    u.cmd = LC_UUID;
    u.cmdsize = (uint32_t)sizeof(u);
    memset(u.uuid, 0xAB, sizeof(u.uuid));
    memcpy(buf + off, &u, sizeof(u));
    off += sizeof(u);

    struct build_version_command bv;
    memset(&bv, 0, sizeof(bv));
    bv.cmd = LC_BUILD_VERSION;
    bv.cmdsize = (uint32_t)sizeof(bv);
    bv.platform = PLATFORM_MACOS;
    bv.minos = (15U << 16U);
    bv.sdk = (27U << 16U);
    memcpy(buf + off, &bv, sizeof(bv));
    off += sizeof(bv);

    size_t sizeofcmds = off - sizeof(struct mach_header_64);
    write_header(buf, spec->cputype, spec->cpusubtype, spec->flags, 5U, (uint32_t)sizeofcmds);
}

/* Builds a Mach-O header followed by exactly one load command (buf must be >= 512 bytes). */
static void build_one_cmd(uint8_t *buf, const void *cmd, size_t cmd_size, uint32_t sizeofcmds, uint32_t flags) {
    memset(buf, 0, 512U);
    write_header(buf, CPU_TYPE_ARM64, CPU_SUBTYPE_ARM64_ALL, flags, 1U, sizeofcmds);
    memcpy(buf + sizeof(struct mach_header_64), cmd, cmd_size);
}

typedef struct {
    cpu_type_t cputype;
    uint32_t offset;
    uint32_t size;
    uint32_t align;
    cpu_subtype_t cpusubtype;
} fat_entry_t;

/* Writes a Fat header + table; all fields big-endian, as on disk. */
static void write_fat(uint8_t *buf, bool is_64, const fat_entry_t *entries, uint32_t count) {
    struct fat_header fh;
    fh.magic = OSSwapHostToBigInt32(is_64 ? FAT_MAGIC_64 : FAT_MAGIC);
    fh.nfat_arch = OSSwapHostToBigInt32(count);
    memcpy(buf, &fh, sizeof(fh));

    size_t off = sizeof(fh);
    for (uint32_t i = 0; i < count; ++i) {
        if (is_64) {
            struct fat_arch_64 fa;
            memset(&fa, 0, sizeof(fa));
            fa.cputype = (cpu_type_t)OSSwapHostToBigInt32((uint32_t)entries[i].cputype);
            fa.cpusubtype = (cpu_subtype_t)OSSwapHostToBigInt32((uint32_t)entries[i].cpusubtype);
            fa.offset = OSSwapHostToBigInt64((uint64_t)entries[i].offset);
            fa.size = OSSwapHostToBigInt64((uint64_t)entries[i].size);
            fa.align = OSSwapHostToBigInt32(entries[i].align);
            memcpy(buf + off, &fa, sizeof(fa));
            off += sizeof(fa);
        } else {
            struct fat_arch fa;
            memset(&fa, 0, sizeof(fa));
            fa.cputype = (cpu_type_t)OSSwapHostToBigInt32((uint32_t)entries[i].cputype);
            fa.cpusubtype = (cpu_subtype_t)OSSwapHostToBigInt32((uint32_t)entries[i].cpusubtype);
            fa.offset = OSSwapHostToBigInt32(entries[i].offset);
            fa.size = OSSwapHostToBigInt32(entries[i].size);
            fa.align = OSSwapHostToBigInt32(entries[i].align);
            memcpy(buf + off, &fa, sizeof(fa));
            off += sizeof(fa);
        }
    }
}

#define FAT_BUF_SIZE 0x3000U
static uint8_t g_fat[FAT_BUF_SIZE];

/* ---------- Basic input checks ---------- */

static void test_truncated_and_invalid(void) {
    uint8_t tiny[2] = { 0xCF, 0xFA };
    EXPECT_EQ(mi_inspect_buffer(NULL, 0, NULL, NULL, NULL), MI_ERR_INVALID_ARG, "NULL buffer");
    EXPECT_EQ(mi_inspect_buffer(tiny, 0, NULL, NULL, NULL), MI_ERR_TRUNCATED, "empty buffer");
    EXPECT_EQ(mi_inspect_buffer(tiny, sizeof(tiny), NULL, NULL, NULL), MI_ERR_TRUNCATED, "2-byte buffer");

    const uint8_t not_macho[16] = "NOT_A_MACHO_BIN";
    EXPECT_EQ(mi_inspect_buffer(not_macho, sizeof(not_macho), NULL, NULL, NULL),
              MI_ERR_NOT_MACHO,
              "non-Mach-O magic");

    uint32_t magic32 = MH_MAGIC;
    EXPECT_EQ(mi_inspect_buffer((const uint8_t *)&magic32, sizeof(magic32), NULL, NULL, NULL),
              MI_ERR_UNSUPPORTED,
              "32-bit Mach-O rejected as unsupported");

    uint32_t magic64 = MH_MAGIC_64;
    EXPECT_EQ(mi_inspect_buffer((const uint8_t *)&magic64, sizeof(magic64), NULL, NULL, NULL),
              MI_ERR_TRUNCATED,
              "64-bit magic with no room for a header is truncated");
}

static void test_valid_synthetic_macho64(void) {
    uint8_t buf[FIXTURE_SIZE];
    macho_spec_t spec = default_spec();
    build_macho64(buf, &spec);

    mi_summary_t summary;
    mi_status_t st = mi_inspect_buffer(buf, sizeof(buf), NULL, NULL, &summary);
    EXPECT_EQ(st, MI_OK, "valid synthetic 64-bit Mach-O");
    EXPECT_EQ(summary.slice_count, 1, "summary slice_count == 1");
    EXPECT_EQ(summary.signed_slice_count, 1, "summary signed_slice_count == 1");
    EXPECT_EQ(summary.segment_count, 1, "summary segment_count == 1");
    EXPECT_EQ(summary.dylib_count, 1, "summary dylib_count == 1");
    EXPECT_EQ(summary.has_code_signature, true, "summary has_code_signature == true");
}

/* ---------- Output tests ---------- */

static void test_output_section_order(void) {
    uint8_t buf[FIXTURE_SIZE];
    macho_spec_t spec = default_spec();
    build_macho64(buf, &spec);

    EXPECT_EQ(inspect_capture(buf, sizeof(buf), NULL, NULL), MI_OK, "order: inspect ok");
    EXPECT_TRUE(appears_before("Header:", "Segments:"), "order: Header before Segments");
    EXPECT_TRUE(appears_before("Segments:", "Linked Dylibs:"), "order: Segments before Linked Dylibs");
    EXPECT_TRUE(appears_before("Linked Dylibs:", "Metadata:"), "order: Linked Dylibs before Metadata");
    EXPECT_TRUE(appears_before("/usr/lib/libSystem.B.dylib", "Metadata:"), "order: dylib line before Metadata");
    EXPECT_TRUE(appears_before("Metadata:", "Code Signature:"), "order: Code Signature under Metadata");
    EXPECT_CONTAINS("Code Signature: present (unverified, offset=0x300, size=64 bytes)",
                    "code signature line is labelled unverified");
    EXPECT_CONTAINS("Build Version:  platform=macOS, minos=15.0.0, sdk=27.0.0", "build version line");
    EXPECT_CONTAINS("Flags:       0x00200001 [NOUNDEFS PIE]", "flags line");
}

static void test_output_filters(void) {
    uint8_t buf[FIXTURE_SIZE];
    macho_spec_t spec = default_spec();
    build_macho64(buf, &spec);

    mi_options_t only_dylibs = { false, false, true, false, false };
    EXPECT_EQ(inspect_capture(buf, sizeof(buf), &only_dylibs, NULL), MI_OK, "filter: inspect ok");
    EXPECT_CONTAINS("Linked Dylibs:", "filter --dylibs shows dylibs");
    EXPECT_NOT_CONTAINS("Header:", "filter --dylibs hides header");
    EXPECT_NOT_CONTAINS("Segments:", "filter --dylibs hides segments");
    EXPECT_NOT_CONTAINS("Metadata:", "filter --dylibs hides metadata");

    mi_options_t only_meta = { false, false, false, true, false };
    EXPECT_EQ(inspect_capture(buf, sizeof(buf), &only_meta, NULL), MI_OK, "filter: metadata ok");
    EXPECT_CONTAINS("Code Signature:", "filter --metadata shows code signature");
    EXPECT_NOT_CONTAINS("Linked Dylibs:", "filter --metadata hides dylibs");
}

static void test_output_full_width_segname(void) {
    uint8_t buf[FIXTURE_SIZE];
    macho_spec_t spec = default_spec();
    spec.segname = "ABCDEFGHIJKLMNOP"; /* exactly 16 bytes, no NUL */
    spec.segname_len = 16U;
    build_macho64(buf, &spec);

    EXPECT_EQ(inspect_capture(buf, sizeof(buf), NULL, NULL), MI_OK, "16-byte segname: inspect ok");
    EXPECT_CONTAINS("  ABCDEFGHIJKLMNOP vm=0x0000000100000000", "16-byte segname printed exactly");
}

static void test_output_escapes_control_bytes(void) {
    uint8_t buf[FIXTURE_SIZE];
    macho_spec_t spec = default_spec();
    spec.segname = "__T\x1b[2J";
    spec.segname_len = 8U;
    spec.dylib_path = "/tmp/\x1b[31mevil\x7f\x80.dylib";
    build_macho64(buf, &spec);

    EXPECT_EQ(inspect_capture(buf, sizeof(buf), NULL, NULL), MI_OK, "escape: inspect ok");
    EXPECT_CONTAINS("__T\\x1b[2J", "escape: segname ESC shown as \\x1b");
    EXPECT_CONTAINS("/tmp/\\x1b[31mevil\\x7f\\x80.dylib", "escape: dylib path escaped");
    EXPECT_NOT_CONTAINS("\x1b", "escape: no raw ESC byte in output");
    EXPECT_NOT_CONTAINS("\x7f", "escape: no raw DEL byte in output");
}

static void test_output_arm64e(void) {
    uint8_t buf[FIXTURE_SIZE];
    macho_spec_t spec = default_spec();
    /* 0x80000002 = CPU_SUBTYPE_ARM64E | CPU_SUBTYPE_PTRAUTH_ABI, ptrauth version 0 */
    spec.cpusubtype = (cpu_subtype_t)0x80000002U;
    build_macho64(buf, &spec);
    EXPECT_EQ(inspect_capture(buf, sizeof(buf), NULL, NULL), MI_OK, "arm64e: inspect ok");
    EXPECT_CONTAINS("CPU:         ARM64 (ARM64E, ptrauth ABI v0, subtype=0x80000002)", "arm64e v0 output");

    spec.cpusubtype = (cpu_subtype_t)0x81000002U; /* ptrauth version 1 */
    build_macho64(buf, &spec);
    EXPECT_EQ(inspect_capture(buf, sizeof(buf), NULL, NULL), MI_OK, "arm64e v1: inspect ok");
    EXPECT_CONTAINS("ARM64 (ARM64E, ptrauth ABI v1, subtype=0x81000002)", "arm64e v1 output");

    spec.cpusubtype = CPU_SUBTYPE_ARM64E; /* no PTRAUTH_ABI bit: no version printed */
    build_macho64(buf, &spec);
    EXPECT_EQ(inspect_capture(buf, sizeof(buf), NULL, NULL), MI_OK, "plain arm64e: inspect ok");
    EXPECT_CONTAINS("ARM64 (ARM64E, subtype=0x00000002)", "plain arm64e output");

#ifdef CPU_SUBTYPE_ARM64E_X1
    spec.cpusubtype = CPU_SUBTYPE_ARM64E_X1;
    build_macho64(buf, &spec);
    EXPECT_EQ(inspect_capture(buf, sizeof(buf), NULL, NULL), MI_OK, "arm64e_x1: inspect ok");
    EXPECT_CONTAINS("ARM64 (ARM64E_X1", "arm64e_x1 output");
#else
    printf("NOTE: CPU_SUBTYPE_ARM64E_X1 not in this SDK; ARM64E_X1 test skipped\n");
#endif
}

static void test_output_flags(void) {
    uint8_t buf[512];
    struct uuid_command u;
    memset(&u, 0, sizeof(u));
    u.cmd = LC_UUID;
    u.cmdsize = (uint32_t)sizeof(u);

    build_one_cmd(buf, &u, sizeof(u), (uint32_t)sizeof(u), 0U);
    EXPECT_EQ(inspect_capture(buf, sizeof(buf), NULL, NULL), MI_OK, "flags 0: inspect ok");
    EXPECT_CONTAINS("[NONE]", "flags 0 prints NONE");

    build_one_cmd(buf, &u, sizeof(u), (uint32_t)sizeof(u), MH_PIE | 0x40000000U);
    EXPECT_EQ(inspect_capture(buf, sizeof(buf), NULL, NULL), MI_OK, "unknown flag: inspect ok");
    EXPECT_CONTAINS("[PIE UNKNOWN(0x40000000)]", "unmapped flag bits print UNKNOWN");
}

static void test_output_dylib_kinds(void) {
    uint8_t buf[512];
    uint8_t cmd[128];

    size_t n = write_dylib_cmd(cmd, LC_ID_DYLIB, "/usr/lib/libMine.dylib");
    build_one_cmd(buf, cmd, n, (uint32_t)n, 0U);
    EXPECT_EQ(inspect_capture(buf, sizeof(buf), NULL, NULL), MI_OK, "LC_ID_DYLIB ok");
    EXPECT_CONTAINS("[ID      ] /usr/lib/libMine.dylib", "LC_ID_DYLIB printed");

    n = write_dylib_cmd(cmd, LC_LOAD_UPWARD_DYLIB, "/usr/lib/libUp.dylib");
    build_one_cmd(buf, cmd, n, (uint32_t)n, 0U);
    EXPECT_EQ(inspect_capture(buf, sizeof(buf), NULL, NULL), MI_OK, "LC_LOAD_UPWARD_DYLIB ok");
    EXPECT_CONTAINS("[UPWARD  ] /usr/lib/libUp.dylib", "LC_LOAD_UPWARD_DYLIB printed");
}

#ifdef DYLIB_USE_MARKER
static void test_dylib_use_command(void) {
    uint8_t buf[512];
    uint8_t cmd[64];
    const char *path = "/usr/lib/libNew.dylib";
    size_t size = (sizeof(struct dylib_use_command) + strlen(path) + 1U + 7U) & ~(size_t)7U;

    struct dylib_use_command use;
    memset(&use, 0, sizeof(use));
    use.cmd = LC_LOAD_DYLIB;
    use.cmdsize = (uint32_t)size;
    use.nameoff = (uint32_t)sizeof(use);
    use.marker = DYLIB_USE_MARKER;
    use.current_version = (2U << 16U);
    use.compat_version = (1U << 16U);
    use.flags = DYLIB_USE_WEAK_LINK | DYLIB_USE_DELAYED_INIT;
    memset(cmd, 0, sizeof(cmd));
    memcpy(cmd, &use, sizeof(use));
    memcpy(cmd + sizeof(use), path, strlen(path) + 1U);

    build_one_cmd(buf, cmd, size, (uint32_t)size, 0U);
    EXPECT_EQ(inspect_capture(buf, sizeof(buf), NULL, NULL), MI_OK, "dylib_use_command ok");
    EXPECT_CONTAINS("/usr/lib/libNew.dylib (compat 1.0.0, current 2.0.0) use-flags=[WEAK_LINK DELAYED_INIT]",
                    "dylib_use_command versions and flags decoded");

    /* Marker present but cmdsize too small for the 28-byte struct. */
    use.cmdsize = 24U;
    memcpy(cmd, &use, sizeof(use));
    build_one_cmd(buf, cmd, 24U, 24U, 0U);
    EXPECT_EQ(mi_inspect_buffer(buf, sizeof(buf), NULL, NULL, NULL), MI_ERR_MALFORMED,
              "truncated dylib_use_command rejected");
}
#endif

/* ---------- Load-command validation ---------- */

static void test_malformed_zero_cmdsize(void) {
    uint8_t buf[512];
    /* Load command has cmdsize == 0 -> must return MI_ERR_MALFORMED, never loop forever. */
    struct load_command lc = { .cmd = LC_UUID, .cmdsize = 0U };
    build_one_cmd(buf, &lc, sizeof(lc), 32U, 0U);
    EXPECT_EQ(mi_inspect_buffer(buf, sizeof(buf), NULL, NULL, NULL), MI_ERR_MALFORMED,
              "zero cmdsize rejected safely");
}

static void test_malformed_unterminated_dylib(void) {
    uint8_t buf[512];
    uint8_t cmd[40];
    memset(cmd, 'A', sizeof(cmd)); /* no NUL terminator anywhere */
    struct dylib_command dylib;
    memset(&dylib, 0, sizeof(dylib));
    dylib.cmd = LC_LOAD_DYLIB;
    dylib.cmdsize = 40U;
    dylib.dylib.name.offset = (uint32_t)sizeof(struct dylib_command);
    memcpy(cmd, &dylib, sizeof(dylib));

    build_one_cmd(buf, cmd, sizeof(cmd), 40U, 0U);
    EXPECT_EQ(mi_inspect_buffer(buf, sizeof(buf), NULL, NULL, NULL), MI_ERR_MALFORMED,
              "unterminated dylib path rejected safely");
}

static void test_malformed_misaligned_cmdsize(void) {
    uint8_t buf[512];
    uint8_t cmd[32];
    memset(cmd, 0, sizeof(cmd));
    struct uuid_command u;
    memset(&u, 0, sizeof(u));
    u.cmd = LC_UUID;
    u.cmdsize = 28U; /* big enough, but not a multiple of 8 */
    memcpy(cmd, &u, sizeof(u));

    build_one_cmd(buf, cmd, 28U, 28U, 0U);
    EXPECT_EQ(mi_inspect_buffer(buf, sizeof(buf), NULL, NULL, NULL), MI_ERR_MALFORMED,
              "misaligned cmdsize rejected");
}

static void test_malformed_sizeofcmds_mismatch(void) {
    uint8_t buf[512];
    struct uuid_command u;
    memset(&u, 0, sizeof(u));
    u.cmd = LC_UUID;
    u.cmdsize = (uint32_t)sizeof(u);

    /* sizeofcmds says 32 bytes but the only command uses 24. */
    build_one_cmd(buf, &u, sizeof(u), 32U, 0U);
    EXPECT_EQ(mi_inspect_buffer(buf, sizeof(buf), NULL, NULL, NULL), MI_ERR_MALFORMED,
              "commands that do not fill sizeofcmds rejected");
}

static void test_malformed_nsects_overflow(void) {
    uint8_t buf[512];
    struct segment_command_64 seg;
    memset(&seg, 0, sizeof(seg));
    seg.cmd = LC_SEGMENT_64;
    seg.cmdsize = (uint32_t)sizeof(seg); /* room for zero sections */
    seg.nsects = 1U;

    build_one_cmd(buf, &seg, sizeof(seg), (uint32_t)sizeof(seg), 0U);
    EXPECT_EQ(mi_inspect_buffer(buf, sizeof(buf), NULL, NULL, NULL), MI_ERR_MALFORMED,
              "nsects larger than cmdsize allows rejected");
}

static void test_segment_filesize_bounds(void) {
    uint8_t buf[512];
    struct segment_command_64 seg;
    memset(&seg, 0, sizeof(seg));
    seg.cmd = LC_SEGMENT_64;
    seg.cmdsize = (uint32_t)sizeof(seg);
    seg.fileoff = 0ULL;
    seg.filesize = 0x4000ULL; /* larger than the 512-byte buffer */

    build_one_cmd(buf, &seg, sizeof(seg), (uint32_t)sizeof(seg), 0U);
    EXPECT_EQ(mi_inspect_buffer(buf, sizeof(buf), NULL, NULL, NULL), MI_ERR_MALFORMED,
              "segment file range past end of file rejected");

    build_one_cmd(buf, &seg, sizeof(seg), (uint32_t)sizeof(seg), MH_DYLIB_IN_CACHE);
    EXPECT_EQ(mi_inspect_buffer(buf, sizeof(buf), NULL, NULL, NULL), MI_OK,
              "MH_DYLIB_IN_CACHE skips segment file range check");
}

static void test_malformed_ntools_overflow(void) {
    uint8_t buf[512];
    struct build_version_command bv;
    memset(&bv, 0, sizeof(bv));
    bv.cmd = LC_BUILD_VERSION;
    bv.cmdsize = (uint32_t)sizeof(bv); /* room for zero tools */
    bv.ntools = 5U;

    build_one_cmd(buf, &bv, sizeof(bv), (uint32_t)sizeof(bv), 0U);
    EXPECT_EQ(mi_inspect_buffer(buf, sizeof(buf), NULL, NULL, NULL), MI_ERR_MALFORMED,
              "ntools larger than cmdsize allows rejected");
}

static void test_malformed_code_signature(void) {
    uint8_t buf[512];
    struct linkedit_data_command sig;
    memset(&sig, 0, sizeof(sig));
    sig.cmd = LC_CODE_SIGNATURE;
    sig.cmdsize = (uint32_t)sizeof(sig);

    sig.dataoff = 256U;
    sig.datasize = 0U;
    build_one_cmd(buf, &sig, sizeof(sig), (uint32_t)sizeof(sig), 0U);
    EXPECT_EQ(mi_inspect_buffer(buf, sizeof(buf), NULL, NULL, NULL), MI_ERR_MALFORMED,
              "empty code signature rejected");

    sig.dataoff = 8U; /* inside the header/load commands */
    sig.datasize = 16U;
    build_one_cmd(buf, &sig, sizeof(sig), (uint32_t)sizeof(sig), 0U);
    EXPECT_EQ(mi_inspect_buffer(buf, sizeof(buf), NULL, NULL, NULL), MI_ERR_MALFORMED,
              "code signature overlapping load commands rejected");

    sig.dataoff = 500U;
    sig.datasize = 64U; /* runs past the 512-byte buffer */
    build_one_cmd(buf, &sig, sizeof(sig), (uint32_t)sizeof(sig), 0U);
    EXPECT_EQ(mi_inspect_buffer(buf, sizeof(buf), NULL, NULL, NULL), MI_ERR_MALFORMED,
              "code signature past end of file rejected");
}

static void test_error_writes_nothing(void) {
    uint8_t buf[FIXTURE_SIZE];
    macho_spec_t spec = default_spec();
    build_macho64(buf, &spec);
    /* Break the LAST load command (build version) so earlier ones would have printed. */
    struct mach_header_64 hdr;
    memcpy(&hdr, buf, sizeof(hdr));
    size_t bv_off = sizeof(hdr) + hdr.sizeofcmds - sizeof(struct build_version_command);
    struct build_version_command bv;
    memcpy(&bv, buf + bv_off, sizeof(bv));
    bv.ntools = 99U;
    memcpy(buf + bv_off, &bv, sizeof(bv));

    mi_summary_t summary;
    memset(&summary, 0xFF, sizeof(summary));
    EXPECT_EQ(inspect_capture(buf, sizeof(buf), NULL, &summary), MI_ERR_MALFORMED, "late error detected");
    EXPECT_EQ(strlen(g_text), 0, "late error: nothing printed");
    EXPECT_EQ(summary.slice_count, 0, "late error: summary zeroed");
    EXPECT_EQ(summary.has_code_signature, false, "late error: has_code_signature false");
}

/* ---------- Fat / Universal ---------- */

static void test_fat_multi_slice(void) {
    memset(g_fat, 0, sizeof(g_fat));
    macho_spec_t arm = default_spec();
    macho_spec_t x86 = default_spec();
    x86.cputype = CPU_TYPE_X86_64;
    x86.cpusubtype = CPU_SUBTYPE_X86_64_ALL;
    build_macho64(g_fat + 0x1000, &arm);
    build_macho64(g_fat + 0x2000, &x86);

    fat_entry_t entries[2] = {
        { CPU_TYPE_ARM64, 0x1000U, FIXTURE_SIZE, 12U, 0 },
        { CPU_TYPE_X86_64, 0x2000U, FIXTURE_SIZE, 12U, CPU_SUBTYPE_X86_64_ALL },
    };
    write_fat(g_fat, false, entries, 2U);

    mi_summary_t summary;
    EXPECT_EQ(inspect_capture(g_fat, sizeof(g_fat), NULL, &summary), MI_OK, "FAT_CIGAM 2-slice ok");
    EXPECT_EQ(summary.slice_count, 2, "fat: 2 slices inspected");
    EXPECT_EQ(summary.signed_slice_count, 2, "fat: 2 slices signed");
    EXPECT_EQ(summary.has_code_signature, true, "fat: every slice signed");
    EXPECT_CONTAINS("Container: Universal (Fat) binary with 2 slice(s)", "fat container line");
    EXPECT_CONTAINS("--- Slice 1/2: ARM64 (ALL, subtype=0x00000000), offset=0x1000", "fat slice 1 banner");
    EXPECT_CONTAINS("--- Slice 2/2: X86_64 (ALL, subtype=0x00000003), offset=0x2000", "fat slice 2 banner");

    /* Strip the signature from slice 2: the file is no longer fully signed. */
    struct mach_header_64 hdr;
    memcpy(&hdr, g_fat + 0x2000, sizeof(hdr));
    size_t sig_off = 0x2000U + sizeof(hdr) + sizeof(struct segment_command_64);
    struct load_command lc;
    memcpy(&lc, g_fat + sig_off, sizeof(lc));
    lc.cmd = LC_DATA_IN_CODE; /* same layout, but not a signature */
    memcpy(g_fat + sig_off, &lc, sizeof(lc));
    EXPECT_EQ(mi_inspect_buffer(g_fat, sizeof(g_fat), NULL, NULL, &summary), MI_OK, "fat partly signed ok");
    EXPECT_EQ(summary.signed_slice_count, 1, "fat: 1 of 2 slices signed");
    EXPECT_EQ(summary.has_code_signature, false, "fat: has_code_signature needs every slice");
}

static void test_fat64(void) {
    memset(g_fat, 0, sizeof(g_fat));
    macho_spec_t arm = default_spec();
    build_macho64(g_fat + 0x1000, &arm);
    fat_entry_t entries[1] = { { CPU_TYPE_ARM64, 0x1000U, FIXTURE_SIZE, 12U, 0 } };
    write_fat(g_fat, true, entries, 1U);

    mi_summary_t summary;
    EXPECT_EQ(inspect_capture(g_fat, sizeof(g_fat), NULL, &summary), MI_OK, "FAT_CIGAM_64 ok");
    EXPECT_EQ(summary.slice_count, 1, "fat64: 1 slice");
    EXPECT_CONTAINS("Universal (Fat64)", "fat64 container line");
}

static void test_fat_rejects(void) {
    macho_spec_t arm = default_spec();

    /* Overlapping slices (both point at the same Mach-O). */
    memset(g_fat, 0, sizeof(g_fat));
    build_macho64(g_fat + 0x1000, &arm);
    fat_entry_t same[2] = {
        { CPU_TYPE_ARM64, 0x1000U, FIXTURE_SIZE, 12U, 0 },
        { CPU_TYPE_ARM64, 0x1200U, FIXTURE_SIZE, 9U, 0 },
    };
    write_fat(g_fat, false, same, 2U);
    EXPECT_EQ(inspect_capture(g_fat, sizeof(g_fat), NULL, NULL), MI_ERR_MALFORMED, "overlapping slices rejected");
    EXPECT_EQ(strlen(g_text), 0, "overlapping slices: nothing printed");

    /* Slice starting inside the Fat header/table. */
    fat_entry_t inside[1] = { { CPU_TYPE_ARM64, 0U, FIXTURE_SIZE, 0U, 0 } };
    write_fat(g_fat, false, inside, 1U);
    EXPECT_EQ(mi_inspect_buffer(g_fat, sizeof(g_fat), NULL, NULL, NULL), MI_ERR_MALFORMED,
              "slice inside Fat table rejected");

    /* Alignment exponent > 31. */
    fat_entry_t bad_align[1] = { { CPU_TYPE_ARM64, 0x1000U, FIXTURE_SIZE, 32U, 0 } };
    write_fat(g_fat, false, bad_align, 1U);
    EXPECT_EQ(mi_inspect_buffer(g_fat, sizeof(g_fat), NULL, NULL, NULL), MI_ERR_MALFORMED,
              "fat align > 31 rejected");

    /* Fat table cputype disagrees with the slice header. */
    fat_entry_t mismatch[1] = { { CPU_TYPE_X86_64, 0x1000U, FIXTURE_SIZE, 12U, 0 } };
    write_fat(g_fat, false, mismatch, 1U);
    EXPECT_EQ(mi_inspect_buffer(g_fat, sizeof(g_fat), NULL, NULL, NULL), MI_ERR_MALFORMED,
              "fat cputype mismatch rejected");

    /* Slice that is not Mach-O at all. */
    memcpy(g_fat + 0x2000, "GARBAGE!", 8U);
    fat_entry_t garbage[1] = { { CPU_TYPE_ARM64, 0x2000U, 64U, 12U, 0 } };
    write_fat(g_fat, false, garbage, 1U);
    EXPECT_EQ(inspect_capture(g_fat, sizeof(g_fat), NULL, NULL), MI_ERR_MALFORMED, "garbage slice rejected");
    EXPECT_EQ(strlen(g_text), 0, "garbage slice: nothing printed");
}

static void test_fat_out_of_bounds_slice(void) {
    uint8_t buf[64];
    memset(buf, 0, sizeof(buf));
    fat_entry_t entries[1] = { { CPU_TYPE_ARM64, 0xFFFF0000U, 0x00020000U, 0U, 0 } }; /* would wrap 32-bit math */
    write_fat(buf, false, entries, 1U);
    EXPECT_EQ(mi_inspect_buffer(buf, sizeof(buf), NULL, NULL, NULL), MI_ERR_MALFORMED,
              "fat slice out-of-bounds/overflow rejected safely");
}

static void test_fat_mixed_32_64(void) {
    memset(g_fat, 0, sizeof(g_fat));
    struct mach_header h32;
    memset(&h32, 0, sizeof(h32));
    h32.magic = MH_MAGIC;
    h32.cputype = CPU_TYPE_ARM;
    memcpy(g_fat + 0x1000, &h32, sizeof(h32));
    macho_spec_t arm = default_spec();
    build_macho64(g_fat + 0x2000, &arm);

    fat_entry_t entries[2] = {
        { CPU_TYPE_ARM, 0x1000U, FIXTURE_SIZE, 12U, 0 },
        { CPU_TYPE_ARM64, 0x2000U, FIXTURE_SIZE, 12U, 0 },
    };
    write_fat(g_fat, false, entries, 2U);

    mi_summary_t summary;
    EXPECT_EQ(inspect_capture(g_fat, sizeof(g_fat), NULL, &summary), MI_OK, "mixed 32/64 fat ok");
    EXPECT_EQ(summary.slice_count, 1, "mixed fat: only the 64-bit slice inspected");
    EXPECT_CONTAINS("Skipped: 32-bit", "mixed fat: 32-bit slice noted as skipped");
    EXPECT_CONTAINS("--- Slice 2/2: ARM64", "mixed fat: 64-bit slice still printed");

    /* Only 32-bit slices: nothing inspectable. */
    write_fat(g_fat, false, entries, 1U);
    EXPECT_EQ(inspect_capture(g_fat, sizeof(g_fat), NULL, NULL), MI_ERR_UNSUPPORTED, "32-bit-only fat unsupported");
    EXPECT_EQ(strlen(g_text), 0, "32-bit-only fat: nothing printed");
}

static void test_fat_magic_byte_order(void) {
    /* Java class file: CA FE BA BE, minor 0, major 65 (Java 21) -> "nfat" = 65. */
    uint8_t java21[64] = { 0xCA, 0xFE, 0xBA, 0xBE, 0x00, 0x00, 0x00, 0x41 };
    EXPECT_EQ(inspect_capture(java21, sizeof(java21), NULL, NULL), MI_ERR_NOT_MACHO, "Java 21 .class not Mach-O");
    EXPECT_EQ(strlen(g_text), 0, "Java 21 .class: nothing printed");

    /* Java 8 (major 52) fits the 1..64 range, but its "table" does not fit the file. */
    uint8_t java8[64] = { 0xCA, 0xFE, 0xBA, 0xBE, 0x00, 0x00, 0x00, 0x34 };
    EXPECT_EQ(inspect_capture(java8, sizeof(java8), NULL, NULL), MI_ERR_MALFORMED, "Java 8 .class rejected");
    EXPECT_EQ(strlen(g_text), 0, "Java 8 .class: nothing printed");

    /* Fat magic written little-endian (bytes BE BA FE CA) is not a real Fat header. */
    uint8_t bogus[64];
    memset(bogus, 0, sizeof(bogus));
    const uint8_t le_magic[4] = { 0xBE, 0xBA, 0xFE, 0xCA };
    memcpy(bogus, le_magic, sizeof(le_magic));
    EXPECT_EQ(mi_inspect_buffer(bogus, sizeof(bogus), NULL, NULL, NULL), MI_ERR_NOT_MACHO,
              "little-endian Fat magic rejected");
}

/* ---------- Files ---------- */

static void test_files(void) {
    /* A valid fixture written to a temporary file. */
    char path[] = "/tmp/mi_test_XXXXXX";
    int fd = mkstemp(path);
    EXPECT_TRUE(fd >= 0, "mkstemp works");
    if (fd >= 0) {
        uint8_t buf[FIXTURE_SIZE];
        macho_spec_t spec = default_spec();
        build_macho64(buf, &spec);
        EXPECT_EQ(write(fd, buf, sizeof(buf)), (long long)sizeof(buf), "fixture written");
        close(fd);
        mi_summary_t summary;
        EXPECT_EQ(mi_inspect_file(path, NULL, NULL, &summary), MI_OK, "inspect fixture file");
        EXPECT_EQ(summary.dylib_count, 1, "fixture file dylib_count == 1");
        unlink(path);
    }

    EXPECT_EQ(mi_inspect_file("/tmp", NULL, NULL, NULL), MI_ERR_IO, "directory rejected as non-regular file");
    EXPECT_EQ(mi_inspect_file("/nonexistent/mi_test", NULL, NULL, NULL), MI_ERR_IO, "missing file rejected");
    EXPECT_EQ(mi_inspect_file("", NULL, NULL, NULL), MI_ERR_INVALID_ARG, "empty path rejected");

    /* A FIFO with no writer must be rejected, not hang forever. */
    char fifo[64];
    snprintf(fifo, sizeof(fifo), "/tmp/mi_fifo_%ld", (long)getpid());
    unlink(fifo);
    if (mkfifo(fifo, 0600) == 0) {
        EXPECT_EQ(mi_inspect_file(fifo, NULL, NULL, NULL), MI_ERR_IO, "FIFO rejected without hanging");
        unlink(fifo);
    } else {
        fprintf(stderr, "FAIL: mkfifo failed\n");
        g_failed++;
    }
}

static void test_real_system_binary(void) {
    mi_summary_t summary;
    mi_status_t st = mi_inspect_file("/usr/bin/true", NULL, NULL, &summary);
    EXPECT_EQ(st, MI_OK, "inspect /usr/bin/true succeeds");
    EXPECT_EQ(summary.slice_count >= 1U, true, "/usr/bin/true has >= 1 slice");
    EXPECT_EQ(summary.segment_count >= 1U, true, "/usr/bin/true has >= 1 segment");
    EXPECT_EQ(summary.dylib_count >= 1U, true, "/usr/bin/true links >= 1 dylib");
    EXPECT_EQ(summary.has_code_signature, true, "/usr/bin/true has code signature");
}

/* ---------- Code signature (SuperBlob) tests ---------- */

static void put_be32(uint8_t *dst, uint32_t value) {
    uint32_t be = OSSwapHostToBigInt32(value);
    memcpy(dst, &be, sizeof(be));
}

typedef struct {
    uint32_t version; /* CodeDirectory version */
    const char *ident;
    const char *team; /* only written for version >= 0x20200 */
    const uint8_t *xml; /* NULL: no entitlements blob */
    size_t xml_len;
} sig_spec_t;

#define SB_INDEX_END_2 28U /* 12-byte header + two 8-byte BlobIndex entries */
#define SB_CD_OFFSET SB_INDEX_END_2

/* Builds [SuperBlob | CodeDirectory | optional Entitlements] with big-endian fields. Returns its length. */
static size_t build_superblob(uint8_t *out, const sig_spec_t *spec) {
    uint32_t count = (spec->xml != NULL) ? 2U : 1U;
    size_t index_end = 12U + (size_t)count * 8U;
    size_t header = (spec->version >= 0x20200U) ? 52U : (spec->version >= 0x20100U) ? 48U : 44U;
    size_t ident_len = strlen(spec->ident) + 1U;
    size_t team_len = (spec->version >= 0x20200U && spec->team != NULL) ? strlen(spec->team) + 1U : 0U;
    size_t cd_len = header + ident_len + team_len + 64U; /* 2 SHA-256 page hashes */

    uint8_t *cd = out + index_end;
    memset(out, 0, index_end + cd_len);
    put_be32(cd + 0, 0xfade0c02U);
    put_be32(cd + 4, (uint32_t)cd_len);
    put_be32(cd + 8, spec->version);
    put_be32(cd + 12, 0x20002U); /* ADHOC | LINKER_SIGNED */
    put_be32(cd + 16, (uint32_t)(header + ident_len + team_len)); /* hashOffset */
    put_be32(cd + 20, (uint32_t)header);                           /* identOffset */
    put_be32(cd + 28, 2U);                                         /* nCodeSlots */
    put_be32(cd + 32, 0x2000U);                                    /* codeLimit */
    cd[36] = 32U;                                                  /* hashSize */
    cd[37] = 2U;                                                   /* SHA256 */
    cd[39] = 12U;                                                  /* 4096-byte pages */
    memcpy(cd + header, spec->ident, ident_len);
    if (team_len > 0U) {
        put_be32(cd + 48, (uint32_t)(header + ident_len));
        memcpy(cd + header + ident_len, spec->team, team_len);
    }

    size_t total = index_end + cd_len;
    put_be32(out + 12, 0U);                   /* slot: CodeDirectory */
    put_be32(out + 16, (uint32_t)index_end);
    if (spec->xml != NULL) {
        put_be32(out + 20, 5U);               /* slot: entitlements */
        put_be32(out + 24, (uint32_t)total);
        put_be32(out + total, 0xfade7171U);
        put_be32(out + total + 4, (uint32_t)(8U + spec->xml_len));
        memcpy(out + total + 8, spec->xml, spec->xml_len);
        total += 8U + spec->xml_len;
    }
    put_be32(out + 0, 0xfade0cc0U);
    put_be32(out + 4, (uint32_t)total);
    put_be32(out + 8, count);
    return total;
}

/* Builds a valid Mach-O whose LC_CODE_SIGNATURE points at `sb` placed right after the 1024-byte fixture. */
static size_t build_signed_macho(uint8_t *buf, const uint8_t *sb, size_t sb_len) {
    macho_spec_t spec = default_spec();
    memset(buf, 0, FIXTURE_SIZE + sb_len);
    build_macho64(buf, &spec);
    struct linkedit_data_command sig;
    size_t sig_off = sizeof(struct mach_header_64) + sizeof(struct segment_command_64);
    memcpy(&sig, buf + sig_off, sizeof(sig));
    sig.dataoff = FIXTURE_SIZE;
    sig.datasize = (uint32_t)sb_len;
    memcpy(buf + sig_off, &sig, sizeof(sig));
    memcpy(buf + FIXTURE_SIZE, sb, sb_len);
    return FIXTURE_SIZE + sb_len;
}

static const uint8_t k_xml[] =
    "<?xml version=\"1.0\"?>\n<plist version=\"1.0\"><dict>\n\t<key>get-task-allow</key><true/>\n</dict></plist>\n";

static void test_superblob_valid(void) {
    uint8_t sb[512], buf[2048];
    sig_spec_t spec = { 0x20400U, "com.example.test", "TEAM123456", k_xml, sizeof(k_xml) - 1U };
    size_t sb_len = build_superblob(sb, &spec);
    size_t len = build_signed_macho(buf, sb, sb_len);

    mi_summary_t summary;
    mi_options_t def = mi_default_options();
    EXPECT_EQ(inspect_capture(buf, len, &def, &summary), MI_OK, "superblob: valid inspects ok");
    EXPECT_EQ(summary.codedirectory_count, 1, "superblob: one CodeDirectory counted");
    EXPECT_EQ(summary.entitlements_count, 1, "superblob: one entitlements blob counted");
    EXPECT_CONTAINS("CodeDirectory (unverified): version=0x20400", "superblob: CodeDirectory summary printed");
    EXPECT_CONTAINS("flags=0x20002 [ADHOC LINKER_SIGNED]", "superblob: flags named");
    EXPECT_CONTAINS("identifier=\"com.example.test\"", "superblob: identifier printed");
    EXPECT_CONTAINS("team=\"TEAM123456\"", "superblob: team ID printed");
    EXPECT_CONTAINS("hash=SHA256 (type 2, 32 bytes), page size=4096 bytes", "superblob: hash type and page size");
    EXPECT_CONTAINS("code slots=2", "superblob: code slot count");
    EXPECT_CONTAINS("Entitlements (unverified): present", "superblob: entitlements noted in metadata");
    EXPECT_NOT_CONTAINS("<plist", "superblob: default output omits entitlements XML");
    EXPECT_NOT_CONTAINS("Entitlements:\n", "superblob: default output has no Entitlements section");

    mi_options_t only_ent = { false, false, false, false, true };
    EXPECT_EQ(inspect_capture(buf, len, &only_ent, NULL), MI_OK, "superblob: --entitlements ok");
    EXPECT_CONTAINS("Entitlements:\n", "superblob: Entitlements section header");
    EXPECT_CONTAINS("<key>get-task-allow</key><true/>", "superblob: entitlements XML printed");
    EXPECT_CONTAINS("\n\t<key>", "superblob: newline and tab kept in XML");
    EXPECT_NOT_CONTAINS("CodeDirectory", "superblob: --entitlements hides metadata");
}

static void test_superblob_old_version_no_team(void) {
    uint8_t sb[512], buf[2048];
    sig_spec_t spec = { 0x20100U, "old.id", "IGNORED", NULL, 0U };
    size_t sb_len = build_superblob(sb, &spec);
    size_t len = build_signed_macho(buf, sb, sb_len);

    mi_summary_t summary;
    EXPECT_EQ(inspect_capture(buf, len, NULL, &summary), MI_OK, "superblob: version 0x20100 ok");
    EXPECT_CONTAINS("identifier=\"old.id\", team=none", "superblob: no team before version 0x20200");
    EXPECT_EQ(summary.entitlements_count, 0, "superblob: no entitlements counted");

    mi_options_t only_ent = { false, false, false, false, true };
    EXPECT_EQ(inspect_capture(buf, len, &only_ent, NULL), MI_OK, "superblob: --entitlements without blob ok");
    EXPECT_CONTAINS("Entitlements: none", "superblob: reports missing entitlements");
}

static void test_superblob_unrecognized_magic(void) {
    uint8_t buf[FIXTURE_SIZE];
    macho_spec_t spec = default_spec();
    build_macho64(buf, &spec); /* signature blob is 64 zero bytes */
    EXPECT_EQ(inspect_capture(buf, sizeof(buf), NULL, NULL), MI_OK, "superblob: unknown magic is not an error");
    EXPECT_CONTAINS("unrecognized format", "superblob: unknown magic reported");
}

static void test_superblob_truncated(void) {
    uint8_t sb[512], buf[2048];
    sig_spec_t spec = { 0x20400U, "com.example.test", "TEAM123456", k_xml, sizeof(k_xml) - 1U };
    size_t sb_len = build_superblob(sb, &spec);
    size_t len;

    /* LC_CODE_SIGNATURE covers fewer bytes than the SuperBlob claims. */
    len = build_signed_macho(buf, sb, sb_len - 10U);
    EXPECT_EQ(mi_inspect_buffer(buf, len, NULL, NULL, NULL), MI_ERR_TRUNCATED, "superblob: length beyond signature range");

    /* Magic present but not even a full SuperBlob header. */
    len = build_signed_macho(buf, sb, 8U);
    EXPECT_EQ(mi_inspect_buffer(buf, len, NULL, NULL, NULL), MI_ERR_TRUNCATED, "superblob: shorter than header");

    /* The same failure prints nothing. */
    mi_options_t all = mi_default_options();
    all.show_entitlements = true;
    EXPECT_EQ(inspect_capture(buf, len, &all, NULL), MI_ERR_TRUNCATED, "superblob: truncated again");
    EXPECT_EQ(strlen(g_text), 0, "superblob: truncated prints nothing");
}

static void test_superblob_bad_offsets(void) {
    uint8_t sb[512], buf[2048];
    sig_spec_t spec = { 0x20400U, "com.example.test", "TEAM123456", k_xml, sizeof(k_xml) - 1U };
    size_t sb_len = build_superblob(sb, &spec);
    size_t len;

    put_be32(sb + 16, 0x1000000U); /* CodeDirectory offset far outside */
    len = build_signed_macho(buf, sb, sb_len);
    EXPECT_EQ(mi_inspect_buffer(buf, len, NULL, NULL, NULL), MI_ERR_MALFORMED, "superblob: blob offset out of range");

    put_be32(sb + 16, 0xFFFFFFFCU); /* offset + header would overflow 32 bits */
    len = build_signed_macho(buf, sb, sb_len);
    EXPECT_EQ(mi_inspect_buffer(buf, len, NULL, NULL, NULL), MI_ERR_MALFORMED, "superblob: blob offset near 2^32");

    put_be32(sb + 16, 4U); /* points into the SuperBlob header/index */
    len = build_signed_macho(buf, sb, sb_len);
    EXPECT_EQ(mi_inspect_buffer(buf, len, NULL, NULL, NULL), MI_ERR_MALFORMED, "superblob: blob offset inside index");

    sb_len = build_superblob(sb, &spec);
    put_be32(sb + SB_CD_OFFSET + 4, 0xFFFFFFFFU); /* CodeDirectory length */
    len = build_signed_macho(buf, sb, sb_len);
    EXPECT_EQ(mi_inspect_buffer(buf, len, NULL, NULL, NULL), MI_ERR_MALFORMED, "superblob: blob length out of range");

    sb_len = build_superblob(sb, &spec);
    put_be32(sb + SB_CD_OFFSET + 4, 4U); /* shorter than the 8-byte blob header */
    len = build_signed_macho(buf, sb, sb_len);
    EXPECT_EQ(mi_inspect_buffer(buf, len, NULL, NULL, NULL), MI_ERR_MALFORMED, "superblob: blob length below header size");

    sb_len = build_superblob(sb, &spec);
    put_be32(sb + 4, 20U); /* SuperBlob length too small for its own index */
    len = build_signed_macho(buf, sb, sb_len);
    EXPECT_EQ(mi_inspect_buffer(buf, len, NULL, NULL, NULL), MI_ERR_MALFORMED, "superblob: length smaller than index");
}

static void test_superblob_oversized_count(void) {
    uint8_t sb[512], buf[2048];
    sig_spec_t spec = { 0x20400U, "com.example.test", "TEAM123456", k_xml, sizeof(k_xml) - 1U };
    size_t sb_len = build_superblob(sb, &spec);

    put_be32(sb + 8, 65U); /* one past the cap of 64 */
    size_t len = build_signed_macho(buf, sb, sb_len);
    EXPECT_EQ(mi_inspect_buffer(buf, len, NULL, NULL, NULL), MI_ERR_MALFORMED, "superblob: count 65 rejected");

    put_be32(sb + 8, 0xFFFFFFFFU); /* count * 8 must not overflow */
    len = build_signed_macho(buf, sb, sb_len);
    EXPECT_EQ(mi_inspect_buffer(buf, len, NULL, NULL, NULL), MI_ERR_MALFORMED, "superblob: count 0xFFFFFFFF rejected");

    put_be32(sb + 8, 64U); /* within the cap, but the index does not fit in the blob */
    len = build_signed_macho(buf, sb, sb_len);
    EXPECT_EQ(mi_inspect_buffer(buf, len, NULL, NULL, NULL), MI_ERR_MALFORMED, "superblob: count 64 larger than blob");
}

static void test_codedirectory_bad_fields(void) {
    uint8_t sb[512], buf[2048];
    sig_spec_t spec = { 0x20400U, "com.example.test", "TEAM123456", NULL, 0U };
    size_t sb_len = build_superblob(sb, &spec);
    size_t len;
    const size_t cd = SB_INDEX_END_2 - 8U; /* one index entry only: CodeDirectory at 20 */

    put_be32(sb + cd + 20, 0xFFFFU); /* identOffset outside CodeDirectory */
    len = build_signed_macho(buf, sb, sb_len);
    EXPECT_EQ(mi_inspect_buffer(buf, len, NULL, NULL, NULL), MI_ERR_MALFORMED, "codedir: identOffset out of range");

    sb_len = build_superblob(sb, &spec);
    put_be32(sb + cd + 48, 0xFFFFU); /* teamOffset outside CodeDirectory */
    len = build_signed_macho(buf, sb, sb_len);
    EXPECT_EQ(mi_inspect_buffer(buf, len, NULL, NULL, NULL), MI_ERR_MALFORMED, "codedir: teamOffset out of range");

    sb_len = build_superblob(sb, &spec);
    put_be32(sb + cd + 28, 0x7FFFFFFFU); /* nCodeSlots * hashSize overflows the CodeDirectory */
    len = build_signed_macho(buf, sb, sb_len);
    EXPECT_EQ(mi_inspect_buffer(buf, len, NULL, NULL, NULL), MI_ERR_MALFORMED, "codedir: hash array out of range");

    sb_len = build_superblob(sb, &spec);
    put_be32(sb + cd + 4, 40U); /* declared length shorter than the fixed header */
    len = build_signed_macho(buf, sb, sb_len);
    EXPECT_EQ(mi_inspect_buffer(buf, len, NULL, NULL, NULL), MI_ERR_MALFORMED, "codedir: length below header size");

    sb_len = build_superblob(sb, &spec);
    memset(sb + cd + 52U, 'X', sb_len - cd - 52U); /* no NUL left anywhere after the header */
    len = build_signed_macho(buf, sb, sb_len);
    EXPECT_EQ(mi_inspect_buffer(buf, len, NULL, NULL, NULL), MI_ERR_MALFORMED, "codedir: unterminated strings rejected");
}

static void test_entitlements_sanitized_and_capped(void) {
    uint8_t sb[512], buf[2048];
    static const uint8_t evil[] = "<k>\x1b[31mred\x1b[0m\r\x01\xc3\xa9</k>\n";
    sig_spec_t spec = { 0x20400U, "x", "T", evil, sizeof(evil) - 1U };
    size_t sb_len = build_superblob(sb, &spec);
    size_t len = build_signed_macho(buf, sb, sb_len);

    mi_options_t only_ent = { false, false, false, false, true };
    EXPECT_EQ(inspect_capture(buf, len, &only_ent, NULL), MI_OK, "entitlements: control bytes inspect ok");
    EXPECT_NOT_CONTAINS("\x1b", "entitlements: ESC byte never printed");
    EXPECT_NOT_CONTAINS("\r", "entitlements: CR escaped");
    EXPECT_CONTAINS("<k>\\x1b[31mred\\x1b[0m\\x0d\\x01\\xc3\\xa9</k>\n", "entitlements: control and non-ASCII bytes escaped");

    /* A 70000-byte payload is cut at 64 KiB with a note. */
    size_t big_len = 70000U;
    uint8_t *xml = (uint8_t *)malloc(big_len);
    uint8_t *big_sb = (uint8_t *)malloc(big_len + 512U);
    uint8_t *big = (uint8_t *)malloc(FIXTURE_SIZE + big_len + 512U);
    if (xml == NULL || big_sb == NULL || big == NULL) {
        fprintf(stderr, "FAIL: malloc failed\n");
        g_failed++;
        free(xml);
        free(big_sb);
        free(big);
        return;
    }
    memset(xml, 'A', big_len);
    spec.xml = xml;
    spec.xml_len = big_len;
    sb_len = build_superblob(big_sb, &spec);
    len = build_signed_macho(big, big_sb, sb_len);

    FILE *fp = tmpfile();
    EXPECT_TRUE(fp != NULL, "entitlements: tmpfile for large output");
    if (fp != NULL) {
        EXPECT_EQ(mi_inspect_buffer(big, len, &only_ent, fp, NULL), MI_OK, "entitlements: oversized payload ok");
        long size = ftell(fp);
        EXPECT_TRUE(size > 65536L && size < 66200L, "entitlements: output capped near 64 KiB");
        char tail[128];
        fseek(fp, -(long)(sizeof(tail) - 1U), SEEK_END);
        size_t n = fread(tail, 1U, sizeof(tail) - 1U, fp);
        tail[n] = '\0';
        EXPECT_TRUE(strstr(tail, "truncated: showed first 65536 of 70000 bytes") != NULL, "entitlements: truncation note");
        fclose(fp);
    }
    free(xml);
    free(big_sb);
    free(big);
}

/* Like inspect_capture(), but for a file on disk. */
static mi_status_t inspect_file_capture(const char *path, const mi_options_t *opts, mi_summary_t *summary) {
    g_text[0] = '\0';
    FILE *fp = tmpfile();
    if (fp == NULL) {
        g_failed++;
        return MI_ERR_IO;
    }
    mi_status_t st = mi_inspect_file(path, opts, fp, summary);
    rewind(fp);
    size_t n = fread(g_text, 1U, sizeof(g_text) - 1U, fp);
    g_text[n] = '\0';
    fclose(fp);
    return st;
}

static void test_real_system_codedirectory(void) {
    mi_summary_t summary;
    mi_options_t meta = { false, false, false, true, false };
    EXPECT_EQ(inspect_file_capture("/usr/bin/true", &meta, &summary), MI_OK, "real: /usr/bin/true metadata ok");
    EXPECT_TRUE(summary.codedirectory_count >= 1U, "real: /usr/bin/true has a CodeDirectory");
    EXPECT_CONTAINS("CodeDirectory (unverified): version=0x", "real: CodeDirectory summary printed");
    EXPECT_CONTAINS("identifier=\"", "real: identifier printed");
    EXPECT_CONTAINS("hash=SHA", "real: hash type printed");
}

int main(void) {
    test_truncated_and_invalid();
    test_valid_synthetic_macho64();

    test_output_section_order();
    test_output_filters();
    test_output_full_width_segname();
    test_output_escapes_control_bytes();
    test_output_arm64e();
    test_output_flags();
    test_output_dylib_kinds();
#ifdef DYLIB_USE_MARKER
    test_dylib_use_command();
#endif

    test_malformed_zero_cmdsize();
    test_malformed_unterminated_dylib();
    test_malformed_misaligned_cmdsize();
    test_malformed_sizeofcmds_mismatch();
    test_malformed_nsects_overflow();
    test_segment_filesize_bounds();
    test_malformed_ntools_overflow();
    test_malformed_code_signature();
    test_superblob_valid();
    test_superblob_old_version_no_team();
    test_superblob_unrecognized_magic();
    test_superblob_truncated();
    test_superblob_bad_offsets();
    test_superblob_oversized_count();
    test_codedirectory_bad_fields();
    test_entitlements_sanitized_and_capped();
    test_error_writes_nothing();

    test_fat_multi_slice();
    test_fat64();
    test_fat_rejects();
    test_fat_out_of_bounds_slice();
    test_fat_mixed_32_64();
    test_fat_magic_byte_order();

    test_files();
    test_real_system_binary();
    test_real_system_codedirectory();

    printf("Unit tests complete: %d passed, %d failed\n", g_passed, g_failed);
    return (g_failed == 0) ? 0 : 1;
}

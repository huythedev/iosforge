#define _DARWIN_C_SOURCE

#include "macho_parser.h"

#include <errno.h>
#include <fcntl.h>
#include <libkern/OSByteOrder.h>
#include <mach-o/fat.h>
#include <mach-o/loader.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

/* Safety caps to prevent OOM or pathological parsing on malformed files. */
#define MI_MAX_FILE_SIZE (256U * 1024U * 1024U) /* 256 MiB */
#define MI_MAX_FAT_ARCHES 64U
#define MI_MAX_FAT_ALIGN 31U /* slice alignment is stored as a power of two */
#define MI_MAX_SUPERBLOB_COUNT 64U             /* BlobIndex entries per SuperBlob */
#define MI_MAX_ENTITLEMENTS_PRINT (64U * 1024U) /* bytes of entitlements XML printed per blob */

/* Code signature constants (xnu <kern/cs_blobs.h>); all fields are big-endian on disk. */
#define MI_CSMAGIC_EMBEDDED_SIGNATURE 0xfade0cc0U
#define MI_CSMAGIC_CODEDIRECTORY 0xfade0c02U
#define MI_CSMAGIC_EMBEDDED_ENTITLEMENTS 0xfade7171U
#define MI_CS_SUPERBLOB_HEADER 12U /* magic, length, count */
#define MI_CS_BLOBINDEX_SIZE 8U    /* type, offset */
#define MI_CS_BLOB_HEADER 8U       /* magic, length */
#define MI_CD_VERSION_SCATTER 0x20100U
#define MI_CD_VERSION_TEAMID 0x20200U
#define MI_CD_HEADER_BASE 44U    /* through spare2 */
#define MI_CD_HEADER_SCATTER 48U /* + scatterOffset */
#define MI_CD_HEADER_TEAMID 52U  /* + teamOffset */

/* Bit 31 of an arm64e cpusubtype marks a versioned pointer-auth ABI.
 * Older SDK headers do not name it; the value comes from xnu <mach/machine.h>. */
#ifndef CPU_SUBTYPE_PTRAUTH_ABI
#define CPU_SUBTYPE_PTRAUTH_ABI 0x80000000U
#endif

/* 64-bit file offsets are cast to size_t below; that is only safe on 64-bit hosts. */
_Static_assert(sizeof(size_t) >= sizeof(uint64_t), "macho-inspect needs a 64-bit host");

/* What one walk over the load commands should print. */
typedef enum {
    MI_PASS_VALIDATE, /* check everything, print nothing */
    MI_PASS_SEGMENTS,
    MI_PASS_DYLIBS,
    MI_PASS_METADATA,
    MI_PASS_ENTITLEMENTS
} mi_pass_t;

/* One 64-bit Mach-O image (a thin file, or one slice of a Fat file). */
typedef struct {
    const uint8_t *data; /* first byte of the Mach-O header */
    size_t len;          /* bytes available for this image */
    struct mach_header_64 hdr;
    size_t cmds_end;     /* offset just past the last load command */
} mi_image_t;

/* Counts gathered while validating one image. */
typedef struct {
    size_t segment_count;
    size_t dylib_count;
    size_t metadata_count; /* UUID, build version and code signature lines */
    size_t codedir_count;
    size_t entitlements_count;
    bool has_code_signature;
} mi_image_stats_t;

/* One entry of the Fat table, decoded to host byte order. */
typedef struct {
    cpu_type_t cputype;
    cpu_subtype_t cpusubtype;
    uint64_t offset;
    uint64_t size;
    bool skipped; /* 32-bit or big-endian Mach-O: noted but not inspected */
    mi_image_t image;
    mi_image_stats_t stats;
} mi_fat_slice_t;

/* A bit flag and the name printed for it. */
typedef struct {
    uint32_t bit;
    const char *name;
} mi_flag_name_t;

/* Overflow-safe bounds check for [offset, offset + size) inside [0, total_len). */
static bool mi_range_valid(size_t total_len, size_t offset, size_t size) {
    return offset <= total_len && size <= (total_len - offset);
}

mi_options_t mi_default_options(void) {
    mi_options_t opts = {
        .show_header = true,
        .show_segments = true,
        .show_dylibs = true,
        .show_metadata = true,
        .show_entitlements = false,
    };
    return opts;
}

const char *mi_status_string(mi_status_t status) {
    switch (status) {
        case MI_OK:
            return "ok";
        case MI_ERR_INVALID_ARG:
            return "invalid argument";
        case MI_ERR_IO:
            return "file I/O error or not a regular file";
        case MI_ERR_TOO_LARGE:
            return "file exceeds maximum supported inspection size (256 MiB)";
        case MI_ERR_TRUNCATED:
            return "file or Mach-O structure is truncated";
        case MI_ERR_NOT_MACHO:
            return "not a recognized Mach-O or Universal (Fat) binary";
        case MI_ERR_UNSUPPORTED:
            return "unsupported Mach-O format (only 64-bit little-endian Mach-O is supported)";
        case MI_ERR_MALFORMED:
            return "malformed Mach-O structure or out-of-bounds field";
        default:
            return "unknown error";
    }
}

/* ---------- Small printing helpers ---------- */

/*
 * Prints at most `max_len` bytes of `text`, stopping at a NUL byte.
 * Control and non-ASCII bytes are printed as \xHH so a crafted binary cannot
 * send terminal escape sequences to the user's screen.
 * Returns the number of characters written.
 */
static size_t mi_print_escaped(FILE *out, const char *text, size_t max_len) {
    size_t written = 0;
    for (size_t i = 0; i < max_len && text[i] != '\0'; ++i) {
        unsigned char c = (unsigned char)text[i];
        if (c < 0x20U || c >= 0x7FU) {
            fprintf(out, "\\x%02x", c);
            written += 4U;
        } else {
            fputc(c, out);
            written += 1U;
        }
    }
    return written;
}

/*
 * Prints `len` bytes of entitlements XML. Newline and tab pass through; every
 * other control, NUL or non-ASCII byte is printed as \xHH. Ends with a newline.
 */
static void mi_print_xml_escaped(FILE *out, const uint8_t *data, size_t len) {
    uint8_t last = '\n';
    for (size_t i = 0; i < len; ++i) {
        uint8_t c = data[i];
        if (c == '\n' || c == '\t' || (c >= 0x20U && c < 0x7FU)) {
            fputc(c, out);
            last = c;
        } else {
            fprintf(out, "\\x%02x", c);
            last = 'x';
        }
    }
    if (last != '\n') {
        fputc('\n', out);
    }
}

/* Prints the names of the set bits, UNKNOWN(0x...) for unnamed bits, or NONE. */
static void mi_print_flag_names(FILE *out, uint32_t flags, const mi_flag_name_t *table, size_t count) {
    if (flags == 0U) {
        fprintf(out, "NONE");
        return;
    }
    uint32_t remaining = flags;
    bool printed = false;
    for (size_t i = 0; i < count; ++i) {
        if ((flags & table[i].bit) != 0U) {
            fprintf(out, "%s%s", printed ? " " : "", table[i].name);
            remaining &= ~table[i].bit;
            printed = true;
        }
    }
    if (remaining != 0U) {
        fprintf(out, "%sUNKNOWN(0x%x)", printed ? " " : "", remaining);
    }
}

static void mi_print_version(FILE *out, uint32_t packed) {
    uint32_t major = (packed >> 16U) & 0xFFFFU;
    uint32_t minor = (packed >> 8U) & 0xFFU;
    uint32_t patch = packed & 0xFFU;
    fprintf(out, "%u.%u.%u", major, minor, patch);
}

/* ---------- Names for numeric fields ---------- */

static const char *mi_cputype_name(cpu_type_t cputype) {
    switch (cputype) {
        case CPU_TYPE_ARM64:
            return "ARM64";
        case CPU_TYPE_ARM64_32:
            return "ARM64_32";
        case CPU_TYPE_X86_64:
            return "X86_64";
        case CPU_TYPE_ARM:
            return "ARM";
        case CPU_TYPE_X86:
            return "X86";
        default:
            return "UNKNOWN";
    }
}

/* The low 24 bits of cpusubtype name the CPU; the top 8 bits are feature flags. */
static cpu_subtype_t mi_subtype_without_flags(cpu_subtype_t subtype) {
    return (cpu_subtype_t)((uint32_t)subtype & ~(uint32_t)CPU_SUBTYPE_MASK);
}

static bool mi_is_arm64e(cpu_type_t cputype, cpu_subtype_t subtype) {
    if (cputype != CPU_TYPE_ARM64) {
        return false;
    }
    cpu_subtype_t clean = mi_subtype_without_flags(subtype);
#ifdef CPU_SUBTYPE_ARM64E_X1
    if (clean == CPU_SUBTYPE_ARM64E_X1) {
        return true;
    }
#endif
    return clean == CPU_SUBTYPE_ARM64E;
}

static const char *mi_cpusubtype_name(cpu_type_t cputype, cpu_subtype_t subtype) {
    cpu_subtype_t clean = mi_subtype_without_flags(subtype);
    if (cputype == CPU_TYPE_ARM64) {
        switch (clean) {
            case CPU_SUBTYPE_ARM64_ALL:
                return "ALL";
            case CPU_SUBTYPE_ARM64_V8:
                return "V8";
            case CPU_SUBTYPE_ARM64E:
                return "ARM64E";
#ifdef CPU_SUBTYPE_ARM64_X1
            case CPU_SUBTYPE_ARM64_X1:
                return "ARM64_X1";
#endif
#ifdef CPU_SUBTYPE_ARM64E_X1
            case CPU_SUBTYPE_ARM64E_X1:
                return "ARM64E_X1";
#endif
            default:
                return "OTHER";
        }
    }
    if (cputype == CPU_TYPE_X86_64) {
        switch (clean) {
            case CPU_SUBTYPE_X86_64_ALL:
                return "ALL";
            case CPU_SUBTYPE_X86_64_H:
                return "HASWELL";
            default:
                return "OTHER";
        }
    }
    return "OTHER";
}

/* Prints e.g. "ARM64 (ARM64E, ptrauth ABI v0, subtype=0x80000002)". */
static void mi_print_cpu(FILE *out, cpu_type_t cputype, cpu_subtype_t subtype) {
    uint32_t raw = (uint32_t)subtype;
    fprintf(out, "%s (%s", mi_cputype_name(cputype), mi_cpusubtype_name(cputype, subtype));
    if (mi_is_arm64e(cputype, subtype) && (raw & (uint32_t)CPU_SUBTYPE_PTRAUTH_ABI) != 0U) {
        uint32_t version = (raw & (uint32_t)CPU_SUBTYPE_ARM64_PTR_AUTH_MASK) >> 24U;
        fprintf(out, ", ptrauth ABI v%u", version);
    }
    fprintf(out, ", subtype=0x%08x)", raw);
}

static const char *mi_filetype_name(uint32_t filetype) {
    switch (filetype) {
        case MH_OBJECT:
            return "OBJECT";
        case MH_EXECUTE:
            return "EXECUTE";
        case MH_FVMLIB:
            return "FVMLIB";
        case MH_CORE:
            return "CORE";
        case MH_PRELOAD:
            return "PRELOAD";
        case MH_DYLIB:
            return "DYLIB";
        case MH_DYLINKER:
            return "DYLINKER";
        case MH_BUNDLE:
            return "BUNDLE";
        case MH_DSYM:
            return "DSYM";
        case MH_KEXT_BUNDLE:
            return "KEXT_BUNDLE";
        case MH_FILESET:
            return "FILESET";
        default:
            return "UNKNOWN";
    }
}

static const char *mi_platform_name(uint32_t platform) {
    switch (platform) {
        case PLATFORM_MACOS:
            return "macOS";
        case PLATFORM_IOS:
            return "iOS";
        case PLATFORM_TVOS:
            return "tvOS";
        case PLATFORM_WATCHOS:
            return "watchOS";
        case PLATFORM_BRIDGEOS:
            return "bridgeOS";
        case PLATFORM_MACCATALYST:
            return "Mac Catalyst";
        case PLATFORM_IOSSIMULATOR:
            return "iOS Simulator";
        case PLATFORM_TVOSSIMULATOR:
            return "tvOS Simulator";
        case PLATFORM_WATCHOSSIMULATOR:
            return "watchOS Simulator";
        case PLATFORM_DRIVERKIT:
            return "DriverKit";
#ifdef PLATFORM_VISIONOS
        case PLATFORM_VISIONOS:
            return "visionOS";
#endif
#ifdef PLATFORM_VISIONOSSIMULATOR
        case PLATFORM_VISIONOSSIMULATOR:
            return "visionOS Simulator";
#endif
        default:
            return "Unknown";
    }
}

static void mi_print_header_flags(FILE *out, uint32_t flags) {
    static const mi_flag_name_t table[] = {
        { MH_NOUNDEFS, "NOUNDEFS" },
        { MH_INCRLINK, "INCRLINK" },
        { MH_DYLDLINK, "DYLDLINK" },
        { MH_BINDATLOAD, "BINDATLOAD" },
        { MH_PREBOUND, "PREBOUND" },
        { MH_SPLIT_SEGS, "SPLIT_SEGS" },
        { MH_LAZY_INIT, "LAZY_INIT" },
        { MH_TWOLEVEL, "TWOLEVEL" },
        { MH_FORCE_FLAT, "FORCE_FLAT" },
        { MH_NOMULTIDEFS, "NOMULTIDEFS" },
        { MH_NOFIXPREBINDING, "NOFIXPREBINDING" },
        { MH_PREBINDABLE, "PREBINDABLE" },
        { MH_ALLMODSBOUND, "ALLMODSBOUND" },
        { MH_SUBSECTIONS_VIA_SYMBOLS, "SUBSECTIONS_VIA_SYMBOLS" },
        { MH_CANONICAL, "CANONICAL" },
        { MH_WEAK_DEFINES, "WEAK_DEFINES" },
        { MH_BINDS_TO_WEAK, "BINDS_TO_WEAK" },
        { MH_ALLOW_STACK_EXECUTION, "ALLOW_STACK_EXECUTION" },
        { MH_ROOT_SAFE, "ROOT_SAFE" },
        { MH_SETUID_SAFE, "SETUID_SAFE" },
        { MH_NO_REEXPORTED_DYLIBS, "NO_REEXPORTED_DYLIBS" },
        { MH_PIE, "PIE" },
        { MH_DEAD_STRIPPABLE_DYLIB, "DEAD_STRIPPABLE_DYLIB" },
        { MH_HAS_TLV_DESCRIPTORS, "HAS_TLV_DESCRIPTORS" },
        { MH_NO_HEAP_EXECUTION, "NO_HEAP_EXECUTION" },
        { MH_APP_EXTENSION_SAFE, "APP_EXTENSION_SAFE" },
        { MH_NLIST_OUTOFSYNC_WITH_DYLDINFO, "NLIST_OUTOFSYNC_WITH_DYLDINFO" },
        { MH_SIM_SUPPORT, "SIM_SUPPORT" },
#ifdef MH_IMPLICIT_PAGEZERO
        { MH_IMPLICIT_PAGEZERO, "IMPLICIT_PAGEZERO" },
#endif
        { MH_DYLIB_IN_CACHE, "DYLIB_IN_CACHE" },
    };
    mi_print_flag_names(out, flags, table, sizeof(table) / sizeof(table[0]));
}

static const char *mi_dylib_kind(uint32_t cmd) {
    switch (cmd) {
        case LC_LOAD_DYLIB:
            return "LOAD";
        case LC_LOAD_WEAK_DYLIB:
            return "WEAK";
        case LC_REEXPORT_DYLIB:
            return "REEXPORT";
        case LC_LAZY_LOAD_DYLIB:
            return "LAZY";
        case LC_LOAD_UPWARD_DYLIB:
            return "UPWARD";
        case LC_ID_DYLIB:
            return "ID";
        default:
            return "DYLIB";
    }
}

/* ---------- Load command handlers ----------
 * Each handler always validates its command. It prints only when `out` is
 * not NULL, which the walker arranges for the matching print pass. */

static mi_status_t mi_handle_segment(const mi_image_t *img, const uint8_t *cmd, uint32_t cmdsize, FILE *out) {
    if ((size_t)cmdsize < sizeof(struct segment_command_64)) {
        return MI_ERR_MALFORMED;
    }
    struct segment_command_64 seg;
    memcpy(&seg, cmd, sizeof(seg));

    /* The section headers must fit inside this load command. */
    size_t max_sections = ((size_t)cmdsize - sizeof(struct segment_command_64)) / sizeof(struct section_64);
    if ((size_t)seg.nsects > max_sections) {
        return MI_ERR_MALFORMED;
    }

    /* File data must be inside the image (dyld shared cache dylibs are the exception). */
    if (seg.filesize > 0U && (img->hdr.flags & MH_DYLIB_IN_CACHE) == 0U &&
        !mi_range_valid(img->len, (size_t)seg.fileoff, (size_t)seg.filesize)) {
        return MI_ERR_MALFORMED;
    }

    if (out != NULL) {
        /* segname is 16 bytes and is NOT always NUL-terminated. */
        fprintf(out, "  ");
        size_t width = mi_print_escaped(out, seg.segname, sizeof(seg.segname));
        for (; width < sizeof(seg.segname); ++width) {
            fputc(' ', out);
        }
        fprintf(out,
                " vm=0x%016llx (size 0x%llx) file=0x%llx (size 0x%llx) sections=%u\n",
                (unsigned long long)seg.vmaddr,
                (unsigned long long)seg.vmsize,
                (unsigned long long)seg.fileoff,
                (unsigned long long)seg.filesize,
                seg.nsects);
    }
    return MI_OK;
}

#ifdef DYLIB_USE_MARKER
static void mi_print_dylib_use_flags(FILE *out, uint32_t flags) {
    static const mi_flag_name_t table[] = {
        { DYLIB_USE_WEAK_LINK, "WEAK_LINK" },
        { DYLIB_USE_REEXPORT, "REEXPORT" },
        { DYLIB_USE_UPWARD, "UPWARD" },
        { DYLIB_USE_DELAYED_INIT, "DELAYED_INIT" },
    };
    mi_print_flag_names(out, flags, table, sizeof(table) / sizeof(table[0]));
}
#endif

static mi_status_t mi_handle_dylib(const uint8_t *cmd, uint32_t cmd_id, uint32_t cmdsize, FILE *out) {
    if ((size_t)cmdsize < sizeof(struct dylib_command)) {
        return MI_ERR_MALFORMED;
    }
    struct dylib_command dylib;
    memcpy(&dylib, cmd, sizeof(dylib));

    uint32_t name_off = dylib.dylib.name.offset;
    size_t min_name_off = sizeof(struct dylib_command);
    uint32_t current_version = dylib.dylib.current_version;
    uint32_t compat_version = dylib.dylib.compatibility_version;
    bool is_use_command = false;
    uint32_t use_flags = 0U;

#ifdef DYLIB_USE_MARKER
    /* macOS 15+ / iOS 18+ may store a 28-byte dylib_use_command instead. It is
     * recognised by a marker where the old timestamp was and a name offset of 28. */
    if (dylib.dylib.timestamp == DYLIB_USE_MARKER && (size_t)name_off == sizeof(struct dylib_use_command)) {
        if ((size_t)cmdsize < sizeof(struct dylib_use_command)) {
            return MI_ERR_MALFORMED;
        }
        struct dylib_use_command use;
        memcpy(&use, cmd, sizeof(use));
        current_version = use.current_version;
        compat_version = use.compat_version;
        use_flags = use.flags;
        min_name_off = sizeof(struct dylib_use_command);
        is_use_command = true;
    }
#endif

    if ((size_t)name_off < min_name_off || name_off >= cmdsize) {
        return MI_ERR_MALFORMED;
    }

    /* Require a NUL terminator inside this load command. */
    const char *name = (const char *)(cmd + name_off);
    size_t max_name_len = (size_t)cmdsize - (size_t)name_off;
    if (memchr(name, '\0', max_name_len) == NULL) {
        return MI_ERR_MALFORMED;
    }

    if (out != NULL) {
        fprintf(out, "  [%-8s] ", mi_dylib_kind(cmd_id));
        mi_print_escaped(out, name, max_name_len);
        fprintf(out, " (compat ");
        mi_print_version(out, compat_version);
        fprintf(out, ", current ");
        mi_print_version(out, current_version);
        fprintf(out, ")");
#ifdef DYLIB_USE_MARKER
        if (is_use_command) {
            fprintf(out, " use-flags=[");
            mi_print_dylib_use_flags(out, use_flags);
            fprintf(out, "]");
        }
#else
        (void)is_use_command;
        (void)use_flags;
#endif
        fprintf(out, "\n");
    }
    return MI_OK;
}

/* Reads a big-endian uint32 at `p` (alignment-safe). */
static uint32_t mi_be32(const uint8_t *p) {
    uint32_t v;
    memcpy(&v, p, sizeof(v));
    return OSSwapBigToHostInt32(v);
}

static const char *mi_cs_hash_name(uint8_t type) {
    switch (type) {
        case 1:
            return "SHA1";
        case 2:
            return "SHA256";
        case 3:
            return "SHA256_TRUNCATED";
        case 4:
            return "SHA384";
        case 5:
            return "SHA512";
        default:
            return "UNKNOWN";
    }
}

static void mi_print_cs_flags(FILE *out, uint32_t flags) {
    static const mi_flag_name_t table[] = {
        { 0x00000002U, "ADHOC" },
        { 0x00000004U, "FORCE_HOST" },
        { 0x00000100U, "FORCE_HARD" },
        { 0x00000200U, "FORCE_KILL" },
        { 0x00000400U, "FORCE_EXPIRATION" },
        { 0x00000800U, "RESTRICT" },
        { 0x00001000U, "ENFORCEMENT" },
        { 0x00002000U, "LIBRARY_VALIDATION" },
        { 0x00010000U, "RUNTIME" },
        { 0x00020000U, "LINKER_SIGNED" },
    };
    mi_print_flag_names(out, flags, table, sizeof(table) / sizeof(table[0]));
}

/* Returns a pointer to a NUL-terminated string at `off` inside blob[0, len), or NULL. */
static const char *mi_blob_string(const uint8_t *blob, size_t len, uint32_t off) {
    if ((size_t)off >= len || memchr(blob + off, '\0', len - (size_t)off) == NULL) {
        return NULL;
    }
    return (const char *)(blob + off);
}

/* Validates one CSMAGIC_CODEDIRECTORY blob of `len` bytes and prints a summary if `out` is set. */
static mi_status_t mi_handle_codedirectory(const uint8_t *cd, size_t len, uint32_t slot, FILE *out) {
    if (len < MI_CD_HEADER_BASE) {
        return MI_ERR_MALFORMED;
    }
    uint32_t cd_len = mi_be32(cd + 4);
    uint32_t version = mi_be32(cd + 8);
    size_t header = MI_CD_HEADER_BASE;
    if (version >= MI_CD_VERSION_TEAMID) {
        header = MI_CD_HEADER_TEAMID;
    } else if (version >= MI_CD_VERSION_SCATTER) {
        header = MI_CD_HEADER_SCATTER;
    }
    /* The header's own length may not exceed the blob, nor be shorter than the fields we read. */
    if ((size_t)cd_len > len || (size_t)cd_len < header) {
        return MI_ERR_MALFORMED;
    }

    uint32_t flags = mi_be32(cd + 12);
    uint32_t hash_off = mi_be32(cd + 16);
    uint32_t ident_off = mi_be32(cd + 20);
    uint32_t n_special = mi_be32(cd + 24);
    uint32_t n_code = mi_be32(cd + 28);
    uint8_t hash_size = cd[36];
    uint8_t hash_type = cd[37];
    uint8_t page_shift = cd[39]; /* log2 of the page size; 0 means one hash for the whole file */

    const char *ident = mi_blob_string(cd, (size_t)cd_len, ident_off);
    if (ident == NULL) {
        return MI_ERR_MALFORMED;
    }
    const char *team = NULL;
    if (version >= MI_CD_VERSION_TEAMID) {
        uint32_t team_off = mi_be32(cd + 48);
        if (team_off != 0U) {
            team = mi_blob_string(cd, (size_t)cd_len, team_off);
            if (team == NULL) {
                return MI_ERR_MALFORMED;
            }
        }
    }
    /* The code-page hash array (slot 0 onward) must fit inside the CodeDirectory. */
    if (!mi_range_valid((size_t)cd_len, (size_t)hash_off, (size_t)n_code * (size_t)hash_size)) {
        return MI_ERR_MALFORMED;
    }

    if (out != NULL) {
        fprintf(out, "    %s (unverified): version=0x%x, flags=0x%x [",
                slot == 0U ? "CodeDirectory" : "Alt CodeDirectory", version, flags);
        mi_print_cs_flags(out, flags);
        fprintf(out, "]\n      identifier=\"");
        mi_print_escaped(out, ident, (size_t)cd_len - (size_t)ident_off);
        fprintf(out, "\", team=");
        if (team != NULL) {
            fprintf(out, "\"");
            mi_print_escaped(out, team, (size_t)cd_len - (size_t)(team - (const char *)cd));
            fprintf(out, "\"");
        } else {
            fprintf(out, "none");
        }
        fprintf(out, "\n      hash=%s (type %u, %u bytes), page size=", mi_cs_hash_name(hash_type), hash_type, hash_size);
        if (page_shift == 0U) {
            fprintf(out, "none");
        } else if (page_shift <= 30U) {
            fprintf(out, "%u bytes", 1U << page_shift);
        } else {
            fprintf(out, "2^%u bytes", page_shift);
        }
        fprintf(out, ", code slots=%u, special slots=%u\n", n_code, n_special);
    }
    return MI_OK;
}

/*
 * Validates an embedded-signature SuperBlob of at most `len` bytes. Prints CodeDirectory
 * summaries to `meta_out`, and entitlements XML to `ent_out` (either may be NULL).
 * A different magic is not an error: the format is just reported as unrecognized.
 */
static mi_status_t mi_handle_superblob(const uint8_t *sb, size_t len, FILE *meta_out, FILE *ent_out, mi_image_stats_t *stats) {
    if (len < sizeof(uint32_t) || mi_be32(sb) != MI_CSMAGIC_EMBEDDED_SIGNATURE) {
        if (meta_out != NULL) {
            fprintf(meta_out, "    SuperBlob: not an embedded signature (unrecognized format)\n");
        }
        return MI_OK;
    }
    if (len < MI_CS_SUPERBLOB_HEADER) {
        return MI_ERR_TRUNCATED;
    }
    size_t sb_len = mi_be32(sb + 4);
    uint32_t count = mi_be32(sb + 8);
    if (sb_len > len) {
        return MI_ERR_TRUNCATED; /* declares more bytes than LC_CODE_SIGNATURE provides */
    }
    if (count > MI_MAX_SUPERBLOB_COUNT) {
        return MI_ERR_MALFORMED;
    }
    size_t index_end = MI_CS_SUPERBLOB_HEADER + (size_t)count * MI_CS_BLOBINDEX_SIZE;
    if (sb_len < index_end) {
        return MI_ERR_MALFORMED;
    }

    if (meta_out != NULL) {
        fprintf(meta_out, "    SuperBlob: %u blob(s), length=%zu (unverified)\n", count, sb_len);
    }
    for (uint32_t i = 0; i < count; ++i) {
        const uint8_t *entry = sb + MI_CS_SUPERBLOB_HEADER + (size_t)i * MI_CS_BLOBINDEX_SIZE;
        uint32_t slot = mi_be32(entry);
        size_t off = mi_be32(entry + 4);

        /* A blob starts after the index and must hold at least its own 8-byte header. */
        if (off < index_end || !mi_range_valid(sb_len, off, MI_CS_BLOB_HEADER)) {
            return MI_ERR_MALFORMED;
        }
        const uint8_t *blob = sb + off;
        uint32_t magic = mi_be32(blob);
        size_t blob_len = mi_be32(blob + 4);
        if (blob_len < MI_CS_BLOB_HEADER || !mi_range_valid(sb_len, off, blob_len)) {
            return MI_ERR_MALFORMED;
        }

        if (magic == MI_CSMAGIC_CODEDIRECTORY) {
            mi_status_t status = mi_handle_codedirectory(blob, blob_len, slot, meta_out);
            if (status != MI_OK) {
                return status;
            }
            if (stats != NULL) {
                stats->codedir_count += 1U;
            }
        } else if (magic == MI_CSMAGIC_EMBEDDED_ENTITLEMENTS) {
            size_t xml_len = blob_len - MI_CS_BLOB_HEADER;
            if (stats != NULL) {
                stats->entitlements_count += 1U;
            }
            if (meta_out != NULL) {
                fprintf(meta_out, "    Entitlements (unverified): present, %zu bytes (use --entitlements to print)\n", xml_len);
            }
            if (ent_out != NULL) {
                size_t shown = (xml_len > MI_MAX_ENTITLEMENTS_PRINT) ? MI_MAX_ENTITLEMENTS_PRINT : xml_len;
                fprintf(ent_out, "  Entitlements XML (unverified, %zu bytes):\n", xml_len);
                mi_print_xml_escaped(ent_out, blob + MI_CS_BLOB_HEADER, shown);
                if (shown < xml_len) {
                    fprintf(ent_out, "  ... truncated: showed first %zu of %zu bytes\n", shown, xml_len);
                }
            }
        }
    }
    return MI_OK;
}

static mi_status_t mi_handle_code_signature(const mi_image_t *img,
                                            const uint8_t *cmd,
                                            uint32_t cmdsize,
                                            FILE *meta_out,
                                            FILE *ent_out,
                                            mi_image_stats_t *stats) {
    if ((size_t)cmdsize < sizeof(struct linkedit_data_command)) {
        return MI_ERR_MALFORMED;
    }
    struct linkedit_data_command sig;
    memcpy(&sig, cmd, sizeof(sig));

    /* The signature blob must be non-empty, after the load commands, and inside the image. */
    if (sig.datasize == 0U || (size_t)sig.dataoff < img->cmds_end ||
        !mi_range_valid(img->len, (size_t)sig.dataoff, (size_t)sig.datasize)) {
        return MI_ERR_MALFORMED;
    }

    if (meta_out != NULL) {
        /* We only parse the blob structure; we do not verify any signature or hash. */
        fprintf(meta_out, "  Code Signature: present (unverified, offset=0x%x, size=%u bytes)\n",
                sig.dataoff,
                sig.datasize);
    }
    return mi_handle_superblob(img->data + sig.dataoff, (size_t)sig.datasize, meta_out, ent_out, stats);
}

static mi_status_t mi_handle_build_version(const uint8_t *cmd, uint32_t cmdsize, FILE *out) {
    if ((size_t)cmdsize < sizeof(struct build_version_command)) {
        return MI_ERR_MALFORMED;
    }
    struct build_version_command bv;
    memcpy(&bv, cmd, sizeof(bv));

    /* The tool entries must fit inside this load command. */
    size_t max_tools = ((size_t)cmdsize - sizeof(struct build_version_command)) / sizeof(struct build_tool_version);
    if ((size_t)bv.ntools > max_tools) {
        return MI_ERR_MALFORMED;
    }

    if (out != NULL) {
        fprintf(out, "  Build Version:  platform=%s, minos=", mi_platform_name(bv.platform));
        mi_print_version(out, bv.minos);
        fprintf(out, ", sdk=");
        mi_print_version(out, bv.sdk);
        fprintf(out, "\n");
    }
    return MI_OK;
}

static mi_status_t mi_handle_uuid(const uint8_t *cmd, uint32_t cmdsize, FILE *out) {
    if ((size_t)cmdsize < sizeof(struct uuid_command)) {
        return MI_ERR_MALFORMED;
    }
    struct uuid_command u;
    memcpy(&u, cmd, sizeof(u));

    if (out != NULL) {
        fprintf(out,
                "  UUID:           "
                "%02X%02X%02X%02X-%02X%02X-%02X%02X-%02X%02X-"
                "%02X%02X%02X%02X%02X%02X\n",
                u.uuid[0], u.uuid[1], u.uuid[2], u.uuid[3],
                u.uuid[4], u.uuid[5], u.uuid[6], u.uuid[7],
                u.uuid[8], u.uuid[9], u.uuid[10], u.uuid[11],
                u.uuid[12], u.uuid[13], u.uuid[14], u.uuid[15]);
    }
    return MI_OK;
}

/* ---------- Walking one image ---------- */

/*
 * Visits every load command of `img`.
 * - MI_PASS_VALIDATE checks every command and fills `stats` (prints nothing).
 * - The other passes print only the commands of their section to `out`.
 */
static mi_status_t mi_walk_load_commands(const mi_image_t *img, mi_pass_t pass, FILE *out, mi_image_stats_t *stats) {
    FILE *seg_out = (pass == MI_PASS_SEGMENTS) ? out : NULL;
    FILE *dylib_out = (pass == MI_PASS_DYLIBS) ? out : NULL;
    FILE *meta_out = (pass == MI_PASS_METADATA) ? out : NULL;
    FILE *ent_out = (pass == MI_PASS_ENTITLEMENTS) ? out : NULL;

    size_t cmd_offset = sizeof(struct mach_header_64);
    for (uint32_t i = 0; i < img->hdr.ncmds; ++i) {
        if (!mi_range_valid(img->cmds_end, cmd_offset, sizeof(struct load_command))) {
            return MI_ERR_MALFORMED;
        }

        struct load_command lc;
        memcpy(&lc, img->data + cmd_offset, sizeof(lc));

        /* cmdsize must be non-zero, 8-byte aligned (64-bit rule), and fit in sizeofcmds.
         * This also prevents infinite loops and out-of-bounds reads. */
        if (lc.cmdsize < sizeof(struct load_command) || (lc.cmdsize % 8U) != 0U ||
            !mi_range_valid(img->cmds_end, cmd_offset, (size_t)lc.cmdsize)) {
            return MI_ERR_MALFORMED;
        }

        const uint8_t *cmd = img->data + cmd_offset;
        mi_status_t status = MI_OK;
        size_t *counter = NULL;

        switch (lc.cmd) {
            case LC_SEGMENT_64:
                status = mi_handle_segment(img, cmd, lc.cmdsize, seg_out);
                counter = (stats != NULL) ? &stats->segment_count : NULL;
                break;

            case LC_LOAD_DYLIB:
            case LC_LOAD_WEAK_DYLIB:
            case LC_REEXPORT_DYLIB:
            case LC_LAZY_LOAD_DYLIB:
            case LC_LOAD_UPWARD_DYLIB:
            case LC_ID_DYLIB:
                status = mi_handle_dylib(cmd, lc.cmd, lc.cmdsize, dylib_out);
                counter = (stats != NULL) ? &stats->dylib_count : NULL;
                break;

            case LC_CODE_SIGNATURE:
                status = mi_handle_code_signature(img, cmd, lc.cmdsize, meta_out, ent_out, stats);
                counter = (stats != NULL) ? &stats->metadata_count : NULL;
                if (stats != NULL) {
                    stats->has_code_signature = true;
                }
                break;

            case LC_BUILD_VERSION:
                status = mi_handle_build_version(cmd, lc.cmdsize, meta_out);
                counter = (stats != NULL) ? &stats->metadata_count : NULL;
                break;

            case LC_UUID:
                status = mi_handle_uuid(cmd, lc.cmdsize, meta_out);
                counter = (stats != NULL) ? &stats->metadata_count : NULL;
                break;

            default:
                break;
        }

        if (status != MI_OK) {
            return status;
        }
        if (counter != NULL) {
            *counter += 1U;
        }
        cmd_offset += (size_t)lc.cmdsize;
    }

    /* The commands must fill sizeofcmds exactly. */
    if (cmd_offset != img->cmds_end) {
        return MI_ERR_MALFORMED;
    }
    return MI_OK;
}

/* Pass 1 for one image: read the header and validate every load command. */
static mi_status_t mi_validate_image(const uint8_t *data, size_t len, mi_image_t *img, mi_image_stats_t *stats) {
    memset(img, 0, sizeof(*img));
    memset(stats, 0, sizeof(*stats));

    if (len < sizeof(uint32_t)) {
        return MI_ERR_TRUNCATED;
    }
    uint32_t magic = 0;
    memcpy(&magic, data, sizeof(magic));
    if (magic != MH_MAGIC_64) {
        return MI_ERR_UNSUPPORTED;
    }

    if (len < sizeof(struct mach_header_64)) {
        return MI_ERR_TRUNCATED;
    }
    memcpy(&img->hdr, data, sizeof(img->hdr));
    if (!mi_range_valid(len, sizeof(struct mach_header_64), (size_t)img->hdr.sizeofcmds)) {
        return MI_ERR_TRUNCATED;
    }

    img->data = data;
    img->len = len;
    img->cmds_end = sizeof(struct mach_header_64) + (size_t)img->hdr.sizeofcmds;
    return mi_walk_load_commands(img, MI_PASS_VALIDATE, NULL, stats);
}

static void mi_print_header(FILE *out, const struct mach_header_64 *hdr) {
    fprintf(out, "Header:\n");
    fprintf(out, "  Magic:       0x%08x (MH_MAGIC_64)\n", hdr->magic);
    fprintf(out, "  CPU:         ");
    mi_print_cpu(out, hdr->cputype, hdr->cpusubtype);
    fprintf(out, "\n");
    fprintf(out, "  File Type:   %s (%u)\n", mi_filetype_name(hdr->filetype), hdr->filetype);
    fprintf(out, "  Load Cmds:   %u (%u bytes)\n", hdr->ncmds, hdr->sizeofcmds);
    fprintf(out, "  Flags:       0x%08x [", hdr->flags);
    mi_print_header_flags(out, hdr->flags);
    fprintf(out, "]\n");
}

/* Pass 2 for one already-validated image: print sections in a fixed order. */
static void mi_print_image(FILE *out, const mi_image_t *img, const mi_image_stats_t *stats, const mi_options_t *opts) {
    if (opts->show_header) {
        mi_print_header(out, &img->hdr);
    }
    /* The walks below cannot fail: the same image already passed MI_PASS_VALIDATE. */
    if (opts->show_segments && stats->segment_count > 0U) {
        fprintf(out, "Segments:\n");
        (void)mi_walk_load_commands(img, MI_PASS_SEGMENTS, out, NULL);
    }
    if (opts->show_dylibs && stats->dylib_count > 0U) {
        fprintf(out, "Linked Dylibs:\n");
        (void)mi_walk_load_commands(img, MI_PASS_DYLIBS, out, NULL);
    }
    if (opts->show_metadata && stats->metadata_count > 0U) {
        fprintf(out, "Metadata:\n");
        (void)mi_walk_load_commands(img, MI_PASS_METADATA, out, NULL);
    }
    if (opts->show_entitlements) {
        if (stats->entitlements_count > 0U) {
            fprintf(out, "Entitlements:\n");
            (void)mi_walk_load_commands(img, MI_PASS_ENTITLEMENTS, out, NULL);
        } else {
            fprintf(out, "Entitlements: none (no embedded entitlements blob)\n");
        }
    }
}

static void mi_add_to_summary(mi_summary_t *total, const mi_image_stats_t *stats) {
    total->slice_count += 1U;
    total->segment_count += stats->segment_count;
    total->dylib_count += stats->dylib_count;
    total->codedirectory_count += stats->codedir_count;
    total->entitlements_count += stats->entitlements_count;
    if (stats->has_code_signature) {
        total->signed_slice_count += 1U;
    }
    total->has_code_signature = (total->slice_count > 0U && total->signed_slice_count == total->slice_count);
}

/* ---------- Thin (single-architecture) files ---------- */

static mi_status_t mi_inspect_thin(const uint8_t *buf, size_t len, const mi_options_t *opts, FILE *out, mi_summary_t *total) {
    mi_image_t img;
    mi_image_stats_t stats;
    mi_status_t status = mi_validate_image(buf, len, &img, &stats);
    if (status != MI_OK) {
        return status;
    }
    if (out != NULL) {
        mi_print_image(out, &img, &stats, opts);
    }
    mi_add_to_summary(total, &stats);
    return MI_OK;
}

/* ---------- Universal (Fat) files ---------- */

/* Reads and checks the whole Fat table. Fat fields are always big-endian on disk. */
static mi_status_t mi_read_fat_table(const uint8_t *buf,
                                     size_t len,
                                     bool is_64,
                                     uint32_t nfat,
                                     mi_fat_slice_t *slices) {
    size_t entry_size = is_64 ? sizeof(struct fat_arch_64) : sizeof(struct fat_arch);
    size_t table_end = sizeof(struct fat_header) + (size_t)nfat * entry_size;
    if (!mi_range_valid(len, 0U, table_end)) {
        return MI_ERR_MALFORMED; /* table claims more entries than the file holds */
    }

    for (uint32_t i = 0; i < nfat; ++i) {
        mi_fat_slice_t *s = &slices[i];
        size_t entry_off = sizeof(struct fat_header) + (size_t)i * entry_size;
        uint32_t align = 0U;
        memset(s, 0, sizeof(*s));

        if (is_64) {
            struct fat_arch_64 fa;
            memcpy(&fa, buf + entry_off, sizeof(fa));
            s->cputype = (cpu_type_t)OSSwapBigToHostInt32((uint32_t)fa.cputype);
            s->cpusubtype = (cpu_subtype_t)OSSwapBigToHostInt32((uint32_t)fa.cpusubtype);
            s->offset = OSSwapBigToHostInt64(fa.offset);
            s->size = OSSwapBigToHostInt64(fa.size);
            align = OSSwapBigToHostInt32(fa.align);
        } else {
            struct fat_arch fa;
            memcpy(&fa, buf + entry_off, sizeof(fa));
            s->cputype = (cpu_type_t)OSSwapBigToHostInt32((uint32_t)fa.cputype);
            s->cpusubtype = (cpu_subtype_t)OSSwapBigToHostInt32((uint32_t)fa.cpusubtype);
            s->offset = (uint64_t)OSSwapBigToHostInt32(fa.offset);
            s->size = (uint64_t)OSSwapBigToHostInt32(fa.size);
            align = OSSwapBigToHostInt32(fa.align);
        }

        if (align > MI_MAX_FAT_ALIGN) {
            return MI_ERR_MALFORMED;
        }
        /* A slice may not start inside the Fat header/table, or run past the file. */
        if (s->offset < (uint64_t)table_end ||
            !mi_range_valid(len, (size_t)s->offset, (size_t)s->size)) {
            return MI_ERR_MALFORMED;
        }
        /* Slices may not overlap (otherwise one region could be parsed up to 64 times). */
        for (uint32_t j = 0; j < i; ++j) {
            const mi_fat_slice_t *prev = &slices[j];
            if (s->offset < prev->offset + prev->size && prev->offset < s->offset + s->size) {
                return MI_ERR_MALFORMED;
            }
        }
    }
    return MI_OK;
}

static mi_status_t mi_inspect_fat(const uint8_t *buf,
                                  size_t len,
                                  bool is_64,
                                  const mi_options_t *opts,
                                  FILE *out,
                                  mi_summary_t *total) {
    if (len < sizeof(struct fat_header)) {
        return MI_ERR_TRUNCATED;
    }
    struct fat_header fhdr;
    memcpy(&fhdr, buf, sizeof(fhdr));
    uint32_t nfat = OSSwapBigToHostInt32(fhdr.nfat_arch);

    /* Java .class files also start with 0xCAFEBABE; their version number lands in
     * nfat_arch. A count outside 1..64 is treated as "not a Fat binary". */
    if (nfat == 0U || nfat > MI_MAX_FAT_ARCHES) {
        return MI_ERR_NOT_MACHO;
    }

    mi_fat_slice_t slices[MI_MAX_FAT_ARCHES];
    mi_status_t status = mi_read_fat_table(buf, len, is_64, nfat, slices);
    if (status != MI_OK) {
        return status;
    }

    /* Pass 1: validate every slice before printing anything. */
    size_t inspectable = 0;
    for (uint32_t i = 0; i < nfat; ++i) {
        mi_fat_slice_t *s = &slices[i];
        const uint8_t *slice_data = buf + (size_t)s->offset;
        size_t slice_len = (size_t)s->size;

        if (slice_len < sizeof(uint32_t)) {
            return MI_ERR_MALFORMED;
        }
        uint32_t magic = 0;
        memcpy(&magic, slice_data, sizeof(magic));

        if (magic == MH_MAGIC || magic == MH_CIGAM || magic == MH_CIGAM_64) {
            s->skipped = true; /* 32-bit or big-endian: note it, keep going */
            continue;
        }
        if (magic != MH_MAGIC_64) {
            return MI_ERR_MALFORMED; /* not Mach-O at all */
        }

        status = mi_validate_image(slice_data, slice_len, &s->image, &s->stats);
        if (status != MI_OK) {
            return status;
        }
        if (s->image.hdr.cputype != s->cputype) {
            return MI_ERR_MALFORMED; /* Fat table and slice header disagree */
        }
        inspectable += 1U;
    }

    if (inspectable == 0U) {
        return MI_ERR_UNSUPPORTED;
    }

    /* Pass 2: everything is valid, so print and count. */
    if (out != NULL) {
        fprintf(out, "Container: Universal (Fat%s) binary with %u slice(s)\n", is_64 ? "64" : "", nfat);
    }
    for (uint32_t i = 0; i < nfat; ++i) {
        const mi_fat_slice_t *s = &slices[i];
        if (out != NULL) {
            fprintf(out, "\n--- Slice %u/%u: ", i + 1U, nfat);
            mi_print_cpu(out, s->cputype, s->cpusubtype);
            fprintf(out, ", offset=0x%llx, size=%llu bytes ---\n",
                    (unsigned long long)s->offset,
                    (unsigned long long)s->size);
            if (s->skipped) {
                fprintf(out, "  Skipped: 32-bit or big-endian Mach-O slices are not supported.\n");
            } else {
                mi_print_image(out, &s->image, &s->stats, opts);
            }
        }
        if (!s->skipped) {
            mi_add_to_summary(total, &s->stats);
        }
    }
    return MI_OK;
}

/* ---------- Public API ---------- */

mi_status_t mi_inspect_buffer(const uint8_t *buf,
                              size_t len,
                              const mi_options_t *opts,
                              FILE *out,
                              mi_summary_t *summary) {
    if (summary != NULL) {
        memset(summary, 0, sizeof(*summary));
    }
    if (buf == NULL) {
        return MI_ERR_INVALID_ARG;
    }

    mi_options_t effective_opts = (opts != NULL) ? *opts : mi_default_options();

    if (len < sizeof(uint32_t)) {
        return MI_ERR_TRUNCATED;
    }

    uint32_t magic = 0;
    memcpy(&magic, buf, sizeof(magic));

    mi_summary_t total;
    memset(&total, 0, sizeof(total));
    mi_status_t status;

    /* Fat headers are big-endian on disk, so decode the same 4 bytes that way. */
    uint32_t fat_magic = OSSwapBigToHostInt32(magic);
    if (fat_magic == FAT_MAGIC || fat_magic == FAT_MAGIC_64) {
        status = mi_inspect_fat(buf, len, fat_magic == FAT_MAGIC_64, &effective_opts, out, &total);
    } else if (magic == MH_MAGIC_64) {
        status = mi_inspect_thin(buf, len, &effective_opts, out, &total);
    } else if (magic == MH_MAGIC || magic == MH_CIGAM || magic == MH_CIGAM_64) {
        status = MI_ERR_UNSUPPORTED;
    } else {
        status = MI_ERR_NOT_MACHO;
    }

    if (status == MI_OK && summary != NULL) {
        *summary = total;
    }
    return status;
}

/* Reads exactly `len` bytes, retrying after short reads and signals. */
static mi_status_t mi_read_all(int fd, uint8_t *buf, size_t len) {
    size_t done = 0;
    while (done < len) {
        ssize_t n = read(fd, buf + done, len - done);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            return MI_ERR_IO;
        }
        if (n == 0) {
            return MI_ERR_IO; /* file got shorter after fstat() */
        }
        done += (size_t)n;
    }
    return MI_OK;
}

mi_status_t mi_inspect_file(const char *path,
                            const mi_options_t *opts,
                            FILE *out,
                            mi_summary_t *summary) {
    if (summary != NULL) {
        memset(summary, 0, sizeof(*summary));
    }
    if (path == NULL || path[0] == '\0') {
        return MI_ERR_INVALID_ARG;
    }

    /* O_NONBLOCK: opening a FIFO (named pipe) must not hang waiting for a writer. */
    int fd = open(path, O_RDONLY | O_NONBLOCK);
    if (fd < 0) {
        return MI_ERR_IO;
    }

    struct stat info;
    if (fstat(fd, &info) != 0 || !S_ISREG(info.st_mode) || info.st_size < 0) {
        close(fd);
        return MI_ERR_IO;
    }
    if (info.st_size == 0) {
        close(fd);
        return MI_ERR_TRUNCATED;
    }
    if ((uint64_t)info.st_size > MI_MAX_FILE_SIZE) {
        close(fd);
        return MI_ERR_TOO_LARGE;
    }

    size_t buf_len = (size_t)info.st_size;
    uint8_t *buf = (uint8_t *)malloc(buf_len);
    if (buf == NULL) {
        close(fd);
        return MI_ERR_IO;
    }

    mi_status_t status = mi_read_all(fd, buf, buf_len);
    close(fd);

    if (status == MI_OK) {
        status = mi_inspect_buffer(buf, buf_len, opts, out, summary);
    }
    free(buf);
    return status;
}

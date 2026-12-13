#define _POSIX_C_SOURCE 200809L

#include "../src/apt_parser.h"

#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static int g_checks = 0, g_failed = 0, g_tests = 0;

#define CHECK(cond)                                                              \
    do {                                                                         \
        ++g_checks;                                                              \
        if (!(cond)) {                                                           \
            ++g_failed;                                                          \
            fprintf(stderr, "  FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);    \
        }                                                                        \
    } while (0)

#define RUN(fn)                      \
    do {                             \
        ++g_tests;                   \
        fprintf(stderr, "- %s\n", #fn); \
        fn();                        \
    } while (0)

#define HASH "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

/* Builds one stanza; `deps` NULL omits Depends. Caller frees. */
static char *stanza(const char *name, const char *arch, const char *deps, const char *filename,
                    const char *size, const char *sha) {
    char *s = malloc(2048);
    int n = snprintf(s, 2048, "Package: %s\nVersion: 1.0\nArchitecture: %s\nFilename: %s\nSize: %s\nSHA256: %s\nMaintainer: Test <t@example.invalid>\n",
                     name, arch, filename, size, sha);
    if (deps != NULL) {
        n += snprintf(s + n, (size_t)(2048 - n), "Depends: %s\n", deps);
    }
    snprintf(s + n, (size_t)(2048 - n), "Description: synthetic test package\n\n");
    return s;
}

static char *cat(char *a, char *b) {
    size_t la = strlen(a), lb = strlen(b);
    char *r = malloc(la + lb + 1);
    memcpy(r, a, la);
    memcpy(r + la, b, lb + 1);
    free(a);
    free(b);
    return r;
}

static char *simple(const char *name, const char *deps) {
    return stanza(name, "iphoneos-arm64", deps, "pool/x.deb", "100", HASH);
}

static char *procursus(void) {
    char *s = simple("base", NULL);
    s = cat(s, simple("dpkg", "base"));
    s = cat(s, simple("apt", "dpkg (>= 1.0), base"));
    return cat(s, simple("sileo", "apt (>= 2.0) | dpkg, dpkg"));
}

static ai_status_t pk(const char *text, const ai_options_t *o, char **captured, ai_summary_t *sum) {
    FILE *f = tmpfile();
    ai_status_t st = ai_packages_buffer((const uint8_t *)text, strlen(text), o, f, sum);
    long n = ftell(f);
    rewind(f);
    char *c = calloc((size_t)n + 1, 1);
    if (n > 0 && fread(c, 1, (size_t)n, f) != (size_t)n) {
        c[0] = '\0';
    }
    fclose(f);
    if (captured != NULL) {
        *captured = c;
    } else {
        free(c);
    }
    return st;
}

static ai_status_t pk_status(const char *text) {
    return pk(text, NULL, NULL, NULL);
}

static ai_status_t pk_resolve(const char *text, const char *root, char **captured, ai_summary_t *sum) {
    ai_options_t o = { false, root };
    return pk(text, &o, captured, sum);
}

/* ---------- Packages ---------- */

static void test_valid_multi_stanza(void) {
    char *t = procursus(), *cap;
    ai_summary_t sum;
    CHECK(pk(t, NULL, &cap, &sum) == AI_OK);
    CHECK(sum.package_count == 4);
    CHECK(strstr(cap, "Packages: 4") != NULL);
    CHECK(strstr(cap, "sileo 1.0 iphoneos-arm64 100") != NULL);
    free(cap);
    free(t);
}

static void test_out_null_and_no_output_on_error(void) {
    char *t = procursus();
    ai_summary_t sum;
    CHECK(ai_packages_buffer((const uint8_t *)t, strlen(t), NULL, NULL, &sum) == AI_OK);
    CHECK(sum.package_count == 4);
    CHECK(ai_packages_buffer((const uint8_t *)t, strlen(t), NULL, NULL, NULL) == AI_OK);
    /* a valid first stanza followed by a bad one must print nothing at all */
    char *bad = cat(simple("base", NULL), stanza("dpkg", "iphoneos-arm64", NULL, "../evil", "1", HASH));
    char *cap;
    CHECK(pk(bad, NULL, &cap, &sum) == AI_ERR_UNSAFE_PATH);
    CHECK(cap[0] == '\0');
    CHECK(sum.package_count == 0);
    CHECK(strstr(sum.detail, "stanza 2") != NULL);
    free(cap);
    free(bad);
    free(t);
}

static void test_resolve_order(void) {
    char *t = procursus(), *cap;
    ai_summary_t sum;
    CHECK(pk_resolve(t, "sileo", &cap, &sum) == AI_OK);
    CHECK(sum.resolved_count == 4);
    const char *b = strstr(cap, "1. base"), *d = strstr(cap, "2. dpkg"), *a = strstr(cap, "3. apt"),
               *s = strstr(cap, "4. sileo");
    CHECK(b && d && a && s && b < d && d < a && a < s);
    free(cap);
    CHECK(pk_resolve(t, "base", &cap, &sum) == AI_OK && sum.resolved_count == 1);
    CHECK(strstr(cap, "1. base") != NULL && strstr(cap, "sileo") == NULL);
    free(cap);
    CHECK(pk_resolve(t, "apt", NULL, &sum) == AI_OK && sum.resolved_count == 3);
    free(t);
}

static void test_alternatives_and_constraints(void) {
    /* the first alternative that exists is followed */
    char *t = cat(simple("base", NULL), simple("dpkg", "base"));
    t = cat(t, simple("tool", "dpkg (>= 1.0) [iphoneos-arm64], base:any (<< 9) | ghost"));
    ai_summary_t sum;
    CHECK(pk_resolve(t, "tool", NULL, &sum) == AI_OK && sum.resolved_count == 3);
    free(t);
    t = cat(simple("base", NULL), simple("tool", "ghost | base"));
    CHECK(pk_resolve(t, "tool", NULL, &sum) == AI_OK && sum.resolved_count == 2); /* falls back to base */
    free(t);
    t = cat(simple("base", NULL), simple("tool", "ghost | phantom (>= 1) | base:any, base"));
    CHECK(pk_resolve(t, "tool", NULL, &sum) == AI_OK && sum.resolved_count == 2); /* third alternative */
    free(t);
    t = cat(simple("base", NULL), simple("tool", "ghost | phantom"));
    CHECK(pk_resolve(t, "tool", NULL, &sum) == AI_ERR_MISSING_DEP);
    CHECK(strstr(sum.detail, "tool needs ghost") != NULL);
    free(t);
}

static void test_missing_dep(void) {
    char *t = cat(simple("base", NULL), simple("sileo", "base, libmissing"));
    ai_summary_t sum;
    char *cap;
    CHECK(pk_resolve(t, "sileo", &cap, &sum) == AI_ERR_MISSING_DEP);
    CHECK(cap[0] == '\0');
    CHECK(strstr(sum.detail, "sileo needs libmissing") != NULL);
    free(cap);
    /* unreachable missing dep does not matter, and plain validation ignores it */
    CHECK(pk_resolve(t, "base", NULL, &sum) == AI_OK);
    CHECK(pk_status(t) == AI_OK);
    free(t);
}

static void test_cycles(void) {
    ai_summary_t sum;
    char *t = cat(simple("aa", "bb"), simple("bb", "aa"));
    CHECK(pk_resolve(t, "aa", NULL, &sum) == AI_ERR_CYCLE);
    CHECK(strstr(sum.detail, "aa -> bb -> aa") != NULL);
    free(t);
    t = simple("selfdep", "selfdep");
    CHECK(pk_resolve(t, "selfdep", NULL, &sum) == AI_ERR_CYCLE);
    free(t);
    t = cat(cat(simple("root", "aa"), simple("aa", "bb")), cat(simple("bb", "cc"), simple("cc", "aa")));
    char *cap;
    CHECK(pk_resolve(t, "root", &cap, &sum) == AI_ERR_CYCLE);
    CHECK(cap[0] == '\0');
    CHECK(strstr(sum.detail, "aa -> bb -> cc -> aa") != NULL);
    free(cap);
    free(t);
}

static void test_diamond_is_not_a_cycle(void) {
    char *t = cat(cat(simple("base", NULL), simple("left", "base")), cat(simple("right", "base"), simple("top", "left, right")));
    char *cap;
    ai_summary_t sum;
    CHECK(pk_resolve(t, "top", &cap, &sum) == AI_OK && sum.resolved_count == 4);
    CHECK(strstr(cap, "1. base") != NULL && strstr(cap, "4. top") != NULL);
    free(cap);
    free(t);
}

static void test_long_chain_no_stack_overflow(void) {
    enum { N = 20000 };
    size_t cap = (size_t)N * 220 + 64;
    char *t = malloc(cap), *w = t;
    for (int i = 0; i < N; ++i) {
        char dep[32];
        snprintf(dep, sizeof dep, "pk%05d", i - 1);
        w += snprintf(w, cap - (size_t)(w - t),
                      "Package: pk%05d\nVersion: 1\nArchitecture: all\nFilename: a/b.deb\nSize: 1\nSHA256: " HASH "\n%s%s%s\n",
                      i, i ? "Depends: " : "", i ? dep : "", i ? "\n" : "");
    }
    ai_summary_t sum;
    CHECK(pk_resolve(t, "pk19999", NULL, &sum) == AI_OK);
    CHECK(sum.resolved_count == (size_t)N);
    free(t);
}

static void test_unknown_and_invalid_resolve(void) {
    char *t = procursus();
    ai_summary_t sum;
    CHECK(pk_resolve(t, "nope", NULL, &sum) == AI_ERR_UNKNOWN_PACKAGE);
    CHECK(pk_resolve(t, "Bad Name", NULL, &sum) == AI_ERR_INVALID_ARG);
    CHECK(pk_resolve(t, "", NULL, &sum) == AI_ERR_INVALID_ARG);
    free(t);
}

static void test_bad_sha256(void) {
    const char *bad[] = { "abc", "", "zz23456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
                          HASH "0", "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcde" };
    for (size_t i = 0; i < sizeof bad / sizeof bad[0]; ++i) {
        char *t = stanza("base", "iphoneos-arm64", NULL, "a/b.deb", "1", bad[i]);
        ai_status_t st = pk_status(t);
        CHECK(st == AI_ERR_BAD_SHA256 || st == AI_ERR_MALFORMED || st == AI_ERR_MISSING_FIELD);
        CHECK(st != AI_OK);
        free(t);
    }
    char *t = stanza("base", "iphoneos-arm64", NULL, "a/b.deb", "1", "0123456789ABCDEF0123456789abcdef0123456789abcdef0123456789abcdef");
    CHECK(pk_status(t) == AI_OK); /* upper-case hex is valid hex */
    free(t);
}

static void test_bad_size(void) {
    const char *bad[] = { "-1", "abc", "1.5", "+5", "1 2", "9999999999999999", "0x10" };
    for (size_t i = 0; i < sizeof bad / sizeof bad[0]; ++i) {
        char *t = stanza("base", "iphoneos-arm64", NULL, "a/b.deb", bad[i], HASH);
        CHECK(pk_status(t) == AI_ERR_BAD_SIZE);
        free(t);
    }
    char *t = stanza("base", "iphoneos-arm64", NULL, "a/b.deb", "0", HASH);
    CHECK(pk_status(t) == AI_OK);
    free(t);
    t = stanza("base", "iphoneos-arm64", NULL, "a/b.deb", "", HASH);
    CHECK(pk_status(t) != AI_OK);
    free(t);
}

static void test_unsafe_filename(void) {
    const char *bad[] = { "../x.deb", "/abs/x.deb", "a/../b.deb", "a/..", "a//b.deb", "./x.deb", "a/./b.deb",
                          "dir/", "a b.deb", "a\\b.deb", "a/%2e%2e/b", "caf\xc3\xa9.deb", ".." };
    for (size_t i = 0; i < sizeof bad / sizeof bad[0]; ++i) {
        char *t = stanza("base", "iphoneos-arm64", NULL, bad[i], "1", HASH);
        CHECK(pk_status(t) == AI_ERR_UNSAFE_PATH);
        free(t);
    }
    char *t = stanza("base", "iphoneos-arm64", NULL, "pool/main/b/base_1.0+nmu~1_iphoneos-arm64.deb", "1", HASH);
    CHECK(pk_status(t) == AI_OK);
    free(t);
}

static void test_strict_rootless(void) {
    char *old = stanza("base", "iphoneos-arm", NULL, "a/b.deb", "1", HASH);
    ai_options_t strict = { true, NULL };
    ai_summary_t sum;
    CHECK(pk_status(old) == AI_OK);
    CHECK(pk(old, &strict, NULL, &sum) == AI_ERR_BAD_ARCH);
    CHECK(strstr(sum.detail, "Architecture") != NULL);
    free(old);
    char *mixed = cat(stanza("base", "all", NULL, "a/b.deb", "1", HASH), simple("dpkg", "base"));
    char *cap;
    CHECK(pk(mixed, &strict, &cap, NULL) == AI_OK);
    CHECK(strstr(cap, "strict-rootless on") != NULL);
    free(cap);
    free(mixed);
    char *amd = stanza("base", "amd64", NULL, "a/b.deb", "1", HASH);
    CHECK(pk(amd, &strict, NULL, NULL) == AI_ERR_BAD_ARCH);
    free(amd);
}

static void test_depends_optional_and_bad(void) {
    char *t = simple("base", NULL);
    CHECK(pk_status(t) == AI_OK);
    free(t);
    const char *bad[] = { "dpkg,", ", dpkg", "dpkg,, apt", "Dpkg", "dpkg (>= 1", "dpkg | ", "a", "dpkg apt", "dpkg ()", "dpkg:" };
    for (size_t i = 0; i < sizeof bad / sizeof bad[0]; ++i) {
        t = simple("sileo", bad[i]);
        CHECK(pk_status(t) == AI_ERR_BAD_DEPENDS);
        free(t);
    }
    t = simple("sileo", "");
    CHECK(pk_status(t) != AI_OK);
    free(t);
    /* multi-line Depends */
    t = cat(simple("base", NULL), simple("dpkg", "base"));
    char *ml = strdup("Package: tool\nVersion: 1\nArchitecture: all\nFilename: a/b.deb\nSize: 1\nSHA256: " HASH
                      "\nDepends: base,\n dpkg (>= 1),\n\tbase\n");
    t = cat(t, ml);
    ai_summary_t sum;
    CHECK(pk_resolve(t, "tool", NULL, &sum) == AI_OK && sum.resolved_count == 3);
    free(t);
}

static void test_required_and_duplicate_fields(void) {
    const char *fields[] = { "Package", "Version", "Architecture", "Filename", "Size", "SHA256" };
    for (size_t i = 0; i < 6; ++i) {
        char *t = simple("base", NULL), *p = strstr(t, fields[i]);
        p[0] = 'X'; /* rename the field so it is missing */
        CHECK(pk_status(t) == AI_ERR_MISSING_FIELD);
        free(t);
    }
    char *t = strdup("Package: base\nPackage: other\nVersion: 1\nArchitecture: all\nFilename: a\nSize: 1\nSHA256: " HASH "\n");
    CHECK(pk_status(t) == AI_ERR_DUPLICATE_FIELD);
    free(t);
    t = cat(simple("base", NULL), simple("base", NULL));
    ai_summary_t sum;
    CHECK(pk(t, NULL, NULL, &sum) == AI_ERR_DUPLICATE_PACKAGE);
    free(t);
}

static void test_syntax_edges(void) {
    CHECK(pk_status("") == AI_ERR_TRUNCATED);
    CHECK(pk_status("\n\n\n") == AI_ERR_MALFORMED);
    CHECK(pk_status(" continuation: first\n") == AI_ERR_MALFORMED);
    CHECK(pk_status("no colon here\n") == AI_ERR_MALFORMED);
    CHECK(pk_status(": empty name\n") == AI_ERR_MALFORMED);
    CHECK(pk_status("# comment\n") == AI_ERR_MALFORMED);
    CHECK(pk_status("Package: base\n   \n") == AI_ERR_MALFORMED);
    char *t = simple("base", NULL);
    CHECK(pk(t, NULL, NULL, NULL) == AI_OK);
    t[strlen(t) - 1] = '\0'; /* drop blank-line terminator */
    t[strlen(t) - 1] = '\0'; /* and the final newline */
    CHECK(pk_status(t) == AI_OK); /* no trailing newline is fine */
    free(t);
    t = cat(simple("base", NULL), strdup("\n\n\n"));
    CHECK(pk_status(t) == AI_OK);
    free(t);
    t = simple("base", NULL);
    char *crlf = malloc(strlen(t) * 2 + 1), *w = crlf;
    for (char *r = t; *r; ++r) {
        if (*r == '\n') {
            *w++ = '\r';
        }
        *w++ = *r;
    }
    *w = '\0';
    CHECK(pk_status(crlf) == AI_ERR_MALFORMED);
    free(crlf);
    free(t);
    const uint8_t nul[] = "Package: base\0\n";
    CHECK(ai_packages_buffer(nul, sizeof nul - 1, NULL, NULL, NULL) == AI_ERR_MALFORMED);
    CHECK(ai_packages_buffer(NULL, 5, NULL, NULL, NULL) == AI_ERR_INVALID_ARG);
    CHECK(ai_packages_buffer(NULL, 0, NULL, NULL, NULL) == AI_ERR_TRUNCATED);
    /* too many fields in one stanza */
    char *many = malloc(300 * 16), *m = many;
    for (int i = 0; i < 300; ++i) {
        m += sprintf(m, "X-F%d: v\n", i);
    }
    CHECK(pk_status(many) == AI_ERR_MALFORMED);
    free(many);
}

static void test_terminal_escapes(void) {
    /* ESC (and every other control byte) is rejected before anything can be printed */
    char *t = strdup("Package: base\nVersion: 1\nArchitecture: all\nFilename: a\nSize: 1\nSHA256: " HASH
                     "\nDescription: \x1b[31mred\x1b[0m\n");
    char *cap;
    CHECK(pk(t, NULL, &cap, NULL) == AI_ERR_MALFORMED);
    CHECK(cap[0] == '\0');
    free(cap);
    free(t);
    t = simple("ba\x1b" "se", NULL);
    CHECK(pk_status(t) == AI_ERR_MALFORMED);
    free(t);
    t = simple("base", NULL);
    t[strlen(t) - 3] = '\x7f';
    CHECK(pk_status(t) == AI_ERR_MALFORMED);
    free(t);
}

/* ---------- Release / InRelease ---------- */

static const char *REL_BODY =
    "Origin: Procursus Test\nLabel: test\nSuite: iphoneos-arm64\nCodename: ios\nArchitectures: iphoneos-arm64 all\n"
    "Components: main\nDate: Sat, 13 Dec 2026 00:00:00 UTC\nMD5Sum:\n d41d8cd98f00b204e9800998ecf8427e 0 main/x\n"
    "SHA256:\n " HASH " 1234 main/binary-iphoneos-arm64/Packages\n " HASH " 99 main/binary-iphoneos-arm64/Packages.gz\n";

static ai_status_t rl(const char *text, char **captured, ai_summary_t *sum) {
    FILE *f = tmpfile();
    ai_status_t st = ai_release_buffer((const uint8_t *)text, strlen(text), f, sum);
    long n = ftell(f);
    rewind(f);
    char *c = calloc((size_t)n + 1, 1);
    if (n > 0 && fread(c, 1, (size_t)n, f) != (size_t)n) {
        c[0] = '\0';
    }
    fclose(f);
    if (captured != NULL) {
        *captured = c;
    } else {
        free(c);
    }
    return st;
}

static char *clearsign(const char *body, const char *sig_tail) {
    char *s = malloc(strlen(body) * 2 + 1024);
    sprintf(s, "-----BEGIN PGP SIGNED MESSAGE-----\nHash: SHA512\n\n%s-----BEGIN PGP SIGNATURE-----\n\n%s", body, sig_tail);
    return s;
}

#define GOOD_SIG "iQIzBAEBCgAdFiEEtest+synthetic/signature==\n=AbCd\n-----END PGP SIGNATURE-----\n"

static void test_release_plain(void) {
    char *cap;
    ai_summary_t sum;
    CHECK(rl(REL_BODY, &cap, &sum) == AI_OK);
    CHECK(sum.entry_count == 2 && !sum.clearsigned);
    CHECK(strstr(cap, "Origin: Procursus Test") != NULL);
    CHECK(strstr(cap, "Suite: iphoneos-arm64") != NULL);
    CHECK(strstr(cap, "Architectures: iphoneos-arm64 all") != NULL);
    CHECK(strstr(cap, "Components: main") != NULL);
    CHECK(strstr(cap, "main/binary-iphoneos-arm64/Packages.gz 99") != NULL);
    CHECK(strstr(cap, "Signature: none") != NULL);
    free(cap);
    CHECK(ai_release_buffer((const uint8_t *)REL_BODY, strlen(REL_BODY), NULL, NULL) == AI_OK);
}

static void test_inrelease(void) {
    char *t = clearsign(REL_BODY, GOOD_SIG), *cap;
    ai_summary_t sum;
    CHECK(rl(t, &cap, &sum) == AI_OK);
    CHECK(sum.clearsigned && sum.entry_count == 2);
    CHECK(strstr(cap, "unverified (offline)") != NULL);
    CHECK(strstr(cap, "verified") == strstr(cap, "verified (offline)") - 2 || strstr(cap, "NOT cryptographically verified") != NULL);
    CHECK(strstr(cap, "Origin: Procursus Test") != NULL);
    free(cap);
    free(t);
    /* dash-escaped body line ("- Label: ...") is unescaped; trailing blank lines after END are fine */
    char *esc = strdup("Origin: x\nSuite: s\nArchitectures: all\nComponents: main\nSHA256:\n " HASH " 1 a/b\n- Label: dash-escaped\n");
    t = clearsign(esc, GOOD_SIG);
    strcat(t, "\n\n");
    CHECK(rl(t, NULL, NULL) == AI_OK);
    free(t);
    free(esc);
}

static void test_inrelease_envelope_errors(void) {
    char *t = clearsign(REL_BODY, "");
    CHECK(rl(t, NULL, NULL) == AI_ERR_BAD_ENVELOPE); /* no signature block content */
    free(t);
    t = clearsign(REL_BODY, "iQIz\n=AbCd\n"); /* no END line */
    CHECK(rl(t, NULL, NULL) == AI_ERR_BAD_ENVELOPE);
    free(t);
    t = clearsign(REL_BODY, GOOD_SIG);
    strcat(t, "trailing garbage\n");
    CHECK(rl(t, NULL, NULL) == AI_ERR_BAD_ENVELOPE);
    free(t);
    t = clearsign(REL_BODY, "!!notbase64!!\n-----END PGP SIGNATURE-----\n");
    CHECK(rl(t, NULL, NULL) == AI_ERR_BAD_ENVELOPE);
    free(t);
    t = clearsign(REL_BODY, "-----END PGP SIGNATURE-----\n"); /* END but zero data lines */
    CHECK(rl(t, NULL, NULL) == AI_ERR_BAD_ENVELOPE);
    free(t);
    CHECK(rl("-----BEGIN PGP MESSAGE-----\nabc\n", NULL, NULL) == AI_ERR_BAD_ENVELOPE);
    CHECK(rl("-----BEGIN PGP SIGNED MESSAGE-----\nHash: SHA256\n", NULL, NULL) == AI_ERR_BAD_ENVELOPE);
    CHECK(rl("-----BEGIN PGP SIGNED MESSAGE-----\nnot a header\n\nx\n", NULL, NULL) == AI_ERR_BAD_ENVELOPE);
    /* un-escaped line starting with '-' inside the body */
    char *bad = malloc(strlen(REL_BODY) + 16);
    sprintf(bad, "%s-bad\n", REL_BODY);
    t = clearsign(bad, GOOD_SIG);
    CHECK(rl(t, NULL, NULL) == AI_ERR_BAD_ENVELOPE);
    free(t);
    free(bad);
}

static void test_release_bad_entries(void) {
    const char *pre = "Origin: o\nSuite: s\nArchitectures: all\nComponents: main\nSHA256:\n";
    const char *entries[] = {
        " abc 1 main/Packages\n",
        " " HASH " -1 main/Packages\n",
        " " HASH " 1x main/Packages\n",
        " " HASH " 1 ../Packages\n",
        " " HASH " 1 /abs/Packages\n",
        " " HASH " 1 a//Packages\n",
        " " HASH " 1\n",
        " " HASH " 1 a b\n",
        "",
    };
    ai_status_t want[] = { AI_ERR_BAD_SHA256, AI_ERR_BAD_SIZE, AI_ERR_BAD_SIZE, AI_ERR_UNSAFE_PATH, AI_ERR_UNSAFE_PATH,
                           AI_ERR_UNSAFE_PATH, AI_ERR_MALFORMED, AI_ERR_MALFORMED, AI_ERR_MALFORMED };
    for (size_t i = 0; i < sizeof want / sizeof want[0]; ++i) {
        char *t = malloc(strlen(pre) + strlen(entries[i]) + 1);
        sprintf(t, "%s%s", pre, entries[i]);
        char *cap;
        CHECK(rl(t, &cap, NULL) == want[i]);
        CHECK(cap[0] == '\0');
        free(cap);
        free(t);
    }
}

static void test_release_missing_fields(void) {
    const char *names[] = { "Suite", "Architectures", "Components", "SHA256" };
    for (size_t i = 0; i < 4; ++i) {
        char *t = strdup(REL_BODY);
        char *p = strstr(t, names[i]);
        p[0] = 'X';
        CHECK(rl(t, NULL, NULL) == AI_ERR_MISSING_FIELD);
        free(t);
    }
    char *t = strdup(REL_BODY);
    strstr(t, "Origin")[0] = 'X';
    CHECK(rl(t, NULL, NULL) == AI_OK); /* Origin is optional */
    free(t);
    char *two = malloc(strlen(REL_BODY) * 2 + 2);
    sprintf(two, "%s\n%s", REL_BODY, REL_BODY);
    CHECK(rl(two, NULL, NULL) == AI_ERR_MALFORMED);
    free(two);
    CHECK(rl("Origin: a\nOrigin: b\nSuite: s\nArchitectures: all\nComponents: main\nSHA256:\n " HASH " 1 a\n", NULL, NULL) ==
          AI_ERR_DUPLICATE_FIELD);
    CHECK(rl("Suite: s\nArchitectures: all!\nComponents: main\nSHA256:\n " HASH " 1 a\n", NULL, NULL) == AI_ERR_MALFORMED);
    CHECK(rl("Suite: s\nArchitectures: all\nComponents: ma/in\nSHA256:\n " HASH " 1 a\n", NULL, NULL) == AI_ERR_MALFORMED);
    CHECK(rl("", NULL, NULL) == AI_ERR_TRUNCATED);
}

static void test_release_escape_output(void) {
    char *t = strdup("Origin: caf\xc3\xa9\nSuite: s\nArchitectures: all\nComponents: main\nSHA256:\n " HASH " 1 a/b\n");
    char *cap;
    CHECK(rl(t, &cap, NULL) == AI_OK);
    CHECK(strstr(cap, "Origin: caf\\xc3\\xa9") != NULL);
    CHECK(strchr(cap, '\xc3') == NULL);
    free(cap);
    free(t);
    t = strdup("Origin: a\x1b[2Jb\nSuite: s\nArchitectures: all\nComponents: main\nSHA256:\n " HASH " 1 a/b\n");
    CHECK(rl(t, NULL, NULL) == AI_ERR_MALFORMED);
    free(t);
}


/* ---------- Review-fix tests ---------- */

static char *vstanza(const char *name, const char *ver, const char *arch, const char *extra) {
    char *s = malloc(2048);
    snprintf(s, 2048,
             "Package: %s\nVersion: %s\nArchitecture: %s\nFilename: pool/%s.deb\nSize: 5\nSHA256: " HASH
             "\nMaintainer: T <t@example.invalid>\nDescription: d\n%s%s\n",
             name, ver, arch, name, extra, extra[0] != '\0' ? "\n" : "");
    return s;
}

static void test_release_duplicate_paths(void) {
    const char *pre = "Origin: o\nSuite: s\nArchitectures: all\nComponents: main\nSHA256:\n";
    const char *other = "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210";
    char t[1024];
    snprintf(t, sizeof t, "%s " HASH " 1 main/Packages\n %s 2 main/Packages\n", pre, other); /* conflicting hash+size */
    char *cap;
    ai_summary_t sum;
    CHECK(rl(t, &cap, &sum) == AI_ERR_DUPLICATE_ENTRY);
    CHECK(cap[0] == '\0' && strstr(sum.detail, "main/Packages") != NULL);
    free(cap);
    snprintf(t, sizeof t, "%s " HASH " 1 a/x\n " HASH " 1 b/x\n " HASH " 1 a/x\n", pre); /* non-adjacent, identical */
    CHECK(rl(t, NULL, NULL) == AI_ERR_DUPLICATE_ENTRY);
    snprintf(t, sizeof t, "%s " HASH " 1 a/x\n " HASH " 1 a/xy\n " HASH " 1 b/x\n", pre); /* prefixes are distinct */
    CHECK(rl(t, NULL, NULL) == AI_OK);
    char *sg = clearsign(t, GOOD_SIG);
    CHECK(rl(sg, NULL, NULL) == AI_OK);
    free(sg);
}

static void test_armor_hardening(void) {
    char *t = clearsign(REL_BODY, "iQIz\n=AbCd\n-----END PGP SIGNATURE-----\n"), *r;
    CHECK(rl(t, NULL, NULL) == AI_OK);
    free(t);
    t = clearsign(REL_BODY, "=AbCd\n-----END PGP SIGNATURE-----\n"); /* checksum only */
    CHECK(rl(t, NULL, NULL) == AI_ERR_BAD_ENVELOPE);
    free(t);
    t = clearsign(REL_BODY, "====\n-----END PGP SIGNATURE-----\n"); /* padding only */
    CHECK(rl(t, NULL, NULL) == AI_ERR_BAD_ENVELOPE);
    free(t);
    t = clearsign(REL_BODY, "====\n=AbCd\n-----END PGP SIGNATURE-----\n");
    CHECK(rl(t, NULL, NULL) == AI_ERR_BAD_ENVELOPE);
    free(t);
    /* armor header with an empty key, a space in the key, or no colon */
    const char *hdr[] = { ": SHA256", "Ha sh: SHA256", "Hash SHA256" };
    for (size_t i = 0; i < 3; ++i) {
        t = malloc(strlen(REL_BODY) + 256);
        sprintf(t, "-----BEGIN PGP SIGNED MESSAGE-----\n%s\n\n%s-----BEGIN PGP SIGNATURE-----\n\n" GOOD_SIG, hdr[i], REL_BODY);
        CHECK(rl(t, NULL, NULL) == AI_ERR_BAD_ENVELOPE);
        free(t);
    }
    t = malloc(strlen(REL_BODY) + 256);
    sprintf(t, "-----BEGIN PGP SIGNED MESSAGE-----\n\n%s-----BEGIN PGP SIGNATURE-----\n\n" GOOD_SIG, REL_BODY); /* no headers */
    CHECK(rl(t, NULL, NULL) == AI_OK);
    free(t);
    t = malloc(strlen(REL_BODY) + 256);
    sprintf(t, "-----BEGIN PGP SIGNED MESSAGE-----\nHash: SHA256\n\n%s-----BEGIN PGP SIGNATURE-----\nVersion: GnuPG\n\n" GOOD_SIG,
            REL_BODY); /* signature armor header */
    CHECK(rl(t, NULL, NULL) == AI_OK);
    free(t);
    t = malloc(strlen(REL_BODY) + 256);
    sprintf(t, "-----BEGIN PGP SIGNED MESSAGE-----\nHash: SHA256\n\n%s-----BEGIN PGP SIGNATURE-----\n: x\n\n" GOOD_SIG, REL_BODY);
    CHECK(rl(t, NULL, NULL) == AI_ERR_BAD_ENVELOPE);
    free(t);

    /* CRLF everywhere is accepted for InRelease and gives the same result as LF */
    char *lf = clearsign(REL_BODY, GOOD_SIG), *crlf = malloc(strlen(lf) * 2 + 1), *w = crlf;
    for (const char *q = lf; *q; ++q) {
        if (*q == '\n') {
            *w++ = '\r';
        }
        *w++ = *q;
    }
    *w = '\0';
    ai_summary_t sum;
    CHECK(rl(crlf, &r, &sum) == AI_OK && sum.clearsigned && sum.entry_count == 2);
    CHECK(strstr(r, "Origin: Procursus Test") != NULL && strchr(r, '\r') == NULL);
    free(r);
    strcat(crlf, "\r\n\r\n"); /* trailing CRLF blank lines after END */
    CHECK(rl(crlf, NULL, NULL) == AI_OK);
    strcat(crlf, "x");
    CHECK(rl(crlf, NULL, NULL) == AI_ERR_BAD_ENVELOPE);
    free(crlf);
    free(lf);
    /* a bare CR inside a body line is still rejected, and CR in a plain Release too */
    char *mid = strdup(REL_BODY);
    mid[2] = '\r';
    t = clearsign(mid, GOOD_SIG);
    CHECK(rl(t, NULL, NULL) == AI_ERR_MALFORMED);
    free(t);
    free(mid);
    CHECK(rl("Origin: o\r\nSuite: s\r\n", NULL, NULL) == AI_ERR_MALFORMED);

    /* "- -----BEGIN PGP SIGNATURE-----" is body text, not the signature start (so the body is bad Deb822) */
    char *esc = malloc(strlen(REL_BODY) + 64);
    sprintf(esc, "%s- -----BEGIN PGP SIGNATURE-----\n", REL_BODY);
    t = clearsign(esc, GOOD_SIG);
    CHECK(rl(t, NULL, NULL) == AI_ERR_MALFORMED);
    free(t);
    free(esc);
}

static void test_pre_depends(void) {
    ai_summary_t sum;
    char *cap;
    char *t = cat(cat(vstanza("zlib", "1", "all", ""), vstanza("alpha", "1", "all", "")),
                  vstanza("tool", "1", "all", "Depends: alpha\nPre-Depends: zlib"));
    CHECK(pk_resolve(t, "tool", &cap, &sum) == AI_OK && sum.resolved_count == 3);
    const char *z = strstr(cap, "1. zlib"), *a = strstr(cap, "2. alpha"), *r = strstr(cap, "3. tool");
    CHECK(z && a && r); /* Pre-Depends first even though Depends is listed first */
    CHECK(strstr(cap, "Dependency Order for tool") != NULL && strstr(cap, "Install order") == NULL);
    free(cap);
    free(t);
    t = cat(vstanza("alpha", "1", "all", ""), vstanza("tool", "1", "all", "Pre-Depends: ghost | alpha (>= 1), alpha"));
    CHECK(pk_resolve(t, "tool", NULL, &sum) == AI_OK && sum.resolved_count == 2);
    free(t);
    t = vstanza("tool", "1", "all", "Pre-Depends: ghost");
    CHECK(pk_resolve(t, "tool", NULL, &sum) == AI_ERR_MISSING_DEP && strstr(sum.detail, "tool needs ghost") != NULL);
    CHECK(pk_status(t) == AI_OK); /* only reachable packages are resolved */
    free(t);
    t = cat(vstanza("aa", "1", "all", "Pre-Depends: bb"), vstanza("bb", "1", "all", "Depends: aa"));
    CHECK(pk_resolve(t, "aa", NULL, &sum) == AI_ERR_CYCLE && strstr(sum.detail, "aa -> bb -> aa") != NULL);
    free(t);
    const char *bad[] = { "Pre-Depends: ", "Pre-Depends: base,", "Pre-Depends: Base", "Pre-Depends: a" };
    for (size_t i = 0; i < 4; ++i) {
        t = vstanza("tool", "1", "all", bad[i]);
        CHECK(pk_status(t) == AI_ERR_BAD_DEPENDS);
        free(t);
    }
    t = vstanza("tool", "1", "all", "Pre-Depends: x1\nPre-Depends: x2");
    CHECK(pk_status(t) == AI_ERR_DUPLICATE_FIELD);
    free(t);
}

static void test_multi_version(void) {
    ai_summary_t sum;
    char *t = cat(vstanza("libx", "1.0", "all", ""), vstanza("libx", "2.0", "all", ""));
    CHECK(pk(t, NULL, NULL, &sum) == AI_OK && sum.package_count == 2);
    free(t);
    t = cat(vstanza("libx", "1.0", "all", ""), vstanza("libx", "1.0", "iphoneos-arm64", "")); /* arch differs */
    CHECK(pk_status(t) == AI_OK);
    free(t);
    t = cat(cat(vstanza("libx", "1.0", "all", ""), vstanza("libx", "2.0", "all", "")), vstanza("libx", "1.0", "all", ""));
    CHECK(pk(t, NULL, NULL, &sum) == AI_ERR_DUPLICATE_PACKAGE); /* exact repeat, not adjacent */
    CHECK(strstr(sum.detail, "libx 1.0") != NULL);
    free(t);
    /* --resolve uses the LAST stanza of a name */
    char *extra = vstanza("extra", "1", "all", "");
    t = cat(cat(cat(vstanza("libx", "1.0", "all", "Depends: extra"), vstanza("libx", "2.0", "all", "")), extra),
            vstanza("top", "1", "all", "Depends: libx"));
    char *cap;
    CHECK(pk_resolve(t, "top", &cap, &sum) == AI_OK && sum.resolved_count == 2); /* libx 2.0 has no deps */
    CHECK(strstr(cap, "libx 2.0") != NULL && strstr(cap, "libx 1.0") == NULL && strstr(cap, "extra") == NULL);
    free(cap);
    free(t);
    t = cat(cat(vstanza("libx", "2.0", "all", ""), vstanza("libx", "1.0", "all", "Depends: extra")),
            cat(vstanza("extra", "1", "all", ""), vstanza("top", "1", "all", "Depends: libx")));
    CHECK(pk_resolve(t, "top", &cap, &sum) == AI_OK && sum.resolved_count == 3); /* last stanza (1.0) wins */
    CHECK(strstr(cap, "libx 1.0") != NULL && strstr(cap, "extra") != NULL);
    free(cap);
    CHECK(pk_resolve(t, "libx", NULL, &sum) == AI_OK && sum.resolved_count == 2);
    free(t);
}

static void test_stanza_wide_duplicates(void) {
    char *t = vstanza("tool", "1", "all", "Description: again"); /* Description never queried */
    CHECK(pk_status(t) == AI_ERR_DUPLICATE_FIELD);
    free(t);
    t = vstanza("tool", "1", "all", "package: lower");
    CHECK(pk_status(t) == AI_ERR_DUPLICATE_FIELD);
    free(t);
    t = vstanza("tool", "1", "all", "X-Custom: a\nx-custom: b");
    CHECK(pk_status(t) == AI_ERR_DUPLICATE_FIELD);
    free(t);
    t = vstanza("tool", "1", "all", "X-Custom: a\nX-Other: b");
    CHECK(pk_status(t) == AI_OK);
    free(t);
    CHECK(rl("Suite: s\nArchitectures: all\nComponents: main\nMD5Sum:\n x 1 a\nmd5sum:\n y 2 b\nSHA256:\n " HASH " 1 a\n", NULL,
             NULL) == AI_ERR_DUPLICATE_FIELD);
}

static void test_strict_requires_maintainer_description(void) {
    ai_options_t strict = { true, NULL };
    ai_summary_t sum;
    char *t = vstanza("tool", "1", "all", "");
    CHECK(pk(t, &strict, NULL, NULL) == AI_OK);
    char *m = strstr(t, "Maintainer");
    m[0] = 'X';
    CHECK(pk(t, &strict, NULL, &sum) == AI_ERR_MISSING_FIELD && strstr(sum.detail, "Maintainer") != NULL);
    CHECK(pk_status(t) == AI_OK); /* only enforced with --strict-rootless */
    free(t);
    t = vstanza("tool", "1", "all", "");
    strstr(t, "Description")[0] = 'X';
    CHECK(pk(t, &strict, NULL, &sum) == AI_ERR_MISSING_FIELD && strstr(sum.detail, "Description") != NULL);
    CHECK(pk_status(t) == AI_OK);
    free(t);
    t = strdup("Package: tool\nVersion: 1\nArchitecture: all\nFilename: a/b\nSize: 1\nSHA256: " HASH
               "\nMaintainer: T <t@example.invalid>\nDescription:\n");
    CHECK(pk(t, &strict, NULL, &sum) == AI_ERR_MISSING_FIELD && strstr(sum.detail, "Description") != NULL);
    free(t);
    t = strdup("Package: tool\nVersion: 1\nArchitecture: all\nFilename: a/b\nSize: 1\nSHA256: " HASH
               "\nMaintainer: T <t@example.invalid>\nDescription: synopsis\n long text\n");
    CHECK(pk(t, &strict, NULL, NULL) == AI_OK); /* multi-line Description is fine */
    free(t);
}

/* ---------- Files ---------- */

static char *write_tmp(const char *data, size_t len) {
    char *path = strdup("/tmp/apt_inspect_test_XXXXXX");
    int fd = mkstemp(path);
    if (fd >= 0) {
        if (len > 0 && write(fd, data, len) != (ssize_t)len) {
            len = 0;
        }
        close(fd);
    }
    return path;
}

static void test_files(void) {
    char *t = procursus();
    char *path = write_tmp(t, strlen(t));
    ai_summary_t sum;
    FILE *f = tmpfile();
    ai_options_t o = { true, "sileo" };
    CHECK(ai_packages_file(path, &o, f, &sum) == AI_OK && sum.resolved_count == 4);
    fclose(f);
    CHECK(ai_packages_file(path, NULL, NULL, NULL) == AI_OK);
    unlink(path);
    free(path);
    free(t);

    path = write_tmp(REL_BODY, strlen(REL_BODY));
    CHECK(ai_release_file(path, NULL, &sum) == AI_OK && sum.entry_count == 2);
    unlink(path);
    free(path);

    path = write_tmp("", 0);
    CHECK(ai_packages_file(path, NULL, NULL, NULL) == AI_ERR_TRUNCATED);
    CHECK(ai_release_file(path, NULL, NULL) == AI_ERR_TRUNCATED);
    unlink(path);
    free(path);

    CHECK(ai_packages_file("/nonexistent/apt-inspect/Packages", NULL, NULL, NULL) == AI_ERR_IO);
    CHECK(ai_packages_file(NULL, NULL, NULL, NULL) == AI_ERR_INVALID_ARG);
    CHECK(ai_release_file("", NULL, NULL) == AI_ERR_INVALID_ARG);
}

static void test_non_regular_files(void) {
    CHECK(ai_packages_file("/tmp", NULL, NULL, NULL) == AI_ERR_IO);
    CHECK(ai_release_file("/tmp", NULL, NULL) == AI_ERR_IO);
    CHECK(ai_packages_file("/dev/null", NULL, NULL, NULL) == AI_ERR_IO);
    char *fifo = strdup("/tmp/apt_inspect_fifo_XXXXXX");
    int fd = mkstemp(fifo);
    if (fd >= 0) {
        close(fd);
        unlink(fifo);
        CHECK(mkfifo(fifo, 0600) == 0);
        CHECK(ai_packages_file(fifo, NULL, NULL, NULL) == AI_ERR_IO); /* must return, not hang */
        CHECK(ai_release_file(fifo, NULL, NULL) == AI_ERR_IO);
        unlink(fifo);
    }
    free(fifo);
}

static void test_too_large(void) {
    char *path = write_tmp("", 0);
    FILE *f = fopen(path, "r+");
    CHECK(f != NULL);
    if (f != NULL) {
        CHECK(ftruncate(fileno(f), (off_t)(32U * 1024U * 1024U + 1U)) == 0); /* sparse */
        fclose(f);
        CHECK(ai_packages_file(path, NULL, NULL, NULL) == AI_ERR_TOO_LARGE);
        CHECK(ai_release_file(path, NULL, NULL) == AI_ERR_TOO_LARGE);
    }
    unlink(path);
    free(path);
}

static void test_status_strings(void) {
    for (int i = 0; i <= AI_ERR_DUPLICATE_ENTRY; ++i) {
        const char *s = ai_status_string((ai_status_t)i);
        CHECK(s != NULL && s[0] != '\0' && strcmp(s, "unknown error") != 0);
    }
    CHECK(strcmp(ai_status_string((ai_status_t)999), "unknown error") == 0);
}

int main(void) {
    RUN(test_valid_multi_stanza);
    RUN(test_out_null_and_no_output_on_error);
    RUN(test_resolve_order);
    RUN(test_alternatives_and_constraints);
    RUN(test_missing_dep);
    RUN(test_cycles);
    RUN(test_diamond_is_not_a_cycle);
    RUN(test_long_chain_no_stack_overflow);
    RUN(test_unknown_and_invalid_resolve);
    RUN(test_bad_sha256);
    RUN(test_bad_size);
    RUN(test_unsafe_filename);
    RUN(test_strict_rootless);
    RUN(test_depends_optional_and_bad);
    RUN(test_required_and_duplicate_fields);
    RUN(test_syntax_edges);
    RUN(test_terminal_escapes);
    RUN(test_release_plain);
    RUN(test_inrelease);
    RUN(test_inrelease_envelope_errors);
    RUN(test_release_bad_entries);
    RUN(test_release_missing_fields);
    RUN(test_release_escape_output);
    RUN(test_release_duplicate_paths);
    RUN(test_armor_hardening);
    RUN(test_pre_depends);
    RUN(test_multi_version);
    RUN(test_stanza_wide_duplicates);
    RUN(test_strict_requires_maintainer_description);
    RUN(test_files);
    RUN(test_non_regular_files);
    RUN(test_too_large);
    RUN(test_status_strings);
    printf("%d tests, %d checks, %d failed\n", g_tests, g_checks, g_failed);
    return g_failed == 0 ? 0 : 1;
}

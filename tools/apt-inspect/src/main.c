#include "apt_parser.h"

#include <stdio.h>
#include <string.h>

static void print_usage(FILE *stream, const char *prog) {
    fprintf(stream,
            "Usage:\n"
            "  %s packages [--strict-rootless] [--resolve <pkg>] [--] <Packages>\n"
            "  %s release [--] <Release|InRelease>\n"
            "\n"
            "Validates APT repository metadata and resolves dependencies (read-only, offline).\n"
            "\n"
            "Options:\n"
            "  --strict-rootless  Only accept Architecture iphoneos-arm64 or all; require Maintainer and Description\n"
            "  --resolve <pkg>    Print the dependency order (leaves first) for <pkg>\n"
            "  -h, --help         Show this help message\n"
            "  --                 Stop reading options (use for paths that start with '-')\n"
            "\n"
            "InRelease signatures are only shape-checked: unverified (offline), never GPG-verified.\n"
            "Exit codes: 0 valid, 1 usage or I/O error, 2 malformed metadata, missing dependency or cycle\n",
            prog, prog);
}

int main(int argc, char **argv) {
    /* A program can be started with an empty argv, so argv[0] may not exist. */
    const char *prog = (argc > 0 && argv[0] != NULL) ? argv[0] : "apt-inspect";

    if (argc < 2) {
        print_usage(stderr, prog);
        return 1;
    }
    if (strcmp(argv[1], "-h") == 0 || strcmp(argv[1], "--help") == 0) {
        print_usage(stdout, prog);
        return 0;
    }
    bool is_packages = strcmp(argv[1], "packages") == 0;
    if (!is_packages && strcmp(argv[1], "release") != 0) {
        fprintf(stderr, "Error: unknown command '%s'\n\n", argv[1]);
        print_usage(stderr, prog);
        return 1;
    }

    ai_options_t opts = { false, NULL };
    bool options_done = false;
    const char *target_path = NULL;

    for (int i = 2; i < argc; ++i) {
        const char *arg = argv[i];
        bool is_option = !options_done && arg[0] == '-';

        if (is_option && strcmp(arg, "--") == 0) {
            options_done = true;
        } else if (is_option && (strcmp(arg, "-h") == 0 || strcmp(arg, "--help") == 0)) {
            print_usage(stdout, prog);
            return 0;
        } else if (is_option && is_packages && strcmp(arg, "--strict-rootless") == 0) {
            opts.strict_rootless = true;
        } else if (is_option && is_packages && strcmp(arg, "--resolve") == 0) {
            if (i + 1 >= argc) {
                fprintf(stderr, "Error: --resolve needs a package name.\n\n");
                print_usage(stderr, prog);
                return 1;
            }
            opts.resolve = argv[++i];
        } else if (is_option) {
            fprintf(stderr, "Error: unknown option '%s'\n\n", arg);
            print_usage(stderr, prog);
            return 1;
        } else if (target_path == NULL) {
            target_path = arg;
        } else {
            fprintf(stderr, "Error: multiple input paths provided.\n\n");
            print_usage(stderr, prog);
            return 1;
        }
    }

    if (target_path == NULL) {
        fprintf(stderr, "Error: missing input file.\n\n");
        print_usage(stderr, prog);
        return 1;
    }

    ai_summary_t sum;
    ai_status_t st = is_packages ? ai_packages_file(target_path, &opts, stdout, &sum)
                                 : ai_release_file(target_path, stdout, &sum);

    /* Make sure all output really reached stdout (e.g. disk full, closed pipe). */
    if (fflush(stdout) != 0 || ferror(stdout)) {
        fprintf(stderr, "Error: failed to write output.\n");
        return 1;
    }

    if (st != AI_OK) {
        fprintf(stderr, "Error inspecting '%s': %s", target_path, ai_status_string(st));
        if (sum.detail[0] != '\0') {
            fprintf(stderr, " (%s)", sum.detail);
        }
        fputc('\n', stderr);
        return (st == AI_ERR_IO || st == AI_ERR_INVALID_ARG || st == AI_ERR_TOO_LARGE ||
                st == AI_ERR_UNKNOWN_PACKAGE) ? 1 : 2;
    }
    return 0;
}

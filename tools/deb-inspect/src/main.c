#include "deb_parser.h"

#include <stdio.h>
#include <string.h>

static void print_usage(FILE *stream, const char *prog) {
    fprintf(stream,
            "Usage: %s [options] [--] <package.deb>\n"
            "\n"
            "Validates a Debian .deb archive and its control metadata (read-only, offline).\n"
            "\n"
            "Options:\n"
            "  --members    Show only the ar member table\n"
            "  --control    Show only the parsed control fields (uncompressed control.tar only)\n"
            "  --strict-rootless  Also require Architecture iphoneos-arm64 or all and every data.tar\n"
            "               path/link under var/jb/. Compressed tars cannot be checked: exit 3\n"
            "  -h, --help   Show this help message\n"
            "  --           Stop reading options (use for paths that start with '-')\n"
            "\n"
            "Exit codes: 0 valid, 1 usage or I/O error, 2 malformed .deb,\n"
            "            3 incomplete (--strict-rootless with compressed control/data tar)\n",
            prog);
}

int main(int argc, char **argv) {
    /* A program can be started with an empty argv, so argv[0] may not exist. */
    const char *prog = (argc > 0 && argv[0] != NULL) ? argv[0] : "deb-inspect";

    if (argc < 2) {
        print_usage(stderr, prog);
        return 1;
    }

    di_options_t opts = { false, false, false };
    bool strict = false;
    bool any_filter = false;
    bool options_done = false;
    const char *target_path = NULL;

    for (int i = 1; i < argc; ++i) {
        const char *arg = argv[i];
        bool is_option = !options_done && arg[0] == '-';

        if (is_option && strcmp(arg, "--") == 0) {
            options_done = true;
        } else if (is_option && (strcmp(arg, "-h") == 0 || strcmp(arg, "--help") == 0)) {
            print_usage(stdout, prog);
            return 0;
        } else if (is_option && strcmp(arg, "--members") == 0) {
            opts.show_members = true;
            any_filter = true;
        } else if (is_option && strcmp(arg, "--strict-rootless") == 0) {
            strict = true;
        } else if (is_option && strcmp(arg, "--control") == 0) {
            opts.show_control = true;
            any_filter = true;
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
        fprintf(stderr, "Error: missing <package.deb>.\n\n");
        print_usage(stderr, prog);
        return 1;
    }

    if (!any_filter) {
        opts = di_default_options();
    }
    opts.strict_rootless = strict;

    di_status_t st = di_inspect_file(target_path, &opts, stdout, NULL);

    /* Make sure all output really reached stdout (e.g. disk full, closed pipe). */
    if (fflush(stdout) != 0 || ferror(stdout)) {
        fprintf(stderr, "Error: failed to write output.\n");
        return 1;
    }

    if (st != DI_OK) {
        fprintf(stderr, "Error inspecting '%s': %s\n", target_path, di_status_string(st));
        if (st == DI_ERR_INCOMPLETE) {
            return 3;
        }
        return (st == DI_ERR_IO || st == DI_ERR_INVALID_ARG || st == DI_ERR_TOO_LARGE) ? 1 : 2;
    }

    return 0;
}

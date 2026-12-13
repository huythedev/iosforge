#include "macho_parser.h"

#include <stdio.h>
#include <string.h>

static void print_usage(FILE *stream, const char *prog) {
    fprintf(stream,
            "Usage: %s [options] [--] <binary-path>\n"
            "\n"
            "Inspects 64-bit Mach-O and Universal (Fat) Apple binaries (read-only).\n"
            "\n"
            "Options:\n"
            "  --header     Show only the Mach-O header\n"
            "  --segments   Show only LC_SEGMENT_64 segments\n"
            "  --dylibs     Show only linked dynamic libraries\n"
            "  --metadata   Show only UUID, build version, and code signature info\n"
            "               (including a CodeDirectory summary)\n"
            "  --entitlements  Show only the embedded entitlements XML (up to 64 KiB per blob;\n"
            "               not shown by default; contents are parsed, never verified)\n"
            "  -h, --help   Show this help message\n"
            "  --           Stop reading options (use for paths that start with '-')\n",
            prog);
}

int main(int argc, char **argv) {
    /* A program can be started with an empty argv, so argv[0] may not exist. */
    const char *prog = (argc > 0 && argv[0] != NULL) ? argv[0] : "macho-inspect";

    if (argc < 2) {
        print_usage(stderr, prog);
        return 1;
    }

    mi_options_t opts = { false, false, false, false, false };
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
        } else if (is_option && strcmp(arg, "--header") == 0) {
            opts.show_header = true;
            any_filter = true;
        } else if (is_option && strcmp(arg, "--segments") == 0) {
            opts.show_segments = true;
            any_filter = true;
        } else if (is_option && strcmp(arg, "--dylibs") == 0) {
            opts.show_dylibs = true;
            any_filter = true;
        } else if (is_option && strcmp(arg, "--metadata") == 0) {
            opts.show_metadata = true;
            any_filter = true;
        } else if (is_option && strcmp(arg, "--entitlements") == 0) {
            opts.show_entitlements = true;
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
        fprintf(stderr, "Error: missing <binary-path>.\n\n");
        print_usage(stderr, prog);
        return 1;
    }

    if (!any_filter) {
        opts = mi_default_options();
    }

    mi_status_t st = mi_inspect_file(target_path, &opts, stdout, NULL);

    /* Make sure all output really reached stdout (e.g. disk full, closed pipe). */
    if (fflush(stdout) != 0 || ferror(stdout)) {
        fprintf(stderr, "Error: failed to write output.\n");
        return 1;
    }

    if (st != MI_OK) {
        fprintf(stderr, "Error inspecting '%s': %s\n", target_path, mi_status_string(st));
        return (st == MI_ERR_IO || st == MI_ERR_INVALID_ARG || st == MI_ERR_TOO_LARGE) ? 1 : 2;
    }

    return 0;
}

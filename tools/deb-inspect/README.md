# deb-inspect

A zero-dependency C11 (+ POSIX `open`/`fstat`/`read`) command-line tool that validates a Debian `.deb` archive and its `control` metadata in read-only, offline mode. It is the M8 "package validation" deliverable from `docs/research/m5-feasibility-assessment.md`.

## What It Validates

- **`ar` container:** magic `!<arch>\n`, 60-byte headers ending in `` `\n ``, decimal sizes, even-byte `\n` padding, no trailing bytes.
- **Members (exactly three, in this order):** `debian-binary` (content must be exactly `2.0\n`), `control.tar[.gz|.xz|.zst]`, `data.tar[.gz|.xz|.zst]`. Duplicate, unknown, out-of-order or missing members are rejected.
- **Uncompressed `control.tar` (USTAR):** 512-byte blocks, header checksum, `ustar` magic, end-of-archive marker. Entries with `..`, absolute paths, embedded NULs, links, devices or FIFOs are rejected; pax/GNU long-name entries are unsupported (rejected).
- **`control` file** (`./control` or `control`): RFC-822 style single stanza with continuation lines. Required fields: `Package`, `Version`, `Architecture`, `Maintainer`, `Depends`, `Description` (all non-empty; the Description synopsis must be on the first line). Duplicate fields, stray continuation lines, a second stanza and NUL bytes are rejected. `Package`, `Version` and `Architecture` get a basic syntax check.
- **Compressed members (`.gz`, `.xz`, `.zst`):** only the `ar` framing and the compression magic bytes are checked. They are never decompressed, so a compressed `control.tar.*` is reported as `compressed (not decompressed offline)` and its fields are not shown. `data.tar*` contents are never inspected.

Nothing is verified cryptographically; a valid result means the structure is well-formed, not that the package is trustworthy.

## Build & Run

The Makefile is maintained locally by the Tech Lead. A manual build (macOS or Linux):

```bash
cd tools/deb-inspect && mkdir -p build
clang -std=c11 -Wall -Wextra -Werror -Wpedantic -Wconversion -Wshadow -O2 -o build/deb-inspect src/main.c src/deb_parser.c
./build/deb-inspect package.deb
```

Options:

```bash
./build/deb-inspect --members package.deb   # ar member table only
./build/deb-inspect --control package.deb   # control fields only
./build/deb-inspect -- -weird-name.deb      # -- ends option parsing
```

Exit codes: `0` valid, `1` usage / I/O error / file too large, `2` malformed `.deb`.

## Tests

```bash
clang -std=c11 -Wall -Wextra -Werror -Wpedantic -Wconversion -Wshadow -g -O1 \
  -fsanitize=address,undefined -fno-sanitize-recover=all \
  -o build/test_deb_inspect tests/test_deb_inspect.c src/deb_parser.c
./build/test_deb_inspect
```

All fixtures are synthetic and built in memory; no real packages or device data are used.

## Safety Limits

- **64 MiB file cap**, whole file read into memory.
- **Regular files only:** directories, FIFOs and devices are refused; opening uses `O_NONBLOCK` so a FIFO never hangs.
- **Validate first, print second:** the whole archive is checked before anything is written, so a broken file prints only an error.
- **Overflow-safe bounds checks** on every offset and size from the file.
- **Terminal safety (CWE-150):** control and non-ASCII bytes in printed metadata are shown as `\xHH`.
- Limits: 1024 tar entries, 128 control fields, 1 MiB control file.

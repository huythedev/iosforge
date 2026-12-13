# deb-inspect

A zero-dependency C11 (+ POSIX `open`/`fstat`/`read`) command-line tool that validates a Debian `.deb` archive and its `control` metadata in read-only, offline mode. It is the M8 "package validation" deliverable from `docs/research/m5-feasibility-assessment.md`.

## What It Validates

- **`ar` container:** magic `!<arch>\n`, 60-byte headers ending in `` `\n ``, decimal sizes, even-byte `\n` padding, no trailing bytes.
- **Members (exactly three, in this order):** `debian-binary` (content must be exactly `2.0\n`), `control.tar[.gz|.xz|.zst]`, `data.tar[.gz|.xz|.zst]`. Duplicate, unknown, out-of-order or missing members are rejected.
- **Uncompressed `control.tar` (USTAR):** 512-byte blocks, header checksum, exact magic/version (`ustar\0` `00` or GNU `ustar  \0`), two zero end blocks and nothing after them. Paths are normalized (`./`, `//`, trailing `/` collapsed) before duplicate and file/directory collision checks. Entries with `..`, absolute paths, embedded NULs, links, devices or FIFOs are rejected; pax/GNU long-name entries are unsupported (rejected).
- **`control` file** (`./control` or `control`): RFC-822 style single stanza with continuation lines. Required fields: `Package`, `Version`, `Architecture`, `Maintainer`, `Description` (non-empty; the Description synopsis must be on the first line). `Depends` is optional (leaf packages such as Procursus `base` have none; printed as `Depends: (none)`), but must not be empty if present. Duplicate fields, stray continuation lines, a second stanza and NUL bytes are rejected. `Package`, `Version` (`[epoch:]upstream[-revision]`: numeric epoch, upstream starts with a digit, non-empty revision) and `Architecture` get a syntax check.
- **Compressed members (`.gz`, `.xz`, `.zst`):** only the `ar` framing and the compression magic bytes are checked. They are never decompressed, so a compressed `control.tar.*` is reported as `compressed (not decompressed offline)` and its fields are not shown. `data.tar*` contents are never inspected.

## `--strict-rootless`

Policy check for rootless `iphoneos-arm64` packages (`docs/research/m7-bootstrap-arch.md`):

- `Architecture` must be `iphoneos-arm64` or `all` (`iphoneos-arm` and everything else is rejected).
- Uncompressed `data.tar`: every normalized path must be under `var/jb/` (the ancestor directories `./`, `var` and `var/jb` are allowed as directories only). Symlink targets are resolved and must stay under `var/jb` (absolute targets must start with `/var/jb/`); hard link targets must be under `var/jb/`. Devices and FIFOs are rejected. pax/GNU long-name entries are unsupported and rejected (fail closed), so packages with paths over 100 bytes fail.
- If `control.tar` or `data.tar` is compressed it cannot be checked: the result is `DI_ERR_INCOMPLETE` and **exit code 3**, never 0, so automation cannot mistake partial inspection for approval. Real violations in the parts that can be checked still report exit 2 first.
- Without the flag `data.tar*` is never inspected.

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
./build/deb-inspect --strict-rootless package.deb   # + rootless policy
./build/deb-inspect -- -weird-name.deb      # -- ends option parsing
```

Exit codes: `0` valid, `1` usage / I/O error / file too large, `2` malformed `.deb`, `3` incomplete (`--strict-rootless` with a compressed tar).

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
- Limits: 1024 control.tar entries (data.tar is not capped), 128 control fields, 1 MiB control file.

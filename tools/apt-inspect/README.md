# apt-inspect

A zero-dependency C11 (+ POSIX `open`/`fstat`/`read`) command-line tool that validates APT repository metadata (`Packages`, `Release`, clearsigned `InRelease`) and resolves package dependencies in read-only, offline mode. It targets Procursus/Sileo repositories (`iphoneos-arm64`) and supports the M8/M9 work in `docs/research/m5-feasibility-assessment.md` and `docs/research/m7-bootstrap-arch.md`.

## What It Validates

- **`Packages`** (Deb822, blank-line separated stanzas): required `Package`, `Version`, `Architecture`, `Filename`, `Size`, `SHA256`. `Depends` is optional (leaf packages such as `base`).
  - `SHA256`: exactly 64 hex characters. `Size`: plain decimal digits (1-15, no sign). `Filename`: relative, printable ASCII, no `..`/`.`/empty component, no leading `/`, no space, `\` or `%`.
  - `Package`, `Version`, `Architecture` get a basic syntax check. A field name repeated anywhere in a stanza (case-insensitive) is rejected.
  - Several stanzas may share a `Package` name if `(Package, Version, Architecture)` differ; an exact repeat is rejected.
  - `Pre-Depends` is optional and syntax-checked like `Depends`.
  - `--strict-rootless`: only `Architecture: iphoneos-arm64` or `all` is accepted, and `Maintainer` and `Description` are required (M7 contract).
- **`Release` / `InRelease`**: `Suite`, `Architectures`, `Components` and `SHA256:` are required; `Origin` is optional. Each `SHA256:` line must be `<64 hex> <decimal size> <safe relative path>`, and a path may appear only once (`AI_ERR_DUPLICATE_ENTRY`). A `Release` file is exactly one stanza.
- **Clearsigned `InRelease`**: the envelope shape is checked: `BEGIN PGP SIGNED MESSAGE`, armor headers (non-empty `Key:` names), dash-escaped body, armored signature block with real Base64 payload (a `=xxxx` checksum or `====` padding alone does not count), no trailing data. CRLF line endings are accepted inside the envelope (a plain `Release` must use LF). A dash-escaped `- -----BEGIN PGP SIGNATURE-----` line is body text, not the signature start.
  **The signature is never verified.** Output says `Signature: present, unverified (offline)`. A valid result means well-formed, not trustworthy.
- General: NUL, CR and control bytes (other than `\n`, `\t`) are rejected, as are comments, whitespace-only lines and continuation lines before any field.

## Dependency Resolver (`--resolve <pkg>`)

- Splits `Pre-Depends` then `Depends` on commas; strips `(>= 1.0)`, `[arch]`, `<profile>` and `:any` qualifiers. For `a | b`, the **first alternative present in the index** is followed; `AI_ERR_MISSING_DEP` only if none exists.
- Prints a deterministic `Dependency Order:` (leaves first, for example `base`, `dpkg`, `apt`, `sileo`). `Pre-Depends` are visited before `Depends`, each in declared order. This is a dependency ordering, not dpkg unpack/configure scheduling.
- If a name has several stanzas, the **last** one in the file is used (deterministic; no version comparison).
- Only packages reachable from `<pkg>` are checked: a missing dependency (`AI_ERR_MISSING_DEP`) or a cycle, including self-dependency (`AI_ERR_CYCLE`), is reported with the offending names. An unknown `<pkg>` is `AI_ERR_UNKNOWN_PACKAGE` (exit 1).
- Iterative search, so a very long chain cannot overflow the C stack.
- Not implemented: version comparison (constraints are ignored), `Provides`, virtual packages, `Conflicts`, `Breaks`, `Recommends`.

## Build & Run

The Makefile is maintained locally by the Tech Lead. A manual build (macOS or Linux):

```bash
cd tools/apt-inspect && mkdir -p build
clang -std=c11 -Wall -Wextra -Werror -Wpedantic -Wconversion -Wshadow -O2 -o build/apt-inspect src/main.c src/apt_parser.c
./build/apt-inspect packages Packages
./build/apt-inspect packages --strict-rootless --resolve sileo Packages
./build/apt-inspect release InRelease
./build/apt-inspect packages -- -weird-name   # -- ends option parsing
```

Exit codes: `0` valid, `1` usage / I/O error / file too large / unknown `--resolve` package, `2` malformed metadata, missing dependency or cycle.

## Tests

```bash
clang -std=c11 -Wall -Wextra -Werror -Wpedantic -Wconversion -Wshadow -g -O1 \
  -fsanitize=address,undefined -fno-sanitize-recover=all \
  -o build/test_apt_inspect tests/test_apt_inspect.c src/apt_parser.c
./build/test_apt_inspect
```

All fixtures are synthetic and built in memory or in `/tmp`; no real repository data is used.

## Safety Limits

- **32 MiB file cap**, whole file read into memory; at most 100,000 packages / Release entries and 256 fields per stanza.
- **Regular files only:** directories, FIFOs and devices are refused; opening uses `O_NONBLOCK` so a FIFO never hangs.
- **Validate first, print second:** every stanza and the whole dependency walk are checked before anything is written, so a broken file prints only an error.
- **Bounds-safe parsing:** all offsets are derived from lengths inside the loaded buffer; no size from the file is trusted.
- **Terminal safety (CWE-150):** control and non-ASCII bytes in printed metadata are shown as `\xHH`; error details contain only validated names.

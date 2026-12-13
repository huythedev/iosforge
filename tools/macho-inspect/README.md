# macho-inspect

A minimal, zero-dependency C11 command-line tool that parses and displays the structure of 64-bit **Mach-O** and **Universal (Fat)** Apple binaries in read-only mode.

## What It Inspects

- **Mach-O 64-bit Header:** Magic, CPU type/subtype (including `ARM64E` and its pointer-authentication ABI version), file type, load command count, and all common `MH_*` flags (`PIE`, `TWOLEVEL`, `NOUNDEFS`, ...). Unknown flag bits are shown as `UNKNOWN(0x...)`.
- **Universal (Fat / Fat64) Containers:** Architecture slices with CPU subtype, offsets, sizes, and per-slice inspection. 32-bit slices are listed as skipped; the 64-bit slices are still inspected.
- **Segments (`LC_SEGMENT_64`):** Segment names (`__TEXT`, `__DATA`, `__LINKEDIT`, ...), VM ranges, file ranges, and section counts.
- **Linked Libraries (`LC_LOAD_DYLIB`, `LC_LOAD_WEAK_DYLIB`, `LC_REEXPORT_DYLIB`, `LC_LAZY_LOAD_DYLIB`, `LC_LOAD_UPWARD_DYLIB`, `LC_ID_DYLIB`):** Library paths and compatibility/current versions, including the newer macOS 15+ / iOS 18+ `dylib_use_command` format and its flags.
- **Metadata:** `LC_UUID`, `LC_BUILD_VERSION` (platform, minOS, SDK), and `LC_CODE_SIGNATURE` location.
- **Code signature contents:** if the signature is an embedded SuperBlob (`0xfade0cc0`), each `CodeDirectory` (`0xfade0c02`, including alternates) is summarized under Metadata: identifier, team ID (version >= `0x20200`), flags (`ADHOC`, `RUNTIME`, ...), hash type, page size and slot counts. `--entitlements` additionally prints the embedded entitlements XML plist (`0xfade7171`). Everything is only parsed, **never verified** (use `codesign --verify` for that), and is labelled `(unverified)`.

Each slice is always printed in the same order: **Header → Segments → Linked Dylibs → Metadata**.

## Build & Run

```bash
cd tools/macho-inspect
make
./build/macho-inspect /usr/bin/true
```

Filter specific sections:

```bash
./build/macho-inspect --header /usr/bin/true
./build/macho-inspect --dylibs /usr/bin/true
./build/macho-inspect --segments --metadata /usr/bin/true
./build/macho-inspect --entitlements /usr/bin/true   # entitlements XML only
```

The entitlements XML is not part of the default output because it can be long.

Use `--` before a path that starts with `-`:

```bash
./build/macho-inspect -- -weird-name
```

## Safety Limits

macho-inspect reads untrusted files, so it is deliberately strict:

- **256 MiB file size cap.** The whole file is read into memory; larger files are refused with `file exceeds maximum supported inspection size (256 MiB)`.
- **Regular files only.** Directories, FIFOs (named pipes) and devices are refused, and opening a FIFO never hangs.
- **Validate first, print second.** The whole file is checked before anything is printed, so a broken file prints only an error message, never half a report.
- **Fat files:** at most 64 slices; slices may not overlap or start inside the Fat table; every slice's CPU type must match its own header.
- **Load commands:** sizes must be 8-byte aligned and fill `sizeofcmds` exactly; section, tool and signature counts/ranges must stay inside the file.
- **Code signature blobs:** all SuperBlob/BlobIndex/CodeDirectory fields are read as big-endian with overflow-safe bounds checks. At most 64 blobs per SuperBlob; blobs must lie inside the SuperBlob and the SuperBlob inside `LC_CODE_SIGNATURE`. A SuperBlob longer than its data is `truncated`, any other bad offset/length/count is `malformed`. A signature with a different magic is reported as an unrecognized format, not an error.
- **Entitlements output** is capped at 64 KiB per blob (a note says when it was cut). Newline and tab are kept; other control bytes and non-ASCII bytes are printed as `\xHH`.
- **Escaped output.** Control and non-ASCII bytes in segment names, library paths, identifiers and team IDs are printed as `\xHH`, so a crafted binary cannot send terminal escape codes.

## Test (with ASan + UBSan)

```bash
cd tools/macho-inspect
make test
```

`make test` runs the unit tests (sanitizer errors stop the run) and then the CLI on `/usr/bin/true`.

You can cross-check output against Apple's `otool`:

```bash
otool -hv /usr/bin/true
otool -L /usr/bin/true
```

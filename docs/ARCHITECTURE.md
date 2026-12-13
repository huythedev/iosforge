# iOSForge Architecture

This document describes the **current** architecture of `huythedev/iosforge` only. It does not describe unimplemented or speculative modules.

## 1. Current Repository Structure

```text
iosforge/
├── README.md                  # iOSForge overview, mission, setup, and attribution
├── .gitignore                 # Ignore rules (macOS/Xcode/local notes)
├── AGENTS.md                  # Multi-agent roles, delegation, and safety rules
├── CONTRIBUTING.md            # Git workflow, review, and dependency policy
├── SECURITY.md                # Responsible research and device safety policy
├── docs/
│   ├── ARCHITECTURE.md        # This document (current architecture only)
│   ├── ROADMAP.md             # Current milestones, planned work, limitations
│   └── decisions/
│       └── 0001-project-scope.md
├── tools/
│   ├── apt-inspect/           # C11 read-only APT Packages/Release validator & dep resolver
│   │   ├── Makefile
│   │   ├── README.md
│   │   ├── src/               # apt_parser.h, apt_parser.c, main.c
│   │   └── tests/             # test_apt_inspect.c (33 tests / 269 checks, ASan/UBSan)
│   ├── deb-inspect/           # C11 read-only Debian .deb archive & control validator
│   │   ├── Makefile
│   │   ├── README.md
│   │   ├── src/               # deb_parser.h, deb_parser.c, main.c
│   │   └── tests/             # test_deb_inspect.c (311 unit tests, ASan/UBSan)
│   └── macho-inspect/         # C11 read-only Mach-O / Universal (Fat) CLI inspector
│       ├── Makefile
│       ├── README.md
│       ├── src/               # macho_parser.h, macho_parser.c, main.c
│       └── tests/             # test_macho_inspect.c (170 unit tests, ASan/UBSan)
└── hotd0g/                    # Preserved upstream PoC & writeup by lostfnm/hotd0g (GPLv3)
    ├── LICENSE                # GNU GPLv3 (original upstream license)
    ├── README.md              # Original hotd0g writeup with author attribution
    └── poc/
        ├── hotd0g.xcodeproj/
        └── hotd0g/
            ├── Bridging-Header.h
            ├── ContentView.swift
            ├── Hotd0gApp.swift
            ├── Hotd0gShim.h
            ├── Hotd0gShim.m
            └── Info.plist
```

## 2. Current Components

### Governance & Documentation Layer (iOSForge Foundation)
- Defines project scope, beginner-friendly learning practices, multi-agent coordination (`AGENTS.md`, `CLAUDE.md`, `GEMINI.md`), Git hygiene (`CONTRIBUTING.md`), and security boundaries (`SECURITY.md`).
- Maintains lightweight Architecture Decision Records under `docs/decisions/`.

### `tools/apt-inspect` (APT Repository Validator & Offline Dependency Resolver CLI)
- Zero-dependency C11 read-only validator for Debian/Sileo `Packages`, `Release`, and clearsigned `InRelease` metadata (SHA-256 format, size, safe relative paths, `--strict-rootless`), plus deterministic offline topological dependency & cycle resolver.
- Two-pass validation-before-output architecture with `O_NONBLOCK` file opening, 32 MiB cap, terminal escape sanitization, duplicate-entry rejection, hardened clearsign armor, `Pre-Depends` + multi-version + `a | b` resolution, and 269 ASan/UBSan test checks.

### `tools/deb-inspect` (Debian `.deb` Archive & Control Validator CLI)
- Zero-dependency C11 read-only validator for Debian `.deb` (`ar` container, `debian-binary`, `control.tar*`, `data.tar*`), uncompressed USTAR `control.tar` path-traversal checks, and Debian `control` metadata parsing.
- Two-pass validation-before-output architecture with `O_NONBLOCK` file opening, 64 MiB cap, terminal escape sanitization, `--strict-rootless` policy enforcement (`iphoneos-arm64`/`all`, `./var/jb/` payload check, exit code `3` on compressed members), and 311 ASan/UBSan unit tests.

### `tools/macho-inspect` (Mach-O Binary Inspector CLI)
- Zero-dependency C11 read-only parser and CLI for 64-bit Mach-O, Universal (Fat/Fat64), and `LC_CODE_SIGNATURE` SuperBlob (CodeDirectory + Entitlements XML via `--entitlements`).
- Two-pass validation-before-output architecture with overflow-safe bounds checks, terminal escape sanitization, `O_NONBLOCK` file opening, ARM64E/ARM64E_X1 decoding, and 170 ASan/UBSan unit tests.

### Preserved Upstream Reference (`hotd0g/`)
- Originally inherited from commit `7419636` (`upstream`: `lostfnm/hotd0g`, author: `lostfnm`, license: GPLv3) and relocated into `hotd0g/` with full git rename tracking and explicit attribution.
- Contains the `hotd0g` writeup (`hotd0g/README.md`) and Swift + Objective-C Xcode project (`hotd0g/poc/`) illustrating an iOS sandbox escape proof-of-concept (`siriactionsd` bookmark resolution chained with `PhotosFileProvider` / `LocalStorage`).
- **Status:** Preserved isolated and unexecuted strictly for read-only educational source analysis.

## 3. Dependencies

- **Third-party dependencies:** None.
- **Platform toolchain:** Apple Xcode (`27.0`), Swift (`6.4`), Apple Clang (`21.0.0`), standard macOS/iOS SDKs, and built-in binary inspection utilities (`otool`, `nm`, `objdump`, `strings`, `codesign`, `lldb`).

## 4. Design Constraints

- **Anti-bloat:** No speculative directories, unnecessary abstractions, frameworks, or CI/CD pipelines until concrete requirements justify them.
- **Native first:** Prefer Apple frameworks and standard C/Objective-C/Swift toolchains over external packages.
- **Modular by need:** Keep future tools, labs, and research notes cleanly separated only when distinct responsibilities exist.
- **Safety boundary:** Keep experimental or security-sensitive research strictly isolated from general-purpose developer utilities and never build/run unreviewed PoCs on personal devices.

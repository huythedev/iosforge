# M7 — Offline Rootless Bootstrap Architecture (Procursus / dpkg / APT / Sileo)

- **Status:** Complete — Offline Architecture Specification (authored by Worker 02 — Gemini `Gemini 4 Neon`, Medium; integrated by Tech Lead)
- **Target Scope:** Offline architecture & metadata contract for `iphoneos-arm64` rootless bootstrap; on-device execution on `iPhone16,2` / iOS 27.0 (`24A437`) remains gated by M5 P0 blockers.

## 1. Rootless Filesystem Layout

- **SSV & Symlink Model (`Confirmed` iOS 15–18; `Unverified` on iOS 27.0 `24A437`):** Because `/` is a read-only Signed System Volume (SSV), rootless bootstraps store files under writable `/private/preboot/<boot-manifest-hash>/jb-<rand>/procursus` with a stable symlink `/var/jb` → `<preboot>/procursus` (`opa334/Dopamine`, `ProcursusTeam/Procursus`).
- **Offline M8 Path Rule (`Confirmed`):** Every `.deb` payload entry targeting rootless `iphoneos-arm64` must normalize cleanly under `./var/jb/` (no leading `/`, no `..` traversal, no SSV writes).

| Path (under `/var/jb`) | Responsibility | Confidence | Upstream Reference |
| --- | --- | --- | --- |
| `usr/{bin,sbin,lib,libexec,share}` | Cross-compiled Unix binaries, Mach-O `.dylib`s (`@rpath`/`/var/jb/usr/lib`), APT methods | Confirmed | `ProcursusTeam/Procursus` |
| `etc/apt/sources.list.d/sileo.sources` | Deb822 APT sources (`Types`, `URIs`, `Suites`, `Components`) read by APT & Sileo | Confirmed | `Sileo/Sileo` |
| `etc/apt/{trusted.gpg.d/,apt.conf.d/}` | OpenPGP keyrings (`.gpg`) & rootless APT config (`Dir::State`, `Dir::Etc`) | Confirmed | `ProcursusTeam/Procursus` |
| `var/lib/dpkg/{status,info/,updates/}` | Installed package DB, `.list`/maintainer scripts, transaction journal | Confirmed | Debian `dpkg(1)` / Procursus |
| `var/lib/apt/lists/` & `var/cache/apt/` | Cached `InRelease`/`Packages` indices and downloaded `.deb` archives | Confirmed | Debian `apt(8)` |
| `Applications/Sileo.app` | Rootless Sileo UI bundle + privileged `apt`/`dpkg` helper interface | Confirmed | `Sileo/Sileo` |

## 2. Minimal Core Dependency Graph (`base` → `dpkg` → `apt` → `sileo`)

*Confirmed for Procursus iOS 15–18; `Unverified` for Darwin 27.*

| Package | Role | Key Direct Dependencies | License / Source |
| --- | --- | --- | --- |
| `base` | Rootless dir skeleton & base system files | *(root leaf)* | 0BSD (`ProcursusTeam/Procursus`) |
| `libiosexec1` | Darwin/iOS `execve`/shebang wrapper for rootless paths | `base` | BSD-2-Clause (`ProcursusTeam/Procursus`) |
| `libzstd1`, `liblzma5`, `liblz4-1`, `libxxhash0` | Compression/hashing libs for `.deb` & APT indices | `base` | BSD / Public Domain (`ProcursusTeam/Procursus`) |
| `tar`, `gzip`, `xz-utils`, `zstd` | Archive extraction/compression used by `dpkg` | `base`, `libzstd1`, `liblzma5` | GPL/BSD (`ProcursusTeam/Procursus`) |
| `dpkg` | Low-level `.deb` unpack/configure/status manager | `base`, `tar`, `libzstd1`, `liblzma5`, `libiosexec1` | GPL-2.0+ (`ProcursusTeam/Procursus`) |
| `libssl3`, `ca-certificates` | TLS & root CA store for HTTPS APT repos | `base` | Apache-2.0 / MPL (`ProcursusTeam/Procursus`) |
| `gpgv`, `procursus-keyring` | OpenPGP signature verification & trusted repo keys | `base` | GPL-3.0+ / 0BSD (`ProcursusTeam/Procursus`) |
| `libapt-pkg6.0` | Core APT dependency solver, index parser, hash verifier | `dpkg`, `libzstd1`, `liblzma5`, `liblz4-1`, `libxxhash0`, `libssl3` | GPL-2.0+ (`ProcursusTeam/Procursus`) |
| `apt` | CLI & `https`/`gpgv` methods driving `dpkg` | `libapt-pkg6.0`, `gpgv`, `procursus-keyring`, `ca-certificates` | GPL-2.0+ (`ProcursusTeam/Procursus`) |
| `sileo` (+ `uikittools`) | Native UIKit APT frontend (invokes privileged helper) | `apt`, `dpkg`, `uikittools` (`coreutils`/`bash` optional) | BSD 4-Clause (`Sileo/Sileo`) |

## 3. APT / dpkg Metadata Contract (M8 & M9)

- **`.deb` Binary Container (`Confirmed`, Debian `deb(5)`):** Standard `ar` archive (`!<arch>\n`) with exact member order: (1) `debian-binary` (`2.0\n`), (2) `control.tar.{gz,xz,zst}` containing `./control` + optional maintainer scripts/`conffiles`, (3) `data.tar.{gz,xz,zst}` payload. Reject unknown members, size overflows, non-`./var/jb/` paths, or symlinks escaping `/var/jb/`.
- **Architecture Tag (`Confirmed`, `ProcursusTeam/Procursus`):** Rootless iOS packages MUST declare `Architecture: iphoneos-arm64` (or `all`); reject legacy rootful `iphoneos-arm`.
- **`Packages` / `control` Required Fields (`Confirmed`, Debian Policy):** `Package`, `Version`, `Architecture`, `Maintainer`, `Description`; plus in `Packages`: `Filename`, `Size`, `SHA256` (optional `Depends`, `Pre-Depends`, `Conflicts`, `Breaks`, `Replaces`, `Provides`).
- **`Release` / `InRelease` Trust Chain (`Confirmed`, `DebianRepository/Format`):** `dists/<suite>/InRelease` (clearsigned OpenPGP; fallback `Release` + `Release.gpg`) pins exact byte sizes and `SHA256` digests of `Packages{,.gz,.xz,.zst}`, which in turn pin every `.deb` `SHA256` + `Size`.

## 4. Open iOS 27.0 (`24A437`) Unknowns

- **`MEMO_CFVER` & Darwin 27 Target (`Unverified`):** Exact `MEMO_CFVER` and SDK compatibility for `Darwin 27.0.0` / `24A437` are **Unknown**.
- **ARM64e ABI & Dyld Shared Cache (`Unknown`):** Whether `24A437` requires `arm64e` or `CPU_SUBTYPE_ARM64E_X1` (`arm64e.x1`), and `@rpath`/`/var/jb/usr/lib` dyld loading behavior, remain **Unknown**.
- **TXM / AMFI Execution Trust & Preboot Mount (`Blocked` — M5 P0):** Every `/var/jb` Mach-O binary/dylib requires valid TXM/AMFI authorization; `/private/preboot` writability on `24A437` is **Unverified**.
- **Sileo Runtime & Licensing (`Unverified` / `Confirmed`):** Xcode 27 / UIKit 27 build parity and privileged helper boundary are **Unverified**; Sileo's **BSD 4-Clause** license carries an advertising clause to track in M9/M10.

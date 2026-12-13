# M9 — Sileo Offline Compatibility & Architecture Audit

- **Status:** Offline Audit Complete (authored by Worker 02 — Gemini `Gemini 4 Neon`, Medium; integrated by Tech Lead)
- **Target Scope:** `Sileo/Sileo` build, Swift 6.4 / Xcode 27, privileged helper boundary, licensing, and offline testability; on-device execution remains gated by M5 P0 blockers.

## 1. Sileo Architecture & Dependencies

- **Core Stack (`Confirmed`, `Sileo/Sileo`):** Native Swift + UIKit iOS app built via Xcode project + `Makefile` (including Demo / Simulator build targets).
- **Dependencies (`Confirmed`, `Sileo/Sileo`):** SwiftPM (`Package.resolved`) + git submodules (`Evander`, `Down`, `Alderis`, `Zip`, `LNZTreeView`); no CocoaPods required.
- **APT / Repo Interface (`Confirmed`, `m7-bootstrap-arch.md`):** Reads/writes Deb822 `/var/jb/etc/apt/sources.list.d/sileo.sources`, parses `InRelease`/`Release`/`Packages`, and delegates install/remove transactions to rootless `apt`/`dpkg`.
- **Rootless Scope (`Confirmed` iOS 15–18 / `Unverified` iOS 27.0):** Rootless `/var/jb` supported on iOS 15–18; `iPhone16,2` / iOS 27.0 (`24A437`) runtime parity is **Unverified**.

## 2. Xcode 27 / Swift 6.4 Build Risks

- **Swift 6.4 Strict Concurrency (`Unverified`):** Upstream Sileo predates Swift 6 concurrency; likely `@MainActor` UIKit isolation, non-`Sendable` closures, and mutable global diagnostics (audit in Swift 5 language mode first to separate SDK breaks from concurrency errors).
- **SwiftPM / Submodule Drift (`Unverified`):** Pinned third-party deps (`Down`, `Zip`, `Alderis`, `Evander`, `LNZTreeView`) may require Xcode 27 / Swift 6.4 shims.
- **iOS 27 UIKit SDK & Deployment Floor (`Unknown`):** Legacy iOS 11+ UIKit APIs (`keyWindow`, `UIScreen.main`, deprecated bar/table APIs) and minimum deployment target may require patching.
- **ARM64e ABI Target (`Unknown`):** Whether `24A437` requires `arm64e` or `CPU_SUBTYPE_ARM64E_X1` (`arm64e.x1`) for `Sileo.app` and embedded frameworks is unverified.

## 3. Privileged Helper Boundary & Licensing

- **Privilege Boundary (`Confirmed`, `Sileo/Sileo`):** Runs unprivileged in app container; escalates `apt`/`dpkg` via `giveMeRoot` (setuid-root `4755` helper) / `SileoRootWrapper` / `SileoRootDaemon` IPC.
- **M5 P0 Blocker (`Confirmed`, `m5-feasibility-assessment.md`):** Setuid/root helper execution requires unsandboxed spawn, `uid 0`, and TXM/AMFI executable authorization — **BLOCKED** on `iPhone16,2` / `24A437`.
- **BSD 4-Clause License (`Confirmed`, `Sileo/Sileo`):** Requires retaining copyright, disclaimer, **and the advertising clause** in promotional/documentation materials mentioning Sileo features. Keep `apt`/`dpkg` strictly behind process IPC (never direct-link GPL-2.0-only code into BSD-4-Clause Sileo).

## 4. Offline vs. On-Device Verification Matrix

| Verification Item | Mode | Status / Target Tooling |
| --- | --- | --- |
| `Packages` / `Release` / `InRelease` / `sileo.sources` validation | **Offline (macOS)** | **GO** — `tools/apt-inspect` (M8/M9) |
| `.deb` container & dependency graph transaction simulation | **Offline (macOS)** | **GO** — `tools/deb-inspect` + `tools/apt-inspect` |
| Mach-O slice, `@rpath`, entitlement & CodeDirectory audit | **Offline (macOS)** | **GO** — `tools/macho-inspect` |
| Sileo Swift 6.4 / Xcode 27 compile & Demo UI build | **Offline (macOS/Sim)** | **GO (conditional)** — requires downloading iOS 27 Simulator runtime |
| `giveMeRoot` / `SileoRootWrapper` real `apt`/`dpkg` execution | **On-Device** | **BLOCKED (M5 P0)** — requires kernel/root + TXM/AMFI trust on `24A437` |
| `uicache` / SpringBoard registration & `/var/jb` Preboot I/O | **On-Device** | **BLOCKED (M5 P0)** — requires verified `24A437` Preboot/service lifecycle |

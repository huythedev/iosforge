# M10 — Stability, Unsigned-Firmware Recovery & Release Readiness Checklist

- **Status:** Baseline Checklist Complete (authored by Worker 02 — Gemini `Gemini 4 Neon`, Medium; integrated by Tech Lead)
- **Target:** `iPhone16,2` / Apple A17 Pro (`T8130`) / iOS 27.0 (`24A437`, unsigned)

## 1. Unsigned-Firmware Safety

- [ ] **DFU / Restore Reality (`Confirmed`, `m0-target-profile.md`):** `24A437` is **unsigned**; any boot-loop or forced DFU/Recovery restore permanently upgrades the device to Apple's latest signed iOS (`27.2.1+`) and irreversibly loses iOS 27.0.
- [ ] **No Primary-Device Testing (`Confirmed`, `SECURITY.md`):** Never run experimental code, PoCs (`hotd0g/poc/`), or unverified binaries on the owner's primary iPhone; require a dedicated test device and verified encrypted local backups before any authorized on-device work.
- [ ] **Non-Destructive Boundary (`Confirmed`):** Never modify `/` (SSV); any future M6 design must isolate state under `/var/jb` → `/private/preboot` with a documented safe-mode / clean-uninstall recovery path.
- [ ] **Repo Hygiene (`Confirmed`, `SECURITY.md`):** Never commit UDID, ECID, serial numbers, signing certs, or private logs; verify physical build privately via *Settings → General → About*.

## 2. Offline QA Gates

- [x] **`tools/macho-inspect` (M2):** 170/170 macOS ASan/UBSan tests passing (`-Wall -Wextra -Werror`, cross-checked vs. `otool`/`codesign`).
- [x] **`tools/deb-inspect` (M8):** 311/311 macOS ASan/UBSan tests passing (ChatGPT review P1 rootless-policy polish verified on macOS).
- [x] **`tools/apt-inspect` (M8/M9):** 33 tests / 269 checks passing on macOS ASan/UBSan (ChatGPT review P1/P2 fixes verified on macOS).
- [x] **Offline Regression Check (macOS 27.2.1 ARM64):** Re-ran all three sanitizer test suites together (**750/750 checks passed**, 0 compiler warnings, synthetic fixtures + `/usr/bin/true`).
- [ ] **Sileo Offline Build (`Unverified`, `m9-sileo-compat.md`):** Xcode 27 / Swift 6.4 Demo compile remains gated on installing the local iOS 27 Simulator runtime.

## 3. License & Provenance Checklist

| Component | License | Status | Release Compliance Action |
| --- | --- | --- | --- |
| **iOSForge (root)** | **MIT** *(Confirmed)* | **Active** | Root `LICENSE` added (MIT for original iOSForge code; `hotd0g/` remains separately GPLv3) |
| **`hotd0g/`** | GPLv3 *(Confirmed)* | Isolated | Retain `lostfnm` attribution & GPLv3 notice; never link/copy into non-GPL tools |
| **Procursus** | 0BSD / GPL-2.0+ / GPL-3.0+ *(Confirmed)* | Tracked | Maintain per-package notice file & GPL source-offer if redistributing binaries |
| **ElleKit** | BSD 3-Clause *(Confirmed)* | Tracked | Retain copyright/disclaimer & no-endorsement notice if integrated |
| **Sileo** | BSD 4-Clause *(Confirmed)* | Tracked | Retain copyright, disclaimer **+ advertising clause**; keep GPL `apt`/`dpkg` behind IPC only |

## 4. On-Device Release Blockers (M5 P0 Gates)

**Current Verdict (`Confirmed`, `m5-feasibility-assessment.md`):** **NO-GO** for any M6 or on-device release candidate until all four M5 **P0** gates pass:
- [x] **P0 — Physical Target Build (`Confirmed`):** Owner confirmed physical `iPhone16,2` is on `24A437` (exact `T8130` kernel string / `BuildManifest.plist` provenance still tracked in M0 unknowns).
- [ ] **P0 — Unsigned-Firmware Recovery (`Blocked`):** Dedicated non-primary device + independently validated recovery plan and owner risk sign-off.
- [ ] **P0 — Privileged Execution Feasibility (`Blocked`):** Independently reviewed, exact-target (`T8130` / `24A437`) capability evidence (`hotd0g` is user-space sandbox-only).
- [ ] **P0 — Platform Security Compatibility (`Blocked`):** Verified PAC/FPAC, SPTM page-table, and TXM/AMFI executable-trust model on production `24A437`.
- [ ] **P1 — Runtime & Ecosystem Parity (`Unverified`):** Verified `24A437` Preboot mount, `arm64e`/`arm64e.x1` ABI, Darwin 27 `MEMO_CFVER`, Sileo UIKit 27, and ElleKit `arm64e` compatibility.

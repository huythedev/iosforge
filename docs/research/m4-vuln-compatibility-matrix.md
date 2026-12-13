# M4 — Kernel Vulnerability Intelligence & Compatibility Matrix (`iPhone16,2` / iOS 27.0)

> **Status:** Complete (authored by Worker 02 — Gemini `Gemini 4 Neon`, High; integrated by Tech Lead, as of 2026-12-13).
> **Target:** iPhone 15 Pro Max (`iPhone16,2`, `D84AP`) / Apple A17 Pro (`T8130`, `arm64e`, PAC + SPTM/TXM) / iOS 27.0 (`24A437`, unsigned; physical device build still pending owner confirmation).

## 1. Advisory Baseline

- **iOS 27.0.1 (`24A446`) & 27.1 (`Confirmed`):** No published CVEs (`support.apple.com/100100`).
- **iOS 27.2 (2026-10-26, `Confirmed`):** Patched >160 CVEs (`iPhone 11 and later`); `24A437` is unpatched at the OS level, but `T8130` binary reachability for individual items is **unverified**.
- **iOS 27.2.1 (2026-11-09, `Confirmed`):** Patched 5 non-kernel issues (`support.apple.com/149715`).
- **iOS 27.3 (`Unknown`):** Still RC (seeded 2026-12-07); no published security advisory yet.
- **Boundary Gap (`Confirmed` for `27.0.1`–`27.2.1`; `Unknown` for unindexed `27.2` & pending `27.3`):** No standalone **AMFI, Code Signing, SPTM, TXM, Mach, or XPC** CVEs were confirmed in retrieved advisories.

## 2. Public CVE / Advisory Compatibility Matrix

| CVE / ID | Subsystem | Security Boundary | Patched In | A17 Pro (`T8130`) & `24A437` Applicability | Public Writeup / PoC | Confidence | Primary Source |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `CVE-2026-112507` | Kernel (OOB write) | Kernel memory | iOS 27.2 | `iPhone 11+`; `24A437` unpatched; no SPTM/TXM/PAC bypass implied | None verified | Confirmed | NVD (`CVE-2026-112507`) |
| `CVE-2026-112576` | Kernel (CoW integrity / TOCTOU) | Kernel VM / CoW | iOS 27.2 | `iPhone 11+`; `24A437` unpatched; SPTM/TXM impact unknown | None verified | Confirmed | NVD (`CVE-2026-112576`) |
| `CVE-2026-112517` | Kernel (UAF) | Kernel memory | iOS 27.2 | `iPhone 11+`; `24A437` unpatched; PAC/SPTM impact unknown | None verified | Confirmed | NVD (`CVE-2026-112517`) |
| `CVE-2026-112606` | Kernel (Type confusion) | Kernel memory | iOS 27.2 | `iPhone 11+`; `24A437` unpatched; PAC/SPTM impact unknown | None verified | Confirmed | NVD (`CVE-2026-112606`) |
| `CVE-2026-112476` | Kernel (OOB read) | Kernel info-leak | iOS 27.2 | `iPhone 11+`; `24A437` unpatched; read/panic only | None verified | Confirmed | NVD (`CVE-2026-112476`) |
| `CVE-2026-112477` | `IOSurface` (`IOSurfaceRootUserClient` race/UAF) | IOKit / Kernel | iOS 27.2 | `iPhone 11+`; `24A437` unpatched; app-sandbox gate unverified | None verified | Confirmed | NVD (`CVE-2026-112477`) |
| `CVE-2026-65385` | `IOStorageFamily` (OOB write) | IOKit / Kernel | iOS 27.2 | `iPhone 11+`; `24A437` unpatched; entitlement gate unverified | None verified | Confirmed | NVD (`CVE-2026-65385`) |
| `CVE-2026-84494` | `AppleAVD` (OOB write) | Media Driver / Kernel | iOS 27.2 | `iPhone 11+`; `24A437` unpatched; `T8130` driver path unverified | None verified | Confirmed | CVE.org (`CVE-2026-84494`) |
| `CVE-2026-112705` | `AVEVideoEncoder` (OOB write; Calif.io credit) | Media Driver / Kernel | iOS 27.2 | `iPhone 11+`; `24A437` unpatched; panic-scoped in advisory | None verified | Confirmed | CVE.org (`CVE-2026-112705`) |
| `CVE-2026-112690` | WebContent Sandbox (path-limitation) | WebContent Sandbox | iOS 27.2 | `iPhone 11+`; `24A437` unpatched; user-space only (no kernel/TXM) | None verified | Confirmed | NVD (`CVE-2026-112690`) |
| `CVE-2026-86987` | Apple Neural Engine / Intelligence (entitlements) | Authorization | iOS 27.2 | `iPhone 11+`; `24A437` unpatched; no kernel/TXM impact | None verified | Confirmed | NVD (`CVE-2026-86987`) |
| `CVE-2026-113963` | App Intents (state/auth mgmt) | App Authorization | iOS 27.2.1 | `iPhone 11+`; `24A437` unpatched; user-space data access only | None verified | Confirmed | Apple (`support.apple.com/149715`) |

## 3. Public Researcher Disclosures

- **In-repo `hotd0g` (`docs/research/m1-landscape.md`):** User-space **sandbox escape** (Shortcuts/`siriactionsd` + `PhotosFileProvider`), reported for iOS 15.0–27.3 RC (`Researcher-reported`); no kernel, root, PAC, or TXM capability; `iPhone16,2` / `24A437` status **Unknown**.
- **Calif.io at Hexacon 2026 (Oct 16–17, 2026):** Stage demo of an untethered jailbreak on iPhone 18 Pro / iOS `27.0.1` (Calif credited on `CVE-2026-112705` in `27.2`); **no public writeup, PoC, or `T8130` / `24A437` transferability** (`Researcher-reported`).
- **Exploratory GitHub repos (`SKVLENT/iOS27-Research-Exploits`, `ramonburf/Tims-Cooked`):** Public research harnesses targeting iOS `27.0`/`27.0.1` (metadata only); **no verified full kernel R/W, PAC/FPAC, or SPTM/TXM chain** (`Researcher-reported`; `T8130` / `24A437` applicability **Unknown**).

## 4. Unresolved Questions for M5 (Feasibility Assessment)

1. **No public PAC/FPAC or SPTM/TXM/AMFI path (`Confirmed` blocker):** Per `docs/research/m3-xnu-security-arch.md`, kernel memory bugs alone do not yield page-table control (SPTM) or unsigned-code execution (TXM/AMFI).
2. **Pending iOS 27.3 security advisory (`Unknown`):** Re-audit once Apple publishes the `27.3` CVE list for any `24A437`-affecting Kernel, Sandbox, AMFI, or XPC/Mach patches.
3. **Offline reachability & entitlement gating (`Unknown`):** Whether `IOSurface`, `IOStorageFamily`, `AppleAVD`, or `AVEVideoEncoder` entries correspond to third-party app-sandbox-reachable `IOUserClient` paths on `T8130` remains unverified (never live-test on the unsigned device).
4. **Physical device confirmation & full `27.2` enumeration (`Unverified`):** Owner must still confirm physical `iPhone16,2` build is `24A437` (`docs/research/m0-target-profile.md`), and M5 should verify whether any unretrieved `27.2` XPC/Mach/Sandbox advisories exist.

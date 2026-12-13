# M1 — Existing Jailbreak & Vulnerability Landscape (`iPhone16,2` / iOS 27.0)

> **Status:** Complete (synthesized from Worker 02 — Gemini Medium & Worker 03 — Codex Medium).
> **Target:** iPhone 15 Pro Max (`iPhone16,2`, `D84AP`) / Apple A17 Pro (`T8130`, `arm64e`, PAC + SPTM/TXM) / iOS 27.0 (`24A437`, unsigned; physical device build still pending owner confirmation).

## 1. Open-Source Ecosystem Component Matrix

| Component | Role | License | Latest Verified Support | Known iOS 27.0 / A17 Pro Gaps | Source |
| --- | --- | --- | --- | --- | --- |
| **Procursus** | Rootless cross-compile & Unix/APT/dpkg bootstrap (`/var/jb`) | 0BSD *(Confirmed)* | iOS 15–18 `iphoneos-arm64` *(Confirmed)*; iOS 27.0 *(Unverified)* | No confirmed Darwin 27 / `MEMO_CFVER` target; binaries require TXM/AMFI trust; `arm64e.x1` ABI unverified | `ProcursusTeam/Procursus` |
| **Sileo** | Rootless Swift/UIKit APT/dpkg package manager | BSD 4-Clause *(Confirmed)* | Rootless iOS 15–18 *(Confirmed)*; iOS 27.0 *(Unverified)* | Requires working rootless `apt`/`dpkg` + root helper; Xcode 27 / UIKit 27 build unverified; BSD 4-Clause has advertising clause | `Sileo/Sileo` |
| **ElleKit** | C/Obj-C hooker, ARM64 assembler, Substrate/libhooker injector | BSD 3-Clause *(Confirmed)* | `arm64e`: iOS 15–17 *(Confirmed)*; `arm64`: iOS 15–27 *(Researcher-reported)* | `arm64e` PAC/FPAC hooking unverified >iOS 17; requires privileged injection + TXM/AMFI executable-trust handling | `tealbathingsuit/ellekit` |
| **Dopamine** | Rootless semi-untethered jailbreak (`basebin`, `jbinit`, `launchd` hook) | MIT *(Confirmed)* | iOS 15.0–16.6.1 `arm64e` *(Confirmed)*; iOS 17/SPTM *(Researcher-reported)* | No public kernel, PAC/FPAC, or SPTM/TXM path for A17 Pro (`T8130`) / iOS 27.0 (`24A437`); `basebin` is XNU-specific | `opa334/Dopamine` |
| **RootHide/Bootstrap** | App-only semi-jailbreak bootstrap (no kernel exploit) | MIT *(Confirmed)* | iOS 15.0–17.0 incl. A17 Pro *(Confirmed)* | Relies on CoreTrust/TrollStore (patched in iOS 17.0.1); incompatible with `24A437`; no kernel/system daemon privileges | `RootHide/Bootstrap` |
| **palera1n** | checkm8 bootrom-based jailbreak | MIT *(Confirmed)* | `arm64` A8–A11 up to iPadOS 18 *(Confirmed)* | Hardware-incompatible with `arm64e` / A17 Pro (`T8130`); reference-only for rootless layout | `palera1n/palera1n` |

## 2. In-Repo `hotd0g/` Assessment

- **Classification (`Confirmed`):** User-space **sandbox escape** (Shortcuts / `siriactionsd` bookmark resolution + `PhotosFileProvider` / `LocalStorage`). **Not a kernel vulnerability** — provides no kernel access, no root credentials, no arbitrary code execution, and no changes to executable trust (`hotd0g/README.md`).
- **Reported Scope (`Researcher-reported`):** Author claims iOS 15.0–27.3 RC read/write access to mobile-owned files under `/private/var/mobile/{Containers,Media,Library}` (excluding Keychain, TCC, and live Health).
- **Target Status (`Unknown`):** No independent verification on `iPhone16,2` build `24A437`.

## 3. Required Architecture Layers vs. Critical Blockers on A17 Pro

1. **Privilege & Executable-Trust Layer (Primary Blocker):**
   - On A17 Pro (`T8130`), **PAC** protects pointer integrity (`Confirmed`; FPAC `Researcher-reported`), **SPTM** protects page tables (`Confirmed`), and **TXM** enforces code-execution policy independently of XNU (`Confirmed`).
   - Sandbox file access, Unix credentials, and executable trust are separate capabilities. Currently **no public viable kernel + PAC/FPAC + SPTM/TXM path exists** for `iPhone16,2` / `24A437` (`Confirmed` gap).
2. **Rootless Filesystem & Service Layer (`Unverified` on iOS 27.0):**
   - Requires a writable rootless prefix outside SSV, compatible service lifecycle, dyld/code-signing policy handling, and a defined recovery path (critical because `24A437` is **unsigned**).
3. **Bootstrap, Sileo & Tweak Layer (Modular / Can Research Independently):**
   - Procursus (`0BSD`), ElleKit (`BSD 3-Clause`), and Sileo (`BSD 4-Clause` — track advertising clause) can be studied and prepared modularly on macOS/Xcode 27 while low-level blockers remain unresolved.
   - Open SDK/ABI unknowns: Darwin 27 `MEMO_CFVER` targets, `arm64e.x1` ABI compatibility, and Sileo UIKit 27 build parity.

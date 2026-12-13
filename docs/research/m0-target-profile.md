# M0 — Target Device & Firmware Profile (`iPhone16,2` / iOS 27.0)

> **Status:** Public profile recorded (by Worker 02 — Gemini, Medium); **physical device build confirmation pending owner check**.
> **Operational Warning:** iOS 27.0 (`24A437`) is **unsigned** by Apple. Any boot-loop or forced restore will permanently lose iOS 27.0. Never run unverified low-level experiments on this device.

## 1. Hardware Profile

| Item | Value | Confidence | Source |
| --- | --- | --- | --- |
| Device / Board | iPhone 15 Pro Max (`iPhone16,2`, `D84AP`) | Confirmed | appledb.dev |
| SoC | Apple A17 Pro (`T8130`, 3nm N3B) | Confirmed | appledb.dev |
| ISA / ABI | `arm64e` (PAC-enabled 64-bit ARM) | Confirmed | Apple Platform Security Guide |
| VM Page Size | 16 KB (`16384` bytes) | Confirmed | Apple Developer Documentation |
| PAC / FPAC | Hardware PAC (128-bit keys); FPAC on A17 Pro | Confirmed (PAC) / Researcher-reported (FPAC) | Apple Platform Security Guide |
| Page-Table Isolation | SPTM + TXM (replaces PPL on A15/A17+) | Confirmed | Apple Platform Security Guide |

## 2. Firmware & Kernel Verification

| Item | Value | Confidence | Source |
| --- | --- | --- | --- |
| OS / Build | iOS 27.0 public release (and RC) = `24A437` | Confirmed | developer.apple.com, ipsw.me |
| Release Date / Signing | 2026-09-14; **unsigned** (superseded by 27.0.1 = `24A446` on 2026-09-28) | Confirmed | support.apple.com/HT214000, ipsw.me |
| Target IPSW | `iPhone16,2_27.0_24A437_Restore.ipsw` | Confirmed | ipsw.me, appledb.dev |
| Darwin Version | `Darwin 27.0.0` (major realigned with OS 27) | Researcher-reported | apple-oss-distributions/xnu |
| XNU Build Tag | `xnu-13432` branch (`xnu-13432.2.10~2` reported; `T8130` suffix unverified) | Unverified (for `iPhone16,2` `24A437`) | apple-oss-distributions/xnu |
| Owner's Physical Device | `iPhone16,2` on `24A437` | **Unverified** (pending Settings check) | Pending owner confirmation |

## 3. Open Unknowns (Tracked for Follow-Up)

- **Physical device build (`Unverified`):** Confirm via *Settings → General → About → iOS Version* that the owner's `iPhone16,2` is on `24A437` (not `24A446` or a `24A5xxx` beta). Never record UDID/ECID/Serial in git.
- **Exact `T8130` kernel version string (`Unknown`):** Verify `RELEASE_ARM64_T8130` `xnu-13432.x.x~N` from `24A437` IPSW metadata or verified public records.
- **Firmware manifest & component versions (`Unknown`):** Record `SPTM`, `TXM`, `KernelCache`, `SEP`, `Baseband` versions and IPSW SHA-256 from `BuildManifest.plist` if needed.
- **ARM64e subtype (`Unknown`):** Verify whether `24A437` binaries use standard `arm64e` or `CPU_SUBTYPE_ARM64E_X1` (`arm64e.x1`).
- **Runtime filesystem layout (`Unknown`):** Confirm Preboot / Cryptex / SSV mount layout and dyld shared cache ABI details on `24A437`.

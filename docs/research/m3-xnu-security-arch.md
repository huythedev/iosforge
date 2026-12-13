# M3 — XNU, ARM64e & A17 Pro Platform Security Architecture

> **Status:** Complete (authored by Worker 03 — ChatGPT `GPT-6.3 Astra`, High; integrated by Tech Lead).
> **Target:** iPhone 15 Pro Max (`iPhone16,2`, `D84AP`) / Apple A17 Pro (`T8130`) / iOS 27.0 (`24A437`, unsigned; physical device build pending owner confirmation).

## 1. XNU & ARM64e Architecture

| Layer | Architectural Responsibility | Confidence / Source |
| --- | --- | --- |
| **XNU** | Hybrid kernel combining Mach, BSD, and IOKit within a shared kernel architecture | Confirmed (`apple-oss-distributions/xnu`) |
| **Mach** | Tasks own resources and address spaces; threads execute within tasks | Confirmed (Apple Mach Kernel Docs) |
| **IPC** | Mach port rights represent capabilities governing communication and access to kernel objects | Confirmed (Apple Mach Kernel Docs) |
| **BSD** | Processes, Unix credentials, system calls, networking, and filesystem semantics | Confirmed (Apple BSD Kernel Docs) |
| **VM** | Manages virtual address spaces, memory objects, mappings, and access permissions | Confirmed (`xnu/osfmk/vm`) |
| **IOKit** | C++ driver framework with `IOUserClient` interfaces between apps and drivers | Confirmed (Apple `IOUserClient` Docs) |
| **ARM64e** | Apple ABI incorporating pointer authentication into compiler-generated code and calling conventions | Confirmed (Clang PointerAuthentication Docs) |

## 2. A17 Pro Security Boundaries (SPTM / TXM / PAC / AMFI)

| Boundary | Protection & Architectural Consequence | Confidence / Source |
| --- | --- | --- |
| **Secure Boot** | Immutable Boot ROM verifies iBoot, which verifies the kernel; each stage establishes trust in the next | Confirmed (Apple Platform Security) |
| **PAC** | Authenticates selected pointers using cryptographic keys and contextual discriminators for control-flow integrity | Confirmed (Apple PAC Docs) |
| **FPAC** | Faulting pointer authentication raises an exception on auth failure; LLVM explicitly models A17 support | Confirmed at compiler-target level (LLVM) |
| **Legacy PPL** | Protected verified executable pages and page tables via restricted permission management on older SoCs | Confirmed (Apple Platform Security) |
| **SPTM** | Operates above kernel privilege; protects user and kernel page tables even under kernel compromise | Confirmed (Apple Platform Security) |
| **TXM** | Enforces code-execution policies at lower privilege than SPTM; separation limits impact of TXM compromise | Confirmed (Apple Platform Security) |
| **AMFI** | Participates in executable-trust decisions, entitlement handling, and trust-cache integration | Confirmed (`xnu/libkern/amfi/amfi.h`) |
| **Code Signing** | Requires authorized executable signatures and validates dynamically linked libraries | Confirmed (Apple Code Signing Docs) |
| **App Sandbox** | Restricts app resources and cross-container access; signed entitlements authorize specific capabilities | Confirmed (Apple Runtime Security) |
| **SSV** | Signed System Volume cryptographically protects system content against unauthorized modification | Confirmed (Apple SSV Docs) |

Key architectural constraints:
- **SPTM + TXM replace PPL** on A15 and later SoCs, including A17 Pro (`Confirmed`). Kernel write access alone does **not** establish unrestricted page-table control or executable trust.
- Filesystem access, Unix credentials, Mach capabilities, pointer integrity, and executable authorization are **distinct security boundaries** (`Confirmed`).

## 3. Open-Source XNU vs. Target iOS 27.0 (`24A437`) Divergence

- **Confirmed:** Public XNU exposes architecture- and build-dependent configurations; its source establishes concepts, while target equivalence requires separate verification.
- **Researcher-reported:** `Darwin 27.0.0` and the `xnu-13432` family remain provisional target identifiers (`docs/research/m0-target-profile.md`).
- **Unknown:** Exact production XNU revision, kernel build config, SPTM/TXM firmware versions, complete AMFI policies, target-specific drivers, physical-device installed build, `arm64e.x1` adoption, dyld shared-cache ABI, and runtime filesystem layout.

## 4. Implications for M4–M7

| Milestone | Required Acceptance Criterion |
| --- | --- |
| **M4 — Compatibility** | Record evidence per affected subsystem, OS build, SoC, and security boundary; preserve uncertainty where primary evidence is absent. |
| **M5 — Feasibility** | Require independently supported capability claims; keep sandbox access, kernel privileges, memory protection, and executable authorization separate. |
| **M6 — Architecture** | Document privilege boundaries, trusted components, filesystem ownership, service lifecycle, and recovery assumptions; mark unsupported dependencies as blockers. |
| **M7 — Bootstrap** | Validate package metadata, ABI assumptions, and dependency relationships offline; track on-device execution compatibility separately. |

**M3 Verdict:** Architecture documented. Target feasibility remains **Unknown** — no verified privileged execution path exists for `T8130` / `24A437`, and `hotd0g` remains a user-space sandbox escape.

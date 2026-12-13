# iOSForge Roadmap

Dependency-driven research and engineering roadmap oriented toward a **working jailbreak with Sileo** for:
- **Device:** iPhone 15 Pro Max (`iPhone16,2`, `D84AP`) | **SoC:** Apple A17 Pro (`T8130`, ARM64e, SPTM/TXM) | **OS:** iOS 27.0 | **Build:** `24A437` (**Confirmed** on owner's device; **unsigned**)

*Model/effort defaults follow the Token-Saving Policy in [AGENTS.md](../AGENTS.md) (Medium-first; escalate to High only for hard architecture/kernel/security tasks). Individual tasks are evaluated against technical evidence and applicable safety requirements.*

---

## Completed Local Work

- [x] **Foundation & Policies:** `README.md`, `AGENTS.md`, `CLAUDE.md`, `GEMINI.md`, `CONTRIBUTING.md`, `SECURITY.md`, `docs/ARCHITECTURE.md`, `docs/decisions/0001-project-scope.md`, and `hotd0g/` relocation with attribution to `lostfnm`.
- [x] **M2 Deliverable — `tools/macho-inspect/`:** Zero-dependency C11 Mach-O / Universal (Fat/Fat64) + `LC_CODE_SIGNATURE` SuperBlob / CodeDirectory / Entitlements XML inspector CLI; **170/170** macOS ASan/UBSan tests passing, verified against `otool` and `codesign`.
- [x] **M0 Target Profile:** Verified `iPhone16,2` / A17 Pro (`T8130`) / iOS 27.0 (`24A437`, unsigned; physical device build confirmed by owner) in `docs/research/m0-target-profile.md`.
- [x] **M1 Existing Landscape:** Synthesized open-source ecosystem matrix (Procursus, Sileo, ElleKit, Dopamine, RootHide, palera1n), `hotd0g` assessment, and A17 Pro / iOS 27.0 blockers in `docs/research/m1-landscape.md`.
- [x] **M3 XNU, ARM64e & Platform Security Architecture:** Documented XNU layers, ARM64e/PAC/FPAC, SPTM/TXM vs PPL, AMFI, SSV, and open-source divergence in `docs/research/m3-xnu-security-arch.md`.
- [x] **M4 Kernel Vulnerability Intelligence & Compatibility Matrix:** Cataloged iOS 27.0.1–27.2.1 public advisories, researcher disclosures, and `T8130`/`24A437` compatibility gaps in `docs/research/m4-vuln-compatibility-matrix.md`.
- [x] **M5 Feasibility & Blocker Assessment:** Completed Go/No-Go evaluation in `docs/research/m5-feasibility-assessment.md` (**NO-GO** for on-device integration due to P0 blockers + unsigned firmware; **GO** for modular offline M7–M9 engineering).
- [x] **M7 Offline Bootstrap Architecture:** Documented Procursus rootless `/var/jb` layout, core `base→dpkg→apt→sileo` dependency graph, and APT/dpkg metadata contract in `docs/research/m7-bootstrap-arch.md`.
- [x] **M8 Offline Tooling (`tools/deb-inspect/`):** Built zero-dependency C11 read-only `.deb` archive & `control` metadata validator CLI with `--strict-rootless` policy mode; passed ChatGPT review & **311/311** macOS ASan/UBSan tests.
- [x] **M9 Sileo Offline Compatibility Audit:** Documented `Sileo/Sileo` SwiftPM/UIKit stack, Xcode 27 / Swift 6.4 risks, `giveMeRoot` IPC boundary, BSD 4-Clause license terms, and offline vs. on-device matrix in `docs/research/m9-sileo-compat.md`.
- [x] **M8/M9 Offline Tooling (`tools/apt-inspect/`):** Built zero-dependency C11 read-only APT `Packages` / `Release` / `InRelease` validator & deterministic dependency/cycle resolver (`Pre-Depends`, multi-version, `a | b`, hardened clearsign armor); passed ChatGPT review & **33 tests / 269 checks** on macOS ASan/UBSan.
- [x] **M10 Recovery & Release Checklist (Baseline):** Documented unsigned-firmware (`24A437`) safety rules, offline QA gates, license compliance checklist, and M5 P0 on-device release blockers in `docs/research/m10-recovery-checklist.md`.

---

## M0 — Target Verification *(Completed)*
- **Objective:** Verify exact target hardware/firmware identity (`iPhone16,2`, A17 Pro, iOS 27.0, build `24A437` — currently **UNVERIFIED**) and corresponding Darwin/XNU kernel version.
- **Jailbreak Contribution:** Establishes ground-truth target parameters so no downstream compatibility or architecture decision rests on wrong firmware/SoC assumptions.
- **Prerequisites:** Repository foundation ready.
- **Dependencies:** None.
- **Technical Questions:** What is the verified iOS 27.0 build ID, Darwin/XNU version, and firmware characteristics for `iPhone16,2`?
- **Deliverables:** `docs/research/m0-target-profile.md` with sources and confidence labels (`Confirmed`, `Researcher-reported`, `Unverified`, `Unknown`).
- **Acceptance Criteria:** `24A437` either confirmed with evidence or corrected; kernel version recorded with provenance.
- **Risks:** Confusing beta/RC builds with release builds; relying on unverified third-party wikis.
- **Agent Assignment:** Gemini (`Gemini 4 Carbon`/`Neon`, Medium) + Tech Lead (`Gemini 4 Neon`, Medium).
- **Estimated Time:** 1–2 days.

## M1 — Existing Jailbreak & Vulnerability Landscape *(Completed)*
- **Objective:** Audit existing public iOS research and components (`hotd0g`, sandbox escapes, public kernel research, prior jailbreak architectures, Procursus, Sileo, ElleKit).
- **Jailbreak Contribution:** Identifies reusable open-source building blocks and clarifies exact gaps between user-space/sandbox primitives and kernel-level requirements.
- **Prerequisites:** M0.
- **Dependencies:** M0 target profile.
- **Technical Questions:** What does `hotd0g` actually grant (sandbox escape — NOT a kernel vulnerability)? Which open-source components (Procursus, Sileo, ElleKit) support rootless modern iOS?
- **Deliverables:** `docs/research/m1-landscape.md` categorizing each component's role, license, and compatibility status.
- **Acceptance Criteria:** Clear separation of sandbox escapes vs. kernel vulnerabilities; evidence-backed component matrix.
- **Risks:** Assuming a sandbox escape yields kernel privileges or that older jailbreak designs apply directly to A17 Pro / iOS 27.0.
- **Agent Assignment:** Gemini (`Gemini 4 Neon`, Medium) + ChatGPT (`GPT-6.2 Sol`, Medium).
- **Estimated Time:** 3–5 days.

## M2 — Development Environment & Engineering Fundamentals *(Completed)*
- **Objective:** Build practical C, Objective-C, Swift, and Apple binary/tooling fluency on macOS M5.
- **Jailbreak Contribution:** Provides the local build/inspection toolchain (`macho-inspect`, entitlements/code-signing parsers) needed to analyze binaries, dylibs, and bootstrap packages.
- **Prerequisites:** Local Xcode 27.0 toolchain verified.
- **Dependencies:** Can progress in parallel with M0/M1.
- **Technical Questions:** How are Mach-O slices, load commands, entitlements, and code-signing blobs structured on modern ARM64e binaries?
- **Deliverables:** `tools/macho-inspect/` (done) + Entitlements/CodeDirectory inspection extension.
- **Acceptance Criteria:** Clean builds (`-Wall -Wextra -Werror`), sanitizer-verified unit tests, verified against `otool`/`codesign`.
- **Risks:** Missing iOS 27.0 Simulator runtime locally (macOS tests work immediately).
- **Agent Assignment:** Claude (`Sonnet 5.5`, Medium) + Gemini (`Gemini 4 Carbon`/`Neon`, Medium).
- **Estimated Time:** 1–2 weeks.

## M3 — XNU, ARM64 & Platform Security Architecture *(Completed)*
- **Objective:** Document XNU (Mach, BSD, VM, IPC), ARM64/ARM64e, and A17 Pro security layers (Secure Boot, Code Signing, AMFI, Sandbox, PAC, SPTM/PPL).
- **Jailbreak Contribution:** Maps the exact privilege boundaries and hardware/kernel mitigations that any A17 Pro / iOS 27.0 architecture must account for.
- **Prerequisites:** M0, M2.
- **Dependencies:** M0 kernel version; M2 binary fundamentals.
- **Technical Questions:** How do PAC, SPTM, AMFI, and code signing interact on A17 Pro? Where does open-source XNU diverge from target iOS 27.0?
- **Deliverables:** `docs/research/m3-xnu-security-arch.md` distinguishing confirmed Apple specs, open-source XNU observations, and target unknowns.
- **Acceptance Criteria:** Accurate architectural model with explicit open-source vs. target firmware caveats.
- **Risks:** Treating latest public XNU source as identical to iOS 27.0 binary behavior.
- **Agent Assignment:** ChatGPT (`GPT-6.2/6.3 Astra`, High) + Gemini (`Gemini 4 Neon`, Medium).
- **Estimated Time:** 2–3 weeks.

## M4 — Kernel Vulnerability Intelligence & Compatibility Assessment *(Completed)*
- **Objective:** Track public CVEs, Apple Security Advisories, researcher publications, patch histories, and SoC/firmware applicability for `iPhone16,2` / iOS 27.0.
- **Jailbreak Contribution:** Determines whether any publicly documented vulnerability class or research lead actually applies to A17 Pro / iOS 27.0.
- **Prerequisites:** M0, M1, M3.
- **Dependencies:** Verified build/kernel version (M0) and mitigation map (M3).
- **Technical Questions:** Which public advisories/CVEs affect iOS 27.0 and A17 Pro vs. other SoCs/versions? What are their known limitations and unresolved questions?
- **Deliverables:** `docs/research/m4-vuln-compatibility-matrix.md` with timeline, affected builds, SoC scope, and confidence levels.
- **Acceptance Criteria:** Every entry backed by primary sources; zero cross-SoC or cross-version assumptions.
- **Risks:** False positives from assuming a bug on another SoC/iOS version works on A17 Pro / iOS 27.0.
- **Agent Assignment:** Gemini (`Gemini 4 Neon`, High) + ChatGPT (`GPT-6.2/6.3 Astra`, High).
- **Estimated Time:** Ongoing (initial baseline: 1–2 weeks).

## M5 — Research Candidate Selection & Controlled Validation Feasibility *(Completed — Integration Blocked)*
- **Objective:** Evaluate candidate research directions against evidence, mitigations, prerequisites, reproducibility, and uncertainty.
- **Jailbreak Contribution:** Prevents wasted effort on dead-end paths by gating downstream integration on verified feasibility criteria.
- **Prerequisites:** M3, M4.
- **Dependencies:** M4 compatibility matrix and M3 mitigation constraints.
- **Technical Questions:** Does a technically viable research path exist for A17 Pro / iOS 27.0? What prerequisites and blockers remain unresolved?
- **Deliverables:** `docs/research/m5-feasibility-assessment.md` (go/no-go technical evaluation and blocker log).
- **Acceptance Criteria:** Honest separation of verified feasibility vs. unresolved blockers; no fabricated results.
- **Risks:** No viable public path may exist for iOS 27.0 on A17 Pro; individual tasks remain subject to safety and authorization boundaries.
- **Agent Assignment:** ChatGPT (`GPT-6.2/6.3 Astra`, High) + Tech Lead (`Gemini 4 Neon`, High).
- **Estimated Time:** 1–3 weeks (research-gated).

## M6 — Device-Specific Jailbreak Architecture *(Deferred — Blocked by M5 P0 Gates)*
- **Objective:** Design the target integration architecture around actually established capabilities (privilege model, rootless filesystem access, code-signing compatibility, service management, tweak injection, recovery).
- **Jailbreak Contribution:** Blueprints how low-level capabilities connect cleanly to user-space bootstrap, services, and Sileo.
- **Prerequisites:** M3, M5.
- **Dependencies:** Confirmed capability assumptions from M5.
- **Technical Questions:** What rootless layout, trust/code-signing model, and recovery path best minimize risk on `iPhone16,2`?
- **Deliverables:** Architecture specification + ADRs under `docs/decisions/`.
- **Acceptance Criteria:** Every architectural dependency traces to verified capabilities or explicit open blockers.
- **Risks:** Designing around unverified assumptions; instability or boot-loop risk without recovery design.
- **Agent Assignment:** ChatGPT (`GPT-6.2/6.3 Astra`, High) + Claude (`Opus 5.5`, High) + Tech Lead (`Gemini 4 Neon`, High).
- **Estimated Time:** 1–2 weeks.

## M7 — System Integration & Bootstrap Architecture *(Completed — Offline Spec)*
- **Objective:** Design Unix environment integration, filesystem layout, service lifecycle, and dynamic library/tweak dependency boundaries (Procursus + ElleKit model).
- **Jailbreak Contribution:** Defines the modular user-space contract so bootstrap and Sileo work can progress independently of kernel blockers.
- **Prerequisites:** M1, M2, M6 (modular research can begin after M1/M2).
- **Dependencies:** M1 component audit; M6 filesystem/service constraints.
- **Technical Questions:** What exact directories, environment variables, `dpkg`/APT configs, and library paths are required for rootless iOS 27.0?
- **Deliverables:** `docs/research/m7-bootstrap-arch.md` (dependency graph and layout specification).
- **Acceptance Criteria:** Complete package/library dependency map with verified open-source upstream references.
- **Risks:** Drift in Procursus/dyld ABI expectations on iOS 27.0.
- **Agent Assignment:** ChatGPT (`GPT-6.2 Sol`, Medium) + Gemini (`Gemini 4 Neon`, Medium).
- **Estimated Time:** 1–2 weeks.

## M8 — Bootstrap Integration *(Offline `.deb` Validator Done; Dependency Resolver Next)*
- **Objective:** Assemble and verify modular Unix bootstrap components (`dpkg`, APT, core Unix utilities, repository configs) aligned with M7.
- **Jailbreak Contribution:** Delivers the core Unix and package-management foundation required before Sileo can manage packages.
- **Prerequisites:** M7 (and M6 for on-device integration).
- **Dependencies:** M7 bootstrap specification; Procursus upstream compatibility.
- **Technical Questions:** Do core bootstrap binaries/configs validate cleanly for ARM64e / rootless layout?
- **Deliverables:** Modular bootstrap build/validation scripts or tooling + verification notes.
- **Acceptance Criteria:** Reproducible verification of package metadata, layout, and dependencies without speculative bloat.
- **Risks:** Broken ABI/entitlement assumptions or incomplete dependency trees.
- **Agent Assignment:** Claude (`Sonnet 5.5`, Medium) + Gemini (`Gemini 4 Neon`, Medium).
- **Estimated Time:** 2–4 weeks.

## M9 — Sileo & Package Ecosystem Integration *(Offline Audit & `tools/apt-inspect` Verified; On-Device Gated by M5 P0)*
- **Objective:** Integrate Sileo package manager architecture, Debian repository metadata handling (`Packages`, `Release`, `InRelease`), package install/remove workflows, and tweak ecosystem compatibility.
- **Jailbreak Contribution:** Delivers the user-facing Sileo package manager and ecosystem layer of the final jailbreak objective.
- **Prerequisites:** M2, M8.
- **Dependencies:** Working bootstrap/APT/dpkg contract (M8) and Sileo upstream compatibility.
- **Technical Questions:** What iOS 27.0 UI/SDK/Swift/APT changes affect Sileo? How are repository metadata and package workflows verified?
- **Deliverables:** Sileo compatibility notes, modular repo/metadata tooling, and integration checklist.
- **Acceptance Criteria:** Verified metadata/package workflow compatibility and documented Sileo integration requirements.
- **Risks:** Swift/UIKit/iOS 27.0 SDK breaks or missing bootstrap dependencies.
- **Agent Assignment:** Claude (`Sonnet 5.5`, Medium) + ChatGPT (`GPT-6.2 Sol`, Medium).
- **Estimated Time:** 2–4 weeks.

## M10 — Stability, Recovery, Compatibility & Release Documentation *(Offline Checklist Ready; On-Device Gated by M5 P0)*
- **Objective:** Validate stability, recovery paths, device-specific compatibility for `iPhone16,2` / iOS 27.0, and publish clean, reproducible documentation.
- **Jailbreak Contribution:** Ensures the final environment and all open-source components are reliable, safe to recover, and accurately documented.
- **Prerequisites:** M6–M9.
- **Dependencies:** All prior milestones verified.
- **Technical Questions:** Are recovery procedures tested? Are all known limitations, versions, and licenses documented honestly?
- **Deliverables:** Release checklist, compatibility report, recovery guide, and synchronized docs.
- **Acceptance Criteria:** All test results honestly reported; zero unverified compatibility claims; owner sign-off.
- **Risks:** Undocumented edge cases or regressions across firmware updates.
- **Agent Assignment:** All workers (as needed per Token-Saving Policy) + Owner final approval.
- **Estimated Time:** 1–2 weeks.

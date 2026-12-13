# ADR 0001: Project Scope, Jailbreak Objective, and Upstream Baseline

- **Status:** Proposed (awaiting owner approval)
- **Date:** 2026-12-13
- **Owner:** `huythedev`

## Context

`huythedev/iosforge` is a jailbreak research and development project targeting the owner's own device: **iPhone 15 Pro Max (`iPhone16,2`) / Apple A17 Pro / iOS 27.0 (expected build `24A437`, UNVERIFIED)**. The ultimate product objective is to research, design, integrate, and validate a working, device-specific **jailbreak environment with Sileo**.

During initial repository inspection, `huythedev/iosforge` was found to inherit commit `7419636` from `lostfnm/hotd0g` (GPLv3), containing a `README.md`, `LICENSE`, `.gitignore`, and `poc/hotd0g` (an iOS sandbox escape proof-of-concept).

## Decision

1. **Explicit Jailbreak + Sileo Objective:** Measure all research and engineering milestones (M0–M10 in `docs/ROADMAP.md`) against their concrete contribution to a working jailbreak with Sileo for `iPhone16,2` / A17 Pro / iOS 27.0. Do not redefine the project into a defensive-only or generic documentation repository.
2. **Evidence-Based, Modular Execution:** Progress through a dependency-driven roadmap (Target Verification → Landscape → Tooling Fundamentals → XNU/Security Architecture → Vulnerability Intelligence → Feasibility → Jailbreak/Bootstrap/Sileo Architecture & Integration). Evaluate individual tasks on technical evidence and applicable safety requirements without assuming unverified components exist.
3. **Anti-Bloat & Native-First Engineering:** Build small, modular, zero-bloat components (starting with `tools/macho-inspect/`) using Apple's native toolchain (C, Objective-C, Swift) and avoid speculative frameworks or unnecessary dependencies.
4. **Isolate and Credit Upstream Research (`hotd0g/`):** Keep `lostfnm/hotd0g` relocated under `hotd0g/` via `git mv` with its original GPLv3 license and explicit attribution to `lostfnm`. Accurately classify `hotd0g` as a sandbox escape, not a kernel vulnerability.
5. **Token-Optimized Multi-Agent Governance:** Preserve the Token-Saving Policy in `AGENTS.md`, `CLAUDE.md`, and `GEMINI.md` (Medium-first, escalate to High only on complex architecture/kernel/security tasks).

## Consequences

### Positive
- Aligns repository documentation honestly with the owner's actual project objective and target hardware/OS.
- Keeps bootstrap/Sileo and binary tooling workstreams modular so progress continues while target/kernel research advances.
- Preserves `hotd0g/` history, attribution, and licensing boundaries cleanly.

### Trade-offs & Open Questions
- **Target build verification:** Owner confirmed physical `iPhone16,2` is on `24A437` (`docs/research/m0-target-profile.md`); exact `T8130` kernel string and manifest hashes remain tracked as M0 unknowns.
- **Root license:** Original iOSForge code and documentation are licensed under **MIT** (`LICENSE`); `hotd0g/` remains separately governed by **GPLv3** (`hotd0g/LICENSE`).
- **Upstream remote (`upstream`):** Local git config still points `upstream` to `lostfnm/hotd0g.git`; owner should decide whether to keep or remove it.
- **Per-task safety evaluation:** Individual future tasks remain subject to device safety rules (`SECURITY.md`) and applicable AI tool safety limitations, which must be reported transparently per task rather than by misrepresenting the project's overall goal.

# iOSForge

**iOSForge** (`huythedev/iosforge`) is a jailbreak research and development project targeting the project owner's device:

- **Device:** iPhone 15 Pro Max (`iPhone16,2`)
- **SoC:** Apple A17 Pro (ARM64e)
- **OS:** iOS 27.0 — Expected build: `24A437` (**UNVERIFIED** until confirmed)

## Objective

The long-term objective of **iOSForge** is to research, design, integrate, and validate a working, device-specific **jailbreak environment with Sileo** for `iPhone16,2` / A17 Pro / iOS 27.0, aiming toward:

1. Validated system-level privilege capabilities and compatible platform security handling
2. Functional Unix bootstrap (Procursus / `dpkg` / APT) and system service management
3. Dynamic library and tweak integration (e.g., ElleKit compatibility)
4. Sileo package manager integration, stability, and recovery support

Work is organized around 7 research & engineering workstreams: **Target Intelligence**, **Existing Research & Components**, **Kernel & Platform Architecture**, **Vulnerability Intelligence**, **Kernel Research Feasibility**, **Jailbreak Architecture**, and **Bootstrap & Sileo**. Individual tasks are evaluated on technical evidence and applicable safety requirements without assuming required components already exist.

## Current Status

- **Foundation & Multi-Agent Governance:** `AGENTS.md`, `CLAUDE.md`, `GEMINI.md` (with Token-Saving Policy), `CONTRIBUTING.md`, `SECURITY.md`, `docs/ARCHITECTURE.md`, `docs/ROADMAP.md` (M0–M10), and `docs/decisions/0001-project-scope.md` are in place locally.
- **M2 Tooling (`tools/macho-inspect/`):** Zero-dependency C11 read-only Mach-O / Universal (Fat/Fat64) binary inspector CLI passing **115/115** unit tests under ASan + UBSan on macOS 27.2.1 ARM64.
- **Preserved Upstream Research (`hotd0g/`):** Preserves the upstream `hotd0g` sandbox-escape writeup and proof-of-concept authored by **[lostfnm](https://github.com/lostfnm)** ([lostfnm/hotd0g](https://github.com/lostfnm/hotd0g), GPLv3 in [`hotd0g/LICENSE`](hotd0g/LICENSE)). *Note: `hotd0g` is a sandbox escape, not a kernel vulnerability.*
- **Next Active Milestone:** **M0 — Target Verification** (confirming `iPhone16,2` / iOS 27.0 / `24A437` build and Darwin/XNU kernel version).

## Development Prerequisites

- **macOS** on Apple Silicon or Intel (tested on macOS 27.2.1, ARM64)
- **Xcode** and Command Line Tools (tested with Xcode 27.0, Swift 6.4, Apple Clang 21.0.0)
- **Git** (2.x) and standard Apple inspection tools (`otool`, `nm`, `objdump`, `strings`, `codesign`, `lldb`)

## Quick Start

```bash
git clone https://github.com/huythedev/iosforge.git
cd iosforge

# Build and test macho-inspect
cd tools/macho-inspect && make test
```

Key documentation:
- [docs/ROADMAP.md](docs/ROADMAP.md) — Dependency-driven M0–M10 jailbreak & Sileo roadmap
- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) — Current repository structure and constraints
- [docs/decisions/0001-project-scope.md](docs/decisions/0001-project-scope.md) — Project scope and upstream isolation ADR
- [AGENTS.md](AGENTS.md) / [CLAUDE.md](CLAUDE.md) / [GEMINI.md](GEMINI.md) — Multi-agent workflow and Token-Saving Policy
- [SECURITY.md](SECURITY.md) & [CONTRIBUTING.md](CONTRIBUTING.md) — Safety and Git workflow rules

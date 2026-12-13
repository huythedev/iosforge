# Contributing to iOSForge

Thank you for contributing to **iOSForge**. This project is an open-source personal engineering lab designed to stay small, understandable, and technically rigorous.

## 1. Git Workflow

- `main` is the stable branch. Do **not** commit directly to `main` or force-push without explicit owner approval.
- Always check `git status` before starting work and review `git diff` before committing.
- Keep experimental or exploratory work isolated on dedicated branches.

### Branch Naming
Use short, descriptive branch names with a standard prefix:
- `feature/<short-name>` — new functionality or tooling
- `fix/<short-name>` — bug fixes
- `docs/<short-name>` — documentation updates
- `research/<short-name>` — isolated reverse-engineering notes or controlled experiments

### Commit Messages
Use concise, imperative commit messages with a conventional prefix:
- `feat: add Mach-O header inspection helper`
- `fix: handle missing binary path argument`
- `docs: clarify Xcode SDK prerequisites`
- `refactor: simplify bookmark parser error handling`

## 2. Pull Request & Review Requirements

Every pull request or local branch merge should include:
1. **Clear scope:** Address one focused problem without unrelated edits.
2. **Change summary:** Explain what changed, why it changed, and which files were touched.
3. **Verification evidence:** State which builds/tests were run and their actual outcomes (or explicitly state if unverified).
4. **Independent review:** Non-trivial changes must be reviewed before merging into `main`.
5. **Documentation sync:** Update `docs/ARCHITECTURE.md`, `docs/ROADMAP.md`, or ADRs whenever behavior or structure changes.
6. **Owner approval:** Final merge authority belongs to `huythedev`.

## 3. Anti-Bloat & Dependency Policy

iOSForge favors simple, modular, maintainable code over speculative complexity.
- Do not add empty directories, placeholder frameworks, or premature CI/CD pipelines.
- Prefer native Apple frameworks and standard system tools.

Before proposing **any** third-party dependency, document:
1. Why it is necessary.
2. What native alternatives were evaluated.
3. Maintenance status and community health.
4. Security implications.
5. Long-term maintenance cost.

## 4. Licensing & Provenance

- Never copy external code without verifying and documenting its license and provenance.
- Upstream code preserved under `hotd0g/` is authored by `lostfnm` (`lostfnm/hotd0g`) and remains governed by the **GNU General Public License v3.0** (`hotd0g/LICENSE`).
- Keep original iOSForge components clearly separated from third-party/upstream research directories and ensure all contributions respect applicable licenses.

## 5. Safety Checklist

Before opening a PR or committing:
- No secrets, API tokens, signing certificates, or provisioning profiles.
- No personal data, device identifiers, or private crash logs.
- No destructive scripts or unverified exploit binaries.
- See [SECURITY.md](SECURITY.md) for responsible research requirements.

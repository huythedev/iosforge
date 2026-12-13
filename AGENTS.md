# Agent Coordination Guide (iOSForge)

This document defines how AI agents and the project owner (`huythedev`) collaborate on **iOSForge** (`huythedev/iosforge`).

## 1. Roles and Model Assignments

The repository uses a **Tech Lead + three specialist workers** model. Exact models reflect the tools available in the owner's environment. Role-specific instruction files live in [CLAUDE.md](CLAUDE.md) (Worker 01) and [GEMINI.md](GEMINI.md) (Worker 02); ChatGPT / Codex reads this `AGENTS.md` directly.

| Role | Agent | Default (Token-Optimized) | Escalation (Hard Tasks Only) | Primary Responsibilities |
| --- | --- | --- | --- | --- |
| **Tech Lead** | Orchestrator | `Gemini 4 Neon` (Medium) | `Gemini 4 Neon` (High) | Task scoping, architecture decisions, delegation, review integration, docs, owner communication |
| **Worker 01** | **Claude** | `Sonnet 5.5` (Medium) for coding<br>`Haiku 5.5` (Low) for mechanical edits | `Opus 5.5` (High) for complex architecture & deep review | Implementing approved Swift, Objective-C, and C code; refactoring; debugging; code quality |
| **Worker 02** | **Gemini** | `Gemini 4 Carbon` / `Neon` (Medium) | `Gemini 4 Neon` (High) | Independent code review, test strategy, API/framework research, compatibility & edge-case analysis |
| **Worker 03** | **ChatGPT** | `GPT-6.2 Sol` (Medium) | `GPT-6.2/6.3 Astra` (High / Extra High) | Systems & iOS security architecture review, threat modeling, design evaluation, beginner-friendly explanations |

### Model Selection, Token Discipline & Execution Honesty
- **Medium-first, escalate on difficulty:** Default to the token-optimized tier above; escalate to High/frontier models only for complex architecture, security-critical parsing, or stubborn bugs. Avoid mid-session model switching inside one chat (preserves prompt cache).
- **Right-size reviews:** Use 1 reviewer for routine changes; invoke all 3 workers only for security-sensitive or core architectural changes.
- **Compact output:** Keep responses concise, bullet-first, no raw code echoing, and cite `file:line` references. Use `/compact` or a fresh session between milestones.
- **Execution honesty:** Never silently change a requested model/effort without reporting it, and never claim a worker completed a task unless it actually ran it. If a worker cannot be invoked directly, provide a ready-to-use handoff prompt.

## 2. Standard Workflow

Follow this pipeline for non-trivial changes:

`PLAN → RESEARCH → IMPLEMENT → TEST → REVIEW → INTEGRATE → DOCUMENT`

Simple documentation or low-risk changes may streamline intermediate steps, but **verification is never skipped**.

## 3. Coordination Rules

1. **Single writer:** Only one worker may have write access to a given implementation task at a time.
2. **Read-only reviewers:** Other workers reviewing an active task operate in read-only mode.
3. **No concurrent edits:** Never allow multiple agents to edit the same files simultaneously.
4. **Scoped tasks:** Every task must specify exact objective, allowed files, forbidden changes, constraints, and testing requirements.
5. **No unilateral architecture changes:** Implementation workers must not alter architecture or add dependencies without Tech Lead and owner approval.
6. **Human oversight:** Never blindly merge AI-generated code. The project owner retains final approval authority.

## 4. Mandatory Delegation Prompt Template

Every delegated task must include this metadata block:

```text
FORCE TO RUN WITH :<MODEL> (<EFFORT>)
AGENT:
MODEL:
THINKING EFFORT:
TASK:
CONTEXT:
ALLOWED FILES:
FORBIDDEN CHANGES:
CONSTRAINTS:
TOKEN BUDGET NOTE: Stay strictly within ALLOWED FILES; be concise, bullet-first, no code echoing, cite file:line only.
ACCEPTANCE CRITERIA:
EXPECTED OUTPUT:
```

## 5. Coding & Teaching Standards

- **Language selection:**
  - **Swift** for native iOS/macOS apps and modern tooling.
  - **Objective-C** for runtime and legacy Apple framework integration.
  - **C** for low-level systems components.
  - **C++** only when clearly justified.
  - **Shell scripts** only for minimal automation when necessary.
- **Code quality:** Clear names, small functions, explicit error handling, minimal global state, comments for non-obvious behavior, and verified license provenance before reusing external code.
- **Beginner-friendly explanations:** When delivering code, always explain (1) the problem, (2) the solution, (3) key technical concepts, (4) modified files, (5) important code sections, (6) how to test, and (7) possible failure modes.

## 6. Testing & Definition of Done

A task is complete only when:
- The approved scope is implemented without unrelated edits.
- Relevant builds and tests have been executed and reported honestly. (If a check cannot run, explicitly mark it **unverified**—never fabricate results.)
- Non-trivial changes have passed independent review.
- Relevant documentation is synchronized with the actual code.
- The final `git diff` is ready for owner inspection.

## 7. Repository Safety Rules

- Never commit directly to `main` or force-push without explicit owner approval.
- Never create remote repositories, push to remotes, install system dependencies, or modify system configuration without approval.
- Never commit secrets, credentials, signing certificates, device identifiers (UDID/ECID), or private logs.
- Never run unreviewed PoCs or experimental exploit code, and never test on the owner's primary iPhone.

# Action Plan — VellumGuard Skill for Agensi.io

Created: 2026-12-27  
Baseline: `RobertN-365/VellumGuard` — branch `main` (`f2b7e14`, tag `v0.1.0`), uncommitted session log in [HANDOFF.md](HANDOFF.md)  
Status: **Phase 5 & 6 wrap-up — LIVE on Agensi.io (`https://www.agensi.io/skills/vellumguard`), PR opened from `feat/agensi-skill` to `main`**

### Decisions Locked (2026-12-27)
- **Pricing:** Paid — **\$5** one-time (70% creator share → **\$3.50/sale**; unlocks direct credit card checkout + balance on Agensi, which requires \$5+ for card payments).
- **Install method:** Pinned to GitHub tag `@v0.1.0` for now (PyPI publication deferred to v0.2.0).
- **Branch & layout:** `feat/agensi-skill` with source under `skills/vellumguard/` and built artifact at `dist/vellumguard-skill-v0.1.0.zip` (gitignored).

---

## Context & Confirmed Agensi.io Requirements

Agensi.io replied approving the **scoped version**: an honest developer-companion skill for **integration, policy authoring, and ledger verification** — requiring no hosted tools and working fully standalone.

| Requirement | Confirmed Details |
|---|---|
| **Archive format** | Single `.zip` with `SKILL.md` at the archive **root** |
| **Frontmatter** | Valid YAML frontmatter containing at least `name` and `description` |
| **Supporting folders** | `scripts/`, `references/`, `templates/` |
| **Upload limit** | 50 MB max (expected bundle size: well under 1 MB) |
| **Review process** | Automated security scan + manual review (typically live within 24 hours) |
| **Listing details** | Marketplace description + price (or free) |
| **Commercial terms** | Free to list, non-exclusive, seller sets price, **70% creator share** (30% sole deduction; Agensi covers payment fees and acts as merchant of record) |
| **Reference pages** | `Agensi.io/sell`, `Agensi.io/terms` |

### Key Baseline Facts Verified Against the Repo
- **Package distribution gap:** `vellumguard` is **not** currently published on PyPI. `README.md` references `pip install vellumguard` / `uvx --from vellumguard`, while `MANUAL.md` references a stale name (`pip install sentinel-guard`).
- **Core CLI surface:** `src/sentinel/cli.py` currently provides only two commands: `sentinel keygen` and `sentinel verify --ledger <path>`.
- **Important runtime subtleties the skill must document accurately:**
  - `gate.protect()` passes `dict(kwargs)` to interception (`src/sentinel/gatekeeper.py`); positional `*args` are not inspected. Policy-checked/sensitive arguments must be passed as keyword arguments (or via `async with gate.scope(tool_name=..., arguments={...}):`).
  - `PolicyEngine.evaluate()` returns `(PolicyEffect.ALLOW, None)` when **no** rule matches (`src/sentinel/policy.py`). Teams wanting default-deny must add a low-priority catch-all block rule (`conditions: []`).
  - Plugin hook `on_intercept` receives the **unmasked** `ActionRequest` (`src/sentinel/gatekeeper.py`), whereas `on_block` / `on_approve` receive the masked `AuditRecord`.
  - Local-only checkpoint sidecar verification can be bypassed if an attacker can write both the SQLite ledger and `.checkpoint.json` (plus signing key material); remote append-only anchoring is recommended for strong anti-rollback guarantees.
- **Local environment:** Git for Windows `2.56.1.2` (`C:\Program Files\Git\cmd\git.exe`), `uv` (`C:\Users\Robert\.local\bin\uv.exe`). Use `uv run` rather than the WindowsApps `python.exe` stub.

---

## Phase 0 — Decisions & Prerequisite Setup

Resolve these before writing skill files:

- [x] **0.1 Pricing decision:** **Paid — \$5** one-time (70% share = \$3.50/sale; \$5+ unlocks direct credit card checkout on Agensi).
- [x] **0.2 Terms check:** Completed during seller onboarding at `Agensi.io/sell` / `Agensi.io/terms`.
- [x] **0.3 Package install strategy:** Pinned to GitHub release tag `@v0.1.0` (`uv add "vellumguard @ git+https://github.com/RobertN-365/VellumGuard.git@v0.1.0"` or `pip install ...`). PyPI publication deferred to v0.2.0.
- [x] **0.4 Source location & branch:** Created branch `feat/agensi-skill`; source placed under `skills/vellumguard/`; zip artifact built into gitignored `dist/`.
- [x] **0.5 Scope freeze:** `src/sentinel/` left untouched.

**Exit criteria:** Pricing, install method, terms sign-off, and branch name are decided.

---

## Phase 1 — Baseline Validation & Doc Discrepancy Check

Ensure the underlying repo works cleanly on this machine and catch any inaccurate guidance before embedding it in the skill.

- [x] **1.1 Run existing validation suite** from repo root (`uv sync --all-extras` succeeded; `ruff format --check`, `ruff check`, `mypy`, `bandit`, and `pytest` — 28 passed in 3.61s, median gate overhead ~1.07 ms; note Windows Application Control blocks `.venv\Scripts\*.exe` trampolines, so `mypy`/`bandit`/`pytest` ran cleanly via `uv`'s CPython 3.14 binary + `PYTHONPATH`).
- [x] **1.2 Fix or log documentation mismatches:** Updated `MANUAL.md` (removed stale `sentinel-guard`) and `README.md` to reference pinned GitHub `@v0.1.0` install while not yet on PyPI.
- [x] **1.3 Verify sample ledger generation + offline verify** end-to-end (exit `0` clean, exit `1` tampered).

**Exit criteria:** All CI checks pass locally and every command/snippet intended for the skill has been verified on a real run.

---

## Phase 2 — Skill Architecture & Bundle Design

Design a tight, review-friendly folder layout matching Agensi's exact packaging spec and progressive-disclosure best practices:

```text
vellumguard/                          # Zipped so SKILL.md is at archive root!
├── SKILL.md                          # Required: frontmatter (name, description) + core workflow
├── references/
│   ├── integration-guide.md          # SentinelGate.from_env, @gate.protect, gate.scope, plugins, HITL webhook
│   ├── policy-authoring.md           # YAML schema, priority order, operators, default-deny vs default-allow
│   ├── verification-and-ci.md        # keygen, offline verify, exit codes, checkpoint rules, CI workflow setup
│   └── troubleshooting-and-threat-model.md  # TamperAlert, SafetyViolation, KeyLoadError, local-only limits
├── templates/
│   ├── policy-default-deny.yaml      # Strict starter policy (recommended production baseline)
│   ├── policy-starter.yaml           # Balanced allow/block/escalate starter policy
│   ├── github-actions-verify.yml     # Ready-to-drop CI verification workflow snippet
│   └── plugin-alerter.py             # Minimal SentinelPlugin template (safe, masks/uses AuditRecord)
└── scripts/
    ├── validate_policy.py            # Offline YAML policy validator (schema, operators, regex, shadowing, catch-all)
    ├── create_smoke_ledger.py        # Creates a signed sample ledger + checkpoint for CI/tamper drills
    └── inspect_ledger.py             # Read-only SQLite + checkpoint summary (no modifications, safe diagnostics)
```

- [x] **2.1 Draft `SKILL.md` frontmatter** (`name: vellumguard`, 515-char trigger-focused `description`).
- [x] **2.2 Keep `SKILL.md` lean and scannable** with explicit scope limits, workflow router, and safety checklist.
- [x] **2.3 Design scripts for automated security scan compliance** (no network, no `eval`/`exec`, no `shell=True`, no `# nosec` needed, read-only SQLite URI mode for `inspect_ledger.py`).

**Exit criteria:** Structure, triggers, script interfaces, and explicit scope boundaries are finalized.

---

## Phase 3 — Author Skill Content

Build every file inside `skills/vellumguard/`:

- [x] **3.1 Write `SKILL.md`** following Phase 2.2 outline.
- [x] **3.2 Write `references/` docs** (4 guides distilled from repo source).
- [x] **3.3 Write `templates/` files** (4 templates).
- [x] **3.4 Write `scripts/` helpers** (3 scripts).
- [x] **3.5 Add brief attribution / license note** (`LICENSE`, MIT).

**Exit criteria:** All files in `skills/vellumguard/` are written, internally consistent, and cross-linked with valid relative paths.

---

## Phase 4 — Testing, Security Self-Audit & Packaging

Verify everything works cleanly and will sail through Agensi's automated scan + manual review.

- [x] **4.1 Static & security checks:** `ruff check`, `ruff format --check` (28 files formatted), `mypy` (0 issues on 4 skill Python files), `bandit -ll` (0 issues across 476 LOC).
- [x] **4.2 Functional tests:** `validate_policy.py --strict` passed on all 3 valid YAML files and exited `1` on broken YAML; `create_smoke_ledger.py` + `inspect_ledger.py` + `sentinel.verify_ledger` passed (clean exit `0`, tampered exit `1`).
- [x] **4.3 Content & honesty audit:** Valid YAML frontmatter, valid workflow YAML, all markdown relative links resolve, zero caches/secrets/user paths, pure LF line endings.
- [x] **4.4 Build upload zip:** `dist/vellumguard-skill-v0.1.0.zip` — **23,170 bytes**, 13 files, `SKILL.md` at archive root, POSIX forward slashes.
- [x] **4.5 Test extraction:** Unzipped into temp folder and re-ran `validate_policy.py`, `create_smoke_ledger.py`, `inspect_ledger.py --json`, and `sentinel.verify_ledger` successfully.

**Exit criteria:** Clean, verified `dist/vellumguard-skill-v0.1.0.zip` ready to upload, zero warnings from `ruff`/`bandit`, all dry-runs passing.

---

## Phase 5 — Listing Copy & Submission (`Agensi.io/sell`)

- [x] **5.1 Prepare marketplace listing copy:** Title, tagline, full description (including honest non-goals), compatibility notes, 512×512 logo, 3 real-output screenshots, and 27s 720p MP4 walkthrough (`dist/`).
- [x] **5.2 Upload & submit** at `Agensi.io/sell` (2026-12-27, **\$5 one-time**, no Agensi hosted tools selected).
- [x] **5.3 Monitor review (within ~24h):** Reviewer requested removing GitHub `pip`/`uv` install lines so the skill works standalone; fixed, audited, rebuilt, re-submitted, and **approved live on 2026-12-30**.

**Exit criteria:** Skill listing is approved and live on Agensi.io.

---

## Phase 6 — Wrap-Up, Git Hygiene & Future Roadmap

- [x] **6.1 Commit & push** cleanly on `feat/agensi-skill` and open PR into `main` (source `skills/vellumguard/` tracked; `dist/` gitignored; live URL recorded in `HANDOFF.md` and `README.md`).
- [ ] **6.2 Post-launch maintenance triggers:**
  - Re-package and resubmit when VellumGuard updates `policy.py`, `models.py`, `cli.py`, or `verify_ledger.py` (or publishes to PyPI).
  - Track buyer questions/feedback to improve `templates/` and `references/`.
- [ ] **6.3 Separate future roadmap (out of scope for this skill):**
  - Publish `vellumguard` to PyPI (simplifies both `README.md` and skill install UX).
  - Add native CLI commands (e.g., `sentinel policy-check` or `sentinel inspect`) so users don't rely on standalone skill scripts.
  - Explore real cross-agent runtime enforcement (MCP proxy wrapper or coding-agent `PreToolUse`/`PostToolUse` hooks) as a distinct VellumGuard product feature.

---

## Progress Tracker

| Phase | Goal | Status |
|---|---|---|
| Phase 0 | Decisions & prerequisite setup | ✅ Done |
| Phase 1 | Baseline validation & doc discrepancy check | ✅ Done |
| Phase 2 | Skill architecture & bundle design | ✅ Done |
| Phase 3 | Author `SKILL.md`, `references/`, `templates/`, `scripts/` | ✅ Done |
| Phase 4 | Testing, security self-audit & `.zip` packaging | ✅ Done |
| Phase 5 | Marketplace listing & submission (\$5) | ✅ Live (2026-12-30) |
| Phase 6 | Wrap-up, Git hygiene & future roadmap | ✅ PR opened (awaiting CI + merge) |

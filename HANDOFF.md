# VellumGuard Handoff

Last updated: 2026-12-30

## 1. Current Baseline

- Repository: RobertN-365/VellumGuard
- Default branch: main
- Latest known release tag: v0.1.0
- Recent stabilization commits:
  - 2930c44 Add CI troubleshooting guide to manual
  - 42e0453 Fix CI ledger verification setup
  - c3fdd48 Fix Ruff formatting for CI

## 2. What The System Does

VellumGuard is a Python middleware layer that intercepts agent tool calls, applies policy decisions, writes signed hash-chained audit records, and supports offline verification.

Core flow:
1. Tool call interception in gatekeeper.
2. Pydantic validation and argument masking.
3. Policy evaluation (allow, block, escalate).
4. Ledger write with BLAKE2b chain and Ed25519 signature.
5. Signed checkpoint sidecar write.
6. Offline verification of ledger plus checkpoint.

## 3. Critical Files For Maintenance

Runtime core:
- src/sentinel/gatekeeper.py
- src/sentinel/policy.py
- src/sentinel/models.py
- src/sentinel/crypto.py
- src/sentinel/ledger.py
- src/sentinel/verify_ledger.py
- src/sentinel/masking.py
- src/sentinel/exceptions.py
- src/sentinel/cli.py

CI and docs:
- .github/workflows/ci.yml
- README.md
- MANUAL.md
- TECHNICAL_SPECIFICATION.md

Security and contribution process:
- SECURITY.md
- CONTRIBUTING.md

## 4. Known Operational Lessons

1. GitHub red cross can be historical. Always inspect the newest run on main before assuming current breakage.
2. Ruff format checks are strict in CI. If CI says "Would reformat", run local formatting and push.
3. The offline verifier step requires a real signed ledger and checkpoint in CI. The workflow now creates one before verify.

## 5. Standard Local Validation

Run from repository root:

```bash
uv sync --all-extras
uv run ruff format --check .
uv run ruff check .
uv run mypy src/sentinel
uv run bandit -r src/sentinel -ll
uv run pytest tests/test_safety_logic.py tests/test_ledger_integrity.py tests/test_performance.py tests/test_tamper_enforcement.py tests/test_full_attack_surface_pytest.py -q
```

Optional full verify smoke check:

```bash
uv run python -m sentinel.verify_ledger --ledger sentinel_test.db
```

## 6. CI Failure Triage Checklist

1. List recent runs:

```bash
gh run list --workflow "VellumGuard CI" --limit 5
```

2. Inspect failed output:

```bash
gh run view <run-id> --log-failed
```

3. Common fix paths:
- Ruff issue: run ruff format locally, recheck, commit, push.
- Verify ledger issue: ensure workflow still creates signed sample ledger before verify.
- Type or security issue: run mypy and bandit locally and patch minimal scope.

## 7. Update Workflow For Future Changes

1. Create focused branch.
2. Implement smallest safe change.
3. Run local validation commands.
4. Commit in clear units (feature, fix, docs separately when practical).
5. Push and verify GitHub Actions is green.
6. Update docs if behavior or operational steps changed.

## 8. Bug Fix Priority Order

When triaging production-impacting bugs, prioritize in this order:
1. Safety bypass or fail-open behavior.
2. Tamper detection or signature verification failures.
3. Ledger/checkpoint integrity and persistence regressions.
4. Policy mis-evaluation.
5. Performance regressions.
6. Documentation and DX polish.

## 9. Release Checklist

1. Confirm all CI checks pass on main.
2. Confirm attack surface suite passes.
3. Verify README and MANUAL commands still work.
4. Create release notes summarizing user-visible changes.
5. Tag release and publish.

## 10. Suggested Next Improvements

1. Add a small CI job artifact that uploads sample ledger plus checkpoint used during verify.
2. Add a dedicated regression test that asserts verify fails when checkpoint signature is invalid.
3. Add changelog automation to reduce manual release overhead.
4. Add lightweight nightly run for security and integrity suites.

## 11. Session Log — 2026-12-27 (Local Setup & Agensi.io Inquiry)

### Status
- **Approved & LIVE on Agensi.io (2026-12-30)!** Passed review and is now searchable and available on the Agensi marketplace (including via connected agents).
- **Listing price:** **\$5 one-time** (70% creator share = **\$3.50/sale**; unlocks direct credit card checkout + balance).
- **Published archive:** `dist/vellumguard-skill-v0.1.0.zip` (**23,809 bytes**, 13 files, `SKILL.md` at archive root, gitignored).
- **Feedback resolved prior to approval:** Removed all `pip install` / `uv add` GitHub install commands from `SKILL.md` and `references/integration-guide.md`; restructured around standalone workflows first (policy writing & validation, pure-stdlib read-only ledger inspection, threat-model review), with an optional section for existing VellumGuard users that installs nothing.
- **Verification run (2026-12-30):** Zero install/repo URL references in bundle; `ruff format --check` & `ruff check` passed; `bandit -ll` 0 issues; frontmatter/YAML/links/LF/secret checks passed; `inspect_ledger.py --help` passed in `python -I`; extracted-archive smoke tests passed.
- **Live listing URL:** https://www.agensi.io/skills/vellumguard
- **Git state:** Branch `feat/agensi-skill` (uncommitted local changes; `src/`, `tests/`, `policies/`, and `.github/workflows/` untouched).
- See `action.md` for full phase checklist and decisions.

### Completed (Build Session)
- **Branch & env:** Created `feat/agensi-skill`; ran `uv sync --all-extras` (CPython 3.14.7, 43 packages installed including `ruff`, `mypy`, `bandit`, `pytest`). Note: Windows Application Control blocks `.venv\Scripts\*.exe` trampolines; invoking the downloaded `cpython-3.14` binary with `PYTHONPATH=.venv\Lib\site-packages;src` works cleanly.
- **Baseline checks:** `ruff format --check .` (28 files formatted incl. skill), `ruff check .` (pass), `mypy src/sentinel` (pass), `bandit -r src/sentinel -ll` (0 issues), core `pytest` suites (28 passed in 3.61s).
- **Doc alignment:** Updated `README.md` and `MANUAL.md` (removed stale `sentinel-guard`) to use pinned GitHub install `@v0.1.0` until PyPI release.
- **Skill bundle (`skills/vellumguard/`):** Authored `SKILL.md`, `LICENSE`, 4 `references/*.md`, 4 `templates/*`, and 3 `scripts/*.py` (`validate_policy.py`, `create_smoke_ledger.py`, `inspect_ledger.py`).
- **Verification & archive:** Passed `ruff`, `mypy`, `bandit` (0 issues / 476 LOC), frontmatter/YAML/link/LF/secret checks, tamper drill (clean exit `0`, tampered exit `1`), and extracted-archive smoke tests. Built `dist/vellumguard-skill-v0.1.0.zip` (**23,170 bytes**, 13 files, `SKILL.md` at archive root, gitignored).

- **Listing media assets (`dist/`, gitignored):** `vellumguard-skill-v0.1.0.zip` (23,170 bytes), `vellumguard-logo-512.png` (512×512 PNG, 343 KB), 3 real-output `1280×720` screenshots (`screenshot-1-policy-validation.png`, `screenshot-2-ledger-tamper-drill.png`, `screenshot-3-skill-bundle.png`), and `vellumguard-walkthrough.mp4` (`1280×720`, 30fps H.264, 27s, 974 KB). Installed `Gyan.FFmpeg` 9.1 via `winget`.

### Remaining Steps (Phase 6 Wrap-Up)
- [x] Record live Agensi.io listing URL (`https://www.agensi.io/skills/vellumguard`) and add "Agent Skill" section to `README.md`.
- [x] Commit & push `feat/agensi-skill` and open PR into `main` (keeping `dist/` gitignored).
- [ ] Merge PR into `main` once GitHub Actions CI passes.
- [ ] Future v0.2.0 roadmap: publish `vellumguard` to PyPI, consider native CLI commands (`policy-check` / `inspect`), consider bumping price to \$7–\$9 after reviews, and optionally explore cross-agent runtime hooks / MCP proxy architecture as a separate feature.

### Completed Today
1. **Local environment setup**
   - Installed Git for Windows `2.56.1.2` at `C:\Program Files\Git\cmd\git.exe` (note: restart the terminal/app if `git` is not yet on `PATH` in an existing session).
   - Verified `uv` is installed at `C:\Users\Robert\.local\bin\uv.exe`. (`python.exe` on `PATH` resolves to the WindowsApps stub, so use `uv run` for Python commands.)
2. **Repository setup & verification**
   - Cloned `RobertN-365/VellumGuard` into `c:\Users\Robert\Documents\Programming\VellumGuard` with full Git history (5 commits, `c75cd59` / tag `v0.1.0` through `f2b7e14`), wired to `origin` (`https://github.com/RobertN-365/VellumGuard.git`) on branch `main` tracking `origin/main`.
   - Set repo-local `core.autocrlf=input` to preserve LF line endings consistent with GitHub and Linux CI.
   - Checked repo metadata: 0 issues, 0 PRs, 1 release (`v0.1.0`), no GitHub Actions runs returned.
   - Reviewed key project docs: `README.md`, `HANDOFF.md`, `TECHNICAL_SPECIFICATION.md`, `pyproject.toml`, `.github/workflows/ci.yml`, `policies/defaults.yaml`, `src/sentinel/__init__.py`, and `src/sentinel/cli.py`.
3. **Agensi.io outreach assessment & response draft**
   - Checked Agensi.io's format: standard `SKILL.md` bundle (YAML frontmatter + markdown instructions, optional `scripts/`, `references/`, and `assets/`), with automated security scanning.
   - Determined technical fit:
     - **Feasible:** Packaging VellumGuard as a developer-facing companion skill for guided integration, declarative policy authoring/review, key-management hygiene, offline verification & CI setup, escalation setup, and threat-model/security-posture review.
     - **Not feasible via `SKILL.md` alone:** Hard, mandatory, fail-closed pre-execution interception or self-enforced cryptographic tamper/rollback/replacement guarantees over an agent harness's native tool calls (Claude Code, Codex, Cursor, etc.). True cross-agent runtime enforcement would require host-level hooks or an out-of-band proxy layer.
     - **Not applicable:** Agensi's hosted pay-per-call third-party API tools (Perplexity, Firecrawl, ElevenLabs, Flux) are not needed by VellumGuard.
   - Drafted a technical reply outlining those capabilities and `SKILL.md` limitations (without disclosing internal implementation details), asking whether a scoped skill would still be of interest and requesting packaging guidelines and current marketplace/revenue-share terms.

### Open Next Steps (Once Agensi.io Replies)
- **If yes (scoped skill):**
  - Decide free (discovery/MIT reach) vs. paid (added templates/automation value).
  - Verify whether `vellumguard` is published on PyPI before referencing `pip`/`uvx` in the skill.
  - Create a focused branch and build a `vellumguard/` skill bundle (`SKILL.md`, distilled `references/`, starter `assets/`, optional `scripts/`).
- **If no (or separately):**
  - Decide whether to explore cross-agent runtime hooks or an MCP proxy wrapper as a standalone VellumGuard feature.
- **Uncommitted local change:** This update to `HANDOFF.md` is uncommitted locally; commit on `main` or a branch when ready.


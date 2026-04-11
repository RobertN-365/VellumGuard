# VellumGuard Handoff

Last updated: 2026-04-11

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

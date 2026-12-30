# VellumGuard Manual

## Overview

VellumGuard is a safety and audit layer for AI-agent tool execution. It intercepts tool calls, enforces policy rules, writes tamper-evident audit records, and supports offline integrity verification.

This manual explains how to install, configure, run, operate, and troubleshoot VellumGuard in real projects.

## What VellumGuard Does

1. Intercepts each protected tool call before execution.
2. Validates call data.
3. Masks sensitive values in arguments.
4. Evaluates policy rules (allow, block, escalate).
5. Writes signed and chained audit records to SQLite.
6. Writes a signed checkpoint sidecar for rollback and replacement detection.
7. Allows offline verification of the ledger and checkpoint.

## Prerequisites

1. Python 3.12 or newer.
2. A dependency/runtime tool such as uv or pip.
3. Basic familiarity with async Python if your tools are async.

## Installation

### Option A: Package install (from GitHub release tag)

```bash
# Not yet published on PyPI as of v0.1.0
uv add "vellumguard @ git+https://github.com/RobertN-365/VellumGuard.git@v0.1.0"
# or
pip install "git+https://github.com/RobertN-365/VellumGuard.git@v0.1.0"
```

### Option B: Work inside this repository

```bash
uv sync
```

## Key Management

VellumGuard uses Ed25519 keys.

1. Generate a key pair:

```bash
sentinel keygen
```

2. Export the private seed in your shell:

```bash
# Linux/macOS
export SENTINEL_SIGNING_KEY=<hex-seed>

# Windows PowerShell
$env:SENTINEL_SIGNING_KEY="<hex-seed>"
```

Important:

1. Never hardcode keys in source code.
2. Never commit real key material to Git.
3. Rotate keys according to your security policy.

## Quick Start

```python
from sentinel import SentinelGate

# Create gate from environment key + policy file
# policy_files can be omitted, but policy enforcement is then minimal.
gate = SentinelGate.from_env(
    agent_id="agent-prod-1",
    policy_files=["policies/defaults.yaml"],
    ledger_path="sentinel_ledger.db",
)

@gate.protect()
async def read_file(path: str) -> str:
    return f"reading {path}"
```

When you call read_file, VellumGuard intercepts and records before tool execution proceeds.

## Core Concepts

### 1. Protected Tool

Any function wrapped with gate.protect().

### 2. Audit Record

A signed record written to SQLite containing:

1. Tool identity
2. Masked arguments
3. Action status
4. Hash link to previous record
5. Record hash and signature

### 3. Checkpoint

A sidecar file next to your ledger:

1. Row count
2. Last record hash
3. Signer public key
4. Signature over checkpoint payload

This helps detect rollback/replacement tampering.

### 4. Policy Engine

Rules in YAML determine whether actions are:

1. allowed
2. blocked
3. escalated to human approval

## Configuration

VellumGuard configuration fields include:

1. agent_id: identity for the running agent
2. ledger_path: path to SQLite ledger file
3. policy_files: list of YAML policy files
4. human_approval_webhook: endpoint for escalation
5. human_approval_timeout_seconds: escalation timeout
6. signing_key_env_var: env var containing key seed
7. log_level: runtime log level

## Policy Authoring

Example policy file:

```yaml
- policy_id: "no_destructive_deletes"
  description: "Block destructive tool names"
  effect: block
  priority: 1000
  conditions:
    - field: tool_name
      operator: matches
      value: "(delete|drop|truncate|remove)"

- policy_id: "default_allow"
  description: "Allow everything else"
  effect: allow
  priority: 1
  conditions:
    - field: tool_name
      operator: matches
      value: ".*"
```

Guidelines:

1. Put specific rules at higher priority.
2. Keep a low-priority default allow or explicit default behavior.
3. Track policy changes in Git.

## Running Verification

### CLI verification

```bash
sentinel verify --ledger sentinel_ledger.db
```

Expected behavior:

1. Exit 0 when ledger + checkpoint are valid.
2. Exit 1 when integrity checks fail.

### Python verification

```python
from sentinel.verify_ledger import verify_or_raise
import asyncio

asyncio.run(verify_or_raise("sentinel_ledger.db"))
```

## Manual Tamper Drill

Use this to confirm monitoring catches manipulation:

1. Seed a few records.
2. Edit one row with raw SQL.
3. Run sentinel verify.
4. Confirm failure.

Repository includes runnable examples and automated versions of these drills.

## Human-in-the-Loop Escalation

When a rule effect is escalate:

1. VellumGuard posts a webhook payload.
2. Waits for resolution.
3. Times out to block if unresolved.
4. Writes a decision record.

Operational tip:

1. Treat webhook endpoint security as production-critical.
2. Require auth and TLS.

## Plugin Usage

Plugins can observe lifecycle events.

Hooks:

1. on_intercept
2. on_approve
3. on_block
4. on_escalate

Plugin errors are isolated so a plugin crash does not silently allow an action.

## Recommended Production Setup

1. Dedicated ledger path on persistent storage.
2. Restricted file permissions for ledger and checkpoint files.
3. Centralized logs.
4. Regular scheduled verify runs.
5. CI tests on every change.
6. Optional remote trusted checkpoint anchoring for strongest guarantees.

## Test Suites in This Repo

1. Core safety logic tests
2. Ledger integrity tests
3. Performance benchmark tests
4. Tamper enforcement tests
5. 15-case attack surface suite

Run all critical tests:

```bash
uv run pytest tests/test_safety_logic.py tests/test_ledger_integrity.py tests/test_performance.py tests/test_tamper_enforcement.py tests/test_full_attack_surface_pytest.py -q
```

## Troubleshooting

### Error: missing signing key environment variable

Cause:

1. SENTINEL_SIGNING_KEY not exported.

Fix:

1. Run sentinel keygen.
2. Export key in current shell.
3. Retry.

### Error: missing checkpoint file

Cause:

1. Checkpoint deleted or not created yet.

Fix:

1. Ensure records are written through Sentinel.
2. Re-run workflow to produce fresh signed checkpoint.

### Error: integrity violation at checkpoint

Cause:

1. Possible rollback/replacement or stale checkpoint.

Fix:

1. Investigate immediately.
2. Compare with backup/expected state.
3. Do not ignore in production.

### Error: SafetyViolation from gatekeeper

Cause:

1. Sentinel encountered an internal safety-layer error and blocked by fail-safe.

Fix:

1. Read the built-in Recommendation included in the error message.
2. Inspect Sentinel logs for the root cause.
3. Correct the underlying issue, then retry the blocked action.

### Error: database is locked/file in use (Windows)

Cause:

1. Another process holds SQLite file.

Fix:

1. Stop competing process.
2. Retry command.
3. Use isolated temp dirs in tests.

### CI: red cross on GitHub commit status

Symptom:

1. GitHub shows a failed workflow with a red cross on a commit.

Fast diagnosis:

```bash
gh run list --workflow "VellumGuard CI" --limit 5
gh run view <run-id> --log-failed
```

Common causes and fixes:

1. Ruff format check fails with lines like "Would reformat ...".
2. Fix by running local formatting and pushing:

```bash
uv run ruff format .
uv run ruff format --check .
uv run ruff check .
git add -A
git commit -m "Apply Ruff formatting"
git push
```

3. Offline verifier step fails because the target ledger file is missing or not initialized.
4. Fix by ensuring CI creates a valid signed sample ledger before running:

```bash
uv run python -m sentinel.verify_ledger --ledger sentinel_test.db
```

Operational notes:

1. Historical failed runs remain visible in GitHub; this is expected.
2. Confirm health by checking the latest run on main, not older release-tag runs.

## Security Notes

1. VellumGuard is fail-safe by design: internal gate errors block actions.
2. Local-only protection can be bypassed if attacker controls both ledger and local checkpoint files.
3. For highest assurance, anchor checkpoints in separate trusted append-only storage.

## Operational Checklist

Before production launch:

1. Policies reviewed and versioned.
2. Key management documented and rotation tested.
3. Verify command integrated into ops workflow.
4. Attack test suite passing in CI.
5. Backup and restore procedures tested.
6. Incident response path defined for TamperAlert events.

## Command Reference

```bash
# Generate signing key
sentinel keygen

# Verify ledger integrity
sentinel verify --ledger <path-to-ledger.db>

# Run attack-surface CI tests
uv run pytest tests/test_full_attack_surface_pytest.py -v
```

## Upgrade Guidance

When upgrading VellumGuard versions:

1. Read changelog/release notes.
2. Run full test suite on staging data.
3. Verify schema compatibility.
4. Re-run tamper drills.

## Support and Contribution

1. See CONTRIBUTING.md for development workflow.
2. See SECURITY.md for responsible vulnerability reporting.

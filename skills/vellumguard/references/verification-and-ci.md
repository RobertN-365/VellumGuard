# VellumGuard Verification & CI Guide

Reference for read-only audit-ledger inspection (standalone), plus optional key provisioning, offline cryptographic verification, tamper drills, and CI workflow setup for projects that **already have** VellumGuard installed.

## 1. Read-Only Metadata Inspection (Standalone — No Library Required)

For fast triage without modifying the database or installing VellumGuard:

```bash
python scripts/inspect_ledger.py path/to/sentinel_ledger.db
python scripts/inspect_ledger.py path/to/sentinel_ledger.db --json
```

`inspect_ledger.py` uses only the Python standard library, opens SQLite in read-only URI mode, and prints row counts, status breakdowns, signer key prefix, timestamp span, and checkpoint presence/field matches. It **does not** replace cryptographic signature validation.

## 2. Optional — Existing VellumGuard Users (Installs Nothing)

The sections below require VellumGuard (`sentinel`) to already be present in your project environment. This skill does not install it.

### 2.1 Key Generation & Storage

Generate a 32-byte Ed25519 private seed (64 hex characters):

```bash
sentinel keygen
```

- Prints `SENTINEL_SIGNING_KEY=<hex-seed>` to **stdout**.
- Prints the matching raw Ed25519 public key and security warning to **stderr**.
- Store the seed in a secret manager or CI secret — never commit it to source control.
- Use separate keys for dev, staging, CI smoke checks, and production.

### 2.2 Offline Cryptographic Verification

Verify the entire SQLite ledger **plus** its `.checkpoint.json` sidecar:

```bash
sentinel verify --ledger path/to/sentinel_ledger.db
# Module equivalent:
python -m sentinel.verify_ledger --ledger path/to/sentinel_ledger.db
```

Exit codes:
- `0` — Integrity verified (`PASSED`).
- `1` — Tamper alert, missing/invalid checkpoint, schema error, or unreadable DB (`FAILED`).

#### What `verify_or_raise()` Checks

1. SQLite `PRAGMA integrity_check` returns `ok`.
2. Supported table exists (`audit_records` or legacy `audit_log`).
3. Every row ordered by `rowid ASC`:
   - Non-empty `signer_public_key`, consistent across the entire chain.
   - `parent_hash` links cleanly to the previous record's `record_hash` (genesis: 64 zero hex chars).
   - Recomputed BLAKE2b-256 hash matches stored `record_hash`.
   - Ed25519 signature verifies against `signer_public_key` and `record_hash`.
4. Sidecar `<ledger_path>.checkpoint.json` exists and matches:
   - `row_count`
   - `last_hash`
   - `signer_public_key`
   - Valid Ed25519 `checkpoint_signature` over `row_count|last_hash|signer_public_key`.

#### Python API

```python
import asyncio
from sentinel.verify_ledger import verify_or_raise

asyncio.run(verify_or_raise("sentinel_ledger.db"))
```

Raises `TamperAlert` on integrity/signature/checkpoint mismatch, or `RuntimeError` on missing checkpoint / missing supported table.

### 2.3 Smoke Ledger & Tamper Drill

Create a temporary signed ledger + checkpoint (uses a fresh ephemeral Ed25519 key; never prints private key material; requires VellumGuard in the current environment):

```bash
python scripts/create_smoke_ledger.py --output ./smoke.db --rows 3
sentinel verify --ledger ./smoke.db   # expect exit 0
```

Confirm detection catches modification (in a throwaway copy):

```bash
python -c "import sqlite3; c=sqlite3.connect('./smoke.db'); c.execute(\"UPDATE audit_records SET status='approved' WHERE rowid=1\"); c.commit(); c.close()"
sentinel verify --ledger ./smoke.db   # expect exit 1 (TamperAlert)
```

Clean up `./smoke.db`, `./smoke.db-wal`, `./smoke.db-shm`, and `./smoke.db.checkpoint.json` afterward.

### 2.4 CI Integration

Copy [../templates/github-actions-verify.yml](../templates/github-actions-verify.yml) into `.github/workflows/` (for repositories that already declare VellumGuard in their dependencies) to:
1. Validate YAML policies via `scripts/validate_policy.py`.
2. Generate a real signed smoke ledger + checkpoint (required because `sentinel verify` fails on missing/empty checkpoints).
3. Run `sentinel verify --ledger ...` and assert exit code `0`.

For full VellumGuard repo maintenance CI, also run:
- `ruff check .` and `ruff format --check .`
- `mypy src/sentinel`
- `bandit -r src/sentinel -ll`
- `pytest` across safety, ledger integrity, performance, tamper enforcement, and attack-surface suites.

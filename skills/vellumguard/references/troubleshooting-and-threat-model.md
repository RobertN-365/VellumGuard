# Troubleshooting & Threat Model

## 1. Exception & Failure Reference

| Symptom / Error | Likely Cause | Action |
|---|---|---|
| `KeyLoadError` | `SENTINEL_SIGNING_KEY` unset, empty, invalid hex, or wrong length (must be 32 bytes / 64 hex chars) | Run `sentinel keygen`, export the seed in the runtime environment, and retry. |
| `SafetyViolation` | Unexpected internal error inside the gate (e.g., ledger not initialized, disk full, serialization failure). Blocked fail-closed. | Read the message's `detail` and `Recommendation`, check logs for root cause (confirm `await gate._ledger.initialize()` was called), fix, then re-run. |
| `PolicyViolation` | Matched a `block` policy, or an `escalate` policy had no webhook / timed out. | Inspect `exc.policy_id` and `exc.description`; verify intent before loosening rules. Validate changes with `scripts/validate_policy.py`. |
| `SchemaValidationError` | Tool call payload failed `ActionRequest` Pydantic validation. | Check tool name and keyword argument types passed to `gate.protect()` or `gate.scope()`. |
| `Missing checkpoint file` | `<ledger>.checkpoint.json` missing, deleted, or ledger never written through `SentinelGate`. | Restore the matching checkpoint from backup or investigate potential tampering; do not silently regenerate checkpoints for production ledgers. |
| `TamperAlert` at row ID | Row content edited, row deleted, parent hash broken, signer key changed mid-chain, or signature corrupted. | Treat as a security incident. Preserve forensic copies of DB + WAL + checkpoint, halt automated runs, compare with backups/remote anchors. |
| `TamperAlert` at `checkpoint` | Row count mismatch, terminal hash mismatch, signer mismatch, or invalid checkpoint signature (rollback/replacement/stale sidecar). | Investigate immediately; compare against last known trusted backup or remote checkpoint anchor. |
| `TamperAlert` at `sqlite` | `PRAGMA integrity_check` did not return `ok` (file corruption or binary tampering). | Isolate file immediately and verify backups. |
| `database is locked` (Windows) | Another process holds the SQLite ledger file open. | Close competing readers/writers; use isolated temp paths per test run. |
| `python.exe` WindowsApps stub error (Windows) | System `python.exe` resolves to Microsoft Store alias. | Use `uv run python ...` or an explicit Python 3.12+ interpreter path. |
| `An Application Control policy has blocked this file` (Windows) | Smart App Control / WDAC blocking unsigned `.venv\Scripts\*.exe` trampolines. | Invoke the signed Python binary directly with `PYTHONPATH` or run in a standard/approved Python environment. |

## 2. Threat Model & Trust Boundaries

### In Scope (Detected by VellumGuard)
- Post-hoc modification of any audited record field (tool name, masked args, agent ID, status, policy ID, timestamp, error detail).
- Corrupted or forged Ed25519 signatures (without the private key).
- Mid-chain row deletion, reordering, or `parent_hash` breakage.
- Signer public key substitution mid-chain.
- Ledger truncation/rollback or wholesale replacement when checked against a valid checkpoint.
- Tampered or mismatched `.checkpoint.json` metadata or signature.
- Unreadable or SQLite-corrupted ledger files.

### Out of Scope / Residual Risks
- **Compromised host runtime or stolen signing key:** If an attacker controls the process or private key, they can sign arbitrary records/checkpoints.
- **Dual-file local tampering:** An attacker who can modify *both* the SQLite ledger and the local `.checkpoint.json` (and forge signatures with a stolen key, or swap in a self-signed replacement keypair if the verifier does not pin an expected public key) can bypass local-only verification.
  - **Mitigation:** Publish signed checkpoints (and pin the expected signer public key) in a separate trusted, append-only remote store.
- **Skill-level vs. runtime-level boundary:** Using this `SKILL.md` alone does not enforce interception inside coding-agent harnesses. Enforcement only holds where tool calls pass through VellumGuard middleware in code.
- **Webhook endpoint security:** TLS, authentication, and replay protection on `human_approval_webhook` are operator responsibilities.

## 3. Production Hardening Checklist

- [ ] Ledger file, WAL/SHM files, and `.checkpoint.json` stored on persistent disk with restricted OS permissions.
- [ ] Expected production Ed25519 public key recorded separately for independent verification.
- [ ] Periodic scheduled `sentinel verify --ledger <path>` job alerting on non-zero exit.
- [ ] Remote append-only checkpoint anchoring configured for rollback/replacement resilience.
- [ ] Incident playbook defined for `TamperAlert` (preserve DB + WAL + checkpoint before touching anything).
- [ ] Policy changes reviewed in Git and gated by `scripts/validate_policy.py --strict` in CI.
- [ ] Regular tamper drill executed against a non-production copy.

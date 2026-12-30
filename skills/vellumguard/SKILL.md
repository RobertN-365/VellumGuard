---
name: vellumguard
description: >-
  Author and validate declarative YAML agent-safety policies, inspect SQLite
  audit ledgers and checkpoints read-only, and review AI-agent threat models and
  trust boundaries. Includes optional guidance for teams already using the
  VellumGuard Python middleware (installs nothing) to review SentinelGate
  integrations, key hygiene, offline verification, CI setup, and TamperAlert or
  SafetyViolation troubleshooting.
---

# VellumGuard Companion Skill

A standalone developer workflow skill for **YAML policy authoring & validation**, **read-only SQLite audit-ledger inspection**, and **threat-model / security-posture reviews** — plus optional reference guidance for teams that **already use** the VellumGuard Python library.

## Scope & Honest Limitations

**What this skill IS:**
- Fully usable on its own with no external API keys, hosted tools, or package installations triggered by this skill.
- Works standalone for:
  1. **Policy writing & validation** (`references/policy-authoring.md`, starter templates, offline `scripts/validate_policy.py`).
  2. **Read-only audit-ledger inspection** (`scripts/inspect_ledger.py`, pure Python standard library).
  3. **Threat-model & security-posture review** (`references/troubleshooting-and-threat-model.md`).
- Includes an **optional section below** for developers who already have VellumGuard in their project (installs nothing).

**What this skill is NOT:**
- **Not a package installer or library bundle.** VellumGuard's Python library source is not included in this archive, and this skill does not install packages from GitHub or PyPI.
- **Not runtime interception for coding agents.** A `SKILL.md` provides advisory instructions that an LLM chooses to follow. It **cannot** enforce mandatory, fail-closed, pre-execution gating or cryptographic tamper-evidence over Claude Code, Cursor, Codex, or other harness-native tool calls.
- Real runtime guarantees require running **outside the model's control plane** — wrapping tool functions inside your host Python application (and, for strong rollback protection, anchoring signed checkpoints outside writable agent storage).

## Core Standalone Workflows (No Library Required)

Pick the workflow matching the user's task and load only the referenced file(s) needed:

| Task | Read | Use |
|---|---|---|
| Write, migrate, or audit YAML policies | [references/policy-authoring.md](references/policy-authoring.md) | [templates/policy-default-deny.yaml](templates/policy-default-deny.yaml), [templates/policy-starter.yaml](templates/policy-starter.yaml), [scripts/validate_policy.py](scripts/validate_policy.py) |
| Inspect SQLite audit ledger & checkpoint metadata (read-only) | [references/verification-and-ci.md](references/verification-and-ci.md) | [scripts/inspect_ledger.py](scripts/inspect_ledger.py) *(stdlib only)* |
| Review trust boundaries, failure modes, and hardening | [references/troubleshooting-and-threat-model.md](references/troubleshooting-and-threat-model.md) | [scripts/inspect_ledger.py](scripts/inspect_ledger.py) |

### Quick Standalone Commands

Run with Python 3.12+ (no VellumGuard package required; `validate_policy.py` uses `pyyaml`, and `inspect_ledger.py` uses only the Python standard library):

```bash
# Validate a YAML policy file (add --strict to fail on warnings too)
python scripts/validate_policy.py path/to/policy.yaml --strict

# Inspect ledger + checkpoint metadata (read-only; pure stdlib)
python scripts/inspect_ledger.py path/to/ledger.db
python scripts/inspect_ledger.py path/to/ledger.db --json
```

*(Note: `inspect_ledger.py` checks schema and metadata consistency only — it does not verify cryptographic signatures.)*

## Optional: For Existing VellumGuard Users (Installs Nothing)

If your project **already** has VellumGuard (`sentinel`) installed in its environment, these additional references, templates, and helpers apply — **do not install anything automatically**:

| Task | Read | Use |
|---|---|---|
| Review or extend a `SentinelGate` Python integration | [references/integration-guide.md](references/integration-guide.md) | [templates/plugin-alerter.py](templates/plugin-alerter.py) |
| Run existing CLI verification (`sentinel keygen`, `sentinel verify`), smoke ledgers, or CI | [references/verification-and-ci.md](references/verification-and-ci.md) | [templates/github-actions-verify.yml](templates/github-actions-verify.yml), [scripts/create_smoke_ledger.py](scripts/create_smoke_ledger.py) |

Optional commands when VellumGuard is already installed in the user's project:

```bash
# Generate a signed smoke ledger + checkpoint for CI or tamper drills
python scripts/create_smoke_ledger.py --output ./tmp_smoke.db

# Full cryptographic hash-chain, signature, and checkpoint verification
sentinel verify --ledger ./tmp_smoke.db
```

*(Fallback module invocation: `python -m sentinel.verify_ledger --ledger ./tmp_smoke.db`.)*

## Non-Negotiable Safety Checklist

Whenever you author policies or review an existing VellumGuard setup, verify **every** item below:

1. **No hardcoded signing keys.** Load via `SentinelGate.from_env(...)` and generate seeds with `sentinel keygen`. Never commit `SENTINEL_SIGNING_KEY` or write it into policies/code.
2. **Initialize the ledger explicitly.** Call `await gate._ledger.initialize()` before the first tool call (and `await gate._ledger.close()` on shutdown). Calling a protected tool before initialization fails closed with `SafetyViolation`.
3. **Pass policy-checked and sensitive args as keyword arguments.** `@gate.protect()` inspects `dict(kwargs)` only — positional `*args` are not captured. Use keyword arguments or `async with gate.scope(tool_name=..., arguments={...}):`.
4. **Always include an explicit catch-all policy rule.** When no rule matches, `PolicyEngine.evaluate()` returns `ALLOW`. For production safety, prefer `effect: block` with `conditions: []` at priority `1` (see [templates/policy-default-deny.yaml](templates/policy-default-deny.yaml)).
5. **Protect unmasked plugin hooks.** `on_intercept(action)` receives the **unmasked** `ActionRequest`. Never dump raw `action.arguments` to logs or external services from `on_intercept`; use `on_approve` / `on_block` (which receive masked `AuditRecord` objects).
6. **Know the human-escalation limit.** Escalation (`effect: escalate`) blocks immediately if `human_approval_webhook` is unset. The built-in polling loop checks an in-process flag and times out to `BLOCK` unless you attach a custom resolver.
7. **Know the local checkpoint boundary.** Local `.checkpoint.json` catches single-file tampering, deletion, and rollback, but an attacker with write access to *both* the SQLite ledger and checkpoint (plus signing key material) can bypass local-only checks. Anchor checkpoints remotely in append-only storage for high-assurance environments.

## License

MIT — see [LICENSE](LICENSE).

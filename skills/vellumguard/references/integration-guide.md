# VellumGuard Integration Guide (Optional — Existing Library Users)

Optional reference for teams that **already have** the VellumGuard (`sentinel`) Python 3.12+ library in their environment.

## 1. Prerequisites (Installs Nothing)

This skill does **not** bundle the VellumGuard library and does **not** install any packages. The sections below apply only if your project already includes VellumGuard (`sentinel` CLI / Python package).

If you do not use the library, stick to the standalone workflows in [../SKILL.md](../SKILL.md): YAML policy authoring & validation, read-only SQLite ledger inspection, and threat-model reviews.

## 2. Production Gate Setup

Generate an Ed25519 seed once per environment:

```bash
sentinel keygen
```

Export the seed in the runtime environment:

```bash
# Linux / macOS
export SENTINEL_SIGNING_KEY="<64-char-hex-seed>"

# Windows PowerShell
$env:SENTINEL_SIGNING_KEY = "<64-char-hex-seed>"
```

Instantiate the gate via `SentinelGate.from_env(...)` and **initialize the ledger explicitly** before executing protected tools:

```python
from sentinel import SentinelGate

gate = SentinelGate.from_env(
    agent_id="my-agent-prod",
    policy_files=["policies/policy.yaml"],
    ledger_path="data/sentinel_ledger.db",
)

async def startup() -> None:
    await gate._ledger.initialize()

async def shutdown() -> None:
    await gate._ledger.close()
```

### Configuration Fields (`SentinelConfig`)

| Field | Default | Notes |
|---|---|---|
| `agent_id` | *(required)* | Identifier recorded on every `AuditRecord` |
| `ledger_path` | `"sentinel_ledger.db"` | Path to SQLite DB (WAL mode); use `":memory:"` for unit tests (no checkpoint sidecar written) |
| `policy_files` | `[]` | List of YAML policy files; rules from all files are merged and sorted by descending `priority` |
| `human_approval_webhook` | `None` | Optional webhook URL for `escalate` rules |
| `human_approval_timeout_seconds` | `300` | Must be `> 0`; unresolved escalations time out to `BLOCK` |
| `signing_key_env_var` | `"SENTINEL_SIGNING_KEY"` | Env var holding the 32-byte hex Ed25519 seed |
| `log_level` | `"INFO"` | Runtime log level |

## 3. Protecting Tool Functions

### Option A: `@gate.protect()` Decorator (sync or async)

```python
@gate.protect(policy="allow_read_only_tools")
async def read_file(path: str) -> str:
    return open(path, encoding="utf-8").read()
```

**Critical gotcha — keyword arguments only:**
`@gate.protect()` passes `dict(kwargs)` to the interception pipeline; positional `*args` are **not** inspected or masked.

- Always invoke protected tools with keyword arguments: `await read_file(path="notes.md")` — **not** `await read_file("notes.md")`.
- For functions or third-party wrappers that take positional args, use `gate.scope(...)` instead.

*(Also note: the `policy=` parameter on `@gate.protect()` is currently a hint/logging context, not a rule override — the full `PolicyEngine` rule list is always evaluated.)*

### Option B: `async with gate.scope(...)` Context Manager

Preferred when wrapping external SDK calls or functions accepting positional arguments:

```python
async with gate.scope(tool_name="http_request", arguments={"url": url, "api_key": api_key}):
    response = await client.get(url, headers={"Authorization": f"Bearer {api_key}"})
```

### Handling Gate Exceptions

```python
from sentinel import PolicyViolation, SafetyViolation, SchemaValidationError

try:
    result = await call_tool(target="/prod/db")
except PolicyViolation as exc:
    # Explicit policy block (or escalation blocked/timed out)
    ...
except SafetyViolation as exc:
    # Internal safety-layer error — action was blocked fail-closed.
    # Log exc.detail and follow exc.recommendation.
    ...
except SchemaValidationError as exc:
    # Malformed ActionRequest arguments
    ...
```

## 4. Argument Masking Behavior

Before writing logs or ledger records, `mask_arguments()` deep-copies tool arguments and replaces sensitive values with `"**REDACTED**"`:

- Any dict key matching `/(key|token|secret|password|credential|auth)/i` (recursively across nested dicts and lists).
- Any Pydantic `SecretStr` instance (regardless of key name).

The caller's original argument dict is never mutated.

**Caution:** If a secret is passed under a non-matching key name (e.g., `bearer` or `dsn`) as a plain `str`, it will **not** be automatically masked. Wrap it in `pydantic.SecretStr`, rename the parameter to match the masking pattern, or avoid passing raw secrets into audited arguments.

## 5. Plugins (`SentinelPlugin`)

Register lifecycle observers with `gate.register_plugin(observer)`:

| Hook | Payload | Masked? |
|---|---|---|
| `on_intercept(action)` | `ActionRequest` | **NO — raw arguments** |
| `on_approve(record)` | `AuditRecord` | Yes (`masked_arguments`) |
| `on_block(record, reason)` | `AuditRecord`, `str` | Yes (`masked_arguments`) |
| `on_escalate(approval)` | `PendingApproval` | `approval.request` is **unmasked** |

Plugin exceptions are caught and logged; a failing plugin never alters the gate's allow/block decision. Use [../templates/plugin-alerter.py](../templates/plugin-alerter.py) as a safe starting point.

## 6. Human-in-the-Loop Escalation (`effect: escalate`)

When a policy returns `escalate`:
1. If `human_approval_webhook` is `None`, the call is **blocked immediately** and logged as `BLOCKED`.
2. If configured, VellumGuard POSTs a JSON payload containing `approval_id`, `tool_name`, `masked_arguments`, `agent_id`, `expires_at`, `approve_url`, and `block_url` (10-second POST timeout).
3. **Important v0.1.0 limitation:** The built-in polling loop checks an in-process `approval.resolved` flag until timeout and then writes a `BLOCKED` resolution record (`agent_id="human"`). Treat out-of-the-box `escalate` as fail-closed blocking until you integrate an external approval store/callback mechanism.
4. Always secure any webhook endpoint with TLS and authentication (outside VellumGuard's core).

## 7. Integration Review Checklist

- [ ] `SentinelGate.from_env(...)` used (no raw key bytes committed or hardcoded).
- [ ] `await gate._ledger.initialize()` runs during startup and `close()` during shutdown.
- [ ] Every risky or external-effect tool call is wrapped with `@gate.protect()` (called with kwargs) or `gate.scope(...)`.
- [ ] Policy file ends with an explicit low-priority catch-all rule (`default_block` for production).
- [ ] Non-standard secret parameters use `SecretStr` or matching key names.
- [ ] Plugins never log raw `action.arguments` inside `on_intercept` or `on_escalate`.
- [ ] SQLite ledger and `.checkpoint.json` live on persistent storage with restricted file permissions.

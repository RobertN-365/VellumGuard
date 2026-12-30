# 🛡️ VellumGuard
> **The Audit Layer for Autonomous Agents.**

VellumGuard is a lightweight Python middleware that ensures your AI agents stay within the lines.
It intercepts every tool call, signs it with **Ed25519**, chains it with **BLAKE2b**, and logs
it to an immutable SQLite ledger before execution proceeds.

## Documentation

- User Manual: [MANUAL.md](MANUAL.md)
- Technical Specification: [TECHNICAL_SPECIFICATION.md](TECHNICAL_SPECIFICATION.md)

## Agent Skill (Agensi.io)

A standalone `SKILL.md` companion package is available on Agensi.io:
**https://www.agensi.io/skills/vellumguard**

It covers YAML policy authoring & validation (`scripts/validate_policy.py`), pure-stdlib read-only SQLite ledger inspection (`scripts/inspect_ledger.py`), and threat-model reviews — plus optional guidance for projects already using VellumGuard (`skills/vellumguard/`). *(Note: an agent skill provides advisory developer workflows, not native runtime tool interception inside coding-agent harnesses.)*

## 📦 Installation

```bash
# Not yet published on PyPI as of v0.1.0 — install pinned from GitHub
uv add "vellumguard @ git+https://github.com/RobertN-365/VellumGuard.git@v0.1.0"
# or
pip install "git+https://github.com/RobertN-365/VellumGuard.git@v0.1.0"

# Run the CLI after installing
sentinel --help
```

## ⚡ Quick Start

```python
from sentinel import SentinelGate

# Load the signing key from the environment — never hardcode keys.
# Generate one with: sentinel keygen
gate = SentinelGate.from_env(
    agent_id="my-agent",
    policy_files=["policies/defaults.yaml"],
)

@gate.protect(policy="no_destructive_deletes")
async def delete_user_data(file_id: str):
    # Audited, signed, and policy-checked before this line runs
    ...
```

## Why Sentinel?
## Why VellumGuard?

| Feature | Details |
|---|---|
| **Cryptographic Proof** | Ed25519-signed, BLAKE2b-chained — every action is tamper-evident |
| **Policy Engine** | Declarative YAML policies; composable and version-controlled |
| **Human-in-the-Loop** | Webhook escalation for high-risk actions; times out to BLOCK |
| **Zero-Trust Default** | Any error in the gate = action blocked, never silently allowed |
| **< 5ms Overhead** | p99 latency SLO enforced by CI benchmarks |

## 🔑 Key Generation

```bash
# Generates a hex-encoded Ed25519 seed and prints to stdout.
# Copy the output and export as an environment variable.
sentinel keygen

export SENTINEL_SIGNING_KEY=<hex-seed-from-above>
```

## 🔍 Verify Ledger Integrity

```bash
sentinel verify --ledger sentinel_ledger.db
```

## Security Boundaries

VellumGuard is designed to detect tampering in local audit data and checkpoint state.

- If an attacker can modify both the ledger and local checkpoint files, local-only
    verification can be bypassed.
- For strong rollback/replacement protection in production, publish signed
    checkpoints to a separate trusted store (for example, append-only remote storage)
    and verify against that remote anchor.

## 📜 Writing a Policy

Create a YAML file and pass it to `SentinelGate.from_env(policy_files=[...])`:

```yaml
- policy_id: "no_write_to_prod"
  description: "Block any file writes to /prod paths."
  effect: block
  priority: 500
  conditions:
    - field: "arguments.path"
      operator: "matches"
      value: "^/prod/.*"
```

## 🔌 Plugin Example

```python
from sentinel.plugins.base import SentinelPlugin
from sentinel.models import ActionRequest, AuditRecord, PendingApproval

class SlackAlerter:
    async def on_intercept(self, action: ActionRequest) -> None: ...
    async def on_approve(self, record: AuditRecord) -> None: ...
    async def on_block(self, record: AuditRecord, reason: str) -> None:
        await post_slack_alert(f"BLOCKED: {record.tool_name} — {reason}")
    async def on_escalate(self, approval: PendingApproval) -> None: ...

gate.register_plugin(SlackAlerter())
```

## License

MIT

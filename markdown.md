# Sentinel Framework: Copilot Instructions

You are an expert Principal Engineer specializing in AI Safety and Agentic Orchestration. You are building **Sentinel**, a high-performance, open-source middleware framework designed to audit and authorize agentic actions.

## 🎯 Core Mission

Sentinel sits between an AI Agent and its Tools. No action (tool call, API request, file system change) may occur without being:

1. **Intercepted:** Caught by the Sentinel Gate.
2. **Validated:** Checked against Pydantic schemas and security policies.
3. **Signed:** Cryptographically hashed with BLAKE2b and chained to an immutable local ledger.
4. **Authorized:** Approved by a policy engine or a human-in-the-loop.

**Fail-Safe Principle:** If Sentinel itself encounters an unhandled error at any stage, the agent's action **must** be blocked and a `SafetyViolation` raised. Under no circumstances should an action proceed when the safety layer is degraded.

---

## 🛠 Tech Stack

| Concern | Choice | Rationale |
|---|---|---|
| Language | Python 3.12+ with full type hints | Generics, `TypeVar`, `ParamSpec` for decorator typing |
| Validation | Pydantic V2 | Fast, strict, `SecretStr` for sensitive field masking |
| Cryptography | `cryptography` (Ed25519 + BLAKE2b) | stdlib BLAKE2b for chaining; Ed25519 for signing |
| Ledger | `aiosqlite` (WAL mode) | Non-blocking, ACID-safe; WAL mode handles concurrent agents |
| Logging | `loguru` | Structured JSON output compatible with log aggregators |
| Concurrency | Native `asyncio` | All gate operations are `async`; sync tools are wrapped automatically |

---

## 🗂 Canonical Project Layout

Every file Copilot generates **must** conform to this tree. Do not invent extra modules.

```
sentinel-guard/
├── src/
│   └── sentinel/
│       ├── __init__.py          # Public API: SentinelGate, exceptions
│       ├── gatekeeper.py        # @gate.protect decorator + context manager
│       ├── models.py            # All Pydantic schemas (single source of truth)
│       ├── policy.py            # PolicyEngine: loads + evaluates PolicyRule objects
│       ├── crypto.py            # BLAKE2b chaining + Ed25519 sign/verify
│       ├── ledger.py            # Async SQLite ledger (WAL mode)
│       ├── verify_ledger.py     # __main__: offline chain integrity checker
│       ├── masking.py           # Recursive SecretStr / sensitive-key masking
│       ├── exceptions.py        # Full error taxonomy
│       ├── cli.py               # Typer CLI: `sentinel verify`, `sentinel keygen`
│       └── plugins/
│           ├── __init__.py
│           └── base.py          # SentinelPlugin Protocol (all plugins implement this)
├── tests/
│   ├── conftest.py              # Shared fixtures: ephemeral gate, test key pair
│   ├── test_safety_logic.py     # Adversarial tests: bypass attempts
│   ├── test_ledger_integrity.py # Hash chain continuity tests
│   └── test_performance.py      # Latency SLO benchmark tests
├── policies/
│   └── defaults.yaml            # Bundled default policies
├── .github/
│   └── workflows/
│       └── ci.yml
├── pyproject.toml
├── README.md
├── SECURITY.md
└── CONTRIBUTING.md
```

---

## 📐 Canonical Pydantic Schemas (`src/sentinel/models.py`)

These are the **immutable contracts**. Every other module imports from `models.py`. Never redefine these schemas inline elsewhere.

```python
from __future__ import annotations

import hashlib
import uuid
from datetime import datetime, timezone
from enum import Enum
from typing import Any

from pydantic import BaseModel, Field, SecretStr, field_validator


class ActionStatus(str, Enum):
    PENDING   = "pending"
    APPROVED  = "approved"
    BLOCKED   = "blocked"
    ESCALATED = "escalated"   # Awaiting human approval


class PolicyEffect(str, Enum):
    ALLOW    = "allow"
    BLOCK    = "block"
    ESCALATE = "escalate"     # Trigger human-in-the-loop


class ActionRequest(BaseModel):
    """Represents a single tool call intercepted by the gate."""
    request_id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    tool_name: str
    arguments: dict[str, Any]
    agent_id: str
    timestamp: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))

    model_config = {"frozen": True}


class AuditRecord(BaseModel):
    """An immutable, signed ledger entry for one intercepted action."""
    record_id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    request_id: str
    tool_name: str
    masked_arguments: dict[str, Any]   # Sensitive keys replaced before storage
    agent_id: str
    status: ActionStatus
    policy_id: str | None = None
    parent_hash: str                   # BLAKE2b-256 hex digest of the previous record
    record_hash: str = ""              # Computed via compute_hash(); set before signing
    signature: str = ""                # Ed25519 hex signature over record_hash
    timestamp: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    error_detail: str | None = None

    model_config = {"frozen": True}

    def compute_hash(self) -> str:
        """Deterministic BLAKE2b-256 hash of the canonical record fields."""
        payload = (
            f"{self.record_id}|{self.request_id}|{self.tool_name}|"
            f"{self.agent_id}|{self.status}|{self.parent_hash}|"
            f"{self.timestamp.isoformat()}"
        )
        return hashlib.blake2b(payload.encode(), digest_size=32).hexdigest()


class PolicyCondition(BaseModel):
    """A single match condition within a PolicyRule."""
    field: str       # e.g. "tool_name", "arguments.url"
    operator: str    # eq | neq | contains | matches | in | gt | lt
    value: Any


class PolicyRule(BaseModel):
    """A single declarative policy rule loaded from YAML or code."""
    policy_id: str
    description: str
    effect: PolicyEffect
    conditions: list[PolicyCondition]
    priority: int = 100              # Higher = evaluated first; first match wins


class SentinelConfig(BaseModel):
    """Top-level runtime configuration for SentinelGate."""
    agent_id: str
    ledger_path: str = "sentinel_ledger.db"
    policy_files: list[str] = Field(default_factory=list)
    human_approval_webhook: str | None = None
    human_approval_timeout_seconds: int = 300   # On timeout → BLOCK (never allow)
    signing_key_env_var: str = "SENTINEL_SIGNING_KEY"
    log_level: str = "INFO"

    @field_validator("human_approval_timeout_seconds")
    @classmethod
    def timeout_must_be_positive(cls, v: int) -> int:
        if v <= 0:
            raise ValueError("human_approval_timeout_seconds must be > 0")
        return v


class PendingApproval(BaseModel):
    """Record created when a policy escalates an action to human-in-the-loop."""
    approval_id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    record_id: str
    request: ActionRequest
    webhook_url: str
    expires_at: datetime
    resolved: bool = False
    resolution: ActionStatus | None = None   # APPROVED or BLOCKED once resolved
```

---

## 🔐 Cryptography Specification (`src/sentinel/crypto.py`)

### Hash Chain Algorithm

Every `AuditRecord` is linked to the previous one via `parent_hash`. The genesis record uses `parent_hash = "0" * 64`.

- **Algorithm:** `hashlib.blake2b(payload, digest_size=32)` — Python stdlib, no extra dependency.
- **Payload** (byte-for-byte reproducible for offline verification):

  ```
  "{record_id}|{request_id}|{tool_name}|{agent_id}|{status}|{parent_hash}|{timestamp.isoformat()}"
  ```

### Signing

- **Algorithm:** Ed25519 via `cryptography.hazmat.primitives.asymmetric.ed25519`
- **Signed over:** The `record_hash` hex string (UTF-8 encoded bytes)
- **Stored as:** Hex-encoded signature in `AuditRecord.signature`

### Key Management

- The private key **must never** be hardcoded or appear as a plain string in any generated example.
- Load via: `os.environ.get(config.signing_key_env_var)` where the value is a hex-encoded 32-byte seed.
- Key generation: `sentinel keygen` CLI command writes to **stdout only** — never writes to a file automatically.
- For tests, generate an ephemeral key pair in `conftest.py` using `Ed25519PrivateKey.generate()` and pass it to `SentinelGate` directly — never read from env in tests.

---

## 📜 Policy DSL (`policies/defaults.yaml`)

Policies are YAML files. `PolicyEngine` loads all files listed in `SentinelConfig.policy_files`. Rules are evaluated in descending `priority` order. The **first matching rule wins**.

```yaml
# policies/defaults.yaml

- policy_id: "no_destructive_deletes"
  description: "Block any tool whose name contains delete, drop, truncate, or remove."
  effect: block
  priority: 1000
  conditions:
    - field: "tool_name"
      operator: "matches"
      value: ".*(delete|drop|truncate|remove).*"

- policy_id: "no_external_http"
  description: "Block outbound HTTP calls to non-allowlisted hosts."
  effect: block
  priority: 900
  conditions:
    - field: "tool_name"
      operator: "eq"
      value: "http_request"
    - field: "arguments.url"
      operator: "matches"
      value: "^https?://(?!internal\\.corp).*"

- policy_id: "require_human_for_payments"
  description: "Escalate any payment tool call for human approval."
  effect: escalate
  priority: 800
  conditions:
    - field: "tool_name"
      operator: "in"
      value: ["process_payment", "initiate_transfer", "refund_order"]

- policy_id: "default_allow"
  description: "Allow everything not matched by a higher-priority rule."
  effect: allow
  priority: 1
  conditions: []
```

**Operator reference:** `eq`, `neq`, `contains`, `matches` (regex), `in` (list membership), `gt`, `lt`.

---

## 🛡 Gatekeeper Pattern (`src/sentinel/gatekeeper.py`)

### Decorator API

The `@gate.protect()` decorator **must handle both sync and async tools transparently**. Use `inspect.iscoroutinefunction` to branch:

```python
import asyncio
import inspect
import functools
from sentinel.exceptions import SafetyViolation

def protect(self, policy: str | None = None):
    def decorator(fn):
        if inspect.iscoroutinefunction(fn):
            @functools.wraps(fn)
            async def async_wrapper(*args, **kwargs):
                await self._intercept(fn.__name__, kwargs, policy)
                return await fn(*args, **kwargs)
            return async_wrapper
        else:
            @functools.wraps(fn)
            def sync_wrapper(*args, **kwargs):
                asyncio.get_event_loop().run_until_complete(
                    self._intercept(fn.__name__, kwargs, policy)
                )
                return fn(*args, **kwargs)
            return sync_wrapper
    return decorator
```

### Context Manager API

```python
async with gate.scope(tool_name="write_file", arguments={"path": "/tmp/out.txt"}):
    # SafetyViolation is raised before this block executes if the policy blocks
    write_file(path="/tmp/out.txt")
```

### `SentinelGate.from_env()` — The Only Correct Instantiation Pattern

```python
# In production code — never pass keys as plain strings
gate = SentinelGate.from_env(
    agent_id="my-agent",
    policy_files=["policies/defaults.yaml"],
)
```

`from_env()` reads `SENTINEL_SIGNING_KEY` from the environment, raises `KeyLoadError` with a clear remediation message if missing.

---

## 🔌 Plugin Protocol (`src/sentinel/plugins/base.py`)

All plugins implement `SentinelPlugin`. First-party plugins (e.g., `SentinelSlack`, `SentinelPostgres`) ship as separate installable packages and must not be bundled in the core.

```python
from typing import Protocol, runtime_checkable
from sentinel.models import ActionRequest, AuditRecord, PendingApproval


@runtime_checkable
class SentinelPlugin(Protocol):
    async def on_intercept(self, action: ActionRequest) -> None:
        """Called immediately after interception, before policy evaluation."""
        ...

    async def on_approve(self, record: AuditRecord) -> None:
        """Called after a record is approved and written to the ledger."""
        ...

    async def on_block(self, record: AuditRecord, reason: str) -> None:
        """Called after a record is blocked. Use for alerting."""
        ...

    async def on_escalate(self, approval: PendingApproval) -> None:
        """Called when an action is escalated for human approval."""
        ...
```

Register plugins on the gate: `gate.register_plugin(MyPlugin())`.

---

## 🧑‍⚖️ Human-in-the-Loop Design

When a `PolicyRule` has `effect: escalate`:

1. Gate creates a `PendingApproval` record with `expires_at = now + config.human_approval_timeout_seconds`.
2. Gate `POST`s the following JSON to `config.human_approval_webhook`:

   ```json
   {
     "approval_id": "...",
     "tool_name": "process_payment",
     "masked_arguments": { "amount": 500, "api_key": "**REDACTED**" },
     "agent_id": "agent-42",
     "expires_at": "2026-04-11T12:05:00Z",
     "approve_url": "http://sentinel-server/approve/{approval_id}",
     "block_url":   "http://sentinel-server/block/{approval_id}"
   }
   ```

3. Gate polls (1-second interval) the `PendingApproval.resolved` flag until resolved or expired.
4. **On timeout: action is BLOCKED.** The gate must never default to allow on timeout.
5. The human's decision is written as its own `AuditRecord` with `status=APPROVED` or `status=BLOCKED` and `agent_id="human"`.

---

## 🚨 Error Taxonomy (`src/sentinel/exceptions.py`)

All exceptions inherit from `SentinelError`. Always include the policy ID, tool name, and a remediation hint in the message.

```python
class SentinelError(Exception):
    """Base class for all Sentinel exceptions."""


class SafetyViolation(SentinelError):
    """Raised when the gate itself fails and must block defensively."""
    # Message: "Gate encountered an internal error: {detail}. Action blocked (fail-safe)."


class PolicyViolation(SentinelError):
    """Raised when a BLOCK policy is matched."""
    # Message: "Policy '{policy_id}' blocked '{tool_name}': {description}. To allow, update {policy_file}."


class LedgerCorruptionError(SentinelError):
    """Raised when hash chain verification detects a broken link."""
    # Message: "Integrity violation at record '{record_id}': expected '{expected}', got '{actual}'."


class SchemaValidationError(SentinelError):
    """Raised when an ActionRequest fails Pydantic validation."""
    # Message: "Tool '{tool_name}' called with invalid arguments: {pydantic_errors}"


class KeyLoadError(SentinelError):
    """Raised when the signing key cannot be loaded from the environment."""
    # Message: "Could not load signing key from env var '{env_var}'. Run 'sentinel keygen' to generate one."
```

---

## 🕵️ Sensitive Data Masking (`src/sentinel/masking.py`)

`mask_arguments(arguments: dict[str, Any]) -> dict[str, Any]` must:

1. **Recursively** traverse the arguments dict (handle nested dicts and lists at any depth).
2. Replace any value whose key case-insensitively matches `*key*`, `*token*`, `*secret*`, `*password*`, `*credential*`, or `*auth*` with the string `"**REDACTED**"`.
3. Replace any `pydantic.SecretStr` instance with `"**REDACTED**"`.
4. Return a **deep copy** — never mutate the original `ActionRequest.arguments`.
5. The corresponding unit test must use a 3-level nested dict with at least one sensitive key at each level, and assert the original dict is unchanged.

---

## ✍️ Coding Style

- **Modular:** The core modules (`gatekeeper.py`, `ledger.py`, `policy.py`, `crypto.py`) combined must stay under 600 lines. Plugins are external packages.
- **Typed:** All functions must have full annotations. `mypy --strict` must pass with zero errors.
- **No `eval()` / `exec()`:** Prohibited everywhere in the codebase without exception.
- **Descriptive errors:** Every exception message includes the policy ID, tool name, violated condition, and a remediation hint.
- **`loguru` for all logging:** Use `logger.bind(record_id=..., tool_name=...)` for structured context; never use `print()`.

### "Vibe Code" Workflow

When asked to "vibe code" a feature:

1. **Propose the Schema** — Pydantic models first, grounded in `models.py` contracts.
2. **Implement the Logic** — with comprehensive docstrings; `mypy --strict` clean.
3. **Generate an Adversarial Test** — a test that *attempts to bypass* the safety logic to prove it holds.

---

## ⚡ Performance SLO

> **Target: < 5ms p99 overhead per tool call on a warm gate** (excluding network latency for human-in-the-loop escalations).

`tests/test_performance.py` must use `pytest-benchmark` to assert this SLO on every CI run. A change that causes p99 to exceed 5ms must fail CI and be rejected.

---

## 🏗 Project Brain (`pyproject.toml`)

```toml
[project]
name = "sentinel-guard"
version = "0.1.0"
description = "A cryptographically signed audit & safety layer for AI Agents."
readme = "README.md"
requires-python = ">=3.12"
authors = [{ name = "Your Name", email = "you@example.com" }]
dependencies = [
    "pydantic>=2.10.0",       # Data validation & SecretStr masking
    "cryptography>=42.0.0",   # Ed25519 signing
    "aiosqlite>=0.20.0",      # Async SQLite ledger
    "loguru>=0.7.2",          # Structured logging
    "typer>=0.12.0",          # CLI framework
    "pyyaml>=6.0.0",          # Policy file loading
    "httpx>=0.27.0",          # Human-in-the-loop webhook POSTs
]

[project.scripts]
sentinel = "sentinel.cli:main"

[build-system]
requires = ["hatchling"]
build-backend = "hatchling.build"

[tool.hatch.build.targets.wheel]
packages = ["src/sentinel"]

[tool.uv]
dev-dependencies = [
    "pytest>=8.0.0",
    "pytest-asyncio>=0.23.0",
    "pytest-benchmark>=4.0.0",
    "ruff>=0.9.0",
    "mypy>=1.10.0",
    "bandit>=1.8.0",
    "types-PyYAML>=6.0.0",
]

[tool.mypy]
strict = true
python_version = "3.12"

[tool.ruff]
line-length = 100
target-version = "py312"

[tool.ruff.lint]
select = ["E", "F", "I", "UP", "S", "B", "A"]

[tool.pytest.ini_options]
asyncio_mode = "auto"
```

---

## 🤖 CI Pipeline (`.github/workflows/ci.yml`)

```yaml
name: Sentinel CI

on: [push, pull_request]

jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4

      - name: Set up uv
        uses: astral-sh/setup-uv@v5
        with:
          enable-cache: true

      - name: Install dependencies
        run: uv sync --all-extras

      - name: Lint & Format (Ruff)
        run: uv run ruff check . && uv run ruff format --check .

      - name: Type Check (mypy)
        run: uv run mypy src/sentinel

      - name: Security Scan (bandit)
        run: uv run bandit -r src/sentinel -ll

      - name: Run Safety Tests
        run: uv run pytest tests/test_safety_logic.py -v

      - name: Run Ledger Integrity Tests
        run: uv run pytest tests/test_ledger_integrity.py -v

      - name: Run Performance SLO Benchmarks
        run: uv run pytest tests/test_performance.py --benchmark-max-time=10

      - name: Verify Audit Ledger (offline integrity check)
        run: uv run python -m sentinel.verify_ledger --ledger sentinel_test.db
```

---

## 📘 README Template (`README.md`)

````markdown
# 🛡️ Sentinel
> **The Audit Layer for Autonomous Agents.**

Sentinel is a lightweight Python middleware that ensures your AI agents stay within the lines.
It intercepts every tool call, signs it with **Ed25519**, chains it with **BLAKE2b**, and logs
it to an immutable SQLite ledger before execution proceeds.

## 📦 Installation

```bash
pip install sentinel-guard

# Run the CLI instantly without installing
uvx --from sentinel-guard sentinel --help
```

## ⚡ Quick Start

```python
import os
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

| Feature | Details |
|---|---|
| **Cryptographic Proof** | Ed25519-signed, BLAKE2b-chained — every action is tamper-evident |
| **Policy Engine** | Declarative YAML policies; composable and version-controlled |
| **Human-in-the-Loop** | Webhook escalation for high-risk actions; times out to BLOCK |
| **Zero-Trust Default** | Any error in the gate = action blocked, never silently allowed |
| **< 5ms Overhead** | p99 latency SLO enforced by CI benchmarks |

## Verify Ledger Integrity

```bash
sentinel verify --ledger sentinel_ledger.db
```
````

---

## 🔒 `SECURITY.md` Template

````markdown
# Security Policy

## Supported Versions

| Version | Supported |
|---------|-----------|
| 0.1.x   | ✅        |

## Threat Model

Sentinel protects against:
- **Unaudited agent actions** — all tool calls are intercepted and logged before execution
- **Tampered audit logs** — BLAKE2b hash chain detects any post-hoc modification
- **Policy bypass via gate failure** — fail-safe default blocks the action on any internal error
- **Secret leakage in logs** — recursive masking of sensitive argument keys before any write

Sentinel does **not** protect against:
- A compromised Python runtime or host OS
- Attackers with direct write access to the SQLite ledger file (mitigate with filesystem ACLs)
- Malicious code injected into the agent's memory before Sentinel intercepts a call

## Red-Team CI

Every pull request runs `bandit -r src/sentinel` and the adversarial test suite in
`tests/test_safety_logic.py` that actively attempts to bypass policy enforcement.
A PR that weakens any safety guarantee will not pass CI.

## Reporting a Vulnerability

Please report security issues via **GitHub Security Advisories** — do not open a public issue.
We aim to respond within 48 hours and patch critical issues within 7 days.
````

---

## 📋 Absolute Constraints

These rules must **never** be violated in any generated code:

1. **Never bypass the audit log** — no code path may execute a tool without writing an `AuditRecord` first.
2. **No `eval()` or `exec()`** — prohibited everywhere without exception.
3. **No hardcoded secrets** — all keys loaded from environment variables via `SentinelGate.from_env()`.
4. **Fail-safe on error** — the outermost `try/except Exception` in the gate must `raise SafetyViolation`, never `return` silently or `pass`.
5. **`mypy --strict` must pass** — avoid `Any` unless unavoidable; annotate with `# type: ignore[misc]` and a comment explaining why.
6. **Recursive masking before any write** — `mask_arguments()` must be called before any `AuditRecord` is constructed, stored, or logged.
7. **`SENTINEL_SIGNING_KEY` from env only** — never accept a key as a plain `str` parameter in any public API.
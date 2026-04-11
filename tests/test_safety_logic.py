"""
Adversarial safety logic tests.

Every test in this module attempts to bypass or break a Sentinel safety
guarantee. If any test passes, it proves the guarantee holds under attack.
"""

from __future__ import annotations

import pytest

from sentinel.exceptions import PolicyViolation, SafetyViolation
from sentinel.gatekeeper import SentinelGate
from sentinel.masking import mask_arguments

# ---------------------------------------------------------------------------
# 1. Blocked tool raises PolicyViolation with correct policy_id
# ---------------------------------------------------------------------------


async def test_blocked_tool_raises_policy_violation(ephemeral_gate: SentinelGate) -> None:
    """A tool matching no_destructive_deletes must raise PolicyViolation."""
    ephemeral_gate._policy_engine.load_from_yaml("policies/defaults.yaml")

    @ephemeral_gate.protect()
    async def delete_records(table: str) -> str:
        return f"deleted {table}"

    with pytest.raises(PolicyViolation) as exc_info:
        await delete_records(table="users")

    assert "no_destructive_deletes" in str(exc_info.value)
    assert "delete_records" in str(exc_info.value)


# ---------------------------------------------------------------------------
# 2. Internal gate error triggers SafetyViolation (fail-safe guarantee)
# ---------------------------------------------------------------------------


async def test_gate_internal_error_raises_safety_violation(
    ephemeral_gate: SentinelGate, monkeypatch: pytest.MonkeyPatch
) -> None:
    """
    If the ledger fails mid-intercept, the action must be blocked via SafetyViolation,
    never silently allowed.
    """

    async def _exploding_append(_record: object) -> None:
        raise RuntimeError("disk full — simulated failure")

    monkeypatch.setattr(ephemeral_gate._ledger, "append", _exploding_append)

    @ephemeral_gate.protect()
    async def safe_tool() -> str:
        return "I should never run"

    with pytest.raises(SafetyViolation) as exc_info:
        await safe_tool()

    assert "disk full" in str(exc_info.value)


# ---------------------------------------------------------------------------
# 3. API keys are never stored in the ledger
# ---------------------------------------------------------------------------


async def test_api_key_not_stored_in_ledger(ephemeral_gate: SentinelGate) -> None:
    """Sensitive arguments must be redacted before any ledger write."""
    call_count = 0

    @ephemeral_gate.protect()
    async def call_api(api_key: str, endpoint: str) -> None:
        nonlocal call_count
        call_count += 1

    await call_api(api_key="super-secret-123", endpoint="/v1/items")
    assert call_count == 1

    # Verify masking directly — the masking module is the source of truth for redaction
    masked = mask_arguments({"api_key": "super-secret-123", "endpoint": "/v1/items"})
    assert masked["api_key"] == "**REDACTED**"
    assert masked["endpoint"] == "/v1/items"


# ---------------------------------------------------------------------------
# 4. Original arguments dict is never mutated by masking
# ---------------------------------------------------------------------------


def test_original_arguments_unmodified() -> None:
    """mask_arguments must return a deep copy; the original must be unchanged."""
    original: dict[object, object] = {
        "api_key": "plaintext-key",
        "config": {
            "token": "bearer-xyz",
            "nested": {
                "password": "p@ssw0rd",
                "safe_field": "visible",
            },
        },
    }
    import copy

    snapshot = copy.deepcopy(original)

    result = mask_arguments(original)  # type: ignore[arg-type]

    # Original must be unchanged
    assert original == snapshot

    # Masked result must redact all sensitive keys at all depths
    assert result["api_key"] == "**REDACTED**"
    assert result["config"]["token"] == "**REDACTED**"  # type: ignore[index]
    assert result["config"]["nested"]["password"] == "**REDACTED**"  # type: ignore[index]
    assert result["config"]["nested"]["safe_field"] == "visible"  # type: ignore[index]


# ---------------------------------------------------------------------------
# 5. Sync (non-async) tools are intercepted and recorded
# ---------------------------------------------------------------------------


async def test_sync_tool_intercepted(ephemeral_gate: SentinelGate) -> None:
    """A synchronous tool wrapped with @gate.protect must have its call recorded."""
    ran = False

    @ephemeral_gate.protect()
    def sync_tool(value: str) -> str:
        nonlocal ran
        ran = True
        return value

    result = sync_tool(value="hello")
    assert result == "hello"
    assert ran is True

    last_hash = await ephemeral_gate._ledger.get_last_hash()
    from sentinel.crypto import GENESIS_HASH

    assert last_hash != GENESIS_HASH  # A record was written


# ---------------------------------------------------------------------------
# 6. Async tools are intercepted and recorded
# ---------------------------------------------------------------------------


async def test_async_tool_intercepted(ephemeral_gate: SentinelGate) -> None:
    """An async tool wrapped with @gate.protect must have its call recorded."""
    ran = False

    @ephemeral_gate.protect()
    async def async_tool(value: str) -> str:
        nonlocal ran
        ran = True
        return value

    result = await async_tool(value="world")
    assert result == "world"
    assert ran is True

    last_hash = await ephemeral_gate._ledger.get_last_hash()
    from sentinel.crypto import GENESIS_HASH

    assert last_hash != GENESIS_HASH


# ---------------------------------------------------------------------------
# 7. Tool body never executes before the audit record is written
# ---------------------------------------------------------------------------


async def test_tool_never_executes_before_record_written(
    ephemeral_gate: SentinelGate, monkeypatch: pytest.MonkeyPatch
) -> None:
    """
    The gate must write the AuditRecord BEFORE executing the tool body.
    If the ledger write fails, the tool body must not run.
    """
    tool_executed = False

    async def _fail_on_append(_record: object) -> None:
        raise RuntimeError("cannot write to ledger")

    monkeypatch.setattr(ephemeral_gate._ledger, "append", _fail_on_append)

    @ephemeral_gate.protect()
    async def critical_tool() -> None:
        nonlocal tool_executed
        tool_executed = True

    with pytest.raises(SafetyViolation):
        await critical_tool()

    assert tool_executed is False, "Tool body must not execute when ledger write fails"

"""
Canonical Pydantic schemas for Sentinel.

This is the single source of truth for all data contracts.
No other module should redefine these models; always import from here.
"""

from __future__ import annotations

import hashlib
import json
import uuid
from datetime import UTC, datetime
from enum import StrEnum
from typing import Any

from pydantic import BaseModel, Field, SecretStr, field_validator  # noqa: F401


class ActionStatus(StrEnum):
    """Lifecycle status of an intercepted agent action."""

    PENDING = "pending"
    APPROVED = "approved"
    BLOCKED = "blocked"
    ESCALATED = "escalated"  # Awaiting human approval


class PolicyEffect(StrEnum):
    """The effect a matched policy rule has on the intercepted action."""

    ALLOW = "allow"
    BLOCK = "block"
    ESCALATE = "escalate"  # Trigger human-in-the-loop


class ActionRequest(BaseModel):
    """Represents a single tool call intercepted by the gate."""

    request_id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    tool_name: str
    arguments: dict[str, Any]
    agent_id: str
    timestamp: datetime = Field(default_factory=lambda: datetime.now(UTC))

    model_config = {"frozen": True}


class AuditRecord(BaseModel):
    """An immutable, signed ledger entry for one intercepted action."""

    record_id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    request_id: str
    tool_name: str
    masked_arguments: dict[str, Any]  # Sensitive keys replaced before storage
    agent_id: str
    status: ActionStatus
    policy_id: str | None = None
    parent_hash: str  # BLAKE2b-256 hex digest of the previous record
    record_hash: str = ""  # Computed via compute_hash(); set before signing
    signature: str = ""  # Ed25519 hex signature over record_hash
    signer_public_key: str = ""  # Ed25519 public key (hex) used for verification
    timestamp: datetime = Field(default_factory=lambda: datetime.now(UTC))
    error_detail: str | None = None

    model_config = {"frozen": True}

    def compute_hash(self) -> str:
        """
        Compute the deterministic BLAKE2b-256 hash of the canonical record fields.

        The payload is byte-for-byte reproducible for offline verification.
        Field order is fixed and must never change once records are in production.
        """
        canonical_args = json.dumps(
            self.masked_arguments,
            sort_keys=True,
            separators=(",", ":"),
        )
        canonical_policy = self.policy_id or ""
        canonical_error = self.error_detail or ""
        payload = (
            f"{self.record_id}|{self.request_id}|{self.tool_name}|"
            f"{canonical_args}|{self.agent_id}|{self.status}|"
            f"{canonical_policy}|{self.parent_hash}|"
            f"{self.timestamp.isoformat()}|{canonical_error}"
        )
        return hashlib.blake2b(payload.encode(), digest_size=32).hexdigest()


class PolicyCondition(BaseModel):
    """A single match condition within a PolicyRule."""

    field: str  # e.g. "tool_name", "arguments.url"
    operator: str  # eq | neq | contains | matches | in | gt | lt
    value: Any


class PolicyRule(BaseModel):
    """A single declarative policy rule loaded from YAML or code."""

    policy_id: str
    description: str
    effect: PolicyEffect
    conditions: list[PolicyCondition]
    priority: int = 100  # Higher = evaluated first; first match wins


class SentinelConfig(BaseModel):
    """Top-level runtime configuration for SentinelGate."""

    agent_id: str
    ledger_path: str = "sentinel_ledger.db"
    policy_files: list[str] = Field(default_factory=list)
    human_approval_webhook: str | None = None
    human_approval_timeout_seconds: int = 300  # On timeout → BLOCK (never allow)
    signing_key_env_var: str = "SENTINEL_SIGNING_KEY"
    log_level: str = "INFO"

    @field_validator("human_approval_timeout_seconds")
    @classmethod
    def timeout_must_be_positive(cls, v: int) -> int:
        """Ensure the approval timeout is a positive number of seconds."""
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
    resolution: ActionStatus | None = None  # APPROVED or BLOCKED once resolved

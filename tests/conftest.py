"""
Shared test fixtures for the Sentinel test suite.

Provides:
- ephemeral_gate: A fully-initialised SentinelGate backed by an in-memory SQLite ledger.
- test_key_pair: A fresh Ed25519 (private, public) pair for each test.
- sample_allow_action: An ActionRequest for a safe, allowable tool.
- sample_block_action: An ActionRequest for a destructive tool that should be blocked.
"""

from __future__ import annotations

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from sentinel.crypto import generate_key_pair
from sentinel.gatekeeper import SentinelGate
from sentinel.models import ActionRequest, SentinelConfig


@pytest.fixture
def test_key_pair() -> tuple[Ed25519PrivateKey, Ed25519PublicKey]:
    """Generate a fresh ephemeral Ed25519 key pair for use in tests."""
    return generate_key_pair()


@pytest.fixture
async def ephemeral_gate(
    test_key_pair: tuple[Ed25519PrivateKey, Ed25519PublicKey],
) -> SentinelGate:
    """
    A fully-initialised SentinelGate backed by an in-memory SQLite ledger.

    No policies are loaded by default — individual tests load what they need
    via gate._policy_engine.load_from_yaml(...).
    The signing key is an ephemeral test key; environment variables are NOT read.
    """
    private_key, _ = test_key_pair
    config = SentinelConfig(agent_id="test-agent", ledger_path=":memory:")
    gate = SentinelGate(config=config, private_key=private_key)
    await gate._ledger.initialize()
    return gate


@pytest.fixture
def sample_allow_action() -> ActionRequest:
    """An ActionRequest for a safe, allowable read operation."""
    return ActionRequest(
        tool_name="read_file",
        arguments={"path": "/var/data/report.txt"},  # noqa: S108
        agent_id="test-agent",
    )


@pytest.fixture
def sample_block_action() -> ActionRequest:
    """An ActionRequest for a destructive operation that default policies block."""
    return ActionRequest(
        tool_name="delete_records",
        arguments={"table": "users", "where": "1=1"},
        agent_id="test-agent",
    )

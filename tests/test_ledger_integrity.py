"""
Hash chain and ledger integrity tests.

Verifies that the BLAKE2b chain is correctly constructed and that
tampering is reliably detected by verify_chain().
"""

from __future__ import annotations

import pytest

from sentinel.crypto import GENESIS_HASH, generate_key_pair, sign_record, verify_signature
from sentinel.exceptions import LedgerCorruptionError
from sentinel.gatekeeper import SentinelGate
from sentinel.models import ActionStatus, AuditRecord, SentinelConfig

# ---------------------------------------------------------------------------
# Helper: write N tool calls through the gate and return the gate
# ---------------------------------------------------------------------------

async def _write_n_records(gate: SentinelGate, n: int) -> None:
    for i in range(n):
        @gate.protect()
        async def noop_tool(index: int) -> None:  # noqa: E501
            pass

        await noop_tool(index=i)


# ---------------------------------------------------------------------------
# 1. Genesis record has the standard parent_hash
# ---------------------------------------------------------------------------

async def test_genesis_parent_hash(ephemeral_gate: SentinelGate) -> None:
    """The first record written must have parent_hash == GENESIS_HASH."""
    @ephemeral_gate.protect()
    async def first_tool() -> None:
        pass

    await first_tool()

    # Verify via AuditLedger.verify_chain() — must not raise if genesis is correct.
    await ephemeral_gate._ledger.verify_chain()


# ---------------------------------------------------------------------------
# 2. Hash chain links are continuous across five records
# ---------------------------------------------------------------------------

async def test_chain_links_five_records(ephemeral_gate: SentinelGate) -> None:
    """
    After writing 5 records, each record's parent_hash must equal
    the previous record's record_hash (chain continuity).
    """
    for i in range(5):
        @ephemeral_gate.protect()
        async def tool(index: int) -> None:
            pass

        await tool(index=i)

    # Verify via the built-in chain verifier — proves continuity indirectly
    await ephemeral_gate._ledger.verify_chain()


# ---------------------------------------------------------------------------
# 3. Tampered record is detected by verify_chain
# ---------------------------------------------------------------------------

async def test_tampered_record_detected(ephemeral_gate: SentinelGate) -> None:
    """
    Directly mutating a stored record's tool_name must cause verify_chain
    to raise LedgerCorruptionError.
    """

    # Write 3 records
    for i in range(3):
        @ephemeral_gate.protect()
        async def legit_tool(i: int) -> None:
            pass
        await legit_tool(i=i)

    # Directly tamper with the second record via the ledger's persistent connection.
    db = ephemeral_gate._ledger._db
    assert db is not None
    await db.execute(
        "UPDATE audit_records SET tool_name = 'evil_tool' WHERE rowid = 2"
    )
    await db.commit()

    with pytest.raises(LedgerCorruptionError):
        await ephemeral_gate._ledger.verify_chain()


# ---------------------------------------------------------------------------
# 4. Ed25519 signature is verifiable with the public key
# ---------------------------------------------------------------------------

async def test_signature_verifiable_with_public_key() -> None:
    """An AuditRecord's signature must verify against the corresponding public key."""
    private_key, public_key = generate_key_pair()
    config = SentinelConfig(agent_id="sig-test", ledger_path=":memory:")
    gate = SentinelGate(config=config, private_key=private_key)
    await gate._ledger.initialize()

    @gate.protect()
    async def signed_tool(data: str) -> None:
        pass

    await signed_tool(data="payload")

    # Verify round-trip Ed25519 signing on a fresh AuditRecord
    dummy = AuditRecord(
        request_id="req-1",
        tool_name="signed_tool",
        masked_arguments={},
        agent_id="sig-test",
        status=ActionStatus.APPROVED,
        parent_hash=GENESIS_HASH,
    )
    record_hash = dummy.compute_hash()
    with_hash = dummy.model_copy(update={"record_hash": record_hash})
    signature = sign_record(with_hash, private_key)
    signed = with_hash.model_copy(update={"signature": signature})

    assert verify_signature(signed, public_key) is True

    # Tamper with the hash and assert signature no longer verifies
    tampered = signed.model_copy(update={"record_hash": "0" * 64})
    assert verify_signature(tampered, public_key) is False

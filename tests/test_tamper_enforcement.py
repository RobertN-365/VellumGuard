"""CI-enforced tamper detection tests for offline ledger verification."""

from __future__ import annotations

import sqlite3
from pathlib import Path

import pytest

from sentinel.crypto import generate_key_pair
from sentinel.exceptions import TamperAlert
from sentinel.gatekeeper import SentinelGate
from sentinel.models import SentinelConfig
from sentinel.verify_ledger import verify_or_raise


async def _seed_ledger(db_path: str) -> None:
    """Create a small valid ledger with three approved records."""
    private_key, _ = generate_key_pair()
    gate = SentinelGate(
        config=SentinelConfig(
            agent_id="tamper-ci-test",
            policy_files=["policies/defaults.yaml"],
            ledger_path=db_path,
        ),
        private_key=private_key,
    )
    await gate._ledger.initialize()

    @gate.protect()
    async def safe_tool(value: str) -> str:
        return value

    await safe_tool("one")
    await safe_tool("two")
    await safe_tool("three")
    await gate._ledger.close()


def _tamper_row_two(db_path: str) -> None:
    """Mutate one persisted row directly via raw SQL."""
    with sqlite3.connect(db_path) as db:
        db.execute(
            "UPDATE audit_records SET tool_name = 'evil_tool' WHERE rowid = 2"
        )
        db.commit()


async def test_verify_ledger_raises_on_raw_sql_tamper(tmp_path: Path) -> None:
    """verify_or_raise must emit TamperAlert after direct SQL tampering."""
    db_path = tmp_path / "tamper_ci.db"

    await _seed_ledger(str(db_path))

    # Sanity check: untampered chain should verify cleanly.
    await verify_or_raise(str(db_path))

    _tamper_row_two(str(db_path))

    with pytest.raises(TamperAlert):
        await verify_or_raise(str(db_path))

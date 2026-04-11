"""
Tamper simulation script.

Creates a small ledger, mutates one row via raw SQL, then runs offline
verification to confirm Sentinel raises TamperAlert.
"""

from __future__ import annotations

import asyncio
import sqlite3
from pathlib import Path

from sentinel.crypto import generate_key_pair
from sentinel.exceptions import TamperAlert
from sentinel.gatekeeper import SentinelGate
from sentinel.models import SentinelConfig
from sentinel.verify_ledger import verify_or_raise

LEDGER_PATH = Path("tamper_test.db")


async def seed_ledger() -> None:
    """Create a ledger with a few valid records."""
    private_key, _ = generate_key_pair()
    gate = SentinelGate(
        config=SentinelConfig(
            agent_id="tamper-test-agent",
            policy_files=["policies/defaults.yaml"],
            ledger_path=str(LEDGER_PATH),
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


def tamper_with_raw_sql() -> None:
    """Mutate one row directly in SQLite using raw SQL."""
    with sqlite3.connect(LEDGER_PATH) as db:
        db.execute(
            "UPDATE audit_records SET tool_name = 'evil_tool' WHERE rowid = 2"
        )
        db.commit()


async def main() -> int:
    if LEDGER_PATH.exists():
        LEDGER_PATH.unlink()

    await seed_ledger()
    tamper_with_raw_sql()

    try:
        await verify_or_raise(str(LEDGER_PATH))
    except TamperAlert as exc:
        print("Tamper detected as expected.")
        print(str(exc))
        return 0

    print("Tamper was not detected (unexpected).")
    return 1


if __name__ == "__main__":
    raise SystemExit(asyncio.run(main()))

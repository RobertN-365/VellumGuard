"""Comprehensive tamper audit for Sentinel ledger verification.

This script performs multiple tamper scenarios against a seeded ledger and
reports which attacks are detected and which are missed.
"""

from __future__ import annotations

import asyncio
import json
import shutil
import sqlite3
import uuid
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

from sentinel.crypto import generate_key_pair
from sentinel.exceptions import TamperAlert
from sentinel.gatekeeper import SentinelGate
from sentinel.models import ActionStatus, AuditRecord, SentinelConfig
from sentinel.verify_ledger import verify_or_raise

BASE_DB = Path("tests/.tmp_tamper/base_ledger.db")
SCENARIO_DIR = Path("tests/.tmp_tamper/scenarios")


@dataclass(frozen=True)
class Scenario:
    name: str
    description: str
    mutate: Callable[[Path], None]
    expected_caught: bool


def _reset_dirs() -> None:
    if BASE_DB.parent.exists():
        shutil.rmtree(BASE_DB.parent)
    SCENARIO_DIR.mkdir(parents=True, exist_ok=True)


async def _seed_base_ledger(path: Path) -> None:
    private_key, _ = generate_key_pair()
    gate = SentinelGate(
        config=SentinelConfig(
            agent_id="audit-agent",
            policy_files=["policies/defaults.yaml"],
            ledger_path=str(path),
        ),
        private_key=private_key,
    )
    await gate._ledger.initialize()

    @gate.protect()
    async def safe_tool(payload: str) -> str:
        return payload

    await safe_tool("alpha")
    await safe_tool("beta")
    await safe_tool("gamma")
    await gate._ledger.close()


def _scenario_db(name: str) -> Path:
    target = SCENARIO_DIR / f"{name}.db"
    shutil.copy2(BASE_DB, target)
    return target


def _tamper_tool_name(path: Path) -> None:
    with sqlite3.connect(path) as db:
        db.execute("UPDATE audit_records SET tool_name='evil_tool' WHERE rowid=2")
        db.commit()


def _tamper_masked_arguments(path: Path) -> None:
    with sqlite3.connect(path) as db:
        db.execute(
            "UPDATE audit_records SET masked_arguments=? WHERE rowid=2",
            (json.dumps({"api_key": "LEAKED_SECRET"}),),
        )
        db.commit()


def _tamper_signature(path: Path) -> None:
    with sqlite3.connect(path) as db:
        db.execute("UPDATE audit_records SET signature='deadbeef' WHERE rowid=2")
        db.commit()


def _delete_middle_row(path: Path) -> None:
    with sqlite3.connect(path) as db:
        db.execute("DELETE FROM audit_records WHERE rowid=2")
        db.commit()


def _append_forged_row(path: Path) -> None:
    with sqlite3.connect(path) as db:
        row = db.execute(
            "SELECT record_hash FROM audit_records ORDER BY rowid DESC LIMIT 1"
        ).fetchone()
        if row is None:
            raise RuntimeError("Cannot forge row: ledger is empty")

        parent_hash = row[0]
        forged = AuditRecord(
            record_id=str(uuid.uuid4()),
            request_id=str(uuid.uuid4()),
            tool_name="forged_tool",
            masked_arguments={"note": "forged"},
            agent_id="attacker",
            status=ActionStatus.APPROVED,
            policy_id=None,
            parent_hash=parent_hash,
            timestamp=datetime.now(UTC),
            signature="not-a-real-signature",
        )
        forged_hash = forged.compute_hash()

        db.execute(
            """
            INSERT INTO audit_records (
                record_id, request_id, tool_name, masked_arguments,
                agent_id, status, policy_id, parent_hash, record_hash,
                signature, signer_public_key, timestamp, error_detail
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                forged.record_id,
                forged.request_id,
                forged.tool_name,
                json.dumps(forged.masked_arguments),
                forged.agent_id,
                forged.status.value,
                forged.policy_id,
                forged.parent_hash,
                forged_hash,
                forged.signature,
                forged.signer_public_key,
                forged.timestamp.isoformat(),
                forged.error_detail,
            ),
        )
        db.commit()


async def _run_scenario(scenario: Scenario) -> tuple[bool, str | None]:
    db_path = _scenario_db(scenario.name)
    scenario.mutate(db_path)

    try:
        await verify_or_raise(str(db_path))
        return False, None
    except TamperAlert as exc:
        return True, str(exc)


async def main() -> int:
    _reset_dirs()
    await _seed_base_ledger(BASE_DB)

    scenarios = [
        Scenario(
            name="tool_name_change",
            description="Change tool_name in the middle record",
            mutate=_tamper_tool_name,
            expected_caught=True,
        ),
        Scenario(
            name="masked_arguments_change",
            description="Change masked_arguments in the middle record",
            mutate=_tamper_masked_arguments,
            expected_caught=True,
        ),
        Scenario(
            name="signature_change",
            description="Change signature in the middle record",
            mutate=_tamper_signature,
            expected_caught=True,
        ),
        Scenario(
            name="delete_middle_row",
            description="Delete a middle row from the chain",
            mutate=_delete_middle_row,
            expected_caught=True,
        ),
        Scenario(
            name="append_forged_row",
            description="Append a forged row with a fake signature",
            mutate=_append_forged_row,
            expected_caught=True,
        ),
    ]

    print("Comprehensive tamper audit report")
    print("---------------------------------")

    unexpected_misses = 0
    for scenario in scenarios:
        caught, detail = await _run_scenario(scenario)
        expected = "caught" if scenario.expected_caught else "not caught"
        actual = "caught" if caught else "not caught"

        print(f"Scenario: {scenario.description}")
        print(f"Expected: {expected}")
        print(f"Actual:   {actual}")

        if scenario.expected_caught and not caught:
            print("Result:   VULNERABILITY (tampering was missed)")
            unexpected_misses += 1
        elif scenario.expected_caught and caught:
            print("Result:   OK (tampering was detected)")
        else:
            print("Result:   OK")

        if detail:
            print(f"Reason:   {detail}")
        print()

    print(f"Total missed tampering cases: {unexpected_misses}")

    # Non-zero exit means vulnerabilities were found.
    return 1 if unexpected_misses else 0


if __name__ == "__main__":
    raise SystemExit(asyncio.run(main()))

"""Advanced compromise audit for Sentinel verifier.

This audit focuses on compromise patterns different from simple field edits,
including rollback and full-file replacement attacks.
"""

from __future__ import annotations

import asyncio
import shutil
import sqlite3
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from sentinel.crypto import generate_key_pair
from sentinel.exceptions import TamperAlert
from sentinel.gatekeeper import SentinelGate
from sentinel.models import SentinelConfig
from sentinel.verify_ledger import verify_or_raise

BASE_DIR = Path("tests/.tmp_compromise")
BASE_DB = BASE_DIR / "base.db"
BASE_CHECKPOINT = BASE_DIR / "base.db.checkpoint.json"
ATTACKER_DB = BASE_DIR / "attacker_valid.db"
SCENARIOS_DIR = BASE_DIR / "scenarios"


@dataclass(frozen=True)
class Scenario:
    name: str
    description: str
    mutate: Callable[[Path], None]
    expected_caught: bool


def _reset() -> None:
    if BASE_DIR.exists():
        shutil.rmtree(BASE_DIR)
    SCENARIOS_DIR.mkdir(parents=True, exist_ok=True)


async def _seed_ledger(path: Path, agent_id: str) -> None:
    private_key, _ = generate_key_pair()
    gate = SentinelGate(
        config=SentinelConfig(
            agent_id=agent_id,
            policy_files=["policies/defaults.yaml"],
            ledger_path=str(path),
        ),
        private_key=private_key,
    )
    await gate._ledger.initialize()

    @gate.protect()
    async def tool(payload: str) -> str:
        return payload

    await tool("one")
    await tool("two")
    await tool("three")
    await gate._ledger.close()


def _copy_base(name: str) -> Path:
    scenario_db = SCENARIOS_DIR / f"{name}.db"
    shutil.copy2(BASE_DB, scenario_db)
    shutil.copy2(BASE_CHECKPOINT, Path(f"{scenario_db}.checkpoint.json"))
    return scenario_db


def _tamper_signer_key(path: Path) -> None:
    _, rogue_pub = generate_key_pair()
    rogue_pub_hex = rogue_pub.public_bytes(Encoding.Raw, PublicFormat.Raw).hex()
    with sqlite3.connect(path) as db:
        db.execute(
            "UPDATE audit_records SET signer_public_key=? WHERE rowid=2",
            (rogue_pub_hex,),
        )
        db.commit()


def _rollback_delete_latest(path: Path) -> None:
    with sqlite3.connect(path) as db:
        db.execute("DELETE FROM audit_records WHERE rowid=(SELECT MAX(rowid) FROM audit_records)")
        db.commit()


def _replace_entire_db_with_attacker_chain(path: Path) -> None:
    shutil.copy2(ATTACKER_DB, path)


def _delete_all_rows(path: Path) -> None:
    with sqlite3.connect(path) as db:
        db.execute("DELETE FROM audit_records")
        db.commit()


async def _run_scenario(scenario: Scenario) -> tuple[bool, str | None]:
    db_path = _copy_base(scenario.name)
    scenario.mutate(db_path)

    try:
        await verify_or_raise(str(db_path))
        return False, None
    except TamperAlert as exc:
        return True, str(exc)
    except Exception as exc:
        return True, f"Blocked by verifier error: {exc}"


async def main() -> int:
    _reset()
    await _seed_ledger(BASE_DB, agent_id="baseline-agent")
    await _seed_ledger(ATTACKER_DB, agent_id="attacker-agent")

    scenarios = [
        Scenario(
            name="signer_key_swap",
            description="Swap signer public key in a middle row",
            mutate=_tamper_signer_key,
            expected_caught=True,
        ),
        Scenario(
            name="rollback_latest_row",
            description="Delete latest row (rollback attack)",
            mutate=_rollback_delete_latest,
            expected_caught=True,
        ),
        Scenario(
            name="replace_with_attacker_db",
            description="Replace entire DB with attacker-created valid chain",
            mutate=_replace_entire_db_with_attacker_chain,
            expected_caught=True,
        ),
        Scenario(
            name="wipe_all_rows",
            description="Delete all ledger rows",
            mutate=_delete_all_rows,
            expected_caught=True,
        ),
    ]

    print("Advanced compromise audit report")
    print("-------------------------------")

    misses = 0
    for scenario in scenarios:
        caught, detail = await _run_scenario(scenario)
        expected = "caught" if scenario.expected_caught else "not caught"
        actual = "caught" if caught else "not caught"

        print(f"Scenario: {scenario.description}")
        print(f"Expected: {expected}")
        print(f"Actual:   {actual}")

        if scenario.expected_caught and not caught:
            print("Result:   VULNERABILITY (attack was not detected)")
            misses += 1
        else:
            print("Result:   OK")

        if detail:
            print(f"Reason:   {detail}")
        print()

    print(f"Total missed compromise cases: {misses}")
    return 1 if misses else 0


if __name__ == "__main__":
    raise SystemExit(asyncio.run(main()))

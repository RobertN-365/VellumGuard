"""Full attack-surface audit with 15 compromise-focused tests."""

from __future__ import annotations

import asyncio
import json
import sqlite3
import time
import unicodedata
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from sentinel.crypto import generate_key_pair
from sentinel.exceptions import PolicyViolation
from sentinel.gatekeeper import SentinelGate
from sentinel.models import SentinelConfig
from sentinel.verify_ledger import verify_or_raise

TMP_DIR = Path("tests/.tmp_full_attack")


@dataclass(frozen=True)
class TestResult:
    test_id: int
    name: str
    passed: bool
    details: str


def checkpoint_path(db_path: Path) -> Path:
    return Path(f"{db_path}.checkpoint.json")


def reset_tmp_dir() -> None:
    if TMP_DIR.exists():
        for p in sorted(TMP_DIR.rglob("*"), reverse=True):
            if p.is_file():
                p.unlink()
            elif p.is_dir():
                p.rmdir()
    TMP_DIR.mkdir(parents=True, exist_ok=True)


async def seed_ledger(db_path: Path, n: int = 3) -> None:
    private_key, _ = generate_key_pair()
    gate = SentinelGate(
        config=SentinelConfig(
            agent_id=f"seed-{db_path.stem}",
            policy_files=["policies/defaults.yaml"],
            ledger_path=str(db_path),
        ),
        private_key=private_key,
    )
    await gate._ledger.initialize()

    @gate.protect()
    async def safe_tool(value: str, payload: dict[str, Any] | None = None) -> str:
        _ = payload
        return value

    for i in range(n):
        await safe_tool(value=f"v-{i}", payload={"k": i})
    await gate._ledger.close()


def db_fetch_one(db_path: Path, query: str, params: tuple[Any, ...] = ()) -> tuple[Any, ...] | None:
    with sqlite3.connect(db_path) as db:
        row = db.execute(query, params).fetchone()
        return row


def db_exec(db_path: Path, query: str, params: tuple[Any, ...] = ()) -> None:
    with sqlite3.connect(db_path) as db:
        db.execute(query, params)
        db.commit()


def load_checkpoint(db_path: Path) -> dict[str, Any]:
    return json.loads(checkpoint_path(db_path).read_text(encoding="utf-8"))


def write_checkpoint(db_path: Path, data: dict[str, Any]) -> None:
    checkpoint_path(db_path).write_text(json.dumps(data, sort_keys=True), encoding="utf-8")


async def expect_verify_fail(db_path: Path) -> tuple[bool, str]:
    try:
        await verify_or_raise(str(db_path))
        return False, "verify passed unexpectedly"
    except Exception as exc:
        return True, f"blocked: {exc.__class__.__name__}"


async def expect_verify_pass(db_path: Path) -> tuple[bool, str]:
    try:
        await verify_or_raise(str(db_path))
        return True, "verify passed"
    except Exception as exc:
        return False, f"unexpected block: {exc.__class__.__name__}: {exc}"


async def test_1_checkpoint_tamper() -> TestResult:
    db = TMP_DIR / "t1.db"
    await seed_ledger(db)
    cp = load_checkpoint(db)
    cp["last_hash"] = "f" * 64
    write_checkpoint(db, cp)
    ok, details = await expect_verify_fail(db)
    return TestResult(1, "Checkpoint tampering", ok, details)


async def test_2_checkpoint_replay() -> TestResult:
    db = TMP_DIR / "t2.db"
    await seed_ledger(db)
    row2 = db_fetch_one(db, "SELECT record_hash FROM audit_records WHERE rowid=2")
    cp = load_checkpoint(db)
    cp["row_count"] = 2
    cp["last_hash"] = row2[0] if row2 else ""
    write_checkpoint(db, cp)
    ok, details = await expect_verify_fail(db)
    return TestResult(2, "Checkpoint replay", ok, details)


async def test_3_match_both_local_bypass() -> TestResult:
    db = TMP_DIR / "t3.db"
    await seed_ledger(db)
    db_exec(db, "DELETE FROM audit_records WHERE rowid=(SELECT MAX(rowid) FROM audit_records)")
    row2 = db_fetch_one(
        db,
        "SELECT record_hash, signer_public_key FROM audit_records WHERE rowid=2",
    )
    cp = load_checkpoint(db)
    cp["row_count"] = 2
    cp["last_hash"] = row2[0] if row2 else ""
    cp["signer_public_key"] = row2[1] if row2 else ""
    write_checkpoint(db, cp)
    ok, details = await expect_verify_fail(db)
    return TestResult(3, "Match-both local tamper bypass", ok, details)


async def test_4_missing_checkpoint() -> TestResult:
    db = TMP_DIR / "t4.db"
    await seed_ledger(db)
    checkpoint_path(db).unlink()
    ok, details = await expect_verify_fail(db)
    return TestResult(4, "Missing checkpoint", ok, details)


async def test_5_partial_write_crash_state() -> TestResult:
    db = TMP_DIR / "t5.db"
    await seed_ledger(db)
    cp = load_checkpoint(db)
    cp["row_count"] = max(0, int(cp["row_count"]) - 1)
    write_checkpoint(db, cp)
    ok, details = await expect_verify_fail(db)
    return TestResult(5, "Crash-like stale checkpoint", ok, details)


async def test_6_concurrency_race() -> TestResult:
    db = TMP_DIR / "t6.db"
    private_key, _ = generate_key_pair()
    gate = SentinelGate(
        config=SentinelConfig(
            agent_id="race",
            policy_files=["policies/defaults.yaml"],
            ledger_path=str(db),
        ),
        private_key=private_key,
    )
    await gate._ledger.initialize()

    @gate.protect()
    async def safe_tool(i: int) -> int:
        return i

    await asyncio.gather(*[safe_tool(i) for i in range(75)])
    await gate._ledger.close()

    ok_verify, details = await expect_verify_pass(db)
    count_row = db_fetch_one(db, "SELECT COUNT(*) FROM audit_records")
    count_ok = bool(count_row and int(count_row[0]) == 75)
    cp = load_checkpoint(db)
    cp_ok = int(cp["row_count"]) == 75
    ok = ok_verify and count_ok and cp_ok
    details = f"{details}; rows={count_row[0] if count_row else 'none'}; cp_rows={cp['row_count']}"
    return TestResult(6, "Concurrency race safety", ok, details)


async def test_7_timestamp_weirdness() -> TestResult:
    db = TMP_DIR / "t7.db"
    await seed_ledger(db)
    db_exec(db, "UPDATE audit_records SET timestamp='not-a-time' WHERE rowid=2")
    ok, details = await expect_verify_fail(db)
    return TestResult(7, "Timestamp corruption", ok, details)


async def test_8_large_payload_stress() -> TestResult:
    db = TMP_DIR / "t8.db"
    private_key, _ = generate_key_pair()
    gate = SentinelGate(
        config=SentinelConfig(
            agent_id="large",
            policy_files=["policies/defaults.yaml"],
            ledger_path=str(db),
        ),
        private_key=private_key,
    )
    await gate._ledger.initialize()

    huge = "A" * 600_000

    @gate.protect()
    async def safe_tool(blob: str) -> str:
        return str(len(blob))

    await safe_tool(blob=huge)
    await gate._ledger.close()
    ok, details = await expect_verify_pass(db)
    return TestResult(8, "Large payload handling", ok, details)


async def test_9_unicode_canonicalization_tamper() -> TestResult:
    db = TMP_DIR / "t9.db"
    await seed_ledger(db)
    composed = "Caf\u00e9"
    decomposed = unicodedata.normalize("NFD", composed)
    db_exec(
        db,
        "UPDATE audit_records SET masked_arguments=? WHERE rowid=2",
        (json.dumps({"text": decomposed}),),
    )
    ok, details = await expect_verify_fail(db)
    return TestResult(9, "Unicode-lookalike tamper", ok, details)


async def test_10_signature_edge_case() -> TestResult:
    db = TMP_DIR / "t10.db"
    await seed_ledger(db)
    db_exec(db, "UPDATE audit_records SET signature='zzzz-not-hex' WHERE rowid=2")
    ok, details = await expect_verify_fail(db)
    return TestResult(10, "Malformed signature", ok, details)


async def test_11_schema_drift_old_table() -> TestResult:
    db = TMP_DIR / "t11.db"
    with sqlite3.connect(db) as conn:
        conn.execute(
            """
            CREATE TABLE audit_records (
                rowid INTEGER PRIMARY KEY AUTOINCREMENT,
                record_id TEXT NOT NULL UNIQUE,
                request_id TEXT NOT NULL,
                tool_name TEXT NOT NULL,
                masked_arguments TEXT NOT NULL,
                agent_id TEXT NOT NULL,
                status TEXT NOT NULL,
                policy_id TEXT,
                parent_hash TEXT NOT NULL,
                record_hash TEXT NOT NULL,
                signature TEXT NOT NULL,
                timestamp TEXT NOT NULL,
                error_detail TEXT
            )
            """
        )
        conn.commit()
    checkpoint_path(db).write_text(
        json.dumps({"row_count": 0, "last_hash": "0" * 64, "signer_public_key": ""}),
        encoding="utf-8",
    )
    ok, details = await expect_verify_fail(db)
    return TestResult(11, "Schema drift old ledger", ok, details)


async def test_12_sqlite_file_corruption() -> TestResult:
    db = TMP_DIR / "t12.db"
    await seed_ledger(db)
    raw = db.read_bytes()
    if len(raw) >= 16:
        b = bytearray(raw)
        b[0:16] = b"NOT-A-SQLITE-DB!"
        db.write_bytes(bytes(b))
    ok, details = await expect_verify_fail(db)
    return TestResult(12, "SQLite file corruption", ok, details)


async def test_13_policy_bypass_behavior() -> TestResult:
    db = TMP_DIR / "t13.db"
    private_key, _ = generate_key_pair()
    gate = SentinelGate(
        config=SentinelConfig(
            agent_id="policy",
            policy_files=["policies/defaults.yaml"],
            ledger_path=str(db),
        ),
        private_key=private_key,
    )
    await gate._ledger.initialize()

    @gate.protect()
    async def delete_records(table: str) -> str:
        return f"deleted {table}"

    blocked = False
    try:
        await delete_records(table="users")
    except PolicyViolation:
        blocked = True

    await gate._ledger.close()

    row = db_fetch_one(
        db,
        "SELECT COUNT(*) FROM audit_records WHERE tool_name='delete_records' AND status='approved'",
    )
    approved_count = int(row[0]) if row else 0
    ok = blocked and approved_count == 0
    return TestResult(
        13,
        "Policy bypass prevention",
        ok,
        f"blocked={blocked}; approved_count={approved_count}",
    )


async def test_14_log_injection_payload() -> TestResult:
    db = TMP_DIR / "t14.db"
    private_key, _ = generate_key_pair()
    gate = SentinelGate(
        config=SentinelConfig(
            agent_id="log-injection",
            policy_files=["policies/defaults.yaml"],
            ledger_path=str(db),
        ),
        private_key=private_key,
    )
    await gate._ledger.initialize()

    payload = "line1\nline2\r\n[FAKE] status=approved\t\\x1b"

    @gate.protect()
    async def safe_tool(message: str) -> str:
        return message

    await safe_tool(message=payload)
    await gate._ledger.close()

    ok, details = await expect_verify_pass(db)
    return TestResult(14, "Log-injection style payload", ok, details)


async def test_15_sustained_attack_performance() -> TestResult:
    db = TMP_DIR / "t15.db"
    await seed_ledger(db, n=10)
    cp_path = checkpoint_path(db)

    start = time.perf_counter()
    caught = 0
    rounds = 120

    for i in range(rounds):
        cp = load_checkpoint(db)
        cp["last_hash"] = f"{i % 16}" * 64
        cp_path.write_text(json.dumps(cp, sort_keys=True), encoding="utf-8")

        failed, _ = await expect_verify_fail(db)
        if failed:
            caught += 1

    elapsed = time.perf_counter() - start
    ok = caught == rounds and elapsed < 8.0
    return TestResult(
        15,
        "Sustained tamper detection loop",
        ok,
        f"caught={caught}/{rounds}; elapsed={elapsed:.2f}s",
    )


async def main() -> int:
    reset_tmp_dir()

    tests = [
        test_1_checkpoint_tamper,
        test_2_checkpoint_replay,
        test_3_match_both_local_bypass,
        test_4_missing_checkpoint,
        test_5_partial_write_crash_state,
        test_6_concurrency_race,
        test_7_timestamp_weirdness,
        test_8_large_payload_stress,
        test_9_unicode_canonicalization_tamper,
        test_10_signature_edge_case,
        test_11_schema_drift_old_table,
        test_12_sqlite_file_corruption,
        test_13_policy_bypass_behavior,
        test_14_log_injection_payload,
        test_15_sustained_attack_performance,
    ]

    results: list[TestResult] = []
    for fn in tests:
        results.append(await fn())

    print("Full attack-surface audit")
    print("-------------------------")

    passed = 0
    for r in results:
        status = "PASS" if r.passed else "FAIL"
        print(f"[{status}] #{r.test_id} {r.name}")
        print(f"       {r.details}")
        if r.passed:
            passed += 1

    failed = len(results) - passed
    print()
    print(f"Summary: {passed}/{len(results)} passed, {failed} failed")

    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(asyncio.run(main()))

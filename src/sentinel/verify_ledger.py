"""
Offline audit ledger integrity verifier.

Can be invoked as a module::

    python -m sentinel.verify_ledger --ledger path/to/sentinel_ledger.db

Or via the CLI::

    sentinel verify --ledger path/to/sentinel_ledger.db

Exit codes:
    0 — Ledger integrity verified successfully.
    1 — Integrity violation detected or an error occurred.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import sys
from datetime import datetime
from pathlib import Path
from typing import Any

import aiosqlite
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from loguru import logger

from sentinel.crypto import GENESIS_HASH
from sentinel.exceptions import TamperAlert
from sentinel.ledger import build_checkpoint_payload
from sentinel.models import ActionStatus, AuditRecord

_SUPPORTED_TABLES: tuple[str, ...] = ("audit_log", "audit_records")

_SELECT_AUDIT_LOG_SQL = """
SELECT record_id, request_id, tool_name, masked_arguments,
       agent_id, status, policy_id, parent_hash, record_hash,
    signature, signer_public_key, timestamp, error_detail
FROM audit_log
ORDER BY rowid ASC
"""

_SELECT_AUDIT_RECORDS_SQL = """
SELECT record_id, request_id, tool_name, masked_arguments,
       agent_id, status, policy_id, parent_hash, record_hash,
    signature, signer_public_key, timestamp, error_detail
FROM audit_records
ORDER BY rowid ASC
"""


def _checkpoint_path_for_ledger(ledger_path: str) -> Path:
    return Path(f"{ledger_path}.checkpoint.json")


def _load_checkpoint(ledger_path: str) -> dict[str, Any]:
    path = _checkpoint_path_for_ledger(ledger_path)
    if not path.exists():
        raise RuntimeError(
            f"Missing checkpoint file: {path}. "
            "Cannot verify rollback/replacement protection."
        )
    with path.open("r", encoding="utf-8") as fh:
        payload = json.load(fh)
    if not isinstance(payload, dict):
        raise RuntimeError(f"Invalid checkpoint format in {path}")
    return payload


async def _resolve_table_name(db: aiosqlite.Connection) -> str:
    """Return the first supported table name found in the SQLite database."""
    for table in _SUPPORTED_TABLES:
        async with db.execute(
            "SELECT name FROM sqlite_master WHERE type='table' AND name=?",
            (table,),
        ) as cursor:
            row = await cursor.fetchone()
            if row:
                return table
    raise RuntimeError(
        "No supported audit table found. Expected one of: "
        + ", ".join(_SUPPORTED_TABLES)
    )


async def verify_or_raise(ledger_path: str) -> None:
    """
    Verify hash-chain integrity by iterating the SQLite audit table.

    For each row, recompute the hash from canonical current record fields plus
    previous_hash and compare it to the stored record_hash. If any mismatch is
    found, raise TamperAlert immediately.
    """
    async with aiosqlite.connect(ledger_path) as db:
        db.row_factory = aiosqlite.Row

        # SQLite-level corruption check before logical chain checks.
        async with db.execute("PRAGMA integrity_check") as cursor:
            integrity = await cursor.fetchone()
        if not integrity or integrity[0] != "ok":
            raise TamperAlert(
                record_id="sqlite",
                expected="ok",
                actual=str(integrity[0] if integrity else "unknown"),
            )

        table = await _resolve_table_name(db)

        if table == "audit_log":
            query = _SELECT_AUDIT_LOG_SQL
        else:
            query = _SELECT_AUDIT_RECORDS_SQL

        async with db.execute(query) as cursor:
            rows = await cursor.fetchall()

    previous_hash = GENESIS_HASH
    trusted_signer_public_key: str | None = None
    row_count = 0

    for row in rows:
        row_count += 1
        stored_parent_hash = row["parent_hash"]
        stored_record_hash = row["record_hash"]
        signer_public_key = row["signer_public_key"]

        # Build canonical record using the running previous hash.
        # This enforces hash(current_record + previous_hash).
        record = AuditRecord(
            record_id=row["record_id"],
            request_id=row["request_id"],
            tool_name=row["tool_name"],
            masked_arguments=json.loads(row["masked_arguments"]),
            agent_id=row["agent_id"],
            status=ActionStatus(row["status"]),
            policy_id=row["policy_id"],
            parent_hash=previous_hash,
            record_hash=stored_record_hash,
            signature=row["signature"],
            signer_public_key=signer_public_key,
            timestamp=datetime.fromisoformat(row["timestamp"]),
            error_detail=row["error_detail"],
        )

        if not signer_public_key:
            raise TamperAlert(
                record_id=record.record_id,
                expected="non-empty signer public key",
                actual="empty signer public key",
            )

        if trusted_signer_public_key is None:
            trusted_signer_public_key = signer_public_key
        elif signer_public_key != trusted_signer_public_key:
            raise TamperAlert(
                record_id=record.record_id,
                expected=trusted_signer_public_key,
                actual=signer_public_key,
            )

        if stored_parent_hash != previous_hash:
            raise TamperAlert(
                record_id=record.record_id,
                expected=previous_hash,
                actual=stored_parent_hash,
            )

        expected_hash = record.compute_hash()
        if stored_record_hash != expected_hash:
            raise TamperAlert(
                record_id=record.record_id,
                expected=expected_hash,
                actual=stored_record_hash,
            )

        try:
            pub = Ed25519PublicKey.from_public_bytes(bytes.fromhex(signer_public_key))
            pub.verify(bytes.fromhex(record.signature), record.record_hash.encode("utf-8"))
        except Exception as exc:
            raise TamperAlert(
                record_id=record.record_id,
                expected="valid signature",
                actual=f"invalid signature ({exc.__class__.__name__})",
            ) from exc

        previous_hash = stored_record_hash

    checkpoint = _load_checkpoint(ledger_path)
    expected_row_count = int(checkpoint.get("row_count", -1))
    expected_last_hash = str(checkpoint.get("last_hash", ""))
    expected_signer_public_key = str(checkpoint.get("signer_public_key", ""))
    checkpoint_signature = str(checkpoint.get("checkpoint_signature", ""))

    if row_count != expected_row_count:
        raise TamperAlert(
            record_id="checkpoint",
            expected=str(expected_row_count),
            actual=str(row_count),
        )

    actual_last_hash = previous_hash if row_count > 0 else GENESIS_HASH
    if actual_last_hash != expected_last_hash:
        raise TamperAlert(
            record_id="checkpoint",
            expected=expected_last_hash,
            actual=actual_last_hash,
        )

    actual_signer = trusted_signer_public_key or ""
    if actual_signer != expected_signer_public_key:
        raise TamperAlert(
            record_id="checkpoint",
            expected=expected_signer_public_key,
            actual=actual_signer,
        )

    checkpoint_payload = build_checkpoint_payload(
        row_count=expected_row_count,
        last_hash=expected_last_hash,
        signer_public_key=expected_signer_public_key,
    )
    try:
        checkpoint_pub = Ed25519PublicKey.from_public_bytes(
            bytes.fromhex(expected_signer_public_key)
        )
        checkpoint_pub.verify(
            bytes.fromhex(checkpoint_signature),
            checkpoint_payload.encode("utf-8"),
        )
    except Exception as exc:
        raise TamperAlert(
            record_id="checkpoint",
            expected="valid checkpoint signature",
            actual=f"invalid checkpoint signature ({exc.__class__.__name__})",
        ) from exc


async def verify(ledger_path: str) -> int:
    """
    Run a full hash chain verification on the given ledger file.

    Args:
        ledger_path: Path to the SQLite ledger database.

    Returns:
        0 on success, 1 on any failure.
    """
    try:
        await verify_or_raise(ledger_path)
        logger.info(f"Ledger '{ledger_path}' — integrity check PASSED.")
        return 0
    except TamperAlert as exc:
        logger.error(f"Ledger '{ledger_path}' — integrity check FAILED: {exc}")
        return 1
    except Exception as exc:
        logger.error(f"Unexpected error verifying '{ledger_path}': {exc}")
        return 1


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m sentinel.verify_ledger",
        description="Verify the BLAKE2b hash chain integrity of a Sentinel audit ledger.",
    )
    parser.add_argument(
        "--ledger",
        required=True,
        metavar="PATH",
        help="Path to the SQLite ledger file to verify.",
    )
    return parser


if __name__ == "__main__":
    args = _build_parser().parse_args()
    sys.exit(asyncio.run(verify(args.ledger)))

"""
Async SQLite audit ledger for Sentinel.

Stores AuditRecord entries in WAL-mode SQLite, providing:
- Append-only writes with JSON-serialised masked arguments
- Hash chain continuity verification (offline integrity check)
- Concurrent-safe access via aiosqlite WAL mode
"""

from __future__ import annotations

import json
from datetime import datetime
from pathlib import Path

import aiosqlite

from sentinel.crypto import GENESIS_HASH
from sentinel.exceptions import LedgerCorruptionError
from sentinel.models import ActionStatus, AuditRecord

_CREATE_TABLE_SQL = """
CREATE TABLE IF NOT EXISTS audit_records (
    rowid            INTEGER PRIMARY KEY AUTOINCREMENT,
    record_id        TEXT NOT NULL UNIQUE,
    request_id       TEXT NOT NULL,
    tool_name        TEXT NOT NULL,
    masked_arguments TEXT NOT NULL,
    agent_id         TEXT NOT NULL,
    status           TEXT NOT NULL,
    policy_id        TEXT,
    parent_hash      TEXT NOT NULL,
    record_hash      TEXT NOT NULL,
    signature        TEXT NOT NULL,
    signer_public_key TEXT NOT NULL DEFAULT '',
    timestamp        TEXT NOT NULL,
    error_detail     TEXT
);
"""

_WAL_PRAGMA = "PRAGMA journal_mode=WAL;"


def build_checkpoint_payload(
    *,
    row_count: int,
    last_hash: str,
    signer_public_key: str,
) -> str:
    """Return canonical checkpoint payload string for signing/verification."""
    return (
        f"{row_count}|{last_hash}|{signer_public_key}"
    )


class AuditLedger:
    """
    Async append-only audit ledger backed by SQLite in WAL mode.

    Usage::

        ledger = AuditLedger("sentinel_ledger.db")
        await ledger.initialize()
        await ledger.append(record)
        await ledger.verify_chain()  # raises LedgerCorruptionError on tampering
    """

    def __init__(self, db_path: str) -> None:
        """
        Create an AuditLedger instance.

        Args:
            db_path: Path to the SQLite database file, or ":memory:" for tests.
        """
        self._db_path = db_path
        self._db: aiosqlite.Connection | None = None

    async def initialize(self) -> None:
        """
        Open the database connection, create the audit_records table, and
        enable WAL mode if not already set up.

        Safe to call multiple times (CREATE TABLE IF NOT EXISTS).
        A persistent connection is kept so that :memory: databases retain
        their state across calls.
        """
        if self._db is None:
            self._db = await aiosqlite.connect(self._db_path)
        await self._db.execute(_WAL_PRAGMA)
        await self._db.execute(_CREATE_TABLE_SQL)
        async with self._db.execute("PRAGMA table_info(audit_records)") as cursor:
            columns = {row[1] for row in await cursor.fetchall()}
        if "signer_public_key" not in columns:
            await self._db.execute(
                "ALTER TABLE audit_records ADD COLUMN signer_public_key TEXT NOT NULL DEFAULT ''"
            )
        await self._db.commit()

    async def get_last_hash(self) -> str:
        """
        Return the record_hash of the most recently written record.

        Returns GENESIS_HASH ("0" * 64) if the ledger is empty, establishing
        the base of the hash chain.
        """
        if self._db is None:
            raise RuntimeError("Call initialize() before using the ledger")
        async with self._db.execute(
            "SELECT record_hash FROM audit_records ORDER BY rowid DESC LIMIT 1"
        ) as cursor:
            row = await cursor.fetchone()
        return row[0] if row else GENESIS_HASH

    async def append(self, record: AuditRecord) -> None:
        """
        Append a fully-signed AuditRecord to the ledger.

        Args:
            record: The completed AuditRecord (must have record_hash and signature set).
        """
        if self._db is None:
            raise RuntimeError("Call initialize() before using the ledger")
        await self._db.execute(
            """
            INSERT INTO audit_records (
                record_id, request_id, tool_name, masked_arguments,
                agent_id, status, policy_id, parent_hash, record_hash,
                signature, signer_public_key, timestamp, error_detail
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                record.record_id,
                record.request_id,
                record.tool_name,
                json.dumps(record.masked_arguments),
                record.agent_id,
                record.status.value,
                record.policy_id,
                record.parent_hash,
                record.record_hash,
                record.signature,
                record.signer_public_key,
                record.timestamp.isoformat(),
                record.error_detail,
            ),
        )
        await self._db.commit()

    async def get_row_count(self) -> int:
        """Return number of rows currently stored in audit_records."""
        if self._db is None:
            raise RuntimeError("Call initialize() before using the ledger")
        async with self._db.execute("SELECT COUNT(*) FROM audit_records") as cursor:
            row = await cursor.fetchone()
        return int(row[0]) if row else 0

    async def verify_chain(self) -> None:
        """
        Verify the integrity of the entire hash chain.

        For each record (ordered by insertion), recomputes the record_hash
        from its canonical fields and checks:
        1. The stored record_hash matches the recomputed hash.
        2. The parent_hash of record[n] matches the record_hash of record[n-1].

        Raises:
            LedgerCorruptionError: On the first integrity violation found.
        """
        if self._db is None:
            raise RuntimeError("Call initialize() before using the ledger")
        self._db.row_factory = aiosqlite.Row
        async with self._db.execute(
            """
            SELECT record_id, request_id, tool_name, masked_arguments,
                   agent_id, status, policy_id, parent_hash, record_hash,
                  signature, signer_public_key, timestamp, error_detail
            FROM audit_records ORDER BY rowid ASC
            """
        ) as cursor:
            rows = await cursor.fetchall()

        previous_hash = GENESIS_HASH
        for row in rows:
            record = AuditRecord(
                record_id=row["record_id"],
                request_id=row["request_id"],
                tool_name=row["tool_name"],
                masked_arguments=json.loads(row["masked_arguments"]),
                agent_id=row["agent_id"],
                status=ActionStatus(row["status"]),
                policy_id=row["policy_id"],
                parent_hash=row["parent_hash"],
                record_hash=row["record_hash"],
                signature=row["signature"],
                signer_public_key=row["signer_public_key"],
                timestamp=datetime.fromisoformat(row["timestamp"]),
                error_detail=row["error_detail"],
            )

            # Verify this record's parent_hash links to the previous record
            if record.parent_hash != previous_hash:
                raise LedgerCorruptionError(
                    record_id=record.record_id,
                    expected=previous_hash,
                    actual=record.parent_hash,
                )

            # Recompute and verify the record_hash
            expected_hash = record.compute_hash()
            if record.record_hash != expected_hash:
                raise LedgerCorruptionError(
                    record_id=record.record_id,
                    expected=expected_hash,
                    actual=record.record_hash,
                )

            previous_hash = record.record_hash

    async def close(self) -> None:
        """Close the persistent database connection, if open."""
        if self._db is not None:
            await self._db.close()
            self._db = None

    def _checkpoint_path(self) -> Path | None:
        """Return sidecar checkpoint path, or None for in-memory ledgers."""
        if self._db_path == ":memory:":
            return None
        return Path(f"{self._db_path}.checkpoint.json")

    def _write_checkpoint(
        self,
        *,
        row_count: int,
        last_hash: str,
        signer_public_key: str,
        checkpoint_signature: str,
    ) -> None:
        """Atomically write a checkpoint sidecar used by verifier anchoring."""
        checkpoint_path = self._checkpoint_path()
        if checkpoint_path is None:
            return

        payload = {
            "row_count": row_count,
            "last_hash": last_hash,
            "signer_public_key": signer_public_key,
            "checkpoint_signature": checkpoint_signature,
        }
        tmp = checkpoint_path.with_suffix(checkpoint_path.suffix + ".tmp")
        tmp.write_text(json.dumps(payload, sort_keys=True), encoding="utf-8")
        tmp.replace(checkpoint_path)

    def write_signed_checkpoint(
        self,
        *,
        row_count: int,
        last_hash: str,
        signer_public_key: str,
        checkpoint_signature: str,
    ) -> None:
        """Write a signed sidecar checkpoint for rollback/replacement detection."""
        self._write_checkpoint(
            row_count=row_count,
            last_hash=last_hash,
            signer_public_key=signer_public_key,
            checkpoint_signature=checkpoint_signature,
        )

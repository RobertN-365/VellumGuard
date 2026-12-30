"""Read-only inspector for VellumGuard SQLite audit ledgers and checkpoints.

Opens the SQLite file in read-only URI mode and prints metadata plus quick
consistency checks against `<ledger>.checkpoint.json`.

NOTE: This script does NOT perform cryptographic signature verification.
Always run `sentinel verify --ledger <path>` for full integrity checks.
"""

from __future__ import annotations

import argparse
import json
import sqlite3
import sys
from collections import Counter
from pathlib import Path
from typing import Any

SUPPORTED_TABLES: tuple[str, ...] = ("audit_records", "audit_log")


def _open_readonly(db_path: Path) -> sqlite3.Connection:
    resolved = db_path.resolve()
    uri = f"{resolved.as_uri()}?mode=ro"
    return sqlite3.connect(uri, uri=True)


def _resolve_table(conn: sqlite3.Connection) -> str:
    for table in SUPPORTED_TABLES:
        row = conn.execute(
            "SELECT name FROM sqlite_master WHERE type='table' AND name=?",
            (table,),
        ).fetchone()
        if row:
            return table
    raise RuntimeError(
        "No supported audit table found. Expected one of: " + ", ".join(SUPPORTED_TABLES)
    )


_SELECT_AUDIT_RECORDS_SQL = (
    "SELECT status, signer_public_key, record_hash, timestamp FROM audit_records ORDER BY rowid ASC"
)
_SELECT_AUDIT_LOG_SQL = (
    "SELECT status, signer_public_key, record_hash, timestamp FROM audit_log ORDER BY rowid ASC"
)


def inspect_ledger(db_path: Path) -> dict[str, Any]:
    """Return read-only metadata summary for a ledger and its checkpoint."""
    if not db_path.exists():
        raise FileNotFoundError(f"Ledger file not found: {db_path}")

    with _open_readonly(db_path) as conn:
        conn.row_factory = sqlite3.Row
        table = _resolve_table(conn)
        query = _SELECT_AUDIT_RECORDS_SQL if table == "audit_records" else _SELECT_AUDIT_LOG_SQL
        rows = conn.execute(query).fetchall()

    row_count = len(rows)
    status_counts = dict(Counter(str(r["status"]) for r in rows))
    signers = sorted({str(r["signer_public_key"]) for r in rows})
    last_hash = str(rows[-1]["record_hash"]) if rows else "0" * 64
    first_ts = str(rows[0]["timestamp"]) if rows else None
    last_ts = str(rows[-1]["timestamp"]) if rows else None

    cp_path = Path(f"{db_path}.checkpoint.json")
    cp_info: dict[str, Any] = {"path": str(cp_path), "exists": cp_path.exists()}

    if cp_path.exists():
        try:
            cp_data = json.loads(cp_path.read_text(encoding="utf-8"))
            if isinstance(cp_data, dict):
                cp_rows = cp_data.get("row_count")
                cp_hash = str(cp_data.get("last_hash", ""))
                cp_signer = str(cp_data.get("signer_public_key", ""))
                cp_info.update(
                    {
                        "row_count": cp_rows,
                        "row_count_matches": cp_rows == row_count,
                        "last_hash_prefix": cp_hash[:12] if cp_hash else "",
                        "last_hash_matches": cp_hash == last_hash,
                        "signer_key_prefix": cp_signer[:12] if cp_signer else "",
                        "signer_matches": len(signers) == 1 and signers[0] == cp_signer,
                        "has_signature": bool(cp_data.get("checkpoint_signature")),
                    }
                )
            else:
                cp_info["error"] = "Checkpoint JSON is not an object."
        except Exception as exc:
            cp_info["error"] = f"Failed to read checkpoint: {exc}"

    return {
        "ledger_path": str(db_path),
        "table": table,
        "row_count": row_count,
        "status_counts": status_counts,
        "distinct_signers": len(signers),
        "signer_key_prefixes": [s[:12] for s in signers],
        "first_timestamp": first_ts,
        "last_timestamp": last_ts,
        "last_hash_prefix": last_hash[:12],
        "checkpoint": cp_info,
        "note": "Metadata only — run 'sentinel verify --ledger <path>' for full crypto check.",
    }


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="inspect_ledger.py",
        description="Read-only metadata inspector for VellumGuard audit ledgers.",
    )
    parser.add_argument("ledger_path", metavar="PATH", help="Path to SQLite ledger file.")
    parser.add_argument("--json", action="store_true", help="Emit JSON output.")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = _build_parser().parse_args(argv)
    try:
        summary = inspect_ledger(Path(args.ledger_path))
    except Exception as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1

    if args.json:
        print(json.dumps(summary, indent=2))
        return 0

    print(f"Ledger:           {summary['ledger_path']}")
    print(f"Table:            {summary['table']}")
    print(f"Rows:             {summary['row_count']}")
    print(f"Statuses:         {summary['status_counts']}")
    print(f"Distinct signers: {summary['distinct_signers']} {summary['signer_key_prefixes']}")
    print(f"Time range:       {summary['first_timestamp']} -> {summary['last_timestamp']}")
    print(f"Last hash:        {summary['last_hash_prefix']}...")
    cp = summary["checkpoint"]
    print(f"Checkpoint:       {cp['path']} (exists={cp['exists']})")
    if cp.get("exists") and "error" not in cp:
        print(
            f"  Matches:        rows={cp['row_count_matches']}, "
            f"last_hash={cp['last_hash_matches']}, "
            f"signer={cp['signer_matches']}, "
            f"has_sig={cp['has_signature']}"
        )
    elif "error" in cp:
        print(f"  Error:          {cp['error']}")
    print(f"Note:             {summary['note']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

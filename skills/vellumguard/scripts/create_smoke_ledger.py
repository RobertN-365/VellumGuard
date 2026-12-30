"""Generate a signed VellumGuard smoke ledger and checkpoint sidecar.

OPTIONAL HELPER: Requires VellumGuard (`sentinel`) and `cryptography` to already
be installed in your environment. This script installs nothing.

Uses a fresh ephemeral Ed25519 key pair (never hardcoded, never written to disk)
so CI pipelines and local tamper drills can run `sentinel verify --ledger <path>`
without needing production signing keys.
"""

from __future__ import annotations

import argparse
import asyncio
import sys
import uuid
from datetime import UTC, datetime
from pathlib import Path

from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from sentinel.crypto import GENESIS_HASH, generate_key_pair, sign_record
from sentinel.ledger import AuditLedger, build_checkpoint_payload
from sentinel.models import ActionStatus, AuditRecord


async def create_smoke_ledger(output_path: Path, row_count: int) -> str:
    """Create a signed ledger with `row_count` records and a signed checkpoint.

    Returns a short prefix of the ephemeral signer public key for logging.
    """
    output_path.parent.mkdir(parents=True, exist_ok=True)
    ledger = AuditLedger(str(output_path))
    await ledger.initialize()

    private_key, public_key = generate_key_pair()
    signer_public_key = public_key.public_bytes(Encoding.Raw, PublicFormat.Raw).hex()
    parent_hash = GENESIS_HASH

    try:
        for idx in range(row_count):
            is_blocked = idx > 0 and idx == row_count - 1
            status = ActionStatus.BLOCKED if is_blocked else ActionStatus.APPROVED
            policy_id = "smoke_block" if is_blocked else "smoke_allow"
            tool_name = "delete_temp" if is_blocked else "read_docs"

            record = AuditRecord(
                record_id=str(uuid.uuid4()),
                request_id=str(uuid.uuid4()),
                tool_name=tool_name,
                masked_arguments={"index": idx, "api_key": "**REDACTED**"},
                agent_id="smoke-test",
                status=status,
                policy_id=policy_id,
                parent_hash=parent_hash,
                record_hash="",
                signature="",
                signer_public_key=signer_public_key,
                timestamp=datetime.now(UTC),
                error_detail=None,
            )
            record_hash = record.compute_hash()
            hashed = record.model_copy(update={"record_hash": record_hash})
            signature = sign_record(hashed, private_key)
            signed = hashed.model_copy(update={"signature": signature})

            await ledger.append(signed)
            parent_hash = signed.record_hash

        total_rows = await ledger.get_row_count()
        last_hash = await ledger.get_last_hash()
        payload = build_checkpoint_payload(
            row_count=total_rows,
            last_hash=last_hash,
            signer_public_key=signer_public_key,
        )
        checkpoint_sig = private_key.sign(payload.encode("utf-8")).hex()
        ledger.write_signed_checkpoint(
            row_count=total_rows,
            last_hash=last_hash,
            signer_public_key=signer_public_key,
            checkpoint_signature=checkpoint_sig,
        )
    finally:
        await ledger.close()

    return str(signer_public_key[:12])


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="create_smoke_ledger.py",
        description="Create a signed VellumGuard smoke ledger + checkpoint sidecar.",
    )
    parser.add_argument(
        "--output",
        required=True,
        metavar="PATH",
        help="Destination path for the SQLite ledger file.",
    )
    parser.add_argument(
        "--rows",
        type=int,
        default=3,
        help="Number of signed records to write (default: 3, minimum: 1).",
    )
    parser.add_argument(
        "--force",
        action="store_true",
        help="Overwrite an existing ledger and checkpoint at --output.",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    args = _build_parser().parse_args(argv)
    if args.rows < 1:
        print("ERROR: --rows must be >= 1.", file=sys.stderr)
        return 1

    output_path = Path(args.output)
    checkpoint_path = Path(f"{output_path}.checkpoint.json")

    if (output_path.exists() or checkpoint_path.exists()) and not args.force:
        print(
            f"ERROR: Destination already exists ({output_path}). Pass --force to overwrite.",
            file=sys.stderr,
        )
        return 1

    if args.force:
        for candidate in (
            output_path,
            checkpoint_path,
            Path(f"{output_path}-wal"),
            Path(f"{output_path}-shm"),
        ):
            if candidate.exists():
                candidate.unlink()

    key_prefix = asyncio.run(create_smoke_ledger(output_path, args.rows))
    print(f"Created smoke ledger: {output_path}")
    print(f"Created checkpoint:   {checkpoint_path}")
    print(f"Rows written:         {args.rows}")
    print(f"Ephemeral key prefix: {key_prefix}... (private key discarded)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

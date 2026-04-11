"""
Sentinel CLI — entry point for the `sentinel` command.

Commands:
    sentinel keygen   — Generate a new Ed25519 key pair and print the hex seed.
    sentinel verify   — Verify the integrity of a Sentinel audit ledger.
"""

from __future__ import annotations

import asyncio

import typer

app = typer.Typer(
    name="sentinel",
    help="Sentinel audit framework CLI.",
    add_completion=False,
)


@app.command()
def keygen() -> None:
    """
    Generate a new Ed25519 signing key pair.

    Prints the hex-encoded 32-byte private key seed to stdout.
    Set the output as the SENTINEL_SIGNING_KEY environment variable.

    WARNING: Keep the private key secret. Never commit it to source control.
    """
    from sentinel.crypto import generate_key_pair

    private_key, public_key = generate_key_pair()

    # Extract the raw 32-byte seed from the private key
    from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, PrivateFormat

    raw_seed = private_key.private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption())
    hex_seed = raw_seed.hex()

    # Public key for reference (e.g. for a verifier service)
    from cryptography.hazmat.primitives.serialization import PublicFormat

    raw_pub = public_key.public_bytes(Encoding.Raw, PublicFormat.Raw)
    hex_pub = raw_pub.hex()

    typer.echo(f"SENTINEL_SIGNING_KEY={hex_seed}")
    typer.echo(f"# Public key (for verifier services): {hex_pub}", err=True)
    typer.echo(
        "# WARNING: Keep the private key secret. "
        "Export it as an environment variable — never hardcode it.",
        err=True,
    )


@app.command()
def verify(
    ledger: str = typer.Option(..., help="Path to the SQLite ledger file to verify."),
) -> None:
    """
    Verify the BLAKE2b hash chain integrity of a Sentinel audit ledger.

    Exits with code 0 on success, 1 on any integrity violation.
    """
    from sentinel.verify_ledger import verify as _verify

    exit_code = asyncio.run(_verify(ledger))
    raise typer.Exit(code=exit_code)


def main() -> None:
    """Entry point registered in pyproject.toml [project.scripts]."""
    app()

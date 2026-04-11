# Contributing to Sentinel

Thank you for your interest in contributing. This guide gets you from zero to a passing CI run.

## Local Setup

```bash
# Clone and enter the repo
git clone https://github.com/your-org/sentinel-guard
cd sentinel-guard

# Install all dependencies (runtime + dev) using uv
uv sync

# Generate a test signing key
uv run sentinel keygen
export SENTINEL_SIGNING_KEY=<paste-output-here>
```

## Running Tests

```bash
# Full suite
uv run pytest

# Just safety logic (adversarial)
uv run pytest tests/test_safety_logic.py -v

# Just ledger integrity
uv run pytest tests/test_ledger_integrity.py -v

# Performance SLO benchmark
uv run pytest tests/test_performance.py -v --benchmark-max-time=10
```

## Code Style

All code must pass the following before opening a PR:

```bash
uv run ruff check .          # Lint
uv run ruff format .         # Format
uv run mypy src/sentinel     # Strict type checking
uv run bandit -r src/sentinel -ll  # Security scan
```

`mypy` is run with `strict = true`. Avoid `Any` unless unavoidable; if you must use it, add a `# type: ignore[misc]` comment explaining why.

## PR Requirements

1. **All CI steps must pass** — see `.github/workflows/ci.yml` for the full list.
2. **Safety-touching changes require an adversarial test** — if your PR modifies `gatekeeper.py`, `ledger.py`, `policy.py`, `crypto.py`, or `masking.py`, add or update a test in `tests/test_safety_logic.py` that attempts to break the guarantee your change affects.
3. **No `eval()` or `exec()`** — prohibited without exception.
4. **No hardcoded secrets** — all key material via environment variables only.
5. **Performance SLO** — changes must not push the gate mean latency above 5ms (enforced by `test_performance.py`).

## Security Issues

Do not open a public issue for security vulnerabilities. See [SECURITY.md](SECURITY.md) for the responsible disclosure process.

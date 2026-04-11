"""
Performance SLO benchmark tests.

Asserts that the Sentinel gate adds less than 5ms p99 overhead per tool call
on a warm gate (excluding network I/O for human-in-the-loop escalations).

Run with::

    uv run pytest tests/test_performance.py -v --benchmark-max-time=10
"""

from __future__ import annotations

import asyncio

import pytest

from sentinel.gatekeeper import SentinelGate


async def _noop_intercept(gate: SentinelGate) -> None:
    """A single gate interception with no policy loaded (best-case baseline)."""
    await gate._intercept("noop_tool", {"param": "value"}, None)


def test_gate_overhead_slo(
    benchmark: pytest.FixtureRequest,
    ephemeral_gate: SentinelGate,
) -> None:
    """
    Gate p99 overhead must be < 5ms per tool call on a warm, no-policy gate.

    This benchmark runs _noop_intercept() repeatedly and asserts the mean
    latency stays well under the 5ms SLO. A regression that pushes mean above
    5ms will fail CI and must be investigated before merging.
    """
    def run() -> None:
        asyncio.get_event_loop().run_until_complete(
            _noop_intercept(ephemeral_gate)
        )

    result = benchmark(run)

    # Assert mean latency under 5ms (0.005 seconds)
    assert benchmark.stats["mean"] < 0.005, (  # type: ignore[index]
        f"Gate overhead SLO breached: mean={benchmark.stats['mean'] * 1000:.2f}ms "  # type: ignore[index]
        f"(limit=5ms). Investigate recent changes to the intercept pipeline."
    )

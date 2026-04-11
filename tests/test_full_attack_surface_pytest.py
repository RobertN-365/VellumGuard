"""Pytest wrappers for full attack-surface scenarios.

Keeps the standalone audit script for demos while exposing each scenario
as an individual CI test case.
"""

from __future__ import annotations

import importlib.util
import sys
from collections.abc import Awaitable, Callable
from pathlib import Path

import pytest

ScenarioRunner = Callable[[], Awaitable[object]]

_AUDIT_PATH = Path(__file__).with_name("full_attack_surface_audit.py")
_SPEC = importlib.util.spec_from_file_location("full_attack_surface_audit", _AUDIT_PATH)
if _SPEC is None or _SPEC.loader is None:
    raise RuntimeError(f"Could not load audit module from {_AUDIT_PATH}")
_AUDIT = importlib.util.module_from_spec(_SPEC)
sys.modules[_SPEC.name] = _AUDIT
_SPEC.loader.exec_module(_AUDIT)


SCENARIOS: list[tuple[str, ScenarioRunner]] = [
    ("checkpoint_tamper", _AUDIT.test_1_checkpoint_tamper),
    ("checkpoint_replay", _AUDIT.test_2_checkpoint_replay),
    ("match_both_local_bypass", _AUDIT.test_3_match_both_local_bypass),
    ("missing_checkpoint", _AUDIT.test_4_missing_checkpoint),
    ("partial_write_crash_state", _AUDIT.test_5_partial_write_crash_state),
    ("concurrency_race", _AUDIT.test_6_concurrency_race),
    ("timestamp_weirdness", _AUDIT.test_7_timestamp_weirdness),
    ("large_payload_stress", _AUDIT.test_8_large_payload_stress),
    (
        "unicode_canonicalization_tamper",
        _AUDIT.test_9_unicode_canonicalization_tamper,
    ),
    ("signature_edge_case", _AUDIT.test_10_signature_edge_case),
    ("schema_drift_old_table", _AUDIT.test_11_schema_drift_old_table),
    ("sqlite_file_corruption", _AUDIT.test_12_sqlite_file_corruption),
    ("policy_bypass_behavior", _AUDIT.test_13_policy_bypass_behavior),
    ("log_injection_payload", _AUDIT.test_14_log_injection_payload),
    (
        "sustained_attack_performance",
        _AUDIT.test_15_sustained_attack_performance,
    ),
]


@pytest.mark.asyncio
@pytest.mark.parametrize("name,runner", SCENARIOS, ids=[name for name, _ in SCENARIOS])
async def test_attack_surface_scenario(
    name: str,
    runner: ScenarioRunner,
    tmp_path: Path,
) -> None:
    scenario_dir = tmp_path / name
    scenario_dir.mkdir(parents=True, exist_ok=True)
    _AUDIT.TMP_DIR = scenario_dir
    result = await runner()
    assert getattr(result, "passed", False), f"{name} failed: {getattr(result, 'details', '')}"

"""
Sentinel — cryptographically signed audit & safety layer for AI Agents.

Public API::

    from sentinel import SentinelGate
    from sentinel import (
        SentinelError,
        SafetyViolation,
        PolicyViolation,
        LedgerCorruptionError,
        SchemaValidationError,
        KeyLoadError,
    )
"""

from sentinel.exceptions import (
    KeyLoadError,
    LedgerCorruptionError,
    PolicyViolation,
    SafetyViolation,
    SchemaValidationError,
    SentinelError,
    TamperAlert,
)
from sentinel.gatekeeper import SentinelGate

__all__ = [
    "SentinelGate",
    "SentinelError",
    "SafetyViolation",
    "PolicyViolation",
    "LedgerCorruptionError",
    "TamperAlert",
    "SchemaValidationError",
    "KeyLoadError",
]

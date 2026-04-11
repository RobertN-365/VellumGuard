"""
Sensitive data masking for Sentinel audit records.

Provides mask_arguments() which recursively replaces sensitive values
with "**REDACTED**" before any data is written to the ledger or logs.
The original dict is never mutated.
"""

from __future__ import annotations

import copy
import re
from typing import Any, cast

from pydantic import SecretStr

# Case-insensitive pattern matching common sensitive key names.
# Any dict key matching this pattern will have its value redacted.
_SENSITIVE_PATTERN: re.Pattern[str] = re.compile(
    r"(key|token|secret|password|credential|auth)", re.IGNORECASE
)


def mask_arguments(arguments: dict[str, Any]) -> dict[str, Any]:
    """
    Return a deep copy of *arguments* with all sensitive values replaced.

    Sensitive values are identified by:
    - Dict keys matching _SENSITIVE_PATTERN (case-insensitive)
    - Pydantic SecretStr instances (regardless of key name)

    The original dict is never mutated. Recursion handles nested dicts
    and lists at any depth.

    Args:
        arguments: The raw tool-call arguments from an ActionRequest.

    Returns:
        A new dict safe for storage in an AuditRecord.
    """
    return cast(dict[str, Any], _mask_value(copy.deepcopy(arguments)))


def _mask_value(value: Any) -> Any:
    """
    Recursively mask sensitive values.

    - SecretStr → "**REDACTED**"
    - dict → recurse over key/value pairs; redact if key is sensitive
    - list → recurse over each element
    - all other types → returned unchanged
    """
    if isinstance(value, SecretStr):
        return "**REDACTED**"

    if isinstance(value, dict):
        result: dict[str, Any] = {}
        for k, v in value.items():
            if isinstance(k, str) and _SENSITIVE_PATTERN.search(k):
                result[k] = "**REDACTED**"
            else:
                result[k] = _mask_value(v)
        return result

    if isinstance(value, list):
        return [_mask_value(item) for item in value]

    return value

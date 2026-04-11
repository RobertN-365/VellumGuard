"""
Sentinel exception taxonomy.

All exceptions inherit from SentinelError.
Every message includes the relevant context and a remediation hint.
"""

from __future__ import annotations


class SentinelError(Exception):
    """Base class for all Sentinel exceptions."""


class SafetyViolation(SentinelError):
    """
    Raised when the gate itself fails and must block defensively.

    This is the fail-safe: if anything inside the safety layer breaks,
    the action is blocked rather than allowed through.
    """

    def __init__(
        self,
        detail: str,
        recommendation: str = (
            "Check Sentinel logs for the root cause, fix the underlying issue, "
            "then re-run the blocked action."
        ),
    ) -> None:
        super().__init__(
            f"Gate encountered an internal error: {detail}. "
            f"Action blocked (fail-safe). Recommendation: {recommendation}"
        )
        self.detail = detail
        self.recommendation = recommendation


class PolicyViolation(SentinelError):
    """
    Raised when a BLOCK policy is matched for a tool call.

    Includes the policy ID, tool name, human-readable description, and
    the policy file to update to change the behaviour.
    """

    def __init__(
        self,
        policy_id: str,
        tool_name: str,
        description: str,
        policy_file: str = "policies/defaults.yaml",
    ) -> None:
        super().__init__(
            f"Policy '{policy_id}' blocked '{tool_name}': {description}. "
            f"To allow this action, update the policy in {policy_file}."
        )
        self.policy_id = policy_id
        self.tool_name = tool_name
        self.description = description
        self.policy_file = policy_file


class LedgerCorruptionError(SentinelError):
    """
    Raised when hash chain verification detects a broken link in the ledger.

    Signals that the audit trail has been tampered with or corrupted.
    """

    def __init__(self, record_id: str, expected: str, actual: str) -> None:
        super().__init__(
            f"Integrity violation at record '{record_id}': "
            f"expected hash '{expected}', got '{actual}'. "
            "The audit ledger may have been tampered with."
        )
        self.record_id = record_id
        self.expected = expected
        self.actual = actual


class TamperAlert(LedgerCorruptionError):
    """
    Raised by offline verification when a ledger row fails integrity checks.

    This is a specific signal for tampering detection workflows.
    """


class SchemaValidationError(SentinelError):
    """
    Raised when an ActionRequest fails Pydantic validation.

    Indicates the tool was called with malformed or missing arguments.
    """

    def __init__(self, tool_name: str, pydantic_errors: str) -> None:
        super().__init__(
            f"Tool '{tool_name}' called with invalid arguments: {pydantic_errors}"
        )
        self.tool_name = tool_name
        self.pydantic_errors = pydantic_errors


class KeyLoadError(SentinelError):
    """
    Raised when the Ed25519 signing key cannot be loaded from the environment.

    Provides an actionable remediation hint pointing to 'sentinel keygen'.
    """

    def __init__(self, env_var: str) -> None:
        super().__init__(
            f"Could not load signing key from environment variable '{env_var}'. "
            "Run 'sentinel keygen' to generate a key, then set the variable: "
            f"export {env_var}=<hex-seed>"
        )
        self.env_var = env_var

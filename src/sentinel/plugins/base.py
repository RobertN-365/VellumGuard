"""
SentinelPlugin protocol — the interface all Sentinel plugins must implement.

First-party plugins (e.g. SentinelSlack, SentinelPostgres) ship as separate
installable packages and must not be bundled inside the core sentinel-guard
distribution.

Register a plugin on the gate with::

    gate.register_plugin(MyPlugin())

All hook methods are called with exceptions caught and logged. A plugin
failure never blocks or alters the gate's outcome.
"""

from __future__ import annotations

from typing import Protocol, runtime_checkable

from sentinel.models import ActionRequest, AuditRecord, PendingApproval


@runtime_checkable
class SentinelPlugin(Protocol):
    """
    Protocol that every Sentinel plugin must satisfy.

    Implement any subset of these hooks. If a hook is not relevant to your
    plugin, provide a no-op implementation (``async def on_intercept(...): ...``).
    """

    async def on_intercept(self, action: ActionRequest) -> None:
        """
        Called immediately after interception, before policy evaluation.

        Use this hook for pre-execution observability (e.g. metrics, traces).
        Raising an exception here will be caught and logged; the gate proceeds.

        Args:
            action: The intercepted ActionRequest (arguments not yet masked).
        """
        ...

    async def on_approve(self, record: AuditRecord) -> None:
        """
        Called after an action is approved and written to the ledger.

        Use this hook for success notifications or downstream event publishing.

        Args:
            record: The fully-signed, committed AuditRecord.
        """
        ...

    async def on_block(self, record: AuditRecord, reason: str) -> None:
        """
        Called after an action is blocked by a policy.

        Use this hook for alerting (e.g. PagerDuty, Slack) on policy violations.

        Args:
            record: The AuditRecord for the blocked action.
            reason: The human-readable block reason from the matched policy.
        """
        ...

    async def on_escalate(self, approval: PendingApproval) -> None:
        """
        Called when an action is escalated for human-in-the-loop approval.

        Use this hook to send rich notifications (e.g. Slack messages with
        approve/block buttons) in addition to the webhook POST.

        Args:
            approval: The PendingApproval record awaiting human resolution.
        """
        ...

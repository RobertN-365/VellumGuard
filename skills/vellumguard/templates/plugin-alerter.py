"""Minimal SentinelPlugin template for observing VellumGuard gate events.

IMPORTANT:
    `on_intercept` receives the *unmasked* ActionRequest before policy
    evaluation and argument redaction. Never log raw `action.arguments`
    from `on_intercept` to external sinks.
    `on_approve` and `on_block` receive the masked, signed AuditRecord.
"""

from __future__ import annotations

import logging

from sentinel.models import ActionRequest, AuditRecord, PendingApproval

logger = logging.getLogger(__name__)


class AuditEventObserver:
    """Example SentinelPlugin implementation.

    Register with:
        gate.register_plugin(AuditEventObserver())
    """

    async def on_intercept(self, action: ActionRequest) -> None:
        """Observe interception metadata without logging raw arguments."""
        logger.info(
            "Intercepted tool=%s agent=%s request_id=%s",
            action.tool_name,
            action.agent_id,
            action.request_id,
        )

    async def on_approve(self, record: AuditRecord) -> None:
        """Observe approved actions using the masked, signed AuditRecord."""
        logger.info(
            "Approved tool=%s policy=%s record_id=%s",
            record.tool_name,
            record.policy_id,
            record.record_id,
        )

    async def on_block(self, record: AuditRecord, reason: str) -> None:
        """Alert on blocked actions using the masked AuditRecord."""
        logger.warning(
            "Blocked tool=%s policy=%s record_id=%s reason=%s",
            record.tool_name,
            record.policy_id,
            record.record_id,
            reason,
        )

    async def on_escalate(self, approval: PendingApproval) -> None:
        """Notify operators about escalated actions without raw argument dumps."""
        logger.warning(
            "Escalated tool=%s agent=%s approval_id=%s expires_at=%s",
            approval.request.tool_name,
            approval.request.agent_id,
            approval.approval_id,
            approval.expires_at.isoformat(),
        )

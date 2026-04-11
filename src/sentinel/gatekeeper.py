"""
SentinelGate — the core interception and authorization engine.

Wraps agent tools with a decorator or async context manager that:
1. Intercepts the tool call and builds an ActionRequest.
2. Masks sensitive arguments via masking.mask_arguments().
3. Evaluates the request against all loaded PolicyRules.
4. Writes a signed, chained AuditRecord to the ledger.
5. Raises PolicyViolation (BLOCK) or SafetyViolation (internal error).
6. Supports optional human-in-the-loop escalation via webhook.

The gate transparently handles both sync and async tool functions.
"""

from __future__ import annotations

import asyncio
import concurrent.futures
import functools
import inspect
import uuid
from collections.abc import AsyncIterator, Callable
from contextlib import asynccontextmanager
from datetime import UTC, datetime, timedelta
from typing import Any, ParamSpec, TypeVar, cast

import httpx
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from loguru import logger
from pydantic import ValidationError

from sentinel.crypto import load_private_key, sign_record
from sentinel.exceptions import (
    PolicyViolation,
    SafetyViolation,
    SchemaValidationError,
)
from sentinel.ledger import AuditLedger, build_checkpoint_payload
from sentinel.masking import mask_arguments
from sentinel.models import (
    ActionRequest,
    ActionStatus,
    AuditRecord,
    PendingApproval,
    PolicyEffect,
    SentinelConfig,
)
from sentinel.plugins.base import SentinelPlugin
from sentinel.policy import PolicyEngine

try:
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
except ImportError as exc:  # pragma: no cover
    raise ImportError("cryptography package is required") from exc

P = ParamSpec("P")
R = TypeVar("R")

_WEBHOOK_TIMEOUT_SECONDS = 10.0


class SentinelGate:
    """
    The Sentinel interception gate.

    Instantiate via the factory classmethod in production::

        gate = SentinelGate.from_env(agent_id="my-agent", policy_files=["policies/defaults.yaml"])

    In tests, pass a pre-generated key directly::

        private_key, _ = generate_key_pair()
        gate = SentinelGate(config=SentinelConfig(agent_id="test"), private_key=private_key)
        await gate._ledger.initialize()
    """

    def __init__(
        self,
        config: SentinelConfig,
        private_key: Ed25519PrivateKey,
        plugins: list[SentinelPlugin] | None = None,
    ) -> None:
        self._config = config
        self._private_key = private_key
        self._plugins: list[SentinelPlugin] = list(plugins or [])
        self._ledger = AuditLedger(config.ledger_path)
        self._write_lock = asyncio.Lock()
        self._policy_engine = PolicyEngine()
        for path in config.policy_files:
            self._policy_engine.load_from_yaml(path)

    @classmethod
    def from_env(
        cls,
        agent_id: str,
        policy_files: list[str] | None = None,
        **config_kwargs: Any,
    ) -> SentinelGate:
        """
        Construct a SentinelGate by loading the signing key from environment.

        This is the only production-safe instantiation path.  The key is read
        from the environment variable named in SentinelConfig.signing_key_env_var
        (default: SENTINEL_SIGNING_KEY).

        Args:
            agent_id: Unique identifier for this agent.
            policy_files: List of YAML policy file paths to load.
            **config_kwargs: Additional SentinelConfig keyword arguments.

        Raises:
            KeyLoadError: If the signing key environment variable is missing or invalid.
        """
        config = SentinelConfig(
            agent_id=agent_id,
            policy_files=policy_files or [],
            **config_kwargs,
        )
        private_key = load_private_key(config.signing_key_env_var)
        return cls(config=config, private_key=private_key)

    def register_plugin(self, plugin: SentinelPlugin) -> None:
        """Register a plugin to receive lifecycle hook callbacks."""
        self._plugins.append(plugin)

    def protect(
        self, policy: str | None = None
    ) -> Callable[[Callable[P, R]], Callable[P, R]]:
        """
        Decorator that wraps a tool function with Sentinel interception.

        Transparently handles both sync and async functions.  The wrapped
        function's signature, docstring, and __name__ are preserved.

        Args:
            policy: Optional policy_id hint (currently used for logging context).

        Returns:
            A decorator that wraps the target function.

        Raises:
            PolicyViolation: If a BLOCK policy is matched.
            SafetyViolation: If the gate encounters an internal error.
        """
        def decorator(fn: Callable[P, R]) -> Callable[P, R]:
            if inspect.iscoroutinefunction(fn):
                @functools.wraps(fn)
                async def async_wrapper(*args: P.args, **kwargs: P.kwargs) -> R:
                    await self._intercept(fn.__name__, dict(kwargs), policy)
                    return cast(R, await fn(*args, **kwargs))
                return cast(Callable[P, R], async_wrapper)
            else:
                @functools.wraps(fn)
                def sync_wrapper(*args: P.args, **kwargs: P.kwargs) -> R:
                    # Run the async intercept in a dedicated thread to avoid
                    # conflicts with any running event loop (e.g., test harnesses).
                    with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
                        future = pool.submit(
                            asyncio.run,
                            self._intercept(fn.__name__, dict(kwargs), policy),
                        )
                        future.result()
                    return fn(*args, **kwargs)
                return cast(Callable[P, R], sync_wrapper)
        return cast(Callable[[Callable[P, R]], Callable[P, R]], decorator)

    @asynccontextmanager
    async def scope(
        self, tool_name: str, arguments: dict[str, Any]
    ) -> AsyncIterator[None]:
        """
        Async context manager that intercepts a tool call before the body runs.

        Usage::

            async with gate.scope(tool_name="write_file", arguments={"path": "/tmp/out.txt"}):
                write_file(path="/tmp/out.txt")

        Raises:
            PolicyViolation: If a BLOCK policy is matched.
            SafetyViolation: If the gate encounters an internal error.
        """
        try:
            await self._intercept(tool_name, arguments, None)
            yield
        except (PolicyViolation, SafetyViolation):
            raise
        except Exception as exc:
            raise SafetyViolation(str(exc)) from exc

    # ------------------------------------------------------------------
    # Internal pipeline
    # ------------------------------------------------------------------

    async def _intercept(
        self,
        tool_name: str,
        arguments: dict[str, Any],
        policy_hint: str | None,
    ) -> None:
        """
        Core interception pipeline. Any unhandled exception triggers SafetyViolation.

        Steps:
        1. Build ActionRequest (Pydantic validation).
        2. Mask sensitive arguments.
        3. Notify plugins: on_intercept.
        4. Evaluate policy.
        5. Retrieve parent_hash from ledger.
        6. Branch: ESCALATE → human approval loop; BLOCK → write + raise; ALLOW → write.
        """
        try:
            # 1. Validate the action
            try:
                action = ActionRequest(
                    tool_name=tool_name,
                    arguments=arguments,
                    agent_id=self._config.agent_id,
                )
            except ValidationError as exc:
                raise SchemaValidationError(tool_name, str(exc)) from exc

            # 2. Mask before any logging or storage
            masked = mask_arguments(action.arguments)

            # 3. Plugin: on_intercept (called with un-masked action for hook context)
            await self._run_plugin_hook("on_intercept", action)

            # 4. Policy evaluation
            effect, rule = self._policy_engine.evaluate(action)

            # 6. Branch
            if effect == PolicyEffect.ESCALATE and rule is not None:
                await self._handle_human_approval(action, masked, rule)

            elif effect == PolicyEffect.BLOCK and rule is not None:
                record = await self._write_record(
                    action, masked, ActionStatus.BLOCKED, rule.policy_id
                )
                await self._run_plugin_hook("on_block", record, rule.description)
                raise PolicyViolation(
                    policy_id=rule.policy_id,
                    tool_name=tool_name,
                    description=rule.description,
                )

            else:
                # ALLOW (rule may be None if no policies loaded / default_allow)
                policy_id = rule.policy_id if rule else None
                record = await self._write_record(
                    action, masked, ActionStatus.APPROVED, policy_id
                )
                await self._run_plugin_hook("on_approve", record)

        except (PolicyViolation, SafetyViolation, SchemaValidationError):
            # Re-raise domain exceptions as-is
            raise
        except Exception as exc:
            # Fail-safe: any unexpected error blocks the action
            raise SafetyViolation(str(exc)) from exc

    async def _handle_human_approval(
        self,
        action: ActionRequest,
        masked: dict[str, Any],
        rule: Any,
    ) -> None:
        """
        Implement the human-in-the-loop approval loop.

        POSTs a webhook, polls for resolution, and defaults to BLOCK on timeout.
        Writes a resolution AuditRecord with agent_id="human".
        """
        webhook_url = self._config.human_approval_webhook
        if not webhook_url:
            # No webhook configured; treat escalation as a block.
            record = await self._write_record(
                action, masked, ActionStatus.BLOCKED, rule.policy_id
            )
            await self._run_plugin_hook("on_block", record, rule.description)
            raise PolicyViolation(
                policy_id=rule.policy_id,
                tool_name=action.tool_name,
                description=(
                    f"{rule.description} (escalated but no webhook configured — blocked)"
                ),
            )

        timeout_secs = self._config.human_approval_timeout_seconds
        expires_at = datetime.now(UTC) + timedelta(seconds=timeout_secs)

        # Build the pending approval record
        # We use a placeholder record_id for the audit trail linkage
        placeholder_record_id = str(uuid.uuid4())

        approval = PendingApproval(
            record_id=placeholder_record_id,
            request=action,
            webhook_url=webhook_url,
            expires_at=expires_at,
        )

        # Notify plugins
        await self._run_plugin_hook("on_escalate", approval)

        # POST the webhook
        payload = {
            "approval_id": approval.approval_id,
            "tool_name": action.tool_name,
            "masked_arguments": masked,
            "agent_id": action.agent_id,
            "expires_at": expires_at.isoformat(),
            "approve_url": f"{webhook_url}/approve/{approval.approval_id}",
            "block_url": f"{webhook_url}/block/{approval.approval_id}",
        }
        try:
            async with httpx.AsyncClient(timeout=_WEBHOOK_TIMEOUT_SECONDS) as client:
                await client.post(webhook_url, json=payload)
        except Exception as exc:
            logger.warning(f"Webhook POST failed: {exc} — proceeding with polling")

        # Poll for resolution (simple in-process flag; production would use DB polling)
        while not approval.resolved:
            if datetime.now(UTC) >= expires_at:
                # Timeout: fail-safe to BLOCK
                approval = approval.model_copy(
                    update={"resolved": True, "resolution": ActionStatus.BLOCKED}
                )
                break
            await asyncio.sleep(1)

        final_status = approval.resolution or ActionStatus.BLOCKED

        # Write the human decision as its own AuditRecord
        human_action = ActionRequest(
            tool_name=action.tool_name,
            arguments={},
            agent_id="human",
        )
        human_masked: dict[str, Any] = {
            "approval_id": approval.approval_id,
            "resolution": final_status.value,
        }
        record = await self._write_record(
            human_action, human_masked, final_status, rule.policy_id
        )

        if final_status == ActionStatus.BLOCKED:
            await self._run_plugin_hook("on_block", record, "Human approver blocked action")
            raise PolicyViolation(
                policy_id=rule.policy_id,
                tool_name=action.tool_name,
                description="Action blocked by human approver (or approval timed out).",
            )
        else:
            await self._run_plugin_hook("on_approve", record)

    async def _write_record(
        self,
        action: ActionRequest,
        masked: dict[str, Any],
        status: ActionStatus,
        policy_id: str | None,
    ) -> AuditRecord:
        """
        Build, hash, sign, and persist an AuditRecord.

        Steps:
        1. Construct with parent_hash (record_hash and signature empty).
        2. Compute record_hash via AuditRecord.compute_hash().
        3. Sign record_hash with Ed25519 private key.
        4. Rebuild the frozen model with both fields set.
        5. Append to ledger.
        6. Emit structured log entry.

        Returns:
            The final, fully-populated, persisted AuditRecord.
        """
        async with self._write_lock:
            parent_hash = await self._ledger.get_last_hash()

            # Step 1: initial record without hash/signature
            base = AuditRecord(
                request_id=action.request_id,
                tool_name=action.tool_name,
                masked_arguments=masked,
                agent_id=action.agent_id,
                status=status,
                policy_id=policy_id,
                parent_hash=parent_hash,
                timestamp=action.timestamp,
            )

            # Step 2: compute hash
            record_hash = base.compute_hash()
            hashed = base.model_copy(update={"record_hash": record_hash})

            # Step 3: sign
            signature = sign_record(hashed, self._private_key)
            public_key_hex = self._private_key.public_key().public_bytes(
                Encoding.Raw,
                PublicFormat.Raw,
            ).hex()
            signed = hashed.model_copy(
                update={
                    "signature": signature,
                    "signer_public_key": public_key_hex,
                }
            )

            # Step 4: persist
            await self._ledger.append(signed)

            # Step 5: write signed checkpoint anchor
            row_count = await self._ledger.get_row_count()
            checkpoint_payload = build_checkpoint_payload(
                row_count=row_count,
                last_hash=signed.record_hash,
                signer_public_key=public_key_hex,
            )
            checkpoint_signature = self._private_key.sign(
                checkpoint_payload.encode("utf-8")
            ).hex()
            self._ledger.write_signed_checkpoint(
                row_count=row_count,
                last_hash=signed.record_hash,
                signer_public_key=public_key_hex,
                checkpoint_signature=checkpoint_signature,
            )

        # Step 6: structured log
        logger.bind(
            record_id=signed.record_id,
            tool_name=signed.tool_name,
            status=signed.status.value,
            policy_id=signed.policy_id,
        ).info("Action recorded")

        return signed

    async def _run_plugin_hook(self, hook_name: str, /, *args: Any) -> None:
        """
        Invoke a named hook on all registered plugins.

        Catches and logs all plugin exceptions — a plugin failure must never
        propagate to the caller or alter the gate outcome.
        """
        for plugin in self._plugins:
            try:
                await getattr(plugin, hook_name)(*args)
            except Exception as exc:
                logger.warning(
                    f"Plugin {plugin.__class__.__name__}.{hook_name} raised: {exc}"
                )

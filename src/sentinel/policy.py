"""
Policy engine for Sentinel.

Loads PolicyRule objects from YAML files and evaluates them against
an ActionRequest to determine whether to ALLOW, BLOCK, or ESCALATE.

Rules are evaluated in descending priority order. The first rule whose
conditions ALL match (AND logic) determines the outcome.
"""

from __future__ import annotations

import re
from typing import Any

import yaml
from loguru import logger

from sentinel.models import ActionRequest, PolicyCondition, PolicyEffect, PolicyRule


class PolicyEngine:
    """
    Evaluates intercepted actions against a prioritised set of PolicyRules.

    Usage::

        engine = PolicyEngine()
        engine.load_from_yaml("policies/defaults.yaml")
        effect, rule = engine.evaluate(action_request)
    """

    def __init__(self) -> None:
        self._rules: list[PolicyRule] = []
        self._regex_cache: dict[str, re.Pattern[str]] = {}

    def load_from_yaml(self, path: str) -> None:
        """
        Load and validate PolicyRule objects from a YAML file.

        Rules from multiple files are merged into a single sorted list.
        The list is re-sorted after each load (descending priority).

        Args:
            path: Path to a YAML file containing a list of policy rule dicts.

        Raises:
            FileNotFoundError: If the path does not exist.
            ValueError: If a rule fails Pydantic validation.
        """
        with open(path) as fh:
            raw_rules: list[dict[str, Any]] = yaml.safe_load(fh)

        for item in raw_rules:
            rule = PolicyRule.model_validate(item)
            self._rules.append(rule)

        # Stable sort: highest priority first, then original order for ties.
        self._rules.sort(key=lambda r: r.priority, reverse=True)
        logger.debug(f"Loaded {len(raw_rules)} policies from {path}")

    def evaluate(
        self, action: ActionRequest
    ) -> tuple[PolicyEffect, PolicyRule | None]:
        """
        Evaluate an ActionRequest against all loaded rules.

        Iterates rules in descending priority order. Returns the effect of
        the first rule whose conditions all match. If no rule matches,
        defaults to ALLOW (caller may override this with a catch-all rule).

        Args:
            action: The intercepted ActionRequest to evaluate.

        Returns:
            A tuple of (PolicyEffect, matching PolicyRule or None).
        """
        for rule in self._rules:
            if self._rule_matches(action, rule):
                logger.bind(
                    policy_id=rule.policy_id,
                    tool_name=action.tool_name,
                    effect=rule.effect.value,
                ).debug("Policy matched")
                return rule.effect, rule

        return PolicyEffect.ALLOW, None

    def _rule_matches(self, action: ActionRequest, rule: PolicyRule) -> bool:
        """Return True only if every condition in the rule matches (AND logic)."""
        if not rule.conditions:
            # A rule with no conditions is a catch-all — always matches.
            return True
        return all(
            self._condition_matches(action, cond) for cond in rule.conditions
        )

    def _condition_matches(
        self, action: ActionRequest, condition: PolicyCondition
    ) -> bool:
        """Resolve the field path and test it against the condition."""
        value = self._resolve_field(action, condition.field)
        return self._matches_condition(value, condition)

    def _resolve_field(self, action: ActionRequest, field_path: str) -> Any:
        """
        Resolve a dot-separated field path against the ActionRequest.

        Supports top-level fields ("tool_name", "agent_id") and nested
        argument lookups ("arguments.url", "arguments.config.endpoint").

        Returns None if any segment of the path is missing — never raises.
        """
        parts = field_path.split(".")
        if parts[0] == "arguments":
            current: Any = action.arguments
            for part in parts[1:]:
                if not isinstance(current, dict):
                    return None
                current = current.get(part)
            return current

        # Top-level ActionRequest fields
        return getattr(action, parts[0], None)

    def _matches_condition(
        self, value: Any, condition: PolicyCondition
    ) -> bool:
        """
        Test a resolved field value against a PolicyCondition.

        Operators:
            eq        — exact equality
            neq       — inequality
            contains  — condition.value is a substring of str(value)
            matches   — regex search (pattern cached for performance)
            in        — value is a member of condition.value list
            gt        — numeric greater-than
            lt        — numeric less-than

        Unknown operators log a warning and return False (fail-safe).
        """
        op = condition.operator

        if op == "eq":
            return bool(value == condition.value)

        if op == "neq":
            return bool(value != condition.value)

        if op == "contains":
            return str(condition.value) in str(value)

        if op == "matches":
            pattern_str = str(condition.value)
            if pattern_str not in self._regex_cache:
                self._regex_cache[pattern_str] = re.compile(pattern_str)
            return bool(self._regex_cache[pattern_str].search(str(value)))

        if op == "in":
            return bool(value in condition.value)

        if op == "gt":
            try:
                return bool(float(value) > float(condition.value))
            except (TypeError, ValueError):
                return False

        if op == "lt":
            try:
                return bool(float(value) < float(condition.value))
            except (TypeError, ValueError):
                return False

        logger.warning(
            f"Unknown policy operator '{op}' — treating as non-match (fail-safe)."
        )
        return False

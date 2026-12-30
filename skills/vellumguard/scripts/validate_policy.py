"""Offline validator for VellumGuard declarative YAML policy files.

Checks YAML syntax, schema fields, valid effects and operators, regex
compilation, duplicate policy IDs, priority collisions, shadowed rules, and
missing catch-all rules (important because PolicyEngine defaults to ALLOW
when no rule matches).

Exit codes:
    0 — Valid (no errors; and no warnings when --strict is set).
    1 — Validation error(s), or warning(s) with --strict.
"""

from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path
from typing import Any

import yaml

VALID_EFFECTS: frozenset[str] = frozenset({"allow", "block", "escalate"})
VALID_OPERATORS: frozenset[str] = frozenset({"eq", "neq", "contains", "matches", "in", "gt", "lt"})
REQUIRED_RULE_KEYS: tuple[str, ...] = ("policy_id", "description", "effect", "conditions")


def _validate_condition(
    cond: Any,
    rule_label: str,
    idx: int,
    errors: list[str],
    warnings: list[str],
) -> None:
    if not isinstance(cond, dict):
        errors.append(f"{rule_label} condition[{idx}]: must be a mapping.")
        return

    field = cond.get("field")
    if not isinstance(field, str) or not field.strip():
        errors.append(f"{rule_label} condition[{idx}]: 'field' must be a non-empty string.")

    op = cond.get("operator")
    if not isinstance(op, str) or op not in VALID_OPERATORS:
        allowed = ", ".join(sorted(VALID_OPERATORS))
        errors.append(
            f"{rule_label} condition[{idx}]: invalid operator {op!r} (expected one of: {allowed})."
        )
        return

    if "value" not in cond:
        errors.append(f"{rule_label} condition[{idx}]: missing required key 'value'.")
        return

    value = cond["value"]
    if op == "matches":
        pattern = str(value)
        try:
            re.compile(pattern)
        except re.error as exc:
            errors.append(f"{rule_label} condition[{idx}]: invalid regex {pattern!r} ({exc}).")
        if not pattern.startswith("^") and isinstance(field, str) and field.endswith("url"):
            warnings.append(
                f"{rule_label} condition[{idx}]: URL regex {pattern!r} is not anchored with '^' "
                "(PolicyEngine uses re.search)."
            )
    elif op == "in" and not isinstance(value, (list, tuple, set, str)):
        errors.append(
            f"{rule_label} condition[{idx}]: operator 'in' expects a list/sequence value."
        )
    elif op in {"gt", "lt"}:
        try:
            float(value)
        except (TypeError, ValueError):
            errors.append(
                f"{rule_label} condition[{idx}]: operator '{op}' expects a numeric value, "
                f"got {value!r}."
            )


def validate_policy_file(path: Path) -> tuple[list[str], list[str]]:
    """Validate a VellumGuard YAML policy file and return (errors, warnings)."""
    errors: list[str] = []
    warnings: list[str] = []

    if not path.exists():
        return [f"Policy file not found: {path}"], []

    try:
        raw_text = path.read_text(encoding="utf-8")
        data = yaml.safe_load(raw_text)
    except Exception as exc:
        return [f"Failed to parse YAML '{path}': {exc}"], []

    if not isinstance(data, list) or not data:
        return [f"Policy file '{path}' must contain a non-empty YAML list of rules."], []

    seen_ids: set[str] = set()
    parsed_rules: list[tuple[int, str, bool]] = []  # (priority, label, is_catch_all)
    priorities: dict[int, list[str]] = {}

    for i, item in enumerate(data):
        if not isinstance(item, dict):
            errors.append(f"Rule[{i}]: must be a mapping.")
            continue

        pid = item.get("policy_id")
        label = f"Rule[{i}] ({pid!r})" if isinstance(pid, str) and pid else f"Rule[{i}]"

        for key in REQUIRED_RULE_KEYS:
            if key not in item:
                errors.append(f"{label}: missing required key '{key}'.")

        if isinstance(pid, str) and pid.strip():
            if pid in seen_ids:
                errors.append(f"{label}: duplicate policy_id '{pid}'.")
            seen_ids.add(pid)
        else:
            errors.append(f"{label}: 'policy_id' must be a non-empty string.")

        desc = item.get("description")
        if "description" in item and (not isinstance(desc, str) or not desc.strip()):
            warnings.append(f"{label}: 'description' should be a non-empty string.")

        effect = item.get("effect")
        if effect not in VALID_EFFECTS:
            allowed = ", ".join(sorted(VALID_EFFECTS))
            errors.append(f"{label}: invalid effect {effect!r} (expected one of: {allowed}).")

        priority = item.get("priority", 100)
        if not isinstance(priority, int) or isinstance(priority, bool):
            errors.append(f"{label}: 'priority' must be an integer, got {priority!r}.")
            priority_int = 100
        else:
            priority_int = priority
            priorities.setdefault(priority_int, []).append(label)

        conditions = item.get("conditions")
        is_catch_all = False
        if not isinstance(conditions, list):
            errors.append(f"{label}: 'conditions' must be a list.")
        else:
            is_catch_all = len(conditions) == 0
            for j, cond in enumerate(conditions):
                _validate_condition(cond, label, j, errors, warnings)

        parsed_rules.append((priority_int, label, is_catch_all))

    for prio, labels in sorted(priorities.items(), reverse=True):
        if len(labels) > 1:
            warnings.append(
                f"Priority tie at {prio}: {', '.join(labels)} (evaluation order depends on file)."
            )

    # Check evaluation order after descending stable sort (matches PolicyEngine)
    ordered = sorted(
        enumerate(parsed_rules),
        key=lambda pair: pair[1][0],
        reverse=True,
    )
    catch_all_seen: str | None = None
    for _, (_, label, is_catch_all) in ordered:
        if catch_all_seen is not None:
            warnings.append(
                f"{label}: shadowed by earlier catch-all rule {catch_all_seen} and will never run."
            )
        elif is_catch_all:
            catch_all_seen = label

    if catch_all_seen is None:
        warnings.append(
            "No catch-all rule (conditions: []) found. "
            "PolicyEngine.evaluate() defaults to ALLOW when no rule matches."
        )

    return errors, warnings


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="validate_policy.py",
        description="Validate a VellumGuard YAML policy file offline.",
    )
    parser.add_argument("policy_file", metavar="PATH", help="Path to YAML policy file.")
    parser.add_argument(
        "--strict",
        action="store_true",
        help="Treat warnings as failures (exit code 1).",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    args = _build_parser().parse_args(argv)
    errors, warnings = validate_policy_file(Path(args.policy_file))

    for err in errors:
        print(f"ERROR: {err}", file=sys.stderr)
    for warn in warnings:
        print(f"WARNING: {warn}", file=sys.stderr)

    if errors or (args.strict and warnings):
        print(
            f"Validation FAILED ({len(errors)} error(s), {len(warnings)} warning(s)).",
            file=sys.stderr,
        )
        return 1

    print(f"Validation PASSED ({len(warnings)} warning(s)).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

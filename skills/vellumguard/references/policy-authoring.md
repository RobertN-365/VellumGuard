# VellumGuard Policy Authoring Guide

Reference for writing, auditing, and validating declarative YAML policy files evaluated by `PolicyEngine`.

## 1. File Format & Evaluation Model

A policy file is a YAML **list** of rule mappings:

```yaml
- policy_id: "unique_rule_name"
  description: "Human-readable reason returned in PolicyViolation."
  effect: block          # allow | block | escalate
  priority: 500          # integer; higher runs first (default: 100)
  conditions:
    - field: "tool_name"
      operator: "eq"
      value: "http_request"
    - field: "arguments.url"
      operator: "matches"
      value: "^https?://(?!internal\\.example\\.com(/|$)).*"
```

Evaluation semantics:
1. Rules from all files passed to `policy_files=[...]` are merged into one list.
2. Sorted by **descending `priority`** (Python's stable sort keeps file order on ties).
3. **First matching rule wins.**
4. All `conditions` inside a single rule use **AND** logic.
5. An empty list (`conditions: []`) is a **catch-all** — it matches every call.
6. **Critical default behavior:** If **no rule matches**, `PolicyEngine.evaluate()` returns `(PolicyEffect.ALLOW, None)`. Always include an explicit low-priority catch-all rule so posture is unambiguous.

## 2. Field Paths

Dot-separated paths are resolved against `ActionRequest`:
- Top-level fields: `tool_name`, `agent_id`, `request_id`, `timestamp`
- Nested arguments: `arguments.<param>`, `arguments.config.endpoint`, etc.
- Missing paths resolve to `None` (never raise).

## 3. Supported Operators

| Operator | Behavior | Notes |
|---|---|---|
| `eq` | `value == condition.value` | Exact equality |
| `neq` | `value != condition.value` | Exact inequality (careful: `None != "x"` is `True`!) |
| `contains` | `str(condition.value) in str(value)` | Substring check |
| `matches` | `re.search(pattern, str(value))` | Regex search (not full-string match — anchor with `^...$` when restricting prefixes/hosts!) |
| `in` | `value in condition.value` | Membership check against a list |
| `gt` | `float(value) > float(condition.value)` | Non-numeric values evaluate to `False` |
| `lt` | `float(value) < float(condition.value)` | Non-numeric values evaluate to `False` |

Unknown operators log a warning and return `False` (non-match).

## 4. Recommended Priority Bands

Consistent priority bands make multi-file policies easy to reason about:

| Range | Purpose |
|---|---|
| `900–1000` | Hard security denies (destructive ops, prohibited hosts, caps) |
| `700–899` | Escalations (`escalate`) for high-risk actions |
| `300–699` | Explicit allow rules (`allow`) for vetted tools/scopes |
| `1` | Explicit catch-all (`default_block` for prod, `default_allow` for dev) |

## 5. Common Authoring Mistakes

1. **Missing catch-all rule:** Silently falls back to `ALLOW`. Use [../templates/policy-default-deny.yaml](../templates/policy-default-deny.yaml) in production.
2. **Unanchored regexes:** `matches` uses `re.search`. `https://internal.example.com` matches `https://evil.com/?next=https://internal.example.com` unless anchored (`^https://internal\\.example\\.com(/|$)`).
3. **Rule shadowing:** A high-priority `conditions: []` rule silently blocks every lower-priority rule below it.
4. **Priority collisions:** Two conflicting rules with the same `priority` depend on file load order.
5. **Case sensitivity:** Regexes are case-sensitive unless prefixed with `(?i)`.
6. **YAML string escaping:** Escape backslashes inside double-quoted strings (`"\\."`) or use single-quoted YAML scalars (`'\.'`).
7. **Positional argument blind spot:** Rules referencing `arguments.foo` will see `None` if the protected tool was invoked positionally rather than with keyword arguments.

## 6. Automated Validation

Run the bundled validator before committing or deploying policy changes:

```bash
python scripts/validate_policy.py path/to/policy.yaml
python scripts/validate_policy.py path/to/policy.yaml --strict  # fail on warnings too
```

It checks YAML syntax, required fields, valid effects/operators, regex compilation, duplicate `policy_id` values, shadowed rules, priority ties, and missing catch-all rules.

# Security Policy

## Supported Versions

| Version | Supported |
|---------|-----------|
| 0.1.x   | ✅        |

## Threat Model

### What Sentinel protects against

- **Unaudited agent actions** — All tool calls are intercepted and an `AuditRecord` is written to the ledger *before* execution proceeds. No code path skips this.
- **Tampered audit logs** — Every record contains a `parent_hash` (BLAKE2b-256) linking it to the previous entry. Any post-hoc modification to a stored record breaks the chain and is detected by `sentinel verify`.
- **Policy bypass via gate failure** — Sentinel's outermost exception handler raises `SafetyViolation` on any unhandled error. The action is blocked; it is never silently allowed on degradation.
- **Secret leakage in logs** — `mask_arguments()` performs a recursive deep-copy scan of all tool call arguments before any write to the ledger or log output. Keys matching sensitive patterns (`*key*`, `*token*`, `*secret*`, `*password*`, `*credential*`, `*auth*`) and any `pydantic.SecretStr` values are replaced with `"**REDACTED**"`.
- **Hardcoded signing keys** — The public API (`SentinelGate.from_env()`) accepts no plain-string key parameter. Keys are loaded exclusively from environment variables.

### What Sentinel does NOT protect against

- A compromised Python runtime or host operating system.
- Attackers with direct write access to the SQLite ledger file — mitigate this with filesystem ACLs and OS-level access controls.
- Malicious code injected into the agent's process memory before Sentinel intercepts a tool call.
- Network-level attacks on the human-in-the-loop webhook endpoint — TLS and authentication on the webhook server are the operator's responsibility.

## Red-Team CI

Every pull request runs two automated adversarial checks:

1. **`bandit -r src/sentinel -ll`** — Static analysis for common Python security issues (injection, insecure randomness, shell usage, etc.).
2. **`tests/test_safety_logic.py`** — Seven tests that actively attempt to bypass the gate, trigger the fail-safe, leak secrets, and execute tools before their audit records are written.

A PR that causes any of these checks to fail will not be merged.

## Reporting a Vulnerability

**Please do not open a public GitHub issue for security vulnerabilities.**

Report security issues via [GitHub Security Advisories](https://docs.github.com/en/code-security/security-advisories/guidance-on-reporting-and-writing/privately-reporting-a-security-vulnerability) on this repository.

We aim to:
- Acknowledge receipt within **48 hours**
- Provide a remediation timeline within **5 business days**
- Release a patch for critical issues within **7 days**

Thank you for helping keep Sentinel and its users safe.

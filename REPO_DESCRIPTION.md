# VellumGuard Repository Description

## Short Description (GitHub About)

VellumGuard intercepts, policy-checks, signs, and hash-chains AI-agent tool calls with tamper, rollback, and replacement detection.

## Extended Description

VellumGuard is a zero-trust safety and audit layer for autonomous agents. It enforces declarative policy rules before tool execution, masks sensitive arguments, writes Ed25519-signed BLAKE2b hash-chained audit records to SQLite, and validates signed checkpoints to detect tampering and history manipulation.

Built for practical operations, VellumGuard includes offline verification tooling, human-in-the-loop escalation, plugin hooks, performance benchmarks, actionable fail-safe error recommendations, and an attack-surface test suite designed to continuously probe security assumptions.

## Suggested Topics

- ai-safety
- agent-security
- audit-log
- tamper-evident
- cryptography
- ed25519
- sqlite
- python
- policy-engine
- zero-trust

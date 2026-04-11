# VellumGuard v0.1.0 Release Announcement

We are excited to announce the first public release of VellumGuard.

VellumGuard is a cryptographically verifiable safety and audit layer for AI agents. It helps teams control tool execution risk, enforce policy boundaries, and produce tamper-evident audit trails that can be verified offline.

## What VellumGuard Delivers

1. Policy-first interception for protected tool calls.
2. Fail-safe behavior that blocks actions on internal safety-layer errors.
3. Ed25519 signatures and BLAKE2b hash chaining for record integrity.
4. Signed checkpoint anchoring to detect rollback and replacement attacks.
5. Human-in-the-loop escalation support via webhook flows.
6. Plugin lifecycle hooks for custom observability and integrations.

## Security and Verification Highlights

1. Offline ledger verification via CLI and Python API.
2. Detection of record tampering, signature corruption, row deletion, replay, and checkpoint manipulation.
3. Concurrency-safe write path for stable hash-chain continuity.
4. Automated attack-surface test coverage integrated in CI.

## Documentation Included

1. User Manual: MANUAL.md
2. Technical Specification: TECHNICAL_SPECIFICATION.md
3. Security Policy: SECURITY.md
4. Contributing Guide: CONTRIBUTING.md

## Current Scope and Limitation

VellumGuard provides strong local tamper detection with signed checkpoints. For highest assurance in hostile environments, teams should anchor checkpoints in a separate trusted append-only store.

## Getting Started

1. Install dependencies:

```bash
uv sync
```

2. Generate key material:

```bash
sentinel keygen
```

3. Export key and run your protected tools through SentinelGate.

4. Verify integrity:

```bash
sentinel verify --ledger sentinel_ledger.db
```

## Thanks

Thank you to everyone testing early builds, running attack drills, and contributing hardening feedback. This release is the foundation for stronger remote trust anchoring and future transparency-log integrations.

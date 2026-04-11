# VellumGuard Technical Specification

## 1. Purpose

VellumGuard is a cryptographically verifiable safety and audit middleware for AI-agent tool execution.

Primary goals:

1. Enforce policy decisions before tool execution.
2. Produce tamper-evident audit history.
3. Detect record tampering, rollback, and replacement attempts.
4. Fail closed on internal safety-layer errors.

## 2. System Architecture

Main modules:

1. gatekeeper: interception pipeline, policy branching, record creation
2. policy: YAML policy loading and rule evaluation
3. masking: sensitive argument redaction
4. models: Pydantic schema contracts
5. crypto: key loading, signing, signature verification helpers
6. ledger: SQLite persistence and checkpoint I/O
7. verify_ledger: offline integrity verification CLI/API
8. plugins: optional lifecycle hook interface

Data flow:

1. Tool call enters decorator/context manager.
2. ActionRequest model is built.
3. Arguments are deep-copied and masked.
4. PolicyEngine returns effect and matched rule.
5. Record write path acquires write lock.
6. Parent hash is read.
7. AuditRecord is assembled, hashed, signed.
8. Record is appended to SQLite.
9. Signed checkpoint sidecar is updated.
10. Control returns with allow/block/escalate behavior.

## 3. Trust and Threat Model

Assumptions:

1. Python process and OS are trusted at runtime.
2. Key seed remains secret.
3. Local file system may be subject to offline tampering attempts.

In scope:

1. Record field modification
2. Signature corruption
3. Row deletion/rollback
4. Ledger replacement with alternate chain
5. Checkpoint tampering/replay
6. Invalid schema / malformed database states

Out of scope:

1. Fully compromised host runtime
2. Attacker with ability to forge signatures from stolen private key
3. Remote transport security for webhook endpoints (operator responsibility)

## 4. Cryptographic Design

## 4.1 Record Hash

Algorithm:

1. BLAKE2b with 32-byte digest (hex output)

Canonical hash input fields (ordered):

1. record_id
2. request_id
3. tool_name
4. canonical JSON masked_arguments
5. agent_id
6. status
7. policy_id (or empty)
8. parent_hash
9. timestamp ISO string
10. error_detail (or empty)

Canonical JSON requirements:

1. sort_keys=True
2. separators=(",", ":")

## 4.2 Record Signature

Algorithm:

1. Ed25519 over UTF-8 record_hash hex string

Stored fields:

1. signature (hex)
2. signer_public_key (hex raw Ed25519 public key)

## 4.3 Checkpoint Signature

Checkpoint payload fields:

1. row_count
2. last_hash
3. signer_public_key

Checkpoint payload string format:

1. row_count|last_hash|signer_public_key

Checkpoint signature:

1. Ed25519 signature of payload string using same private key

## 5. Persistence Model

## 5.1 Ledger storage

Backend:

1. SQLite via aiosqlite

Table:

1. audit_records

Columns:

1. rowid (autoincrement primary key)
2. record_id (unique)
3. request_id
4. tool_name
5. masked_arguments (JSON string)
6. agent_id
7. status
8. policy_id (nullable)
9. parent_hash
10. record_hash
11. signature
12. signer_public_key
13. timestamp
14. error_detail (nullable)

Operational settings:

1. WAL mode enabled
2. persistent connection in AuditLedger instance
3. schema migration path for signer_public_key column

## 5.2 Checkpoint sidecar

File path:

1. <ledger_path>.checkpoint.json

JSON fields:

1. row_count
2. last_hash
3. signer_public_key
4. checkpoint_signature

Write behavior:

1. temp-file write then atomic replace
2. no sidecar for :memory: ledgers

## 6. Verification Specification

Entry points:

1. verify_or_raise(ledger_path)
2. verify(ledger_path) returning process exit code semantics

Validation sequence:

1. Open SQLite
2. PRAGMA integrity_check must return ok
3. Resolve table name (audit_log or audit_records)
4. Read rows ordered by rowid
5. For each row:
   1. validate non-empty signer_public_key
   2. enforce signer key consistency across chain
   3. enforce parent hash continuity
   4. recompute record hash from canonical fields
   5. verify Ed25519 signature
6. Load checkpoint file
7. Validate checkpoint row_count equals actual row count
8. Validate checkpoint last_hash equals terminal chain hash
9. Validate checkpoint signer_public_key equals chain signer key
10. Verify checkpoint signature

Failure behavior:

1. Raise TamperAlert for integrity/signature/checkpoint mismatches
2. Raise runtime/database exceptions for structural unreadable states
3. CLI wrapper maps failures to exit code 1

## 7. Interception and Concurrency Semantics

Pipeline safety properties:

1. ActionRequest validation precedes policy evaluation
2. masking occurs before ledger writes
3. internal unexpected exceptions map to SafetyViolation (fail closed)

Concurrency control:

1. gatekeeper write lock serializes record creation and append sequence
2. prevents parent-hash race under concurrent async calls

Order guarantees:

1. chain ordering follows successful serialized append order
2. checkpoint updated from same serialized critical section

## 8. Policy Engine Specification

Input:

1. ActionRequest
2. loaded PolicyRule list

Operators supported:

1. eq
2. neq
3. contains
4. matches (regex)
5. in
6. gt
7. lt

Evaluation model:

1. rules sorted by descending priority
2. first matching rule decides effect
3. default behavior via explicit low-priority allow rule recommended

Effects:

1. allow
2. block
3. escalate

## 9. Sensitive Data Masking Specification

Masking rules:

1. deep copy input arguments before mutation
2. redact key-matched fields (case-insensitive regex): key, token, secret, password, credential, auth
3. redact pydantic SecretStr instances
4. preserve original caller arguments unmodified

Output:

1. masked dict used for storage/logging

## 10. Human-in-the-Loop Escalation

Escalation behavior:

1. create PendingApproval object
2. POST webhook payload with approve/block URLs
3. poll until resolved or timeout
4. timeout defaults to block
5. write human resolution record to ledger

Failure handling:

1. webhook errors logged
2. unresolved escalation times out to blocked state

## 11. Plugin Interface Contract

Runtime protocol hooks:

1. on_intercept(action)
2. on_approve(record)
3. on_block(record, reason)
4. on_escalate(approval)

Isolation rule:

1. plugin exceptions are swallowed and logged
2. plugin failure does not alter policy decision outcome

## 12. Error Taxonomy

Primary exceptions:

1. SentinelError (base)
2. SafetyViolation (internal fail-closed block)
3. PolicyViolation (explicit block by rule)
4. LedgerCorruptionError (chain/link mismatch)
5. TamperAlert (offline verification tamper signal)
6. SchemaValidationError (invalid action payload)
7. KeyLoadError (missing/invalid key env data)

SafetyViolation message contract:

1. Must include clear error detail.
2. Must include a developer-facing Recommendation for remediation.

## 13. CLI Specification

Commands:

1. sentinel keygen
2. sentinel verify --ledger <path>

Exit code behavior:

1. verify returns 0 on success
2. verify returns 1 on any failure

## 14. Test and Verification Matrix

Implemented classes of tests:

1. safety behavior tests
2. chain and signature integrity tests
3. performance benchmark test
4. tamper enforcement test
5. comprehensive tamper audit
6. advanced compromise audit
7. 15-scenario attack-surface pytest suite

Security test expectations:

1. tamper scenarios must fail verify
2. healthy scenarios must pass verify
3. blocked actions must not appear as approved

## 15. CI Requirements

Minimum CI gates:

1. ruff check
2. mypy strict check
3. bandit scan
4. safety tests
5. ledger integrity tests
6. performance test
7. attack-surface security suite
8. offline verify invocation

## 16. Operational Guidance

Production recommendations:

1. protect ledger and checkpoint file permissions
2. schedule periodic verification jobs
3. centralize and monitor TamperAlert events
4. rotate signing keys with operational controls
5. use remote trusted checkpoint anchoring for stronger anti-replay guarantees

## 17. Known Limitations

1. local-only anchoring can be bypassed by attacker with full write access to both ledger and checkpoint and signing key material
2. compromise of runtime/private key defeats cryptographic assurances
3. webhook endpoint integrity/authentication is external to Sentinel core

## 18. Future Enhancements

1. remote append-only checkpoint anchoring
2. signed transparency-log integration
3. multi-key trust rotation chain support
4. richer incident metadata and forensic exports
5. stronger schema migration compatibility contracts

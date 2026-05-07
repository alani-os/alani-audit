# alani-audit

Append-only audit event APIs, tamper-evident metadata, durable sink traits, and forensic query surfaces.

| Field | Value |
|---|---|
| Tier | MVK required |
| Owner | Audit team |
| Aliases | None |
| Architectural dependencies | `alani-lib`, `alani-protocol`, `alani-observability`, `alani-storage` |

## Quick start

```bash
cargo fmt -- --check
cargo test --all-features
cargo test --no-default-features
cargo check --no-default-features
cargo clippy --all-features -- -D warnings
```

## Scope

`alani-audit` is the durable security-evidence boundary for Alani. The current skeleton is dependency-free and provides:

- structured `AuditEvent` records with sequence, timestamp/counter, principal, operation, resource, decision, status, trace, and redaction metadata;
- append-only `AuditSegment` and `AuditSink` APIs with a fixed-capacity host-mode `MemoryAuditSink`;
- tamper-evident `AuditRecord` hash-chain metadata and offline `AuditProof` verification;
- fail-closed `AuditQuery` authorization, bounded query results, and query-denial event helpers;
- `ForensicBundle` metadata for exported incident evidence.

`FixtureHasher` is deterministic for tests but is not a production cryptographic provider. Production storage and digest providers should be wired only after the sibling public APIs stabilize.

Keep public API changes synchronized with `docs/repositories/alani-audit.md`, Doc 17, Doc 18, Doc 37, Doc 38, Doc 42, and Doc 43 in `alani-spec`.

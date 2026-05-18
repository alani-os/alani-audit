# alani-audit

Append-only audit event APIs, tamper-evident metadata, durable sink traits, and forensic query surfaces.

| Field | Value |
|---|---|
| Tier | MVK required |
| Owner | Audit team |
| Aliases | None |
| Architectural dependencies | `alani-lib`, `alani-protocol`, `alani-observability`, `alani-storage` |

## Status

Experimental MVK implementation. The crate is dependency-free and `no_std` compatible; sibling repositories are recorded in Cargo metadata until their public contracts are stable enough to consume directly.

## Quick start

```bash
cargo fmt -- --check
cargo test --all-features
cargo test --no-default-features
cargo check --no-default-features
cargo clippy --all-targets --all-features -- -D warnings
python3 tools/validate_audit_examples.py
```

## Repository Layout

- `src/event.rs`: structured `AuditEvent` records, event kinds, outcomes, trace context, data classes, redaction states, and stable label validation.
- `src/hash_chain.rs`: append-only `AuditSegment`, `AuditRecord`, `AuditProof`, digest algorithm metadata, and deterministic host-mode verification.
- `src/sink.rs`: `AuditSink`, fixed-capacity `MemoryAuditSink`, sink lifecycle, capabilities, and diagnostics.
- `src/query.rs`: fail-closed `AuditQuery` authorization, query-denial event helpers, bounded results, and `ForensicBundle` metadata.
- `schemas/audit-catalog.schema.json`: stable metadata for the `alani.audit.v1` public catalog.
- `examples/audit-catalog.json`: checked catalog example covering modules, operations, event kinds, proof metadata, query denials, and limits.
- `tools/validate_audit_examples.py`: dependency-free validator for checked-in catalog examples.

## Public Contracts

- Audit records include event ID, sequence, previous hash, timestamp/counter, principal, operation, resource, decision, status, and redaction state.
- Audit segments reject malformed, out-of-order, over-capacity, or sealed appends.
- Verification detects deletion, insertion, modification, algorithm mismatch, and sequence gaps within a segment.
- Audit queries enforce access control before returning records; denied queries can be represented as `AuditEvent::security_denial`.
- Forensic bundles carry proof, manifest hash, build identity, source image identity, operator notes, and export redaction state.

`FixtureHasher` is deterministic for tests but is not a production cryptographic provider. Production storage and digest providers should be wired only after the sibling public APIs stabilize.

## Feature Flags

- `std` is enabled by default for host-mode tests.
- `--no-default-features` builds the library as `no_std`.

## Troubleshooting

- `InvalidLabel` means a principal, component, operation, resource, or bundle label contains characters outside the stable ASCII label set.
- `HashMismatch` means verification detected modified, deleted, inserted, or reordered segment data.
- `AccessDenied` on queries usually means the caller lacks sensitive, secret, or security-denial query authority.

Keep public API changes synchronized with `docs/repositories/alani-audit.md`, Doc 17, Doc 18, Doc 37, Doc 38, Doc 42, and Doc 43 in `alani-spec`.

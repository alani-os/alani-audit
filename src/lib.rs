#![cfg_attr(not(feature = "std"), no_std)]

//! Append-only audit evidence APIs for the Alani MVK.
//!
//! The crate remains dependency-free while sibling repositories stabilize. It
//! owns structured audit events, sink contracts, hash-chain segments,
//! verification proofs, query authorization, and forensic bundle metadata.

pub mod event;
pub mod hash_chain;
pub mod query;
pub mod sink;

pub use event::{
    validate_audit_label, AuditDecision, AuditEvent, AuditEventKind, AuditStatus,
    AuditTraceContext, DataClass, EventDescriptor, RedactionState, INVALID_EVENT_ID,
    MAX_AUDIT_LABEL_LEN,
};
pub use hash_chain::{
    AuditHash, AuditHasher, AuditProof, AuditRecord, AuditSegment, DigestAlgorithm, FixtureHasher,
    HashChainDescriptor, ZERO_HASH,
};
pub use query::{
    query_segment, AuditQuery, ForensicBundle, QueryAccess, QueryAccessDecision,
    QueryAuthorization, QueryDenialReason, QueryDescriptor, QueryResult, MAX_OPERATOR_NOTES_LEN,
    MAX_QUERY_RESULTS,
};
pub use sink::{
    AuditSink, MemoryAuditSink, SinkCapabilities, SinkConfig, SinkDescriptor, SinkMode, SinkState,
    SinkStats,
};

/// Repository name.
pub const REPOSITORY: &str = "alani-audit";

/// Crate version.
pub const VERSION: &str = "0.1.0";

/// Machine-readable audit contract schema version.
pub const AUDIT_SCHEMA_VERSION: &str = "alani.audit.v1";

/// Public module names exposed by this crate.
pub const MODULES: &[&str] = &["event", "sink", "hash_chain", "query"];

/// Audit crate feature bit for structured events.
pub const AUDIT_FEATURE_EVENTS: u64 = 1 << 0;
/// Audit crate feature bit for append-only sink contracts.
pub const AUDIT_FEATURE_APPEND_ONLY_SINK: u64 = 1 << 1;
/// Audit crate feature bit for hash-chain verification.
pub const AUDIT_FEATURE_HASH_CHAIN: u64 = 1 << 2;
/// Audit crate feature bit for forensic queries.
pub const AUDIT_FEATURE_QUERY: u64 = 1 << 3;
/// Audit crate feature bit for forensic bundle metadata.
pub const AUDIT_FEATURE_FORENSIC_BUNDLE: u64 = 1 << 4;

/// All audit feature bits known by this crate version.
pub const AUDIT_KNOWN_FEATURES: u64 = AUDIT_FEATURE_EVENTS
    | AUDIT_FEATURE_APPEND_ONLY_SINK
    | AUDIT_FEATURE_HASH_CHAIN
    | AUDIT_FEATURE_QUERY
    | AUDIT_FEATURE_FORENSIC_BUNDLE;

/// Implementation maturity marker for generated repository metadata.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ComponentStatus {
    /// API is present as a draft skeleton.
    Draft,
    /// API is implemented enough for host-mode experimentation.
    Experimental,
    /// API is compatible and stable.
    Stable,
}

/// Stable component identity record.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ComponentInfo {
    /// Repository name.
    pub repository: &'static str,
    /// Crate version.
    pub version: &'static str,
    /// Current implementation status.
    pub status: ComponentStatus,
}

/// Returns stable component identity metadata.
pub const fn component_info() -> ComponentInfo {
    ComponentInfo {
        repository: REPOSITORY,
        version: VERSION,
        status: ComponentStatus::Experimental,
    }
}

/// Returns the repository name.
pub const fn repository_name() -> &'static str {
    REPOSITORY
}

/// Returns public module names.
pub fn module_names() -> &'static [&'static str] {
    MODULES
}

/// Result alias used by audit validation and sink APIs.
pub type AuditResult<T> = Result<T, AuditError>;

/// Error taxonomy for audit validation, storage, verification, and queries.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AuditError {
    /// Event identifier or required event structure is invalid.
    InvalidEvent,
    /// A required field was empty or omitted.
    MissingField,
    /// A bounded field exceeded its documented limit.
    FieldTooLong,
    /// A stable label contained a disallowed character.
    InvalidLabel,
    /// Trace context had only one identifier populated.
    InvalidTrace,
    /// Redaction state is incompatible with the data class.
    InvalidRedaction,
    /// Record sequence did not match the append-only segment order.
    OutOfOrder,
    /// A fixed-capacity segment, sink, or query result is full.
    CapacityExceeded,
    /// The caller attempted to append to a sealed segment.
    SegmentSealed,
    /// A proof or verification was requested for an empty segment.
    SegmentEmpty,
    /// Recomputed hash did not match recorded chain metadata.
    HashMismatch,
    /// The selected digest algorithm is not supported by the verifier.
    UnsupportedAlgorithm,
    /// Query access was denied.
    AccessDenied,
    /// Query filter or limit validation failed.
    InvalidQuery,
    /// Proof metadata is malformed.
    InvalidProof,
    /// Sink is closed.
    SinkClosed,
    /// Internal invariant failed.
    Internal,
    /// Reserved feature or metadata bits were supplied.
    ReservedBits,
}

impl AuditError {
    /// Stable reason label for diagnostics and tests.
    pub const fn reason(self) -> &'static str {
        match self {
            Self::InvalidEvent => "invalid_event",
            Self::MissingField => "missing_field",
            Self::FieldTooLong => "field_too_long",
            Self::InvalidLabel => "invalid_label",
            Self::InvalidTrace => "invalid_trace",
            Self::InvalidRedaction => "invalid_redaction",
            Self::OutOfOrder => "out_of_order",
            Self::CapacityExceeded => "capacity_exceeded",
            Self::SegmentSealed => "segment_sealed",
            Self::SegmentEmpty => "segment_empty",
            Self::HashMismatch => "hash_mismatch",
            Self::UnsupportedAlgorithm => "unsupported_algorithm",
            Self::AccessDenied => "access_denied",
            Self::InvalidQuery => "invalid_query",
            Self::InvalidProof => "invalid_proof",
            Self::SinkClosed => "sink_closed",
            Self::Internal => "internal",
            Self::ReservedBits => "reserved_bits",
        }
    }

    /// Returns `true` when the error represents a fail-closed security path.
    pub const fn is_security_relevant(self) -> bool {
        matches!(
            self,
            Self::InvalidRedaction
                | Self::HashMismatch
                | Self::AccessDenied
                | Self::UnsupportedAlgorithm
                | Self::ReservedBits
        )
    }
}

/// Compact root view of the audit crate contract.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AuditCatalog {
    /// Public schema version for machine-readable audit metadata.
    pub schema_version: &'static str,
    /// Repository name.
    pub repository: &'static str,
    /// Crate version.
    pub version: &'static str,
    /// Feature bitmap.
    pub features: u64,
    /// Maximum audit label length.
    pub max_label_len: usize,
    /// Maximum query results.
    pub max_query_results: usize,
}

impl AuditCatalog {
    /// Current audit catalog.
    pub const CURRENT: Self = Self {
        schema_version: AUDIT_SCHEMA_VERSION,
        repository: REPOSITORY,
        version: VERSION,
        features: AUDIT_KNOWN_FEATURES,
        max_label_len: MAX_AUDIT_LABEL_LEN,
        max_query_results: MAX_QUERY_RESULTS,
    };

    /// Returns the current audit catalog.
    pub const fn current() -> Self {
        Self::CURRENT
    }

    /// Validates the catalog metadata.
    pub const fn validate(self) -> AuditResult<()> {
        if self.schema_version.is_empty() || self.repository.is_empty() || self.version.is_empty() {
            return Err(AuditError::MissingField);
        }
        if self.features & !AUDIT_KNOWN_FEATURES != 0 {
            return Err(AuditError::ReservedBits);
        }
        if self.max_label_len == 0 || self.max_query_results == 0 {
            return Err(AuditError::InvalidEvent);
        }
        Ok(())
    }
}

/// Current audit catalog.
pub const AUDIT_CATALOG: AuditCatalog = AuditCatalog::CURRENT;

/// Returns the current audit catalog.
pub const fn audit_catalog() -> AuditCatalog {
    AuditCatalog::CURRENT
}

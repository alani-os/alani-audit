//! Forensic query, authorization, and bundle descriptors.
//!
//! Queries are explicit and fail closed. A caller can evaluate authorization
//! before running a query and emit the denial event returned by
//! [`AuditQuery::denial_event`].

use crate::event::{
    validate_audit_label, AuditDecision, AuditEvent, AuditEventKind, DataClass, RedactionState,
};
use crate::hash_chain::{AuditHash, AuditProof, AuditRecord, AuditSegment};
use crate::{AuditError, AuditResult};

/// Maximum records returned by one query.
pub const MAX_QUERY_RESULTS: usize = 128;

/// Maximum operator notes length in a forensic bundle.
pub const MAX_OPERATOR_NOTES_LEN: usize = 512;

/// Query access decision.
#[repr(u8)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum QueryAccessDecision {
    /// Query is allowed.
    Allow = 1,
    /// Query is denied and should be audited.
    Deny = 2,
}

/// Query denial reason.
#[repr(u8)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum QueryDenialReason {
    /// Caller cannot read audit records.
    MissingReadAuthority = 1,
    /// Caller asked for sensitive records without authority.
    SensitiveData = 2,
    /// Caller asked for secret records without authority.
    SecretData = 3,
    /// Caller asked for denial events without denial-query authority.
    SecurityDenialFilter = 4,
}

impl QueryDenialReason {
    /// Stable reason label.
    pub const fn label(self) -> &'static str {
        match self {
            Self::MissingReadAuthority => "missing_read_authority",
            Self::SensitiveData => "sensitive_data",
            Self::SecretData => "secret_data",
            Self::SecurityDenialFilter => "security_denial_filter",
        }
    }
}

/// Caller authority for audit queries.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct QueryAccess {
    /// Caller may read public/operational audit records.
    pub may_read_public: bool,
    /// Caller may read sensitive audit records.
    pub may_read_sensitive: bool,
    /// Caller may read secret audit records.
    pub may_read_secret: bool,
    /// Caller may query security-denial records.
    pub may_query_denials: bool,
}

impl QueryAccess {
    /// No query rights.
    pub const NONE: Self = Self {
        may_read_public: false,
        may_read_sensitive: false,
        may_read_secret: false,
        may_query_denials: false,
    };

    /// Public audit-reader rights.
    pub const PUBLIC_READER: Self = Self {
        may_read_public: true,
        may_read_sensitive: false,
        may_read_secret: false,
        may_query_denials: false,
    };

    /// Full audit-reader rights for host-mode verification.
    pub const FORENSIC_READER: Self = Self {
        may_read_public: true,
        may_read_sensitive: true,
        may_read_secret: true,
        may_query_denials: true,
    };
}

/// Result of evaluating query access.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct QueryAuthorization {
    /// Allow or deny decision.
    pub decision: QueryAccessDecision,
    /// Denial reason when denied.
    pub reason: Option<QueryDenialReason>,
}

impl QueryAuthorization {
    /// Allowed query authorization.
    pub const ALLOW: Self = Self {
        decision: QueryAccessDecision::Allow,
        reason: None,
    };

    /// Creates a denied authorization result.
    pub const fn deny(reason: QueryDenialReason) -> Self {
        Self {
            decision: QueryAccessDecision::Deny,
            reason: Some(reason),
        }
    }

    /// Returns `true` when the query is authorized.
    pub const fn is_allowed(self) -> bool {
        matches!(self.decision, QueryAccessDecision::Allow)
    }
}

/// Query filter over committed audit records.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AuditQuery<'a> {
    /// Inclusive starting sequence.
    pub sequence_start: u64,
    /// Inclusive ending sequence.
    pub sequence_end: u64,
    /// Principal filter.
    pub principal: Option<&'a str>,
    /// Operation filter.
    pub operation: Option<&'a str>,
    /// Resource filter.
    pub resource: Option<&'a str>,
    /// Event kind filter.
    pub kind: Option<AuditEventKind>,
    /// Decision filter.
    pub decision: Option<AuditDecision>,
    /// Highest data class the caller wants returned.
    pub max_data_class: DataClass,
    /// Maximum returned records.
    pub max_results: usize,
}

impl<'a> AuditQuery<'a> {
    /// Creates a sequence range query.
    pub const fn range(sequence_start: u64, sequence_end: u64) -> Self {
        Self {
            sequence_start,
            sequence_end,
            principal: None,
            operation: None,
            resource: None,
            kind: None,
            decision: None,
            max_data_class: DataClass::Operational,
            max_results: MAX_QUERY_RESULTS,
        }
    }

    /// Filters by principal.
    pub const fn with_principal(mut self, principal: &'a str) -> Self {
        self.principal = Some(principal);
        self
    }

    /// Filters by operation.
    pub const fn with_operation(mut self, operation: &'a str) -> Self {
        self.operation = Some(operation);
        self
    }

    /// Filters by resource.
    pub const fn with_resource(mut self, resource: &'a str) -> Self {
        self.resource = Some(resource);
        self
    }

    /// Filters by event kind.
    pub const fn with_kind(mut self, kind: AuditEventKind) -> Self {
        self.kind = Some(kind);
        self
    }

    /// Filters by decision.
    pub const fn with_decision(mut self, decision: AuditDecision) -> Self {
        self.decision = Some(decision);
        self
    }

    /// Sets maximum returned data class.
    pub const fn with_max_data_class(mut self, max_data_class: DataClass) -> Self {
        self.max_data_class = max_data_class;
        self
    }

    /// Sets maximum result count.
    pub const fn with_max_results(mut self, max_results: usize) -> Self {
        self.max_results = max_results;
        self
    }

    /// Validates range, label length, and result limits.
    pub const fn validate(self) -> AuditResult<()> {
        if self.sequence_start > self.sequence_end {
            return Err(AuditError::InvalidQuery);
        }
        if self.max_results == 0 || self.max_results > MAX_QUERY_RESULTS {
            return Err(AuditError::InvalidQuery);
        }
        if let Some(principal) = self.principal {
            if let Err(error) = validate_audit_label(principal) {
                return Err(error);
            }
        }
        if let Some(operation) = self.operation {
            if let Err(error) = validate_audit_label(operation) {
                return Err(error);
            }
        }
        if let Some(resource) = self.resource {
            if let Err(error) = validate_audit_label(resource) {
                return Err(error);
            }
        }
        Ok(())
    }

    /// Evaluates query authorization without executing the query.
    pub const fn evaluate_access(self, access: QueryAccess) -> QueryAuthorization {
        if !access.may_read_public {
            return QueryAuthorization::deny(QueryDenialReason::MissingReadAuthority);
        }
        let requested_data_class = data_class_rank(self.max_data_class);
        if requested_data_class >= data_class_rank(DataClass::Sensitive)
            && !access.may_read_sensitive
        {
            return QueryAuthorization::deny(QueryDenialReason::SensitiveData);
        }
        if requested_data_class >= data_class_rank(DataClass::Secret) && !access.may_read_secret {
            return QueryAuthorization::deny(QueryDenialReason::SecretData);
        }
        if matches!(self.kind, Some(AuditEventKind::SecurityDenial)) && !access.may_query_denials {
            return QueryAuthorization::deny(QueryDenialReason::SecurityDenialFilter);
        }
        QueryAuthorization::ALLOW
    }

    /// Creates an audit event for a denied query.
    pub const fn denial_event(
        self,
        event_id: u128,
        sequence: u64,
        principal: &'a str,
        reason: QueryDenialReason,
    ) -> AuditEvent<'a> {
        let resource = reason.label();
        let _ = self;
        AuditEvent::security_denial(event_id, sequence, principal, "audit_query", resource)
    }

    /// Returns `true` when a committed record matches the filter.
    pub fn matches_record(self, record: &AuditRecord<'_>) -> bool {
        let event = record.event;
        if event.sequence < self.sequence_start || event.sequence > self.sequence_end {
            return false;
        }
        if let Some(principal) = self.principal {
            if event.principal != principal {
                return false;
            }
        }
        if let Some(operation) = self.operation {
            if event.operation != operation {
                return false;
            }
        }
        if let Some(resource) = self.resource {
            if event.resource != resource {
                return false;
            }
        }
        if let Some(kind) = self.kind {
            if event.kind != kind {
                return false;
            }
        }
        if let Some(decision) = self.decision {
            if event.decision != decision {
                return false;
            }
        }
        data_class_rank(event.data_class) <= data_class_rank(self.max_data_class)
    }
}

const fn data_class_rank(data_class: DataClass) -> u8 {
    match data_class {
        DataClass::Public => 0,
        DataClass::Operational => 1,
        DataClass::Sensitive => 2,
        DataClass::Secret => 3,
    }
}

/// Fixed-capacity query result.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct QueryResult<'a, const N: usize> {
    records: [Option<AuditRecord<'a>>; N],
    len: usize,
    truncated: bool,
}

impl<'a, const N: usize> QueryResult<'a, N> {
    /// Creates an empty query result.
    pub const fn new() -> Self {
        Self {
            records: [None; N],
            len: 0,
            truncated: false,
        }
    }

    /// Returns the number of records in the result.
    pub const fn len(&self) -> usize {
        self.len
    }

    /// Returns `true` when there are no records.
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Returns whether the result was truncated by capacity or max_results.
    pub const fn is_truncated(&self) -> bool {
        self.truncated
    }

    /// Returns a result record by zero-based index.
    pub fn record(&self, index: usize) -> Option<&AuditRecord<'a>> {
        if index < self.len {
            self.records[index].as_ref()
        } else {
            None
        }
    }

    /// Iterates over returned records.
    pub fn iter(&self) -> impl Iterator<Item = &AuditRecord<'a>> {
        self.records[..self.len].iter().filter_map(Option::as_ref)
    }

    fn push(&mut self, record: AuditRecord<'a>) -> AuditResult<()> {
        if self.len == N {
            self.truncated = true;
            return Err(AuditError::CapacityExceeded);
        }
        self.records[self.len] = Some(record);
        self.len += 1;
        Ok(())
    }

    fn mark_truncated(&mut self) {
        self.truncated = true;
    }
}

impl<'a, const N: usize> Default for QueryResult<'a, N> {
    fn default() -> Self {
        Self::new()
    }
}

/// Runs a query against a fixed-capacity segment after enforcing access.
pub fn query_segment<'a, 'q, const STORAGE: usize, const OUT: usize>(
    segment: &AuditSegment<'a, STORAGE>,
    query: AuditQuery<'q>,
    access: QueryAccess,
) -> AuditResult<QueryResult<'a, OUT>> {
    query.validate()?;
    if OUT == 0 {
        return Err(AuditError::CapacityExceeded);
    }
    if !query.evaluate_access(access).is_allowed() {
        return Err(AuditError::AccessDenied);
    }

    let mut result = QueryResult::new();
    for record in segment.iter() {
        if query.matches_record(record) {
            if result.len() == query.max_results {
                result.mark_truncated();
                break;
            }
            if result.push(*record).is_err() {
                break;
            }
        }
    }
    Ok(result)
}

/// Forensic export bundle metadata.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ForensicBundle<'a> {
    /// Source image or captured system identifier.
    pub source_image_id: &'a str,
    /// Segment proof.
    pub proof: AuditProof,
    /// Manifest hash for the exported bundle.
    pub manifest_hash: AuditHash,
    /// Build identity or release identifier.
    pub build_id: &'a str,
    /// Operator notes, if any.
    pub operator_notes: &'a str,
    /// Export redaction state.
    pub redaction: RedactionState,
}

impl<'a> ForensicBundle<'a> {
    /// Creates a forensic bundle descriptor.
    pub const fn new(
        source_image_id: &'a str,
        proof: AuditProof,
        manifest_hash: AuditHash,
        build_id: &'a str,
    ) -> Self {
        Self {
            source_image_id,
            proof,
            manifest_hash,
            build_id,
            operator_notes: "",
            redaction: RedactionState::Operational,
        }
    }

    /// Adds operator notes to the bundle descriptor.
    pub const fn with_operator_notes(mut self, operator_notes: &'a str) -> Self {
        self.operator_notes = operator_notes;
        self
    }

    /// Sets bundle redaction state.
    pub const fn with_redaction(mut self, redaction: RedactionState) -> Self {
        self.redaction = redaction;
        self
    }

    /// Validates proof and bounded string metadata.
    pub const fn validate(self) -> AuditResult<()> {
        if let Err(error) = validate_audit_label(self.source_image_id) {
            return Err(error);
        }
        if let Err(error) = validate_audit_label(self.build_id) {
            return Err(error);
        }
        if self.operator_notes.len() > MAX_OPERATOR_NOTES_LEN {
            return Err(AuditError::FieldTooLong);
        }
        if matches!(self.redaction, RedactionState::UnredactedSensitive) {
            return Err(AuditError::InvalidRedaction);
        }
        self.proof.validate()
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct QueryDescriptor<'a> {
    /// Component name.
    pub name: &'a str,
    /// Component version marker.
    pub version: u32,
}

impl<'a> QueryDescriptor<'a> {
    /// Creates a query component descriptor.
    pub const fn new(name: &'a str, version: u32) -> Self {
        Self { name, version }
    }
}

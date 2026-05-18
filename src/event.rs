//! Audit event records and validation helpers.
//!
//! Events are structured evidence, not debug logs. They carry the fields
//! required by the audit and observability specifications while remaining
//! dependency-free and `no_std` friendly.

use crate::{AuditError, AuditResult};

/// Maximum length for principal, component, operation, and resource labels.
pub const MAX_AUDIT_LABEL_LEN: usize = 128;

/// Maximum event identifier value reserved for invalid placeholders.
pub const INVALID_EVENT_ID: u128 = 0;

/// Validates a stable audit label.
pub const fn validate_audit_label(label: &str) -> AuditResult<()> {
    if label.is_empty() {
        return Err(AuditError::MissingField);
    }
    if label.len() > MAX_AUDIT_LABEL_LEN {
        return Err(AuditError::FieldTooLong);
    }
    let bytes = label.as_bytes();
    let mut index = 0;
    while index < bytes.len() {
        let byte = bytes[index];
        let valid = (byte >= b'A' && byte <= b'Z')
            || (byte >= b'a' && byte <= b'z')
            || (byte >= b'0' && byte <= b'9')
            || matches!(byte, b':' | b'_' | b'-' | b'.' | b'/' | b'@');
        if !valid {
            return Err(AuditError::InvalidLabel);
        }
        index += 1;
    }
    Ok(())
}

/// Stable trace context copied from observability/syscall layers when present.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct AuditTraceContext {
    /// Trace identifier shared across component boundaries.
    pub trace_id: u64,
    /// Current span identifier.
    pub span_id: u64,
}

impl AuditTraceContext {
    /// Empty trace context used when no trace is available.
    pub const EMPTY: Self = Self {
        trace_id: 0,
        span_id: 0,
    };

    /// Creates a trace context from stable identifiers.
    pub const fn new(trace_id: u64, span_id: u64) -> Self {
        Self { trace_id, span_id }
    }

    /// Returns `true` when both trace and span identifiers are present.
    pub const fn is_present(self) -> bool {
        self.trace_id != 0 && self.span_id != 0
    }

    /// Validates that trace identifiers are either both present or both absent.
    pub const fn validate(self) -> AuditResult<()> {
        if (self.trace_id == 0) != (self.span_id == 0) {
            Err(AuditError::InvalidTrace)
        } else {
            Ok(())
        }
    }
}

/// Audit event category.
#[repr(u16)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AuditEventKind {
    /// Event category is not yet classified.
    Unknown = 0,
    /// Security denial or sandbox violation.
    SecurityDenial = 1,
    /// Capability derivation, attenuation, or revocation.
    CapabilityDerivation = 2,
    /// Device open or privileged device use.
    DeviceOpen = 3,
    /// Memory sharing, sealing, or ownership transfer.
    MemoryShare = 4,
    /// Model inference or cognitive memory access.
    ModelInference = 5,
    /// Corpus import or generated data ingest.
    CorpusImport = 6,
    /// Release packaging, signing, or evidence generation.
    ReleasePackaging = 7,
    /// CI waiver or policy exception.
    CiWaiver = 8,
    /// Audit query or export request.
    AuditQuery = 9,
    /// Audit hash-chain verification.
    AuditVerification = 10,
    /// Task lifecycle transition with security impact.
    TaskLifecycle = 11,
    /// Persistent storage mutation.
    StorageMutation = 12,
    /// Policy decision for an operation.
    PolicyDecision = 13,
}

impl AuditEventKind {
    /// Stable label for serialization and diagnostics.
    pub const fn label(self) -> &'static str {
        match self {
            Self::Unknown => "unknown",
            Self::SecurityDenial => "security_denial",
            Self::CapabilityDerivation => "capability_derivation",
            Self::DeviceOpen => "device_open",
            Self::MemoryShare => "memory_share",
            Self::ModelInference => "model_inference",
            Self::CorpusImport => "corpus_import",
            Self::ReleasePackaging => "release_packaging",
            Self::CiWaiver => "ci_waiver",
            Self::AuditQuery => "audit_query",
            Self::AuditVerification => "audit_verification",
            Self::TaskLifecycle => "task_lifecycle",
            Self::StorageMutation => "storage_mutation",
            Self::PolicyDecision => "policy_decision",
        }
    }

    /// Returns `true` when this event must not be sampled out.
    pub const fn is_audit_critical(self) -> bool {
        !matches!(self, Self::Unknown)
    }
}

/// Policy decision recorded by the audit event.
#[repr(u8)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AuditDecision {
    /// Operation was allowed.
    Allow = 1,
    /// Operation was denied.
    Deny = 2,
    /// No policy decision applied.
    NotApplicable = 3,
}

impl AuditDecision {
    /// Stable decision label.
    pub const fn label(self) -> &'static str {
        match self {
            Self::Allow => "allow",
            Self::Deny => "deny",
            Self::NotApplicable => "not_applicable",
        }
    }
}

/// Operation status captured by the event.
#[repr(u8)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AuditStatus {
    /// Operation started.
    Started = 1,
    /// Operation completed successfully.
    Succeeded = 2,
    /// Operation failed.
    Failed = 3,
    /// Operation was denied before execution.
    Denied = 4,
}

impl AuditStatus {
    /// Stable status label.
    pub const fn label(self) -> &'static str {
        match self {
            Self::Started => "started",
            Self::Succeeded => "succeeded",
            Self::Failed => "failed",
            Self::Denied => "denied",
        }
    }
}

/// Data sensitivity classification.
#[repr(u8)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DataClass {
    /// Public metadata.
    Public = 0,
    /// Operational metadata suitable for trusted operators.
    Operational = 1,
    /// Sensitive metadata requiring redaction before broad export.
    Sensitive = 2,
    /// Secret metadata that must never be exported in raw form.
    Secret = 3,
}

impl DataClass {
    /// Returns `true` when redaction is required before export.
    pub const fn requires_redaction(self) -> bool {
        matches!(self, Self::Sensitive | Self::Secret)
    }

    /// Stable data class label.
    pub const fn label(self) -> &'static str {
        match self {
            Self::Public => "public",
            Self::Operational => "operational",
            Self::Sensitive => "sensitive",
            Self::Secret => "secret",
        }
    }
}

/// Redaction state applied to event payload metadata.
#[repr(u8)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RedactionState {
    /// Event contains only public metadata.
    Public = 0,
    /// Event contains operational metadata.
    Operational = 1,
    /// Sensitive fields were redacted.
    SensitiveRedacted = 2,
    /// Secret fields were redacted.
    SecretRedacted = 3,
    /// Sensitive fields are present and must not be exported broadly.
    UnredactedSensitive = 4,
}

impl RedactionState {
    /// Stable redaction label.
    pub const fn label(self) -> &'static str {
        match self {
            Self::Public => "public",
            Self::Operational => "operational",
            Self::SensitiveRedacted => "sensitive_redacted",
            Self::SecretRedacted => "secret_redacted",
            Self::UnredactedSensitive => "unredacted_sensitive",
        }
    }
}

/// Structured audit event before it is committed into a hash-chain record.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AuditEvent<'a> {
    /// Stable event identifier. Zero is invalid.
    pub event_id: u128,
    /// Monotonic sequence within the segment.
    pub sequence: u64,
    /// Timestamp in nanoseconds when available.
    pub timestamp_ns: u64,
    /// Monotonic counter supplied by the producer.
    pub monotonic_counter: u64,
    /// Event category.
    pub kind: AuditEventKind,
    /// Principal or service identity responsible for the operation.
    pub principal: &'a str,
    /// Component that emitted the event.
    pub component: &'a str,
    /// Operation name.
    pub operation: &'a str,
    /// Resource identifier or stable resource label.
    pub resource: &'a str,
    /// Authorization or policy decision.
    pub decision: AuditDecision,
    /// Operation status.
    pub status: AuditStatus,
    /// Data sensitivity class.
    pub data_class: DataClass,
    /// Redaction state for any sensitive fields.
    pub redaction: RedactionState,
    /// Trace context propagated from the originating operation.
    pub trace: AuditTraceContext,
}

impl<'a> AuditEvent<'a> {
    /// Creates a structured event with conservative defaults.
    pub const fn new(
        event_id: u128,
        sequence: u64,
        kind: AuditEventKind,
        principal: &'a str,
        operation: &'a str,
        resource: &'a str,
    ) -> Self {
        Self {
            event_id,
            sequence,
            timestamp_ns: 0,
            monotonic_counter: 0,
            kind,
            principal,
            component: "unknown",
            operation,
            resource,
            decision: AuditDecision::NotApplicable,
            status: AuditStatus::Started,
            data_class: DataClass::Operational,
            redaction: RedactionState::Operational,
            trace: AuditTraceContext::EMPTY,
        }
    }

    /// Creates an event for a security denial.
    pub const fn security_denial(
        event_id: u128,
        sequence: u64,
        principal: &'a str,
        operation: &'a str,
        resource: &'a str,
    ) -> Self {
        Self {
            decision: AuditDecision::Deny,
            status: AuditStatus::Denied,
            data_class: DataClass::Sensitive,
            redaction: RedactionState::SensitiveRedacted,
            ..Self::new(
                event_id,
                sequence,
                AuditEventKind::SecurityDenial,
                principal,
                operation,
                resource,
            )
        }
    }

    /// Attaches timestamp and monotonic counter evidence.
    pub const fn with_time(mut self, timestamp_ns: u64, monotonic_counter: u64) -> Self {
        self.timestamp_ns = timestamp_ns;
        self.monotonic_counter = monotonic_counter;
        self
    }

    /// Sets the emitting component label.
    pub const fn with_component(mut self, component: &'a str) -> Self {
        self.component = component;
        self
    }

    /// Sets decision and status fields.
    pub const fn with_outcome(mut self, decision: AuditDecision, status: AuditStatus) -> Self {
        self.decision = decision;
        self.status = status;
        self
    }

    /// Sets data class and redaction state.
    pub const fn with_redaction(
        mut self,
        data_class: DataClass,
        redaction: RedactionState,
    ) -> Self {
        self.data_class = data_class;
        self.redaction = redaction;
        self
    }

    /// Sets the trace context.
    pub const fn with_trace(mut self, trace: AuditTraceContext) -> Self {
        self.trace = trace;
        self
    }

    /// Returns `true` when this event is security/audit critical.
    pub const fn is_audit_critical(self) -> bool {
        self.kind.is_audit_critical() || matches!(self.decision, AuditDecision::Deny)
    }

    /// Validates required fields, length limits, trace, and redaction state.
    pub const fn validate(self) -> AuditResult<()> {
        if self.event_id == INVALID_EVENT_ID {
            return Err(AuditError::InvalidEvent);
        }
        if self.timestamp_ns == 0 && self.monotonic_counter == 0 {
            return Err(AuditError::MissingField);
        }
        if let Err(error) = validate_audit_label(self.principal) {
            return Err(error);
        }
        if let Err(error) = validate_audit_label(self.component) {
            return Err(error);
        }
        if let Err(error) = validate_audit_label(self.operation) {
            return Err(error);
        }
        if let Err(error) = validate_audit_label(self.resource) {
            return Err(error);
        }
        match self.trace.validate() {
            Ok(()) => self.validate_redaction(),
            Err(error) => Err(error),
        }
    }

    /// Validates that sensitive and secret events are marked as redacted.
    pub const fn validate_redaction(self) -> AuditResult<()> {
        match self.data_class {
            DataClass::Public => {
                if matches!(self.redaction, RedactionState::Public) {
                    Ok(())
                } else {
                    Err(AuditError::InvalidRedaction)
                }
            }
            DataClass::Operational => {
                if matches!(self.redaction, RedactionState::Operational) {
                    Ok(())
                } else {
                    Err(AuditError::InvalidRedaction)
                }
            }
            DataClass::Sensitive => {
                if matches!(
                    self.redaction,
                    RedactionState::SensitiveRedacted | RedactionState::SecretRedacted
                ) {
                    Ok(())
                } else {
                    Err(AuditError::InvalidRedaction)
                }
            }
            DataClass::Secret => {
                if matches!(self.redaction, RedactionState::SecretRedacted) {
                    Ok(())
                } else {
                    Err(AuditError::InvalidRedaction)
                }
            }
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EventDescriptor<'a> {
    /// Component name.
    pub name: &'a str,
    /// Component version marker.
    pub version: u32,
}

impl<'a> EventDescriptor<'a> {
    /// Creates an event component descriptor.
    pub const fn new(name: &'a str, version: u32) -> Self {
        Self { name, version }
    }
}

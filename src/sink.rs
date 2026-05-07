//! Durable audit sink traits and fixed-capacity host-mode sink.
//!
//! Sinks are append-only by default. Production storage is expected to provide
//! a reviewed durable backend; the in-memory sink exists for MVK integration
//! tests and conformance examples.

use crate::event::AuditEvent;
use crate::hash_chain::{
    AuditHasher, AuditProof, AuditRecord, AuditSegment, DigestAlgorithm, FixtureHasher, ZERO_HASH,
};
use crate::{AuditError, AuditResult};

/// Sink operation mode.
#[repr(u8)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SinkMode {
    /// Reject malformed, out-of-order, or unverified records.
    Strict = 0,
    /// Recovery workflow mode for future offline repair tools.
    Recovery = 1,
}

impl SinkMode {
    /// Stable mode label.
    pub const fn label(self) -> &'static str {
        match self {
            Self::Strict => "strict",
            Self::Recovery => "recovery",
        }
    }
}

/// Current lifecycle state for an audit sink.
#[repr(u8)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SinkState {
    /// Sink is ready to accept records.
    Open = 0,
    /// Sink is in recovery mode.
    Recovery = 1,
    /// Sink has been sealed and rejects new records.
    Sealed = 2,
    /// Sink is closed.
    Closed = 3,
}

impl SinkState {
    /// Stable state label.
    pub const fn label(self) -> &'static str {
        match self {
            Self::Open => "open",
            Self::Recovery => "recovery",
            Self::Sealed => "sealed",
            Self::Closed => "closed",
        }
    }
}

/// Sink capability metadata.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SinkCapabilities {
    /// Sink persists records across process restarts.
    pub durable: bool,
    /// Sink commits records into a hash chain.
    pub tamper_evident: bool,
    /// Sink supports local query operations.
    pub queryable: bool,
    /// Sink can export forensic bundles.
    pub exportable: bool,
}

impl SinkCapabilities {
    /// Capabilities of the in-memory MVK sink.
    pub const MEMORY: Self = Self {
        durable: false,
        tamper_evident: true,
        queryable: true,
        exportable: true,
    };
}

/// Configuration for a sink instance.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SinkConfig {
    /// Segment identifier assigned by the caller.
    pub segment_id: u64,
    /// First expected sequence number.
    pub base_sequence: u64,
    /// Append mode.
    pub mode: SinkMode,
    /// Reject broad export when sensitive records are present.
    pub reject_sensitive_exports: bool,
}

impl SinkConfig {
    /// Creates a strict append-only sink config.
    pub const fn strict(segment_id: u64, base_sequence: u64) -> Self {
        Self {
            segment_id,
            base_sequence,
            mode: SinkMode::Strict,
            reject_sensitive_exports: true,
        }
    }

    /// Creates a recovery-mode sink config.
    pub const fn recovery(segment_id: u64, base_sequence: u64) -> Self {
        Self {
            segment_id,
            base_sequence,
            mode: SinkMode::Recovery,
            reject_sensitive_exports: true,
        }
    }
}

/// Sink counters used by tests and diagnostics.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SinkStats {
    /// Accepted append attempts.
    pub accepted: u64,
    /// Rejected append attempts.
    pub rejected: u64,
    /// Flush calls completed.
    pub flushed: u64,
    /// Whether the sink is sealed.
    pub sealed: bool,
    /// Last accepted sequence number, if present.
    pub last_sequence: Option<u64>,
    /// Current chain tip.
    pub tip_hash: [u8; 32],
}

impl SinkStats {
    /// Empty stats.
    pub const EMPTY: Self = Self {
        accepted: 0,
        rejected: 0,
        flushed: 0,
        sealed: false,
        last_sequence: None,
        tip_hash: ZERO_HASH,
    };
}

/// Append-only audit sink contract.
pub trait AuditSink<'a> {
    /// Appends an event and returns its committed record.
    fn append(&mut self, event: AuditEvent<'a>) -> AuditResult<AuditRecord<'a>>;

    /// Flushes buffered data to the backing store.
    fn flush(&mut self) -> AuditResult<SinkStats>;

    /// Seals the current segment and returns a verification proof.
    fn seal(&mut self) -> AuditResult<AuditProof>;

    /// Returns the sink state.
    fn state(&self) -> SinkState;

    /// Returns sink capability metadata.
    fn capabilities(&self) -> SinkCapabilities;
}

/// Fixed-capacity in-memory sink for host-mode tests.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MemoryAuditSink<'a, const N: usize, H = FixtureHasher> {
    config: SinkConfig,
    segment: AuditSegment<'a, N>,
    hasher: H,
    state: SinkState,
    stats: SinkStats,
}

impl<'a, const N: usize> MemoryAuditSink<'a, N, FixtureHasher> {
    /// Creates a strict in-memory sink using the fixture hasher.
    pub const fn new(segment_id: u64, base_sequence: u64) -> Self {
        Self::with_hasher(SinkConfig::strict(segment_id, base_sequence), FixtureHasher)
    }
}

impl<'a, const N: usize, H> MemoryAuditSink<'a, N, H>
where
    H: AuditHasher,
{
    /// Creates an in-memory sink with caller-supplied config and hasher.
    pub const fn with_hasher(config: SinkConfig, hasher: H) -> Self {
        let state = match config.mode {
            SinkMode::Strict => SinkState::Open,
            SinkMode::Recovery => SinkState::Recovery,
        };
        Self {
            config,
            segment: AuditSegment::new(config.segment_id, config.base_sequence),
            hasher,
            state,
            stats: SinkStats::EMPTY,
        }
    }

    /// Returns the immutable segment view.
    pub const fn segment(&self) -> &AuditSegment<'a, N> {
        &self.segment
    }

    /// Returns the sink configuration.
    pub const fn config(&self) -> SinkConfig {
        self.config
    }

    /// Returns current sink stats.
    pub const fn stats(&self) -> SinkStats {
        self.stats
    }

    /// Closes the sink to further appends.
    pub fn close(&mut self) {
        self.state = SinkState::Closed;
    }

    /// Verifies the backing segment with the configured hasher.
    pub fn verify(&self) -> AuditResult<AuditProof> {
        self.segment.verify_with(&self.hasher)
    }
}

impl<'a, const N: usize, H> AuditSink<'a> for MemoryAuditSink<'a, N, H>
where
    H: AuditHasher,
{
    fn append(&mut self, event: AuditEvent<'a>) -> AuditResult<AuditRecord<'a>> {
        match self.state {
            SinkState::Closed => {
                self.stats.rejected += 1;
                Err(AuditError::SinkClosed)
            }
            SinkState::Sealed => {
                self.stats.rejected += 1;
                Err(AuditError::SegmentSealed)
            }
            SinkState::Open | SinkState::Recovery => {
                match self.segment.append_with(event, &self.hasher) {
                    Ok(record) => {
                        self.stats.accepted += 1;
                        self.stats.last_sequence = Some(record.event.sequence);
                        self.stats.tip_hash = record.record_hash;
                        Ok(record)
                    }
                    Err(error) => {
                        self.stats.rejected += 1;
                        Err(error)
                    }
                }
            }
        }
    }

    fn flush(&mut self) -> AuditResult<SinkStats> {
        if matches!(self.state, SinkState::Closed) {
            return Err(AuditError::SinkClosed);
        }
        self.stats.flushed += 1;
        Ok(self.stats)
    }

    fn seal(&mut self) -> AuditResult<AuditProof> {
        if matches!(self.state, SinkState::Closed) {
            return Err(AuditError::SinkClosed);
        }
        let proof = self.segment.seal(self.hasher.algorithm())?;
        self.state = SinkState::Sealed;
        self.stats.sealed = true;
        self.stats.tip_hash = proof.tip_hash;
        Ok(proof)
    }

    fn state(&self) -> SinkState {
        self.state
    }

    fn capabilities(&self) -> SinkCapabilities {
        SinkCapabilities::MEMORY
    }
}

impl<'a, const N: usize, H> MemoryAuditSink<'a, N, H>
where
    H: AuditHasher,
{
    /// Returns `true` when export is permitted by the sink config.
    pub fn can_export(&self) -> bool {
        !(self.config.reject_sensitive_exports && self.segment.contains_sensitive_records())
    }

    /// Returns the digest algorithm used for records.
    pub fn algorithm(&self) -> DigestAlgorithm {
        self.hasher.algorithm()
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SinkDescriptor<'a> {
    /// Component name.
    pub name: &'a str,
    /// Component version marker.
    pub version: u32,
}

impl<'a> SinkDescriptor<'a> {
    /// Creates a sink component descriptor.
    pub const fn new(name: &'a str, version: u32) -> Self {
        Self { name, version }
    }
}

//! Append-only audit segments and hash-chain verification.
//!
//! The MVK skeleton keeps hashing pluggable. [`FixtureHasher`] is deterministic
//! for tests and examples but is not a cryptographic digest provider.

use crate::event::{AuditEvent, DataClass};
use crate::{AuditError, AuditResult};

/// Fixed-width audit hash value.
pub type AuditHash = [u8; 32];

/// Empty hash used as the root previous hash for a segment.
pub const ZERO_HASH: AuditHash = [0; 32];

/// Digest algorithms understood by this crate boundary.
#[repr(u16)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DigestAlgorithm {
    /// Deterministic non-cryptographic fixture hash for host tests.
    Fixture = 1,
    /// External provider selected by a future security review.
    External = 2,
}

impl DigestAlgorithm {
    /// Stable algorithm label.
    pub const fn label(self) -> &'static str {
        match self {
            Self::Fixture => "fixture",
            Self::External => "external",
        }
    }
}

/// Pluggable hash provider for audit records.
pub trait AuditHasher {
    /// Algorithm identifier reported in proofs.
    fn algorithm(&self) -> DigestAlgorithm;

    /// Hashes one event with its previous chain hash.
    fn hash_event(&self, previous_hash: AuditHash, event: &AuditEvent<'_>) -> AuditHash;
}

/// Deterministic non-cryptographic hash provider for host-mode tests.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct FixtureHasher;

impl FixtureHasher {
    fn mix_u64(lanes: &mut [u64; 4], value: u64) {
        lanes[0] = lanes[0].wrapping_add(value).rotate_left(7) ^ lanes[3];
        lanes[1] ^= value.wrapping_mul(0x9e37_79b1_85eb_ca87);
        lanes[2] = lanes[2].wrapping_add(lanes[1]).rotate_left(13);
        lanes[3] = lanes[3].wrapping_mul(0xc2b2_ae3d_27d4_eb4f) ^ lanes[0];
    }

    fn mix_bytes(lanes: &mut [u64; 4], bytes: &[u8]) {
        for (index, byte) in bytes.iter().copied().enumerate() {
            let value = (byte as u64) | ((index as u64) << 8);
            Self::mix_u64(lanes, value);
        }
        Self::mix_u64(lanes, bytes.len() as u64);
    }

    fn finish(lanes: [u64; 4]) -> AuditHash {
        let mut out = [0_u8; 32];
        let lane0 = lanes[0].to_le_bytes();
        let lane1 = lanes[1].to_le_bytes();
        let lane2 = lanes[2].to_le_bytes();
        let lane3 = lanes[3].to_le_bytes();
        out[0..8].copy_from_slice(&lane0);
        out[8..16].copy_from_slice(&lane1);
        out[16..24].copy_from_slice(&lane2);
        out[24..32].copy_from_slice(&lane3);
        out
    }
}

impl AuditHasher for FixtureHasher {
    fn algorithm(&self) -> DigestAlgorithm {
        DigestAlgorithm::Fixture
    }

    fn hash_event(&self, previous_hash: AuditHash, event: &AuditEvent<'_>) -> AuditHash {
        let mut lanes = [
            0x6a09_e667_f3bc_c908,
            0xbb67_ae85_84ca_a73b,
            0x3c6e_f372_fe94_f82b,
            0xa54f_f53a_5f1d_36f1,
        ];
        for chunk in previous_hash.chunks(8) {
            let mut bytes = [0_u8; 8];
            bytes[..chunk.len()].copy_from_slice(chunk);
            Self::mix_u64(&mut lanes, u64::from_le_bytes(bytes));
        }
        Self::mix_u64(&mut lanes, event.event_id as u64);
        Self::mix_u64(&mut lanes, (event.event_id >> 64) as u64);
        Self::mix_u64(&mut lanes, event.sequence);
        Self::mix_u64(&mut lanes, event.timestamp_ns);
        Self::mix_u64(&mut lanes, event.monotonic_counter);
        Self::mix_u64(&mut lanes, event.kind as u64);
        Self::mix_u64(&mut lanes, event.decision as u64);
        Self::mix_u64(&mut lanes, event.status as u64);
        Self::mix_u64(&mut lanes, event.data_class as u64);
        Self::mix_u64(&mut lanes, event.redaction as u64);
        Self::mix_u64(&mut lanes, event.trace.trace_id);
        Self::mix_u64(&mut lanes, event.trace.span_id);
        Self::mix_bytes(&mut lanes, event.principal.as_bytes());
        Self::mix_bytes(&mut lanes, event.component.as_bytes());
        Self::mix_bytes(&mut lanes, event.operation.as_bytes());
        Self::mix_bytes(&mut lanes, event.resource.as_bytes());
        Self::finish(lanes)
    }
}

/// One committed audit record in a segment.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AuditRecord<'a> {
    /// Structured event payload.
    pub event: AuditEvent<'a>,
    /// Hash of the previous record, or [`ZERO_HASH`] for the first record.
    pub previous_hash: AuditHash,
    /// Hash of this record.
    pub record_hash: AuditHash,
    /// Digest algorithm used by the producing sink.
    pub algorithm: DigestAlgorithm,
}

impl<'a> AuditRecord<'a> {
    /// Creates and hashes a record after validating the event.
    pub fn new<H: AuditHasher>(
        event: AuditEvent<'a>,
        previous_hash: AuditHash,
        hasher: &H,
    ) -> AuditResult<Self> {
        event.validate()?;
        Ok(Self {
            event,
            previous_hash,
            record_hash: hasher.hash_event(previous_hash, &event),
            algorithm: hasher.algorithm(),
        })
    }

    /// Recomputes and validates this record hash.
    pub fn verify_with<H: AuditHasher>(&self, hasher: &H) -> AuditResult<()> {
        self.event.validate()?;
        if self.algorithm != hasher.algorithm() {
            return Err(AuditError::UnsupportedAlgorithm);
        }
        let expected = hasher.hash_event(self.previous_hash, &self.event);
        if expected == self.record_hash {
            Ok(())
        } else {
            Err(AuditError::HashMismatch)
        }
    }
}

/// Offline verification proof for an audit segment.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AuditProof {
    /// Segment identifier.
    pub segment_id: u64,
    /// First sequence included in the proof.
    pub first_sequence: u64,
    /// Last sequence included in the proof.
    pub last_sequence: u64,
    /// Number of records covered by this proof.
    pub record_count: u64,
    /// Root previous hash for the first record.
    pub root_hash: AuditHash,
    /// Tip hash after the last record.
    pub tip_hash: AuditHash,
    /// Digest algorithm used by the segment.
    pub algorithm: DigestAlgorithm,
}

impl AuditProof {
    /// Validates proof range and non-empty coverage.
    pub const fn validate(self) -> AuditResult<()> {
        if self.record_count == 0 {
            return Err(AuditError::InvalidProof);
        }
        if self.first_sequence > self.last_sequence {
            return Err(AuditError::InvalidProof);
        }
        match self.last_sequence.checked_sub(self.first_sequence) {
            Some(span) => match span.checked_add(1) {
                Some(count) if count == self.record_count => Ok(()),
                _ => Err(AuditError::InvalidProof),
            },
            None => Err(AuditError::InvalidProof),
        }
    }
}

fn checked_sequence(base_sequence: u64, offset: usize) -> AuditResult<u64> {
    base_sequence
        .checked_add(offset as u64)
        .ok_or(AuditError::OutOfOrder)
}

fn checked_last_sequence(base_sequence: u64, len: usize) -> AuditResult<u64> {
    if len == 0 {
        return Err(AuditError::SegmentEmpty);
    }
    checked_sequence(base_sequence, len - 1)
}

fn validate_segment_algorithm<'a>(
    records: impl Iterator<Item = &'a AuditRecord<'a>>,
    algorithm: DigestAlgorithm,
) -> AuditResult<()> {
    for record in records {
        if record.algorithm != algorithm {
            return Err(AuditError::UnsupportedAlgorithm);
        }
    }
    Ok(())
}

/// Append-only audit segment with fixed in-memory capacity.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AuditSegment<'a, const N: usize> {
    /// Segment identifier.
    pub segment_id: u64,
    /// Expected sequence for the first record.
    pub base_sequence: u64,
    records: [Option<AuditRecord<'a>>; N],
    len: usize,
    sealed: bool,
}

impl<'a, const N: usize> AuditSegment<'a, N> {
    /// Creates an empty append-only segment.
    pub const fn new(segment_id: u64, base_sequence: u64) -> Self {
        Self {
            segment_id,
            base_sequence,
            records: [None; N],
            len: 0,
            sealed: false,
        }
    }

    /// Returns the number of committed records.
    pub const fn len(&self) -> usize {
        self.len
    }

    /// Returns `true` when the segment has no records.
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Returns the fixed segment capacity.
    pub const fn capacity(&self) -> usize {
        N
    }

    /// Returns `true` after the segment is sealed.
    pub const fn is_sealed(&self) -> bool {
        self.sealed
    }

    /// Returns the hash tip for the current segment.
    pub const fn tip_hash(&self) -> AuditHash {
        if self.len == 0 {
            ZERO_HASH
        } else {
            match self.records[self.len - 1] {
                Some(record) => record.record_hash,
                None => ZERO_HASH,
            }
        }
    }

    /// Returns a record by zero-based index.
    pub fn record(&self, index: usize) -> Option<&AuditRecord<'a>> {
        if index < self.len {
            self.records[index].as_ref()
        } else {
            None
        }
    }

    /// Iterates over committed records.
    pub fn iter(&self) -> impl Iterator<Item = &AuditRecord<'a>> {
        self.records[..self.len].iter().filter_map(Option::as_ref)
    }

    /// Appends an event in strict sequence order.
    pub fn append_with<H: AuditHasher>(
        &mut self,
        event: AuditEvent<'a>,
        hasher: &H,
    ) -> AuditResult<AuditRecord<'a>> {
        if self.sealed {
            return Err(AuditError::SegmentSealed);
        }
        if self.len == N {
            return Err(AuditError::CapacityExceeded);
        }
        let expected_sequence = checked_sequence(self.base_sequence, self.len)?;
        if event.sequence != expected_sequence {
            return Err(AuditError::OutOfOrder);
        }
        let record = AuditRecord::new(event, self.tip_hash(), hasher)?;
        self.records[self.len] = Some(record);
        self.len += 1;
        Ok(record)
    }

    /// Seals the segment and returns a proof for offline verification.
    pub fn seal(&mut self, algorithm: DigestAlgorithm) -> AuditResult<AuditProof> {
        if self.len == 0 {
            return Err(AuditError::SegmentEmpty);
        }
        validate_segment_algorithm(self.iter(), algorithm)?;
        self.sealed = true;
        Ok(AuditProof {
            segment_id: self.segment_id,
            first_sequence: self.base_sequence,
            last_sequence: checked_last_sequence(self.base_sequence, self.len)?,
            record_count: self.len as u64,
            root_hash: ZERO_HASH,
            tip_hash: self.tip_hash(),
            algorithm,
        })
    }

    /// Verifies every record and returns a proof when the segment is intact.
    pub fn verify_with<H: AuditHasher>(&self, hasher: &H) -> AuditResult<AuditProof> {
        if self.len == 0 {
            return Err(AuditError::SegmentEmpty);
        }
        let mut previous = ZERO_HASH;
        for (index, record) in self.iter().enumerate() {
            if record.previous_hash != previous {
                return Err(AuditError::HashMismatch);
            }
            if record.event.sequence != checked_sequence(self.base_sequence, index)? {
                return Err(AuditError::OutOfOrder);
            }
            record.verify_with(hasher)?;
            previous = record.record_hash;
        }
        Ok(AuditProof {
            segment_id: self.segment_id,
            first_sequence: self.base_sequence,
            last_sequence: checked_last_sequence(self.base_sequence, self.len)?,
            record_count: self.len as u64,
            root_hash: ZERO_HASH,
            tip_hash: previous,
            algorithm: hasher.algorithm(),
        })
    }

    /// Returns `true` when any committed record contains sensitive data.
    pub fn contains_sensitive_records(&self) -> bool {
        self.iter().any(|record| {
            matches!(
                record.event.data_class,
                DataClass::Sensitive | DataClass::Secret
            )
        })
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct HashChainDescriptor<'a> {
    /// Component name.
    pub name: &'a str,
    /// Component version marker.
    pub version: u32,
}

impl<'a> HashChainDescriptor<'a> {
    /// Creates a hash-chain component descriptor.
    pub const fn new(name: &'a str, version: u32) -> Self {
        Self { name, version }
    }
}

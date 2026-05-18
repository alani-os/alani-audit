use alani_audit::{
    audit_catalog, query_segment, AuditDecision, AuditError, AuditEvent, AuditEventKind,
    AuditHasher, AuditQuery, AuditSegment, AuditSink, AuditStatus, AuditTraceContext,
    ComponentStatus, DataClass, FixtureHasher, ForensicBundle, MemoryAuditSink, QueryAccess,
    QueryDenialReason, RedactionState, SinkState, AUDIT_CATALOG, AUDIT_FEATURE_HASH_CHAIN,
    AUDIT_KNOWN_FEATURES, AUDIT_SCHEMA_VERSION, MAX_AUDIT_LABEL_LEN, MAX_QUERY_RESULTS, ZERO_HASH,
};

fn event(
    event_id: u128,
    sequence: u64,
    kind: AuditEventKind,
    operation: &'static str,
    resource: &'static str,
) -> AuditEvent<'static> {
    AuditEvent::new(event_id, sequence, kind, "root", operation, resource)
        .with_component("kernel")
        .with_time(1_000 + sequence, sequence + 1)
        .with_outcome(AuditDecision::Allow, AuditStatus::Succeeded)
        .with_redaction(DataClass::Operational, RedactionState::Operational)
        .with_trace(AuditTraceContext::new(10, 20 + sequence))
}

#[test]
fn repository_identity_and_catalog_are_stable() {
    let info = alani_audit::component_info();

    assert_eq!(alani_audit::repository_name(), "alani-audit");
    assert_eq!(info.repository, "alani-audit");
    assert_eq!(info.status, ComponentStatus::Experimental);
    assert_eq!(
        alani_audit::module_names(),
        &["event", "sink", "hash_chain", "query"]
    );
    assert_eq!(AUDIT_SCHEMA_VERSION, "alani.audit.v1");
    assert_eq!(AUDIT_CATALOG.schema_version, AUDIT_SCHEMA_VERSION);
    assert_eq!(audit_catalog(), AUDIT_CATALOG);
    assert_eq!(audit_catalog().validate(), Ok(()));
    assert_eq!(
        audit_catalog().features & AUDIT_FEATURE_HASH_CHAIN,
        AUDIT_FEATURE_HASH_CHAIN
    );
    assert_eq!(AUDIT_KNOWN_FEATURES & !audit_catalog().features, 0);
    assert_eq!(audit_catalog().max_label_len, MAX_AUDIT_LABEL_LEN);
    assert_eq!(audit_catalog().max_query_results, MAX_QUERY_RESULTS);
    assert_eq!(
        alani_audit::AuditCatalog {
            features: AUDIT_KNOWN_FEATURES | (1 << 63),
            ..audit_catalog()
        }
        .validate(),
        Err(AuditError::ReservedBits)
    );
}

#[test]
fn events_validate_required_fields_trace_and_redaction() {
    let valid = event(
        1,
        0,
        AuditEventKind::CapabilityDerivation,
        "cap_derive",
        "task:1",
    );

    assert_eq!(valid.validate(), Ok(()));
    assert!(valid.is_audit_critical());
    assert_eq!(AuditEventKind::DeviceOpen.label(), "device_open");
    assert_eq!(AuditDecision::Deny.label(), "deny");
    assert_eq!(DataClass::Secret.label(), "secret");

    assert_eq!(
        AuditEvent::new(
            0,
            0,
            AuditEventKind::AuditQuery,
            "root",
            "audit_query",
            "segment"
        )
        .with_time(1, 1)
        .validate(),
        Err(AuditError::InvalidEvent)
    );
    assert_eq!(
        AuditEvent::new(
            2,
            0,
            AuditEventKind::AuditQuery,
            "",
            "audit_query",
            "segment"
        )
        .with_time(1, 1)
        .validate(),
        Err(AuditError::MissingField)
    );
    assert_eq!(
        AuditEvent::new(
            4,
            0,
            AuditEventKind::AuditQuery,
            "bad principal",
            "audit_query",
            "segment"
        )
        .with_time(1, 1)
        .validate(),
        Err(AuditError::InvalidLabel)
    );
    assert_eq!(
        AuditEvent::new(
            3,
            0,
            AuditEventKind::AuditQuery,
            "root",
            "audit_query",
            "segment"
        )
        .validate(),
        Err(AuditError::MissingField)
    );
    assert_eq!(
        valid.with_trace(AuditTraceContext::new(1, 0)).validate(),
        Err(AuditError::InvalidTrace)
    );
    assert_eq!(
        valid
            .with_redaction(DataClass::Secret, RedactionState::SensitiveRedacted)
            .validate(),
        Err(AuditError::InvalidRedaction)
    );
}

#[test]
fn hash_chain_appends_verifies_and_detects_tampering() {
    let hasher = FixtureHasher;
    let mut segment = AuditSegment::<4>::new(7, 0);
    let first = segment
        .append_with(
            event(10, 0, AuditEventKind::DeviceOpen, "device_open", "uart0"),
            &hasher,
        )
        .unwrap();
    let second = segment
        .append_with(
            event(11, 1, AuditEventKind::MemoryShare, "mem_share", "page:4"),
            &hasher,
        )
        .unwrap();

    assert_ne!(first.record_hash, ZERO_HASH);
    assert_eq!(second.previous_hash, first.record_hash);
    assert_eq!(segment.len(), 2);
    assert!(!segment.is_empty());

    let proof = segment.verify_with(&hasher).unwrap();
    assert_eq!(proof.segment_id, 7);
    assert_eq!(proof.record_count, 2);
    assert_eq!(proof.tip_hash, second.record_hash);
    assert_eq!(proof.validate(), Ok(()));
    assert_eq!(
        segment.seal(alani_audit::DigestAlgorithm::External),
        Err(AuditError::UnsupportedAlgorithm)
    );

    let mut tampered = second;
    tampered.record_hash = ZERO_HASH;
    assert_eq!(tampered.verify_with(&hasher), Err(AuditError::HashMismatch));

    assert_eq!(
        segment.append_with(
            event(
                12,
                3,
                AuditEventKind::AuditQuery,
                "audit_query",
                "segment:7"
            ),
            &hasher,
        ),
        Err(AuditError::OutOfOrder)
    );
}

#[test]
fn memory_sink_enforces_strict_append_capacity_and_sealing() {
    let mut sink = MemoryAuditSink::<2>::new(9, 0);

    assert_eq!(sink.state(), SinkState::Open);
    assert!(sink.capabilities().tamper_evident);
    assert_eq!(
        sink.append(event(
            20,
            0,
            AuditEventKind::ReleasePackaging,
            "package_release",
            "mvk"
        ))
        .unwrap()
        .event
        .sequence,
        0
    );
    assert_eq!(
        sink.append(event(
            21,
            1,
            AuditEventKind::StorageMutation,
            "write_segment",
            "audit:9"
        ))
        .unwrap()
        .event
        .sequence,
        1
    );
    assert_eq!(
        sink.append(event(
            22,
            2,
            AuditEventKind::AuditQuery,
            "audit_query",
            "audit:9"
        )),
        Err(AuditError::CapacityExceeded)
    );
    assert_eq!(sink.stats().accepted, 2);
    assert_eq!(sink.stats().rejected, 1);
    assert_eq!(sink.flush().unwrap().flushed, 1);

    let proof = sink.seal().unwrap();
    assert_eq!(proof.record_count, 2);
    assert_eq!(sink.state(), SinkState::Sealed);
    assert_eq!(
        sink.append(event(
            23,
            2,
            AuditEventKind::AuditQuery,
            "audit_query",
            "audit:9"
        )),
        Err(AuditError::SegmentSealed)
    );
}

#[test]
fn queries_fail_closed_and_return_bounded_results() {
    let mut sink = MemoryAuditSink::<4>::new(11, 0);
    sink.append(event(
        30,
        0,
        AuditEventKind::PolicyDecision,
        "policy_eval",
        "resource:alpha",
    ))
    .unwrap();
    sink.append(
        AuditEvent::security_denial(31, 1, "agent-a", "device_open", "uart0")
            .with_component("security")
            .with_time(2_000, 2)
            .with_trace(AuditTraceContext::new(77, 88)),
    )
    .unwrap();

    let public_denial_query = AuditQuery::range(0, 10)
        .with_kind(AuditEventKind::SecurityDenial)
        .with_max_data_class(DataClass::Sensitive);
    let authorization = public_denial_query.evaluate_access(QueryAccess::PUBLIC_READER);
    assert_eq!(authorization.reason, Some(QueryDenialReason::SensitiveData));
    assert_eq!(
        query_segment::<4, 4>(
            sink.segment(),
            public_denial_query,
            QueryAccess::PUBLIC_READER
        ),
        Err(AuditError::AccessDenied)
    );

    let secret_without_sensitive = QueryAccess {
        may_read_public: true,
        may_read_sensitive: false,
        may_read_secret: true,
        may_query_denials: true,
    };
    assert_eq!(
        AuditQuery::range(0, 10)
            .with_max_data_class(DataClass::Secret)
            .evaluate_access(secret_without_sensitive)
            .reason,
        Some(QueryDenialReason::SensitiveData)
    );
    assert_eq!(
        AuditQuery::range(0, 10)
            .with_principal("bad principal")
            .validate(),
        Err(AuditError::InvalidLabel)
    );

    let denial_event = public_denial_query
        .denial_event(32, 2, "agent-a", authorization.reason.unwrap())
        .with_time(3_000, 3)
        .with_component("audit");
    assert_eq!(denial_event.validate(), Ok(()));
    assert_eq!(denial_event.kind, AuditEventKind::SecurityDenial);

    let results = query_segment::<4, 4>(
        sink.segment(),
        public_denial_query,
        QueryAccess::FORENSIC_READER,
    )
    .unwrap();
    assert_eq!(results.len(), 1);
    assert_eq!(results.record(0).unwrap().event.principal, "agent-a");

    let truncated = query_segment::<4, 1>(
        sink.segment(),
        AuditQuery::range(0, 10)
            .with_max_data_class(DataClass::Sensitive)
            .with_max_results(2),
        QueryAccess::FORENSIC_READER,
    )
    .unwrap();
    assert_eq!(truncated.len(), 1);
    assert!(truncated.is_truncated());
}

#[test]
fn forensic_bundle_validates_proof_and_export_redaction() {
    let mut sink = MemoryAuditSink::<2>::new(15, 0);
    sink.append(event(
        40,
        0,
        AuditEventKind::AuditVerification,
        "audit_verify",
        "segment:15",
    ))
    .unwrap();

    let proof = sink.seal().unwrap();
    let bundle = ForensicBundle::new("image-001", proof, [9; 32], "build-abc")
        .with_operator_notes("verified in host-mode test");
    assert_eq!(bundle.validate(), Ok(()));

    assert_eq!(
        bundle
            .with_redaction(RedactionState::UnredactedSensitive)
            .validate(),
        Err(AuditError::InvalidRedaction)
    );
    assert!(AuditError::AccessDenied.is_security_relevant());
    assert!(!AuditError::FieldTooLong.is_security_relevant());
}

#[test]
fn fixture_hasher_is_deterministic_for_host_tests() {
    let hasher = FixtureHasher;
    let record = event(
        50,
        0,
        AuditEventKind::ModelInference,
        "model_infer",
        "model:mock",
    );

    assert_eq!(hasher.algorithm().label(), "fixture");
    assert_eq!(
        hasher.hash_event(ZERO_HASH, &record),
        hasher.hash_event(ZERO_HASH, &record)
    );
}

//! What `oath doctor` finds in the store.
//!
//! Each kind of defect is planted, as a crash, a bad disk or a careless hand
//! would leave it, and found with its subject; what is derived is repaired,
//! and what is canonical never is. A healthy store finds nothing, and the
//! checks record nothing.

use crate::common;

use common::{Bootstrap, Harness};
use oath_core::artifact::ArtifactKind;
use oath_core::authority::EvidenceAuthority;
use oath_core::event::{EventEnvelope, StreamRef};
use oath_core::ids::EventId;
use oath_core::memory::{
    Currency, EvidenceRef, EvidenceRelation, Memory, MemoryCreator, MemoryEvidence, MemoryScope,
    MemoryType, MemoryVisibility, RetentionTier, ScopeBinding, UnitInterval, Veracity,
};
use oath_core::session::{Turn, TurnStatus};
use oath_store::artifact::{ArtifactStore as _, PutRequest};
use oath_store::doctor::{
    ArtifactDepth, Finding, FindingKind, Findings, Repair, Weight, examine, rebuild_memory_index,
};
use oath_store::{EventQuery, EventStore as _, SqliteEventStore, StateMutation};

fn found(h: &Harness, depth: ArtifactDepth) -> Vec<Finding> {
    let mut findings = Findings::default();
    examine(&h.db, &h.dir.path().join("artifacts"), depth, &mut findings).unwrap();
    findings.into_vec()
}

fn kinds(findings: &[Finding]) -> Vec<FindingKind> {
    findings.iter().map(|finding| finding.kind).collect()
}

/// A connection of the test's own, for planting what no writer would.
fn tamper(h: &Harness) -> rusqlite::Connection {
    rusqlite::Connection::open(h.db.path()).unwrap()
}

fn message(h: &Harness, b: &Bootstrap, text: &str) -> EventEnvelope {
    h.writer
        .commit(h.user_message(b.session_id, text), Vec::new())
        .unwrap()
}

fn unit(value: f64) -> UnitInterval {
    UnitInterval::new(value).unwrap()
}

fn store_memory(h: &Harness, b: &Bootstrap, content: &str, evidence: EventId) -> Memory {
    let now = h.now();
    let memory = Memory {
        id: h.world.next_id(),
        r#type: MemoryType::Decision,
        subtype: None,
        content: content.to_owned(),
        scope: MemoryScope::new([ScopeBinding::User(b.principal_id)]).unwrap(),
        importance: unit(0.6),
        confidence: unit(0.8),
        authority: EvidenceAuthority::UserExplicit,
        veracity: Veracity::Unverified,
        currency: Currency::Active,
        retention_tier: RetentionTier::Durable,
        retrieval_priority: unit(0.5),
        visibility: MemoryVisibility::SharedCanonical,
        valid_from: Some(now),
        valid_until: None,
        last_verified_at: None,
        created_at: now,
        updated_at: now,
        last_accessed_at: None,
        access_count: 0,
        entities: Vec::new(),
        tags: Vec::new(),
        created_by: MemoryCreator::Person,
        curator_version: None,
        forgotten_at: None,
    };
    h.writer
        .commit(
            h.user_message(b.session_id, "carrier"),
            vec![StateMutation::InsertMemory {
                memory: Box::new(memory.clone()),
                evidence: vec![MemoryEvidence {
                    memory_id: memory.id,
                    evidence: EvidenceRef::Event(evidence),
                    relation: EvidenceRelation::Supports,
                    authority: EvidenceAuthority::UserExplicit,
                    independent_family_id: "person".into(),
                    weight: Some(unit(1.0)),
                }],
            }],
        )
        .unwrap();
    memory
}

#[test]
fn a_healthy_store_has_no_findings_and_the_checks_record_nothing() {
    let h = Harness::new();
    let b = h.bootstrap();
    let said = message(&h, &b, "hello");
    store_memory(&h, &b, "the ledger is append only", said.id);
    h.artifacts
        .put(
            b"some output",
            PutRequest::new(ArtifactKind::ProcessStdout, "text/plain"),
        )
        .unwrap();
    h.artifacts
        .put(
            "a long line of text\n".repeat(200).as_bytes(),
            PutRequest::new(ArtifactKind::ProcessStdout, "text/plain"),
        )
        .unwrap();
    let before = SqliteEventStore::from_writer(&h.writer)
        .read(&EventQuery::default())
        .unwrap()
        .len();

    assert_eq!(found(&h, ArtifactDepth::Rehash), Vec::new());
    assert_eq!(found(&h, ArtifactDepth::Sizes), Vec::new());

    assert_eq!(
        SqliteEventStore::from_writer(&h.writer)
            .read(&EventQuery::default())
            .unwrap()
            .len(),
        before,
        "doctor records no event"
    );
}

// A gap no session's deletion accounts for is a finding, and one is never
// repaired, since repairing it would invent history (a deletion's own are
// `session_deletion`'s).
#[test]
fn a_gap_in_the_ledger_or_a_stream_is_a_defect_never_repaired() {
    let h = Harness::new();
    let b = h.bootstrap();
    let _first = message(&h, &b, "one");
    let middle = message(&h, &b, "two");
    let _third = message(&h, &b, "three");
    let last = message(&h, &b, "four");
    let conn = tamper(&h);
    for event in [&middle, &last] {
        conn.execute("DELETE FROM events WHERE id = ?1", [event.id.to_string()])
            .unwrap();
    }

    let findings = found(&h, ArtifactDepth::Rehash);
    let middle_seq = middle.global_seq.get();
    assert!(
        findings.iter().any(|f| f.kind == FindingKind::LedgerGap
            && f.subject == format!("global_seq {middle_seq} to {middle_seq}")),
        "{findings:#?}"
    );
    let last_seq = last.global_seq.get();
    assert!(
        findings.iter().any(|f| f.kind == FindingKind::LedgerGap
            && f.subject == format!("global_seq {last_seq} to {last_seq}")),
        "the latest events' loss is a gap too: {findings:#?}"
    );
    let session = StreamRef::session(b.session_id);
    assert!(
        findings.iter().any(|f| f.kind == FindingKind::StreamGap
            && f.subject == format!("{}:{}", session.kind().label(), session.id().as_str())),
        "{findings:#?}"
    );
    assert!(findings.iter().all(|f| f.repair.is_none()));
    assert!(
        findings
            .iter()
            .all(|f| f.kind.weight(false) == Weight::Defect)
    );
}

// A watermark is bookkeeping, but one past the ledger's head claims events the
// ledger lacks, a defect reported and never repaired; one at the head, or
// behind it, is a projection's ordinary state.
#[test]
fn a_watermark_past_the_ledgers_head_is_a_defect_never_repaired() {
    let h = Harness::new();
    let b = h.bootstrap();
    let last = message(&h, &b, "one").global_seq;
    h.writer.advance_projection("caught-up", last).unwrap();
    h.writer
        .advance_projection("behind", oath_core::event::GlobalSeq::new(1))
        .unwrap();
    assert!(!kinds(&found(&h, ArtifactDepth::Rehash)).contains(&FindingKind::WatermarkAhead));

    h.writer
        .advance_projection("ahead", oath_core::event::GlobalSeq::new(last.get() + 5))
        .unwrap();
    let findings = found(&h, ArtifactDepth::Rehash);
    let ahead: Vec<&Finding> = findings
        .iter()
        .filter(|f| f.kind == FindingKind::WatermarkAhead)
        .collect();
    assert_eq!(ahead.len(), 1, "{findings:#?}");
    assert_eq!(ahead[0].subject, "projection ahead");
    assert_eq!(ahead[0].repair, None);
    assert_eq!(FindingKind::WatermarkAhead.weight(false), Weight::Defect);
}

// A row with no content is missing, content that does not match is corrupt, and
// neither is repaired; a purged row is not missing; content no row names and a
// temporary are information.
#[test]
fn artifacts_missing_corrupt_orphaned_or_left_over_are_found() {
    let h = Harness::new();
    let root = h.dir.path().join("artifacts");
    let text = |bytes: &[u8]| {
        h.artifacts
            .put(
                bytes,
                PutRequest::new(ArtifactKind::ProcessStdout, "text/plain"),
            )
            .unwrap()
    };
    let missing = text(b"gone");
    let altered = text(b"altered in place");
    let truncated = text(b"cut short by a bad disk");
    let purged = text(b"purged by retention");
    h.artifacts.purge_content(purged.id).unwrap();
    std::fs::remove_file(root.join("blobs").join(&missing.storage_key)).unwrap();
    std::fs::write(
        root.join("blobs").join(&altered.storage_key),
        b"ALTERED in place",
    )
    .unwrap();
    std::fs::write(root.join("blobs").join(&truncated.storage_key), b"cut").unwrap();
    std::fs::create_dir_all(root.join("blobs").join("ff")).unwrap();
    std::fs::write(root.join("blobs").join("ff").join("stray.bin"), b"stray").unwrap();
    std::fs::write(root.join("tmp").join("half-written"), b"half").unwrap();

    let findings = found(&h, ArtifactDepth::Rehash);
    let about = |kind: FindingKind, subject: &str| {
        findings
            .iter()
            .find(|f| f.kind == kind && f.subject == subject)
            .unwrap_or_else(|| panic!("no {kind:?} for {subject}: {findings:#?}"))
    };
    assert_eq!(
        about(
            FindingKind::ArtifactMissing,
            &format!("artifact {}", missing.id)
        )
        .repair,
        None
    );
    assert!(
        about(
            FindingKind::ArtifactCorrupt,
            &format!("artifact {}", altered.id)
        )
        .detail
        .contains("digest")
    );
    about(
        FindingKind::ArtifactCorrupt,
        &format!("artifact {}", truncated.id),
    );
    about(FindingKind::ArtifactOrphan, "blob ff/stray.bin");
    let temporary = findings
        .iter()
        .find(|f| f.kind == FindingKind::ArtifactTemporary)
        .unwrap();
    assert_eq!(temporary.repair, Some(Repair::RemoveTemporary));
    assert!(
        !findings
            .iter()
            .any(|f| f.subject == format!("artifact {}", purged.id)),
        "a purged artifact keeps its record and owns no content: {findings:#?}"
    );
    assert_eq!(
        FindingKind::ArtifactOrphan.weight(false),
        Weight::Information
    );
    assert_eq!(
        FindingKind::ArtifactTemporary.weight(true),
        Weight::Information
    );

    // `--quick` sees sizes only: the truncated one, not the altered one.
    let quick = found(&h, ArtifactDepth::Sizes);
    assert!(quick.iter().any(|f| f.kind == FindingKind::ArtifactCorrupt
        && f.subject == format!("artifact {}", truncated.id)));
    assert!(!quick.iter().any(|f| f.kind == FindingKind::ArtifactCorrupt
        && f.subject == format!("artifact {}", altered.id)));
    assert!(quick.iter().any(|f| f.kind == FindingKind::ArtifactMissing));
}

#[test]
fn a_compressed_artifact_is_judged_by_its_content_not_its_blob() {
    let h = Harness::new();
    let root = h.dir.path().join("artifacts");
    let content = "a log line that repeats\n".repeat(400);
    let artifact = h
        .artifacts
        .put(
            content.as_bytes(),
            PutRequest::new(ArtifactKind::ProcessStdout, "text/plain"),
        )
        .unwrap();
    assert_eq!(artifact.compression, oath_core::artifact::Compression::Zstd);
    assert_eq!(found(&h, ArtifactDepth::Rehash), Vec::new());

    let other = zstd::stream::encode_all("another log\n".repeat(400).as_bytes(), 3).unwrap();
    std::fs::write(root.join("blobs").join(&artifact.storage_key), other).unwrap();
    let findings = found(&h, ArtifactDepth::Rehash);
    assert_eq!(kinds(&findings), vec![FindingKind::ArtifactCorrupt]);
}

/// A zstd frame the store wrote under the `zstd` 0.13 crate (zstd-safe 7.2.4,
/// zstd-sys 2.0.16, libzstd 1.5.7): `zstd::stream::encode_all` at the store's
/// level 3 over [`ZSTD_013_CONTENT`]. Frozen here, never regenerated, so the
/// store's readers are held to frames already on disk from before the move to
/// 0.14, not only to frames the current crate writes.
const ZSTD_013_FRAME: [u8; 59] = [
    0x28, 0xb5, 0x2f, 0xfd, 0x00, 0x58, 0x95, 0x01, 0x00, 0x94, 0x02, 0x61, 0x6e, 0x20, 0x61, 0x72,
    0x74, 0x69, 0x66, 0x61, 0x63, 0x74, 0x20, 0x6c, 0x69, 0x6e, 0x65, 0x20, 0x77, 0x72, 0x69, 0x74,
    0x74, 0x65, 0x6e, 0x20, 0x75, 0x6e, 0x64, 0x65, 0x72, 0x20, 0x7a, 0x73, 0x74, 0x64, 0x20, 0x30,
    0x2e, 0x31, 0x33, 0x0a, 0x01, 0x00, 0xa1, 0x87, 0xfd, 0xaa, 0x0c,
];

/// What [`ZSTD_013_FRAME`] decompresses to: this line, 32 times.
const ZSTD_013_CONTENT: &str = "an artifact line written under zstd 0.13\n";

// Artifact store: a compressed artifact stays readable across a change of the
// compression library. Its blob, written before the upgrade, is read whole,
// verified, ranged and rehashed by `oath doctor` as it was.
#[test]
fn an_artifact_compressed_by_zstd_0_13_still_reads_and_verifies() {
    let h = Harness::new();
    let root = h.dir.path().join("artifacts");
    let content = ZSTD_013_CONTENT.repeat(32);
    assert_eq!(
        zstd::stream::decode_all(ZSTD_013_FRAME.as_slice()).unwrap(),
        content.as_bytes(),
        "the frozen frame decodes under the current crate"
    );

    let artifact = h
        .artifacts
        .put(
            content.as_bytes(),
            PutRequest::new(ArtifactKind::ProcessStdout, "text/plain"),
        )
        .unwrap();
    assert_eq!(artifact.compression, oath_core::artifact::Compression::Zstd);
    // The blob the current crate wrote is replaced by the one 0.13 wrote for
    // the same content, as if it had been on disk since before the upgrade.
    std::fs::write(
        root.join("blobs").join(&artifact.storage_key),
        ZSTD_013_FRAME,
    )
    .unwrap();

    assert_eq!(h.artifacts.get(artifact.id).unwrap(), content.as_bytes());
    h.artifacts.verify(artifact.id).unwrap();
    assert_eq!(
        h.artifacts.range(artifact.id, 3, 8).unwrap(),
        &content.as_bytes()[3..11]
    );
    assert_eq!(found(&h, ArtifactDepth::Rehash), Vec::new());
}

// A turn a stopped host left running is what its recovery settles, and
// `--repair` runs that recovery.
#[test]
fn a_turn_its_host_left_running_is_a_defect_recovery_repairs() {
    let h = Harness::new();
    let b = h.bootstrap();
    let trigger = message(&h, &b, "go");
    let turn_id = common::turn_id(&h.world);
    h.writer
        .commit(
            h.user_message(b.session_id, "carrier"),
            vec![StateMutation::InsertTurn(Box::new(Turn {
                id: turn_id,
                session_id: b.session_id,
                task_id: Some(b.task_id),
                root_agent_id: b.agent_id,
                agent_id: Some(b.agent_id),
                status: TurnStatus::Running,
                started_at: h.now(),
                completed_at: None,
                trigger_event_id: trigger.id,
                intent: None,
                budget_id: None,
            }))],
        )
        .unwrap();
    let findings = found(&h, ArtifactDepth::Rehash);
    assert_eq!(kinds(&findings), vec![FindingKind::TurnRunning]);
    assert_eq!(findings[0].subject, format!("turn {turn_id}"));
    assert_eq!(findings[0].repair, Some(Repair::Recover));
}

#[test]
fn evidence_that_resolves_to_nothing_is_a_defect() {
    let h = Harness::new();
    let b = h.bootstrap();
    let never: EventId = h.world.next_id();
    let memory = store_memory(&h, &b, "said in a session since purged", never);
    let findings = found(&h, ArtifactDepth::Rehash);
    assert_eq!(kinds(&findings), vec![FindingKind::EvidenceUnresolved]);
    assert_eq!(findings[0].subject, format!("memory {}", memory.id));
    assert!(findings[0].detail.contains(&never.to_string()));
    assert_eq!(findings[0].repair, None, "evidence is never invented");
}

// The text index is derived, so a row that names nothing and a memory it lacks
// are both rebuilt from the records.
#[test]
fn a_derived_index_that_disagrees_with_its_records_is_rebuilt() {
    let h = Harness::new();
    let b = h.bootstrap();
    let said = message(&h, &b, "hello");
    let memory = store_memory(&h, &b, "the writer is single", said.id);
    let conn = tamper(&h);
    conn.execute(
        "DELETE FROM memory_fts WHERE owner_id = ?1",
        [memory.id.to_string()],
    )
    .unwrap();
    let nobody: oath_core::ids::MemoryId = h.world.next_id();
    conn.execute(
        "INSERT INTO memory_fts (owner_kind, owner_id, content) VALUES ('MEMORY', ?1, 'stale')",
        [nobody.to_string()],
    )
    .unwrap();

    let findings = found(&h, ArtifactDepth::Rehash);
    assert_eq!(
        kinds(&findings),
        vec![FindingKind::IndexStale, FindingKind::IndexMissing],
        "{findings:#?}"
    );
    assert!(
        findings
            .iter()
            .all(|f| f.repair == Some(Repair::RebuildIndex))
    );

    let rebuilt = rebuild_memory_index(&h.db).unwrap();
    assert_eq!(rebuilt.text_rows, 1);
    assert_eq!(found(&h, ArtifactDepth::Rehash), Vec::new());
    assert_eq!(
        oath_store::repository::memory::search_text(&h.db.reader().unwrap(), "writer", 5)
            .unwrap()
            .len(),
        1,
        "recall finds it by its words again"
    );
}

#[test]
fn an_agent_whose_lineage_disagrees_with_its_parents_is_a_defect() {
    let h = Harness::new();
    let b = h.bootstrap();
    tamper(&h)
        .execute(
            "UPDATE agents SET depth = 2 WHERE id = ?1",
            [b.agent_id.to_string()],
        )
        .unwrap();
    let findings = found(&h, ArtifactDepth::Rehash);
    assert_eq!(kinds(&findings), vec![FindingKind::LineageBroken]);
    assert_eq!(findings[0].subject, format!("agent {}", b.agent_id));
    assert!(findings[0].detail.contains("depth is 2"));
}

#[test]
fn a_reference_to_a_row_that_does_not_exist_is_a_defect() {
    let h = Harness::new();
    let b = h.bootstrap();
    let conn = tamper(&h);
    conn.pragma_update(None, "foreign_keys", "OFF").unwrap();
    let elsewhere: oath_core::ids::SessionId = h.world.next_id();
    conn.execute(
        "UPDATE agents SET session_id = ?1 WHERE id = ?2",
        [elsewhere.to_string(), b.agent_id.to_string()],
    )
    .unwrap();
    let findings = found(&h, ArtifactDepth::Rehash);
    assert!(
        findings
            .iter()
            .any(|f| f.kind == FindingKind::ForeignKey && f.subject.starts_with("agents row")),
        "{findings:#?}"
    );
}

// An `UNKNOWN` no person resolved is information, and a defect under
// `--strict`.
#[test]
fn only_strict_counts_an_unresolved_unknown() {
    assert_eq!(
        FindingKind::OperationUnknown.weight(false),
        Weight::Information
    );
    assert_eq!(FindingKind::OperationUnknown.weight(true), Weight::Defect);
    assert_eq!(FindingKind::OperationHeld.weight(true), Weight::Information);
    assert_eq!(
        FindingKind::OperationUnsettled.weight(false),
        Weight::Defect
    );
}

#[test]
fn many_findings_of_one_kind_are_listed_up_to_a_bound_and_counted() {
    let mut findings = Findings::default();
    for n in 0..oath_store::doctor::LISTED_PER_KIND + 5 {
        findings.push(Finding::new(
            FindingKind::ArtifactOrphan,
            format!("blob {n}"),
            "stray",
            None,
        ));
    }
    let listed = findings.into_vec();
    assert_eq!(listed.len(), oath_store::doctor::LISTED_PER_KIND + 1);
    assert_eq!(listed.last().unwrap().detail, "and 5 more of this kind");
}

// Past the listing bound, how many of a kind write to a person's folder is
// still counted, and the line for the rest says how many and names the first
// one's folder, so `oath restore`'s check weighs every one of them.
#[test]
fn findings_writing_to_a_folder_are_counted_past_the_listing_bound() {
    let bound = oath_store::doctor::LISTED_PER_KIND;
    let mut findings = Findings::default();
    for n in 0..bound + 5 {
        let finding = Finding::new(
            FindingKind::ProcessUnended,
            format!("process {n}"),
            "never ended",
            Some(Repair::Recover),
        );
        findings.push(if n % 2 == 0 {
            finding.in_folder(format!("/folder/{n}"))
        } else {
            finding
        });
    }
    assert_eq!(
        findings.in_folders().get(&FindingKind::ProcessUnended),
        Some(&(bound + 5).div_ceil(2))
    );
    let listed = findings.into_vec();
    let more = listed.last().unwrap();
    assert_eq!(
        more.folder.as_deref(),
        Some(format!("/folder/{bound}").as_str())
    );
    assert!(
        more.detail.contains("3 settled by writing to a folder"),
        "{}",
        more.detail
    );
}

/// A `Network` scope naming `*.<suffix>:443`, as one stored before the host
/// refused it could: decoded, since its text form no longer parses.
fn wildcard_on(suffix: &str) -> oath_core::capability::ResourceScope {
    serde_json::from_value(serde_json::json!({
        "kind": "NETWORK",
        "destinations": [
            { "kind": "HOST", "host": "crates.io", "port": 443 },
            { "kind": "HOST_SUFFIX", "suffix": suffix, "port": 443 },
        ],
    }))
    .unwrap()
}

fn network_grant(
    h: &Harness,
    b: &Bootstrap,
    scope: oath_core::capability::ResourceScope,
) -> oath_core::capability::CapabilityGrant {
    use oath_core::capability::{
        CapabilityGrant, DelegationPolicy, GrantConstraints, GrantIssuer, GrantLifetime,
        GrantStatus, GrantSubject,
    };
    use oath_core::event::{CapabilityGrantIssued, DomainEvent, NewEvent};
    let grant = CapabilityGrant {
        id: h.world.next_id(),
        principal_id: b.principal_id,
        subject: GrantSubject::Agent(b.agent_id),
        capability: "network.connect".parse().unwrap(),
        resource_scope: scope,
        constraints: GrantConstraints::default(),
        issued_by: GrantIssuer::Approval {
            approval_id: h.world.next_id(),
        },
        reason: "the person allowed it for the session".into(),
        parent_grant_id: None,
        lifetime: GrantLifetime::Session,
        delegation_policy: DelegationPolicy::default(),
        created_at: h.now(),
        expires_at: None,
        consumed_at: None,
        held_for_operation_id: None,
        status: GrantStatus::Active,
    };
    h.writer
        .commit(
            NewEvent::builder(
                StreamRef::capability(grant.id),
                h.now(),
                DomainEvent::CapabilityGrantIssued(CapabilityGrantIssued::from(&grant)),
            )
            .principal(grant.principal_id)
            .build(),
            vec![StateMutation::InsertCapabilityGrant(Box::new(
                grant.clone(),
            ))],
        )
        .unwrap();
    grant
}

fn network_rule(
    h: &Harness,
    scope: oath_core::capability::ResourceScope,
) -> oath_core::capability::PolicyRule {
    use oath_core::capability::{
        GrantConstraints, PolicyEffect, PolicyLayer, PolicyMatcher, PolicyRule, PolicyScope,
        ResourceMatch,
    };
    use oath_core::event::{DomainEvent, NewEvent, PolicyRuleCreated};
    let rule = PolicyRule {
        id: h.world.next_id(),
        scope: PolicyScope::Global,
        effect: PolicyEffect::Allow,
        matcher: PolicyMatcher::Capability {
            capability: "network.connect".parse().unwrap(),
            resource: ResourceMatch::Scope {
                resource_scope: scope,
            },
        },
        constraints: GrantConstraints::default(),
        source: PolicyLayer::User,
        priority: 0,
        trusted: true,
        approved_by: None,
        provenance: None,
        created_at: h.now(),
        revoked_at: None,
    };
    h.writer
        .commit(
            NewEvent::builder(
                StreamRef::system(),
                h.now(),
                DomainEvent::PolicyRuleCreated(PolicyRuleCreated::from(&rule)),
            )
            .build(),
            vec![StateMutation::InsertPolicyRule(Box::new(rule.clone()))],
        )
        .unwrap();
    rule
}

// An active grant and a person's standing rule on a wildcard on a public
// suffix, stored before the host refused one, read back as they were stored and
// are each named, `grant_public_suffix`, information with no repair, saying the
// suffix and that the broker does not honour it. A revoked grant, a withdrawn rule, and a
// grant one label further down, are not named.
#[test]
fn a_grant_or_standing_rule_on_a_public_suffix_is_named_as_information() {
    use oath_core::event::{CapabilityGrantRevoked, DomainEvent, NewEvent, PolicyRuleRevoked};
    let h = Harness::new();
    let b = h.bootstrap();
    let named_grant = network_grant(&h, &b, wildcard_on("github.io"));
    assert_eq!(
        oath_store::repository::grant::get(&h.db.reader().unwrap(), named_grant.id)
            .unwrap()
            .unwrap(),
        named_grant,
        "a stored scope reads back as it was stored"
    );
    let named_rule = network_rule(&h, wildcard_on("s3.amazonaws.com"));
    let narrower: oath_core::capability::ResourceScope =
        serde_json::from_value(serde_json::json!({
            "kind": "NETWORK",
            "destinations": [{ "kind": "HOST_SUFFIX", "suffix": "example.co.uk", "port": 443 }],
        }))
        .unwrap();
    network_grant(&h, &b, narrower.clone());
    network_rule(&h, narrower);
    let revoked = network_grant(&h, &b, wildcard_on("co.uk"));
    h.writer
        .commit(
            NewEvent::builder(
                StreamRef::capability(revoked.id),
                h.now(),
                DomainEvent::CapabilityGrantRevoked(CapabilityGrantRevoked {
                    grant_id: revoked.id,
                    reason: "the session ended".into(),
                }),
            )
            .build(),
            vec![StateMutation::RevokeCapabilityGrant {
                grant_id: revoked.id,
            }],
        )
        .unwrap();
    let withdrawn = network_rule(&h, wildcard_on("co.uk"));
    h.writer
        .commit(
            NewEvent::builder(
                StreamRef::system(),
                h.now(),
                DomainEvent::PolicyRuleRevoked(PolicyRuleRevoked {
                    rule_id: withdrawn.id,
                    reason: "the person withdrew it".into(),
                }),
            )
            .build(),
            vec![StateMutation::RevokePolicyRule {
                rule_id: withdrawn.id,
            }],
        )
        .unwrap();

    let found: Vec<Finding> = found(&h, ArtifactDepth::Sizes)
        .into_iter()
        .filter(|f| f.kind == FindingKind::GrantPublicSuffix)
        .collect();
    assert_eq!(found.len(), 2, "{found:?}");
    let [grant, rule] = &found[..] else {
        unreachable!()
    };
    assert_eq!(
        grant.subject,
        format!("grant {} network.connect", named_grant.id)
    );
    assert!(
        grant
            .detail
            .contains("*.github.io, a wildcard on a public suffix")
            && grant.detail.contains("the broker no longer honours"),
        "{}",
        grant.detail
    );
    assert_eq!(
        rule.subject,
        format!("policy rule {} network.connect", named_rule.id)
    );
    assert!(
        rule.detail
            .contains("*.s3.amazonaws.com, a wildcard on a public suffix"),
        "{}",
        rule.detail
    );
    for finding in &found {
        assert_eq!(finding.kind.label(), "grant_public_suffix");
        assert_eq!(finding.kind.weight(true), Weight::Information);
        assert_eq!(finding.repair, None);
    }
}

//! Deleting a session.
//!
//! Through real sessions driven by the scripted model. A deletion removes
//! the session's history and every record naming it, its artifacts that
//! nothing else references with their content, its evaluation copies, and
//! forgets the memories it was all the evidence of, while every other
//! memory keeps its own evidence and every other session is untouched;
//! what is left is a tombstone, `session.deleted` and a forgotten memory's
//! identity. A deletion stopped after its commit is finished at the next
//! start. A session still doing anything, or forked, is not deleted.

use std::collections::BTreeSet;
use std::path::Path;
use std::sync::Arc;

use oath_core::authority::EvidenceAuthority;
use oath_core::capability::{
    GrantConstraints, PolicyEffect, PolicyLayer, PolicyMatcher, PolicyRule, PolicyScope,
    ResourceMatch,
};
use oath_core::event::{
    ContentRef, DomainEvent, EventEnvelope, MemoryVerified, NewEvent, PolicyRuleCreated,
    ProcessStarted, StreamRef,
};
use oath_core::ids::{AgentId, ArtifactId, EventId, MemoryId, PrincipalId, SeededIds, SessionId};
use oath_core::memory::{
    Currency, EvidenceRef, EvidenceRelation, Memory, MemoryCreator, MemoryEvidence, MemoryScope,
    MemoryType, MemoryVisibility, RetentionTier, ScopeBinding, UnitInterval, Veracity,
};
use oath_core::mining::{
    CaseDraftEntry, DraftAuthor, DraftDecision, DraftDecisionEntry, MiningFindingEntry,
    MiningQuery, MiningRunEntry,
};
use oath_core::session::TurnStatus;
use oath_core::time::{Clock as _, FixedClock, Timestamp};
use oath_execution::sandbox::{
    HostBindings, PreparedSandbox, ProcessSignal, SandboxBackend, SandboxRefusal,
};
use oath_runtime::eval::mining::DraftBody;
use oath_runtime::eval::{ExportDirectory, ExportPurpose};
use oath_runtime::{
    Cancellation, Deleted, InProcessSessionRuntime, ModelSource, RuntimeConfig, RuntimeError,
    SessionRuntime, tool_capabilities,
};
use oath_store::artifact::{ArtifactStore, LocalCasArtifactStore, PutRequest};
use oath_store::doctor::{ArtifactDepth, FindingKind, Findings, Weight, examine};
use oath_store::repository::{memory as memory_repo, session, session_deletion};
use oath_store::{Database, DatabaseConfig, EventQuery, EventStore, EventWriter, StateMutation};

const SEED: u64 = 0x16_06;

/// The words only the deleted session ever held.
const PHRASE: &str = "zebra-quartz-seventeen";

/// A sandbox backend that holds every launch at `prepare` until it is let
/// go, then refuses it: a turn running for exactly as long as a test needs.
#[derive(Debug, Default)]
struct HeldBackend {
    entered: tokio::sync::Notify,
    released: tokio::sync::Notify,
}

#[async_trait::async_trait]
impl SandboxBackend for HeldBackend {
    fn kind(&self) -> oath_core::sandbox::SandboxBackendKind {
        oath_core::sandbox::SandboxBackendKind::Bubblewrap
    }

    async fn probe(&self) -> Result<(), SandboxRefusal> {
        Ok(())
    }

    async fn prepare(
        &self,
        _spec: &oath_core::sandbox::SandboxSpec,
        _bindings: &HostBindings,
    ) -> Result<PreparedSandbox, SandboxRefusal> {
        self.entered.notify_one();
        self.released.notified().await;
        Err(SandboxRefusal {
            reason: oath_core::sandbox::SandboxDenialReason::BackendUnavailable,
            detail: "held for the test, then refused".to_owned(),
        })
    }

    fn spawn(
        &self,
        _prepared: &PreparedSandbox,
        _sandbox: oath_core::ids::SandboxId,
        _cwd: &str,
        _command: &oath_core::process::CommandLine,
        _stdin: bool,
    ) -> std::io::Result<oath_execution::sandbox::Spawned> {
        Err(std::io::Error::other("this backend launches nothing"))
    }

    fn signal(&self, _launcher_pid: u32, _signal: ProcessSignal) -> std::io::Result<()> {
        Ok(())
    }
}

struct Lab {
    dir: crate::scratch::Scratch,
    db: Arc<Database>,
    writer: Arc<EventWriter>,
    artifacts: Arc<dyn ArtifactStore>,
    clock: Arc<FixedClock>,
}

impl Lab {
    fn new() -> Self {
        let dir = crate::scratch::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("workspace/src")).unwrap();
        std::fs::write(
            dir.path().join("workspace/src/lib.rs"),
            "pub fn answer() -> u8 { 42 }\n",
        )
        .unwrap();
        // Read whole, it is too long for a result to carry inline, so its
        // reading is kept as an artifact, the session's alone.
        std::fs::write(
            dir.path().join("workspace/notes.txt"),
            format!("{PHRASE} is the plan\n").repeat(4_000),
        )
        .unwrap();
        let db =
            Arc::new(Database::open(DatabaseConfig::new(dir.path().join("state.db"))).unwrap());
        let clock = Arc::new(FixedClock::new(Timestamp::UNIX_EPOCH, 1_000_000));
        let writer = Arc::new(
            EventWriter::new(Arc::clone(&db), clock.clone(), 64)
                .with_ids(Arc::new(SeededIds::new(SEED))),
        );
        let artifacts: Arc<dyn ArtifactStore> = Arc::new(
            LocalCasArtifactStore::open(
                dir.path().join("artifacts"),
                Arc::clone(&db),
                clock.clone(),
            )
            .unwrap()
            .with_ids(Arc::new(SeededIds::new(SEED + 1))),
        );
        Self {
            dir,
            db,
            writer,
            artifacts,
            clock,
        }
    }

    fn state_dir(&self) -> std::path::PathBuf {
        self.dir.path().join("state")
    }

    fn host(&self, turns: &[serde_json::Value]) -> InProcessSessionRuntime {
        let config = RuntimeConfig::new(
            self.dir.path().join("workspace"),
            ModelSource::Scripted {
                script: serde_json::json!({ "turns": turns, "structured_output": true })
                    .to_string(),
            },
        )
        .with_disk_floor(oath_runtime::disk::DiskFloor::ample_for_tests())
        .granting(tool_capabilities())
        .unwrap()
        .with_state_dir(self.state_dir());
        InProcessSessionRuntime::new(
            Arc::clone(&self.db),
            Arc::clone(&self.writer),
            Arc::clone(&self.artifacts),
            self.clock.clone(),
            config,
        )
        .unwrap()
    }

    fn store(&self) -> oath_store::SqliteEventStore {
        oath_store::SqliteEventStore::from_writer(&self.writer)
    }

    fn events(&self, session_id: SessionId) -> Vec<EventEnvelope> {
        self.store()
            .read(&EventQuery::for_session(session_id))
            .unwrap()
    }

    fn ledger(&self) -> Vec<EventEnvelope> {
        self.store().read(&EventQuery::default()).unwrap()
    }

    fn record(&self, session_id: SessionId) -> Option<oath_core::session::Session> {
        session::get(&self.db.reader().unwrap(), session_id).unwrap()
    }

    fn person(&self, session_id: SessionId) -> PrincipalId {
        self.record(session_id).unwrap().principal_id
    }

    fn root(&self, session_id: SessionId) -> AgentId {
        self.record(session_id).unwrap().root_agent_id.unwrap()
    }

    /// Delete `session_id` as its person.
    async fn delete(&self, session_id: SessionId) -> Deleted {
        self.host(&[])
            .delete(
                self.person(session_id),
                session_id,
                true,
                Cancellation::new(),
            )
            .await
            .expect("the session is deleted")
    }

    /// Every identity of `session_id`'s: the session, its tasks, agents,
    /// turns and events.
    fn identities(&self, session_id: SessionId) -> BTreeSet<String> {
        let reader = self.db.reader().unwrap();
        let mut out = BTreeSet::from([session_id.to_string()]);
        for (sql, column) in [
            ("SELECT id FROM tasks WHERE session_id = ?1", 0),
            ("SELECT id FROM agents WHERE session_id = ?1", 0),
            ("SELECT id FROM turns WHERE session_id = ?1", 0),
        ] {
            let mut statement = reader.prepare(sql).unwrap();
            let found = statement
                .query_map([session_id.to_string()], |row| row.get::<_, String>(column))
                .unwrap();
            out.extend(found.map(Result::unwrap));
        }
        out.extend(self.events(session_id).iter().map(|e| e.id.to_string()));
        out
    }

    /// Every stored row, in every table `sqlite_master` lists, that holds
    /// any of `needles`, as `table: row`. Generic over the schema, so a
    /// table later work adds is covered without naming it.
    fn rows_holding(&self, needles: &BTreeSet<String>) -> Vec<String> {
        let reader = self.db.reader().unwrap();
        let tables: Vec<String> = {
            let mut statement = reader
                .prepare("SELECT name FROM sqlite_master WHERE type = 'table' ORDER BY name")
                .unwrap();
            statement
                .query_map([], |row| row.get(0))
                .unwrap()
                .map(Result::unwrap)
                .collect()
        };
        let mut out = Vec::new();
        for table in tables {
            let mut statement = reader
                .prepare(&format!("SELECT * FROM \"{table}\""))
                .unwrap();
            let columns = statement.column_count();
            let mut rows = statement.query([]).unwrap();
            while let Some(row) = rows.next().unwrap() {
                let text: Vec<String> = (0..columns)
                    .map(|i| match row.get_ref(i).unwrap() {
                        rusqlite::types::ValueRef::Null => String::new(),
                        rusqlite::types::ValueRef::Integer(v) => v.to_string(),
                        rusqlite::types::ValueRef::Real(v) => v.to_string(),
                        rusqlite::types::ValueRef::Text(t) | rusqlite::types::ValueRef::Blob(t) => {
                            String::from_utf8_lossy(t).into_owned()
                        }
                    })
                    .collect();
                let joined = text.join(" | ");
                if needles.iter().any(|n| joined.contains(n.as_str())) {
                    out.push(format!("{table}: {joined}"));
                }
            }
        }
        out
    }

    /// Every artifact's content still stored, decoded, and every blob on
    /// disk as it lies, each holding `needle`.
    fn content_holding(&self, needle: &str) -> Vec<String> {
        let reader = self.db.reader().unwrap();
        let ids: Vec<String> = {
            let mut statement = reader
                .prepare("SELECT id FROM artifacts WHERE content_state = 'AVAILABLE'")
                .unwrap();
            statement
                .query_map([], |row| row.get(0))
                .unwrap()
                .map(Result::unwrap)
                .collect()
        };
        let mut out = Vec::new();
        for id in ids {
            let id: ArtifactId = id.parse().unwrap();
            if let Ok(bytes) = self.artifacts.get(id)
                && String::from_utf8_lossy(&bytes).contains(needle)
            {
                out.push(format!("artifact {id}"));
            }
        }
        for path in files_under(&self.dir.path().join("artifacts")) {
            if String::from_utf8_lossy(&std::fs::read(&path).unwrap()).contains(needle) {
                out.push(path.display().to_string());
            }
        }
        out
    }

    /// Every row naming any of `session_id`'s identities, and its events:
    /// what a deletion of another session must leave exactly as it was.
    fn everything_of(&self, session_id: SessionId) -> (Vec<String>, Vec<EventEnvelope>) {
        let mut rows = self.rows_holding(&self.identities(session_id));
        rows.sort();
        (rows, self.events(session_id))
    }

    fn require_approval_to_read(&self) {
        let rule = PolicyRule {
            id: self.writer.ids().next(),
            scope: PolicyScope::Global,
            effect: PolicyEffect::RequireApproval,
            matcher: PolicyMatcher::Capability {
                capability: "filesystem.read".parse().unwrap(),
                resource: ResourceMatch::Any,
            },
            constraints: GrantConstraints::default(),
            source: PolicyLayer::User,
            priority: 0,
            trusted: true,
            approved_by: None,
            provenance: None,
            created_at: self.clock.now(),
            revoked_at: None,
        };
        self.writer
            .commit(
                NewEvent::builder(
                    StreamRef::system(),
                    self.clock.now(),
                    DomainEvent::PolicyRuleCreated(PolicyRuleCreated::from(&rule)),
                )
                .build(),
                vec![StateMutation::InsertPolicyRule(Box::new(rule))],
            )
            .unwrap();
    }

    /// A memory in `person`'s scope with `evidence`, recorded as a host
    /// would after a curation.
    fn memory(&self, person: PrincipalId, content: &str, evidence: &[EventId]) -> MemoryId {
        let now = self.clock.now();
        let unit = |v| UnitInterval::new(v).unwrap();
        let memory = Memory {
            id: self.writer.ids().next(),
            r#type: MemoryType::Decision,
            subtype: None,
            content: content.to_owned(),
            scope: MemoryScope::new([ScopeBinding::User(person)]).unwrap(),
            importance: unit(0.6),
            confidence: unit(0.9),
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
        let evidence = evidence
            .iter()
            .enumerate()
            .map(|(i, id)| MemoryEvidence {
                memory_id: memory.id,
                evidence: EvidenceRef::Event(*id),
                relation: EvidenceRelation::Supports,
                authority: EvidenceAuthority::UserExplicit,
                independent_family_id: format!("family-{i}"),
                weight: Some(unit(1.0)),
            })
            .collect();
        self.writer
            .commit(
                NewEvent::builder(
                    StreamRef::memory(memory.id),
                    now,
                    DomainEvent::MemoryVerified(MemoryVerified {
                        memory_id: memory.id,
                    }),
                )
                .principal(person)
                .build(),
                vec![StateMutation::InsertMemory {
                    memory: Box::new(memory.clone()),
                    evidence,
                }],
            )
            .unwrap();
        memory.id
    }

    /// The person's message events of `session_id`, in order.
    fn messages(&self, session_id: SessionId) -> Vec<EventId> {
        self.events(session_id)
            .into_iter()
            .filter(|e| matches!(e.payload, DomainEvent::UserMessageReceived(_)))
            .map(|e| e.id)
            .collect()
    }

    fn doctor(&self) -> Vec<oath_store::doctor::Finding> {
        let mut findings = Findings::default();
        examine(
            &self.db,
            &self.dir.path().join("artifacts"),
            ArtifactDepth::Rehash,
            &mut findings,
        )
        .unwrap();
        findings.into_vec()
    }

    fn exports(&self) -> ExportDirectory {
        ExportDirectory::open(
            self.state_dir().join(oath_runtime::eval::mining::EVAL_DIR),
            ExportPurpose::UserRequested,
        )
        .unwrap()
    }
}

fn files_under(dir: &Path) -> Vec<std::path::PathBuf> {
    let mut out = Vec::new();
    let Ok(entries) = std::fs::read_dir(dir) else {
        return out;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            out.extend(files_under(&path));
        } else {
            out.push(path);
        }
    }
    out
}

fn text(message: &str) -> serde_json::Value {
    serde_json::json!({
        "kind": "RESPOND", "finish_reason": "STOP",
        "items": [{ "kind": "ASSISTANT_TEXT", "text": message }]
    })
}

fn call(name: &str, arguments: serde_json::Value) -> serde_json::Value {
    serde_json::json!({
        "kind": "RESPOND", "finish_reason": "TOOL_CALL",
        "items": [{ "kind": "TOOL_CALL", "call_id": "1", "name": name,
                    "arguments": arguments.to_string() }]
    })
}

/// A session prompted with the phrase, which reads a long file holding it
/// and answers: its history, its records, a checkpoint and an artifact of
/// its own.
async fn the_session_to_delete(lab: &Lab) -> SessionId {
    let host = lab.host(&[
        call("inspect.file", serde_json::json!({ "path": "notes.txt" })),
        text("noted"),
    ]);
    let session_id = host.create_session("keep the plan").await.unwrap();
    let outcome = host
        .prompt(
            session_id,
            &format!("remember that {PHRASE} is the plan"),
            Cancellation::new(),
        )
        .await
        .unwrap();
    assert_eq!(
        outcome.status,
        TurnStatus::Completed,
        "{:?}",
        outcome.failure
    );
    session_id
}

/// Another session of the same person, that has nothing to do with it.
async fn an_unrelated_session(lab: &Lab) -> SessionId {
    let host = lab.host(&[text("the otter is fine")]);
    let session_id = host.create_session("watch the otter").await.unwrap();
    host.prompt(session_id, "how is the otter", Cancellation::new())
        .await
        .unwrap();
    session_id
}

fn refused<T: std::fmt::Debug>(result: Result<T, RuntimeError>, words: &str) {
    match result {
        Err(RuntimeError::Refused(why)) => assert!(why.contains(words), "{why}"),
        other => panic!("not refused: {other:?}"),
    }
}

// After a deletion no record and no event holds anything the session held, its
// identities or its words, in any table the schema has, and no artifact's
// content does; the tombstone and `session.deleted` alone name it. The session
// asked its person's approval, which made a standing rule, and gave memories
// evidence, one of them its alone.
#[tokio::test]
async fn a_deleted_session_leaves_nothing_it_held_in_any_table_or_artifact() {
    let lab = Lab::new();
    let survivor = an_unrelated_session(&lab).await;
    lab.require_approval_to_read();
    let host = lab.host(&[
        call("inspect.file", serde_json::json!({ "path": "notes.txt" })),
        text("noted"),
    ]);
    let doomed = host.create_session("keep the plan").await.unwrap();
    let waiting = host
        .prompt(
            doomed,
            &format!("remember that {PHRASE} is the plan"),
            Cancellation::new(),
        )
        .await
        .unwrap();
    assert_eq!(waiting.status, TurnStatus::Waiting);
    let question = oath_store::repository::approval::list_pending_for_session(
        &lab.db.reader().unwrap(),
        doomed,
    )
    .unwrap()
    .remove(0);
    oath_execution::ApprovalDesk::new(
        Arc::clone(&lab.db),
        Arc::clone(&lab.writer),
        lab.clock.clone() as Arc<dyn oath_core::time::Clock>,
    )
    .resolve(
        question.id,
        oath_core::capability::ApprovalResolution::AllowedPolicy,
        lab.person(doomed),
    )
    .unwrap();
    let done = host.resume(doomed, Cancellation::new()).await.unwrap();
    assert_eq!(done.status, TurnStatus::Completed, "{:?}", done.failure);
    let person = lab.person(doomed);
    let ours = lab.messages(doomed)[0];
    let theirs = lab.messages(survivor)[0];
    lab.memory(person, &format!("{PHRASE} is settled"), &[ours]);
    lab.memory(person, "the otter needs watching", &[ours, theirs]);
    let mut needles = lab.identities(doomed);
    assert!(needles.len() > 10, "the session holds records and events");
    assert!(
        !lab.content_holding(PHRASE).is_empty(),
        "the session's reading was kept as an artifact"
    );
    assert!(
        !lab.rows_holding(&BTreeSet::from([PHRASE.to_owned()]))
            .is_empty()
    );

    let deleted = lab.delete(doomed).await;
    assert!(deleted.deleted);
    assert!(deleted.report.removed.events > 0);
    assert!(deleted.report.removed.artifacts > 0, "{:?}", deleted.report);
    assert_eq!(deleted.report.removed.approvals, 1, "{:?}", deleted.report);
    assert_eq!(deleted.report.kept.policy_rules_from_its_approvals, 1);
    assert_eq!(deleted.report.removed.memories_forgotten, 1);
    assert_eq!(deleted.report.kept.memories_with_other_evidence, 1);

    needles.insert(PHRASE.to_owned());
    let left: Vec<String> = lab
        .rows_holding(&needles)
        .into_iter()
        // The tombstone and its ranges, which name the session and nothing
        // it held.
        .filter(|row| {
            !row.starts_with("session_deletions: ") && !row.starts_with("session_deletion_ranges: ")
        })
        .filter(|row| !(row.starts_with("events: ") && row.contains("session.deleted")))
        .collect();
    assert_eq!(left, Vec::<String>::new());
    assert_eq!(lab.content_holding(PHRASE), Vec::<String>::new());
    // Nor the disk under the tables: the file was rewritten and its log cut
    // as the deletion committed (as built after the sweep).
    for file in ["state.db", "state.db-wal"] {
        let bytes = std::fs::read(lab.dir.path().join(file)).unwrap_or_default();
        assert!(
            !String::from_utf8_lossy(&bytes).contains(PHRASE),
            "{file} still holds the session's words"
        );
    }
    assert!(lab.record(doomed).is_none());
    assert!(lab.record(survivor).is_some());
}

// Nothing a surviving session needs is lost: every record naming it, and its
// every event, are as they were.
#[tokio::test]
async fn a_surviving_session_is_exactly_as_it_was() {
    let lab = Lab::new();
    let survivor = an_unrelated_session(&lab).await;
    let doomed = the_session_to_delete(&lab).await;
    let before = lab.everything_of(survivor);
    lab.delete(doomed).await;
    assert_eq!(lab.everything_of(survivor), before);
    // And it goes on.
    let outcome = lab
        .host(&[text("still fine")])
        .prompt(survivor, "and now", Cancellation::new())
        .await
        .unwrap();
    assert_eq!(outcome.status, TurnStatus::Completed);
}

// An artifact only the session's history referenced goes, its record and its
// content; one that surviving history references too is kept, content included,
// and said so; and a blob that another artifact's content shares stays for it.
#[tokio::test]
async fn an_artifact_only_it_referenced_goes_with_its_content_and_a_shared_one_is_kept() {
    let lab = Lab::new();
    let doomed = the_session_to_delete(&lab).await;
    let survivor = an_unrelated_session(&lab).await;
    let reader = lab.db.reader().unwrap();
    let own: Vec<(ArtifactId, String)> = {
        let mut statement = reader
            .prepare(
                "SELECT DISTINCT a.id, a.storage_key FROM artifacts a
                 JOIN event_artifact_refs r ON r.artifact_id = a.id
                 JOIN events e ON e.global_seq = r.event_global_seq
                 WHERE e.session_id = ?1",
            )
            .unwrap();
        statement
            .query_map([doomed.to_string()], |row| {
                Ok((row.get::<_, String>(0)?.parse().unwrap(), row.get(1)?))
            })
            .unwrap()
            .map(Result::unwrap)
            .collect()
    };
    assert!(!own.is_empty());
    // One artifact the session made, that the surviving session's history
    // references as well.
    let shared = lab
        .artifacts
        .put(
            b"a report both sessions cite",
            PutRequest::new(
                oath_core::artifact::ArtifactKind::ProcessStdout,
                "text/plain",
            ),
        )
        .unwrap();
    for session_id in [doomed, survivor] {
        lab.writer
            .commit(
                NewEvent::builder(
                    StreamRef::session(session_id),
                    lab.clock.now(),
                    DomainEvent::UserMessageReceived(oath_core::event::UserMessageReceived {
                        files: Vec::new(),
                        integration_prompt: None,
                        integration_prompt_answer: None,
                        content: ContentRef::inline("see the report").unwrap(),
                        attachments: Vec::new(),
                    }),
                )
                .session(session_id)
                .artifact(oath_core::artifact::ArtifactRef::new(
                    shared.id,
                    oath_core::artifact::ArtifactRole::FullReport,
                ))
                .build(),
                Vec::new(),
            )
            .unwrap();
    }
    // And another of the survivor's whose content is one of the session's,
    // so the two share a blob.
    let (first, first_key) = own[0].clone();
    let twin = lab
        .artifacts
        .put(
            &lab.artifacts.get(first).unwrap(),
            PutRequest::new(
                oath_core::artifact::ArtifactKind::ProcessStdout,
                "text/plain",
            ),
        )
        .unwrap();
    drop(reader);

    let deleted = lab.delete(doomed).await;
    assert_eq!(deleted.report.kept.artifacts_still_referenced, 1);
    let catalog = lab.db.reader().unwrap();
    for (id, key) in &own {
        let row: Option<String> = catalog
            .query_row(
                "SELECT id FROM artifacts WHERE id = ?1",
                [id.to_string()],
                |row| row.get(0),
            )
            .ok();
        assert_eq!(row, None, "the session's own artifact {id} is gone");
        let blob = lab.dir.path().join("artifacts/blobs").join(key);
        if *key == twin.storage_key {
            assert!(blob.exists(), "a blob another artifact shares stays");
        } else {
            assert!(!blob.exists(), "{} is gone", blob.display());
        }
    }
    assert_eq!(twin.storage_key, first_key);
    assert_eq!(
        lab.artifacts.get(shared.id).unwrap(),
        b"a report both sessions cite"
    );
    assert!(lab.artifacts.get(twin.id).is_ok());
}

// A memory the session was all the evidence of is forgotten as
// `memory.forgotten` forgets, its words purged and its identity kept; one with
// other evidence loses only what the session gave and keeps its words, its
// confidence computed again from what it keeps.
#[tokio::test]
async fn a_memory_it_was_all_the_evidence_of_is_forgotten_and_another_loses_only_its_evidence() {
    let lab = Lab::new();
    let doomed = the_session_to_delete(&lab).await;
    let survivor = an_unrelated_session(&lab).await;
    let person = lab.person(doomed);
    let ours = lab.messages(doomed)[0];
    let theirs = lab.messages(survivor)[0];
    let only = lab.memory(person, "the plan is settled", &[ours]);
    let both = lab.memory(person, "the otter needs watching", &[ours, theirs]);
    let untouched = lab.memory(person, "nothing to do with it", &[theirs]);

    let deleted = lab.delete(doomed).await;
    assert_eq!(deleted.report.removed.memories_forgotten, 1);
    assert_eq!(deleted.report.kept.memories_with_other_evidence, 1);
    assert_eq!(deleted.report.removed.memory_evidence, 2);

    let reader = lab.db.reader().unwrap();
    let forgotten = memory_repo::get(&reader, only)
        .unwrap()
        .expect("its identity is kept");
    assert!(forgotten.forgotten_at.is_some());
    assert_eq!(forgotten.content, "");
    assert!(memory_repo::evidence(&reader, only).unwrap().is_empty());
    let forget = lab
        .ledger()
        .into_iter()
        .find(
            |e| matches!(&e.payload, DomainEvent::MemoryForgotten(f) if f.memory_id == Some(only)),
        )
        .expect("memory.forgotten is recorded");
    assert_eq!(forget.stream, StreamRef::memory(only));
    assert_eq!(
        forget.session_id, None,
        "recorded for no session: its own are gone"
    );
    assert_eq!(forget.principal_id, Some(person));

    let kept = memory_repo::get(&reader, both).unwrap().unwrap();
    assert_eq!(kept.content, "the otter needs watching");
    assert!(kept.forgotten_at.is_none());
    let evidence = memory_repo::evidence(&reader, both).unwrap();
    assert_eq!(
        evidence.iter().map(|e| e.evidence).collect::<Vec<_>>(),
        vec![EvidenceRef::Event(theirs)]
    );
    assert_eq!(
        kept.confidence,
        oath_cognition::memory::confidence::from_evidence(kept.authority, &evidence, 0, false)
    );
    let same = memory_repo::get(&reader, untouched).unwrap().unwrap();
    assert_eq!(memory_repo::evidence(&reader, untouched).unwrap().len(), 1);
    assert_eq!(same.content, "nothing to do with it");
}

// What is left is a tombstone holding the session's identity, who deleted it,
// when and the ledger positions removed, and `session.deleted` on the system
// stream saying the same and nothing more.
#[tokio::test]
async fn the_tombstone_and_the_event_say_who_when_and_which_positions() {
    let lab = Lab::new();
    let doomed = the_session_to_delete(&lab).await;
    let positions: BTreeSet<u64> = lab
        .events(doomed)
        .iter()
        .map(|e| e.global_seq.get())
        .collect();
    let person = lab.person(doomed);
    lab.delete(doomed).await;

    let tombstone = session_deletion::get(&lab.db.reader().unwrap(), doomed)
        .unwrap()
        .expect("a tombstone is left");
    assert_eq!(tombstone.deleted_by, person);
    let covered: BTreeSet<u64> = tombstone
        .removed
        .iter()
        .flat_map(|r| r.first.get()..=r.last.get())
        .collect();
    assert!(positions.is_subset(&covered), "{positions:?} {covered:?}");
    assert!(
        lab.ledger()
            .iter()
            .all(|e| !covered.contains(&e.global_seq.get())),
        "no event stands at a removed position"
    );
    let event = lab
        .ledger()
        .into_iter()
        .find(|e| matches!(e.payload, DomainEvent::SessionDeleted(_)))
        .expect("session.deleted is recorded");
    assert_eq!(event.stream, StreamRef::system());
    assert_eq!(event.session_id, None);
    assert_eq!(event.principal_id, Some(person));
    match event.payload {
        DomainEvent::SessionDeleted(d) => {
            assert_eq!(d.session_id, doomed);
            assert_eq!(d.deleted_by, person);
            assert_eq!(d.removed.as_ref(), Some(&tombstone.removed));
            assert_eq!(d.range_count, tombstone.removed.len() as u64);
        }
        _ => unreachable!(),
    }
}

// `oath doctor` reads the tombstone, reports the deletion as information and
// the gaps it left as no defect.
#[tokio::test]
async fn doctor_reports_the_deletion_and_no_defect() {
    let lab = Lab::new();
    let doomed = the_session_to_delete(&lab).await;
    let survivor = an_unrelated_session(&lab).await;
    // Interleaved with the survivor's, so the deletion leaves gaps between
    // its events.
    lab.host(&[text("more")])
        .prompt(doomed, "once more", Cancellation::new())
        .await
        .unwrap();
    lab.host(&[text("more")])
        .prompt(survivor, "once more", Cancellation::new())
        .await
        .unwrap();
    lab.delete(doomed).await;
    let findings = lab.doctor();
    assert!(
        findings
            .iter()
            .all(|f| f.kind.weight(true) == Weight::Information),
        "{findings:#?}"
    );
    assert!(
        findings
            .iter()
            .any(|f| f.kind == FindingKind::SessionDeleted
                && f.subject == format!("session {doomed}")),
        "{findings:#?}"
    );
}

// A session is not deleted while a turn of it runs.
#[tokio::test]
async fn a_session_with_a_turn_running_is_not_deleted() {
    let lab = Lab::new();
    let session_id = an_unrelated_session(&lab).await;
    let backend = Arc::new(HeldBackend::default());
    let host = lab
        .host(&[
            call(
                "exec",
                serde_json::json!({ "argv": ["sh", "-c", "true"], "timeout_ms": 10000 }),
            ),
            text("ran"),
        ])
        .with_sandbox_backend(Arc::clone(&backend) as Arc<dyn SandboxBackend>);
    let person = lab.person(session_id);
    let turn = host.prompt(session_id, "run it", Cancellation::new());
    let mid_turn = async {
        backend.entered.notified().await;
        refused(
            host.delete(person, session_id, true, Cancellation::new())
                .await,
            "running",
        );
        backend.released.notify_one();
    };
    let (outcome, ()) = tokio::join!(turn, mid_turn);
    outcome.unwrap();
    assert!(lab.record(session_id).is_some());
}

// Nor while a turn of it waits, here on an approval.
#[tokio::test]
async fn a_session_with_a_turn_waiting_is_not_deleted() {
    let lab = Lab::new();
    lab.require_approval_to_read();
    let host = lab.host(&[call(
        "inspect.file",
        serde_json::json!({ "path": "src/lib.rs" }),
    )]);
    let session_id = host.create_session("read it").await.unwrap();
    let outcome = host
        .prompt(session_id, "read lib.rs", Cancellation::new())
        .await
        .unwrap();
    assert_eq!(outcome.status, TurnStatus::Waiting);
    refused(
        host.delete(
            lab.person(session_id),
            session_id,
            true,
            Cancellation::new(),
        )
        .await,
        "waiting",
    );
    assert!(lab.record(session_id).is_some());
}

// (as built): a process the host ends itself before the commit, as it ends the
// session's local servers and its kernel, is no refusal, and the preview, which
// ends nothing, counts it removed and leaves it running. Any other process
// still refuses, and the store's commit, made once the host has ended what it
// holds, refuses every process still running.
#[tokio::test]
async fn a_process_the_host_ends_first_is_no_refusal_and_a_preview_leaves_it_running() {
    use oath_store::deletion::{DeletionRefusal, preview, refusal};
    let lab = Lab::new();
    let session_id = an_unrelated_session(&lab).await;
    let server = left_running(&lab, session_id, lab.root(session_id));
    let reader = lab.db.reader().unwrap();
    assert_eq!(
        refusal(&reader, session_id, &[]).unwrap(),
        Some(DeletionRefusal::ProcessRunning(vec![server.to_string()])),
        "one the host does not end is the person's to stop"
    );
    assert_eq!(refusal(&reader, session_id, &[server]).unwrap(), None);
    drop(reader);

    let confidence =
        |authority: EvidenceAuthority, evidence: &[MemoryEvidence], retracted: bool| {
            oath_cognition::memory::confidence::from_evidence(authority, evidence, 0, retracted)
        };
    let report = preview(&lab.db, session_id, &[server], &confidence, lab.clock.now()).unwrap();
    assert_eq!(report.removed.processes, 1, "{report:?}");
    assert_eq!(
        oath_store::repository::process::get(&lab.db.reader().unwrap(), server)
            .unwrap()
            .unwrap()
            .status,
        oath_core::process::ProcessStatus::Running,
        "the preview ended nothing"
    );
    assert!(matches!(
        lab.writer
            .delete_session(session_id, lab.person(session_id), &confidence),
        Err(oath_store::StoreError::InvalidTransition { .. })
    ));
    assert!(lab.record(session_id).is_some());
}

// Nor while a process of it runs; once it ends, it is.
#[tokio::test]
async fn a_session_with_a_process_running_is_not_deleted_until_it_ends() {
    let lab = Lab::new();
    let session_id = an_unrelated_session(&lab).await;
    let process = left_running(&lab, session_id, lab.root(session_id));
    refused(
        lab.host(&[])
            .delete(
                lab.person(session_id),
                session_id,
                true,
                Cancellation::new(),
            )
            .await,
        &process.to_string(),
    );
    end(&lab, session_id, process);
    lab.delete(session_id).await;
    assert!(lab.record(session_id).is_none());
}

// Nor while a session forked from it exists, which depends on its history; the
// refusal names the fork, and once the fork is deleted the parent is.
#[tokio::test]
async fn a_forked_session_is_not_deleted_while_its_fork_exists() {
    let lab = Lab::new();
    let parent = an_unrelated_session(&lab).await;
    let fork = lab.host(&[]).fork(lab.person(parent), parent).unwrap();
    refused(
        lab.host(&[])
            .delete(lab.person(parent), parent, true, Cancellation::new())
            .await,
        &fork.session_id.to_string(),
    );
    lab.delete(fork.session_id).await;
    assert!(
        lab.record(parent).is_some(),
        "deleting a fork leaves its parent"
    );
    assert!(!lab.events(parent).is_empty());
    lab.delete(parent).await;
    assert!(lab.record(parent).is_none());
    assert!(
        lab.doctor()
            .iter()
            .all(|f| f.kind.weight(true) == Weight::Information)
    );
}

// Deletion is the session's person's act.
#[tokio::test]
async fn another_principals_session_is_not_deleted() {
    let lab = Lab::new();
    let session_id = an_unrelated_session(&lab).await;
    refused(
        lab.host(&[])
            .delete(
                PrincipalId::generate(),
                session_id,
                true,
                Cancellation::new(),
            )
            .await,
        "another principal's",
    );
}

// Without the person's confirmation nothing is removed, and what would be is
// said, exactly as the deletion then reports it.
#[tokio::test]
async fn an_unconfirmed_deletion_removes_nothing_and_says_what_it_would() {
    let lab = Lab::new();
    let doomed = the_session_to_delete(&lab).await;
    let ledger = lab.ledger().len();
    let preview = lab
        .host(&[])
        .delete(lab.person(doomed), doomed, false, Cancellation::new())
        .await
        .unwrap();
    assert!(!preview.deleted);
    assert_eq!(lab.ledger().len(), ledger, "nothing was recorded");
    assert!(lab.record(doomed).is_some());
    let deleted = lab.delete(doomed).await;
    assert_eq!(preview.report.kept, deleted.report.kept);
    assert_eq!(
        preview.report.removed.artifacts,
        deleted.report.removed.artifacts
    );
    assert_eq!(preview.report.removed.tasks, deleted.report.removed.tasks);
}

// The evaluation store loses the session's mining findings and the drafts made
// from them alone, with their files and labs; a draft resting on another
// session's findings too keeps those.
#[tokio::test]
async fn the_evaluation_store_loses_its_findings_and_the_drafts_made_from_them_alone() {
    let lab = Lab::new();
    let doomed = the_session_to_delete(&lab).await;
    let survivor = an_unrelated_session(&lab).await;
    let exports = lab.exports();
    let mined = mine(&exports, &lab, &[doomed, survivor]);
    let alone = draft(&exports, &lab, "aa", &[&mined[0]]);
    let mixed = draft(&exports, &lab, "bb", &[&mined[0], &mined[1]]);
    exports
        .index()
        .decide_draft(&DraftDecisionEntry {
            draft_id: alone.clone(),
            decision: DraftDecision::Rejected,
            case_id: None,
            case_version: None,
            decided_by: lab.person(doomed),
            decided_at: lab.clock.now(),
        })
        .unwrap();
    std::fs::create_dir_all(exports.root().join("mining").join(&mixed)).unwrap();

    let deleted = lab.delete(doomed).await;
    let evaluation = deleted
        .evaluation
        .expect("the evaluation store was reached");
    assert_eq!(evaluation.findings, 1);
    assert_eq!(evaluation.drafts_removed, 1);
    assert_eq!(evaluation.drafts_kept, 1);
    assert_eq!(evaluation.labs_removed, 1);

    let index = exports.index();
    assert!(index.draft(&alone).unwrap().is_none());
    assert!(!exports.root().join(format!("drafts/{alone}.json")).exists());
    let (kept, _) = index.draft(&mixed).unwrap().unwrap();
    assert_eq!(kept.finding_ids, vec![mined[1].finding_id.clone()]);
    let body = exports.load_draft(&mixed).unwrap();
    assert_eq!(body.findings, vec![mined[1].clone()]);
    assert_eq!(body.exemplar, mined[1].finding_id);
    assert!(!exports.root().join("mining").join(&mixed).exists());
    assert!(
        index
            .findings(None)
            .unwrap()
            .iter()
            .all(|f| f.session_id != doomed.to_string())
    );
    // Nothing is left to finish.
    assert!(
        oath_store::deletion::pending_evaluations(&lab.db.reader().unwrap())
            .unwrap()
            .is_empty()
    );
}

// A deletion whose host stopped after its commit and before its artifacts'
// content and evaluation copies were removed is finished at the next start.
#[tokio::test]
async fn a_deletion_stopped_after_its_commit_is_finished_at_the_next_start() {
    let lab = Lab::new();
    let doomed = the_session_to_delete(&lab).await;
    let exports = lab.exports();
    mine(&exports, &lab, &[doomed]);
    // What the deletion commits, and nothing after it: as a host killed at
    // the `session.deleted` failpoint leaves it.
    lab.writer
        .delete_session(
            doomed,
            lab.person(doomed),
            &|authority, evidence, retracted| {
                oath_cognition::memory::confidence::from_evidence(authority, evidence, 0, retracted)
            },
        )
        .unwrap();
    let reader = lab.db.reader().unwrap();
    let blobs = oath_store::deletion::pending_blobs(&reader).unwrap();
    assert!(!blobs.is_empty());
    assert!(
        blobs
            .iter()
            .any(|key| lab.dir.path().join("artifacts/blobs").join(key).exists()),
        "the content is still on disk"
    );
    assert_eq!(
        oath_store::deletion::pending_evaluations(&reader).unwrap(),
        vec![doomed]
    );
    assert!(
        lab.doctor()
            .iter()
            .any(|f| f.kind == FindingKind::DeletionUnfinished)
    );

    // The next start.
    let mut recovery = oath_runtime::recovery::HostRecovery::begin(
        oath_runtime::recovery::HostKind::Embedded,
        Arc::clone(&lab.db),
        Arc::clone(&lab.writer),
        Arc::clone(&lab.artifacts),
        lab.clock.clone(),
    )
    .unwrap();
    let store = LocalCasArtifactStore::open(
        lab.dir.path().join("artifacts"),
        Arc::clone(&lab.db),
        lab.clock.clone(),
    )
    .unwrap();
    std::fs::create_dir_all(lab.state_dir()).unwrap();
    recovery.before_runtime(&lab.state_dir(), &store).unwrap();

    for key in &blobs {
        assert!(!lab.dir.path().join("artifacts/blobs").join(key).exists());
    }
    let reader = lab.db.reader().unwrap();
    assert!(
        oath_store::deletion::pending_blobs(&reader)
            .unwrap()
            .is_empty()
    );
    assert!(
        oath_store::deletion::pending_evaluations(&reader)
            .unwrap()
            .is_empty()
    );
    assert!(
        exports
            .index()
            .findings(None)
            .unwrap()
            .iter()
            .all(|f| f.session_id != doomed.to_string())
    );
    assert_eq!(lab.content_holding(PHRASE), Vec::<String>::new());
}

/// A mining pass that found one thing in each of `sessions`.
fn mine(exports: &ExportDirectory, lab: &Lab, sessions: &[SessionId]) -> Vec<MiningFindingEntry> {
    let now = lab.clock.now();
    let findings: Vec<MiningFindingEntry> = sessions
        .iter()
        .enumerate()
        .map(|(i, session)| MiningFindingEntry {
            finding_id: format!("mining-finding_{i:064x}"),
            mining_run_id: "mining-run_1".to_owned(),
            query: MiningQuery::RepeatedFileRead,
            session_id: session.to_string(),
            count: MiningQuery::RepeatedFileRead.threshold(),
            threshold: MiningQuery::RepeatedFileRead.threshold(),
            day: "1970-01-01".to_owned(),
            event_ids: Vec::new(),
            recorded_at: now,
        })
        .collect();
    exports
        .index()
        .record_mining_run(
            &MiningRunEntry {
                mining_run_id: "mining-run_1".to_owned(),
                started_at: now,
                completed_at: now,
                watermark: 0,
                sessions: u32::try_from(sessions.len()).unwrap(),
                findings: 0,
            },
            &findings,
        )
        .unwrap();
    findings
}

/// A draft made from `findings`, its body kept beside the store.
fn draft(
    exports: &ExportDirectory,
    lab: &Lab,
    tag: &str,
    findings: &[&MiningFindingEntry],
) -> String {
    let draft_id = format!("case-draft_{tag}");
    exports
        .save_draft(&DraftBody {
            draft_id: draft_id.clone(),
            query: MiningQuery::RepeatedFileRead,
            pattern: "a file read again".to_owned(),
            author: DraftAuthor::EvalAgent,
            exemplar: findings[0].finding_id.clone(),
            category: "mined".to_owned(),
            objective: "read once".to_owned(),
            summary: Some("the session read a file again".to_owned()),
            note: None,
            findings: findings.iter().map(|f| (*f).clone()).collect(),
        })
        .unwrap();
    exports
        .index()
        .record_draft(&CaseDraftEntry {
            draft_id: draft_id.clone(),
            query: MiningQuery::RepeatedFileRead,
            finding_ids: findings.iter().map(|f| f.finding_id.clone()).collect(),
            author: DraftAuthor::EvalAgent,
            spent_micros: 0,
            created_at: lab.clock.now(),
        })
        .unwrap();
    draft_id
}

/// A process of `agent`'s recorded running, with nothing behind it, as a
/// host that stopped while it ran leaves one.
fn left_running(lab: &Lab, session_id: SessionId, agent: AgentId) -> oath_core::ids::ProcessId {
    use oath_core::artifact::{ContentDigest, DigestAlgorithm};
    use oath_core::process::{CommandLine, Process, ProcessLifecycleClass, ProcessStatus};
    use oath_core::sandbox::{
        MountAccess, MountSource, NetworkPolicy, ResourceLimits, Sandbox, SandboxBackendKind,
        SandboxMount, SandboxSpec, SandboxStatus,
    };
    let reader = lab.db.reader().unwrap();
    let task_id = oath_store::repository::agent::get_agent(&reader, agent)
        .unwrap()
        .unwrap()
        .task_id;
    let workspace_id = oath_store::repository::workspace::of_session(&reader, session_id)
        .unwrap()
        .unwrap()
        .id;
    let now = lab.clock.now();
    let sandbox = Sandbox {
        id: lab.writer.ids().next(),
        backend: SandboxBackendKind::Bubblewrap,
        workspace_id: Some(workspace_id),
        task_id: Some(task_id),
        plugin_instance_id: None,
        spec_digest: ContentDigest::new(DigestAlgorithm::Blake3, vec![3; 32]).unwrap(),
        spec: SandboxSpec {
            given: None,
            shared_loopback: false,
            landlock: None,
            path: Vec::new(),
            secrets: Vec::new(),
            mounts: vec![SandboxMount {
                target: "/workspace".into(),
                source: MountSource::Workspace,
                host_path: None,
                access: MountAccess::ReadOnly,
            }],
            network: NetworkPolicy::Off,
            limits: ResourceLimits {
                tasks_max: None,
                cpu_weight: None,
                memory_max_bytes: None,
                memory_swap_max_bytes: None,
                max_processes: 256,
                max_open_files: 1024,
                max_file_size_bytes: 1 << 30,
                core_dump_bytes: 0,
            },
            environment: vec!["PATH".into()],
            syscall_filter: None,
            browser: None,
        },
        status: SandboxStatus::Active,
        created_at: now,
        ended_at: None,
    };
    let process = Process {
        by_person: false,
        applied_syscall_filter: None,
        limit_reached: None,
        id: lab.writer.ids().next(),
        owner_agent_id: Some(agent),
        task_id: Some(task_id),
        workspace_id: Some(workspace_id),
        plugin_instance_id: None,
        sandbox_id: sandbox.id,
        operation_id: None,
        command: CommandLine {
            program: "server".into(),
            args: Vec::new(),
        },
        lifecycle_class: ProcessLifecycleClass::Attached,
        supervisor_backend: None,
        supervisor_identity: None,
        status: ProcessStatus::Running,
        started_at: now,
        ended_at: None,
        stdout_artifact_id: None,
        stderr_artifact_id: None,
        exit_code: None,
    };
    lab.writer
        .commit(
            NewEvent::builder(
                StreamRef::task(task_id),
                now,
                DomainEvent::ProcessStarted(ProcessStarted {
                    applied_syscall_filter: None,
                    process_id: process.id,
                    sandbox_id: sandbox.id,
                    backend: sandbox.backend,
                    spec_digest: sandbox.spec_digest.clone(),
                    command: process.command.clone(),
                    lifecycle_class: process.lifecycle_class,
                    operation_id: None,
                }),
            )
            .session(session_id)
            .task(task_id)
            .agent(agent)
            .build(),
            vec![
                StateMutation::InsertSandbox(Box::new(sandbox)),
                StateMutation::InsertProcess(Box::new(process.clone())),
            ],
        )
        .unwrap();
    process.id
}

/// End a process [`left_running`] recorded, as its supervisor records an
/// exit.
fn end(lab: &Lab, session_id: SessionId, process_id: oath_core::ids::ProcessId) {
    use oath_core::process::ProcessStatus;
    use oath_store::repository::process::ProcessEnd;
    let process = oath_store::repository::process::get(&lab.db.reader().unwrap(), process_id)
        .unwrap()
        .unwrap();
    let end = ProcessEnd {
        by_person: false,
        limit_reached: None,
        status: ProcessStatus::Exited,
        exit_code: Some(0),
        stdout_artifact_id: None,
        stderr_artifact_id: None,
    };
    lab.writer
        .commit(
            NewEvent::builder(
                StreamRef::task(process.task_id.unwrap()),
                lab.clock.now(),
                DomainEvent::ProcessEnded(oath_core::event::ProcessEnded {
                    by_person: false,
                    limit_reached: None,
                    process_id,
                    status: end.status,
                    exit_code: end.exit_code,
                    stdout_artifact_id: None,
                    stderr_artifact_id: None,
                }),
            )
            .session(session_id)
            .task(process.task_id.unwrap())
            .agent(process.owner_agent_id.unwrap())
            .build(),
            vec![StateMutation::EndProcess { process_id, end }],
        )
        .unwrap();
}

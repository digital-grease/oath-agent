//! `oath doctor` through the installed executable
//! (items 9 and 20).
//!
//! A store a session left behind cleanly has no defect. A store whose host
//! stopped mid-turn has defects, each named with what recovery would do;
//! `doctor` records nothing, and `--repair` runs that recovery, after which
//! only an outcome nobody can know remains, as information, or as a defect
//! under `--strict`. A store it cannot look at exits 2.

use std::path::PathBuf;
use std::process::Output;
use std::sync::Arc;

use oath_core::capability::{
    CapabilityGrant, DelegationPolicy, GrantConstraints, GrantIssuer, GrantLifetime, GrantStatus,
    GrantSubject, HOST_CONFIGURATION_RULE, ResourceScope,
};
use oath_core::event::{
    CapabilityGrantIssued, ContentRef, DomainEvent, NewEvent, StreamRef, ToolCallRequested,
    TurnStarted,
};
use oath_core::ids::{AgentId, OperationId, SessionId, TurnId};
use oath_core::operation::{Operation, OperationStatus, RecoveryStrategy};
use oath_core::principal::LOCAL_USER;
use oath_core::session::{Turn, TurnStatus};
use oath_core::time::{Clock, SystemClock, Timestamp};
use oath_store::repository::session as session_repo;
use oath_store::{Database, DatabaseConfig, EventQuery, EventStore, EventWriter, StateMutation};

struct Scenario {
    dir: crate::scratch::Scratch,
}

impl Scenario {
    fn new() -> Self {
        let dir = crate::scratch::tempdir().unwrap();
        for sub in ["repo/src", "config", "run"] {
            std::fs::create_dir_all(dir.path().join(sub)).unwrap();
        }
        std::fs::write(
            dir.path().join("repo/src/lib.rs"),
            "pub fn add(a: i32, b: i32) -> i32 {\n    a - b\n}\n",
        )
        .unwrap();
        std::fs::write(dir.path().join("fix.json"), FIX_SCRIPT).unwrap();
        Self { dir }
    }

    fn data(&self) -> PathBuf {
        self.dir.path().join("data")
    }

    fn oath(&self, arguments: &[&str]) -> Output {
        crate::scratch::oath_command()
            .arg("--data-dir")
            .arg(self.data())
            // Configuration is read from where this test says, not from the
            // machine running it.
            .env("XDG_CONFIG_HOME", self.dir.path().join("config"))
            .env("XDG_STATE_HOME", self.dir.path().join("state"))
            .env("XDG_RUNTIME_DIR", self.dir.path().join("run"))
            .args(arguments)
            .output()
            .expect("run oath")
    }

    fn doctor(&self, arguments: &[&str]) -> (i32, String, String) {
        let output = self.oath(&[&["doctor"], arguments].concat());
        (
            output.status.code().expect("an exit code"),
            String::from_utf8_lossy(&output.stdout).into_owned(),
            String::from_utf8_lossy(&output.stderr).into_owned(),
        )
    }

    /// A session that ran one turn to its end: inspected, patched, answered.
    fn a_session(&self) -> SessionId {
        let repo = self.dir.path().join("repo").display().to_string();
        let created = self.oath(&[
            "session",
            "new",
            "--objective",
            "make add() add",
            "--workspace",
            &repo,
        ]);
        assert!(created.status.success(), "{created:?}");
        let session = String::from_utf8_lossy(&created.stdout).trim().to_owned();
        let script = self.dir.path().join("fix.json").display().to_string();
        let ran = self.oath(&[
            "session",
            "prompt",
            &session,
            "add() subtracts. Fix it.",
            "--workspace",
            &repo,
            "--model-script",
            &script,
        ]);
        assert!(
            ran.status.success(),
            "{}",
            String::from_utf8_lossy(&ran.stderr)
        );
        session.parse().unwrap()
    }

    fn store(&self) -> (Arc<Database>, EventWriter) {
        let db =
            Arc::new(Database::open(DatabaseConfig::new(self.data().join("state.db"))).unwrap());
        let writer = EventWriter::new(Arc::clone(&db), Arc::new(SystemClock), 16);
        (db, writer)
    }

    fn events(&self) -> usize {
        let (_db, writer) = self.store();
        oath_store::SqliteEventStore::from_writer(&writer)
            .read(&EventQuery::default())
            .unwrap()
            .len()
    }
}

/// Inspect, patch, answer.
const FIX_SCRIPT: &str = r#"{
  "turns": [
    { "kind": "RESPOND", "finish_reason": "TOOL_CALL",
      "items": [{ "kind": "TOOL_CALL", "call_id": "1", "name": "inspect.file",
                  "arguments": "{\"path\":\"src/lib.rs\"}" }] },
    { "kind": "RESPOND", "finish_reason": "TOOL_CALL",
      "items": [{ "kind": "TOOL_CALL", "call_id": "2", "name": "patch",
                  "arguments": "{\"path\":\"src/lib.rs\",\"operations\":[{\"op\":\"REPLACE_RANGE\",\"first_line\":2,\"last_line\":2,\"content\":\"    a + b\"}]}" }] },
    { "kind": "RESPOND", "finish_reason": "STOP",
      "items": [{ "kind": "ASSISTANT_TEXT", "text": "line 2 now reads a + b" }] }
  ]
}"#;

/// What a host that stopped while its turn ran an exec leaves: the turn
/// `RUNNING`, and the exec started and dispatched, its outcome unrecorded.
fn stop_mid_exec(db: &Arc<Database>, writer: &EventWriter, session_id: SessionId) -> OperationId {
    let session = session_repo::get(&db.reader().unwrap(), session_id)
        .unwrap()
        .unwrap();
    let task_id = session.current_task_id.unwrap();
    let agent_id = session.root_agent_id.unwrap();
    let last = oath_store::SqliteEventStore::from_writer(writer)
        .read(&EventQuery::for_session(session_id))
        .unwrap()
        .pop()
        .unwrap()
        .id;
    let turn_id: TurnId = writer.ids().next();
    let operation_id: OperationId = writer.ids().next();
    let now = SystemClock.now();
    writer
        .commit_all(vec![
            (
                NewEvent::builder(
                    StreamRef::turn(turn_id),
                    now,
                    DomainEvent::TurnStarted(TurnStarted {
                        turn_id,
                        trigger_event_id: last,
                    }),
                )
                .principal(session.principal_id)
                .session(session_id)
                .task(task_id)
                .agent(agent_id)
                .build(),
                vec![StateMutation::InsertTurn(Box::new(Turn {
                    id: turn_id,
                    session_id,
                    task_id: Some(task_id),
                    root_agent_id: agent_id,
                    agent_id: Some(agent_id),
                    status: TurnStatus::Running,
                    started_at: now,
                    completed_at: None,
                    trigger_event_id: last,
                }))],
            ),
            (
                NewEvent::builder(
                    StreamRef::operation(operation_id),
                    now,
                    DomainEvent::ToolCallRequested(ToolCallRequested {
                        operation_id,
                        tool_name: "exec".to_owned(),
                        arguments: ContentRef::inline(
                            serde_json::json!({ "program": "git", "args": ["push"] }).to_string(),
                        )
                        .unwrap(),
                    }),
                )
                .principal(session.principal_id)
                .session(session_id)
                .turn(turn_id)
                .task(task_id)
                .agent(agent_id)
                .build(),
                vec![StateMutation::InsertOperation(Box::new(Operation {
                    id: operation_id,
                    kind: "exec".to_owned(),
                    principal_id: session.principal_id,
                    agent_id: Some(agent_id),
                    task_id: Some(task_id),
                    status: OperationStatus::Started,
                    idempotency_key: None,
                    recovery_strategy: RecoveryStrategy::NonIdempotentAmbiguous,
                    input_ref: None,
                    output_ref: None,
                    requested_at: now,
                    started_at: Some(now),
                    dispatched_at: Some(now),
                    finished_at: None,
                    error: None,
                    resolution: None,
                    resolved_by: None,
                    resolved_at: None,
                }))],
            ),
        ])
        .unwrap();
    operation_id
}

/// A grant whose time passed while no host ran.
fn a_lapsed_grant(writer: &EventWriter) -> oath_core::ids::GrantId {
    let now = SystemClock.now();
    let grant = CapabilityGrant {
        id: writer.ids().next(),
        principal_id: LOCAL_USER,
        subject: GrantSubject::Agent(AgentId::generate()),
        capability: "filesystem.read".parse().unwrap(),
        resource_scope: ResourceScope::Nothing,
        constraints: GrantConstraints::default(),
        issued_by: GrantIssuer::Policy {
            rule_id: HOST_CONFIGURATION_RULE,
        },
        reason: "a test".to_owned(),
        parent_grant_id: None,
        lifetime: GrantLifetime::TimeLease,
        delegation_policy: DelegationPolicy {
            allowed: false,
            max_depth: 0,
        },
        created_at: now,
        expires_at: Some(Timestamp::from_unix_nanos(now.unix_nanos() - 1_000_000_000).unwrap()),
        consumed_at: None,
        held_for_operation_id: None,
        status: GrantStatus::Active,
    };
    let id = grant.id;
    writer
        .commit(
            NewEvent::builder(
                StreamRef::capability(id),
                now,
                DomainEvent::CapabilityGrantIssued(CapabilityGrantIssued::from(&grant)),
            )
            .principal(LOCAL_USER)
            .build(),
            vec![StateMutation::InsertCapabilityGrant(Box::new(grant))],
        )
        .unwrap();
    id
}

#[test]
fn a_store_a_session_left_cleanly_has_no_defect() {
    let scenario = Scenario::new();
    scenario.a_session();
    let (code, stdout, stderr) = scenario.doctor(&[]);
    assert_eq!(code, 0, "{stdout}\n{stderr}");
    assert!(stdout.contains("no defects"), "{stdout}");
    let (code, stdout, _) = scenario.doctor(&["--json", "--strict", "--quick"]);
    assert_eq!(code, 0, "{stdout}");
    let report: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(report["defects"], 0, "{report}");
}

// Item 9: a stopped host's leavings are defects, each with what recovery would
// do; `doctor` records nothing; `--repair` runs the ordinary recovery, and what
// nobody can know stays, listed. Doctor says, for information, that the running
// kernel offers no Landlock restriction on connecting to a named socket exactly
// where the host's own probe says so, and says nothing of it where the kernel
// offers it, as this one may.
#[test]
fn doctor_says_the_kernel_lacks_the_socket_restriction_exactly_where_it_does() {
    let scenario = Scenario::new();
    scenario.a_session();
    let (code, stdout, _) = scenario.doctor(&["--json", "--quick"]);
    assert_eq!(code, 0, "{stdout}");
    let report: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    let said: Vec<&serde_json::Value> = report["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|f| f["kind"] == "socket_restriction_unavailable")
        .collect();
    let lacks = oath_runtime::landlock_probe() == oath_runtime::LandlockProbe::Unavailable;
    assert_eq!(said.len(), usize::from(lacks), "{stdout}");
    if lacks {
        assert_eq!(said[0]["weight"], "information");
    }
}

#[test]
fn a_host_stopped_mid_turn_leaves_defects_that_repair_settles() {
    let scenario = Scenario::new();
    let session = scenario.a_session();
    let (db, writer) = scenario.store();
    let operation = stop_mid_exec(&db, &writer, session);
    let grant = a_lapsed_grant(&writer);
    drop((db, writer));
    let before = scenario.events();

    let (code, stdout, stderr) = scenario.doctor(&[]);
    assert_eq!(code, 1, "{stdout}\n{stderr}");
    assert!(stdout.contains("turn_running"), "{stdout}");
    assert!(
        stdout.contains(&format!("operation {operation} exec (git push)")),
        "{stdout}"
    );
    assert!(
        stdout.contains("recovery would settle it UNKNOWN"),
        "{stdout}"
    );
    assert!(stdout.contains(&format!("grant {grant}")), "{stdout}");
    assert!(
        stdout.contains("--repair runs a host's recovery"),
        "{stdout}"
    );
    assert_eq!(scenario.events(), before, "doctor records nothing");

    let (code, stdout, stderr) = scenario.doctor(&["--repair"]);
    assert_eq!(code, 0, "{stdout}\n{stderr}");
    assert!(stdout.contains("turns interrupted 1"), "{stdout}");
    assert!(stdout.contains("operations unknown 1"), "{stdout}");
    assert!(stdout.contains("grants expired 1"), "{stdout}");
    assert!(stdout.contains("operation_unknown"), "{stdout}");
    // And what the session's restore points hold, information too.
    assert!(stdout.contains("restore_points_held"), "{stdout}");
    assert!(stdout.contains("no defects; 2 for information"), "{stdout}");
    assert!(
        scenario.events() > before,
        "recovery records what it settles"
    );

    let (code, stdout, _) = scenario.doctor(&["--strict", "--json"]);
    assert_eq!(code, 1, "an unresolved UNKNOWN fails under --strict");
    let report: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(report["defects"], 1);
    assert_eq!(report["findings"][0]["kind"], "operation_unknown");
    assert_eq!(report["findings"][0]["weight"], "defect");

    let resolved = scenario.oath(&[
        "operation",
        "resolve",
        &operation.to_string(),
        "--did-not-happen",
    ]);
    assert!(resolved.status.success(), "{resolved:?}");
    let (code, stdout, _) = scenario.doctor(&["--strict"]);
    assert_eq!(code, 0, "{stdout}");
}

// A clean ending ends the grants it bounded then, not at the next start, so a
// store whose session was closed has no grant for the sweep to change, and no
// defect.
#[test]
fn a_store_whose_session_was_closed_cleanly_has_no_defect() {
    let scenario = Scenario::new();
    let session = scenario.a_session();
    let closed = scenario.oath(&["session", "close", &session.to_string()]);
    assert!(closed.status.success(), "{closed:?}");
    let (db, _writer) = scenario.store();
    let active = oath_store::repository::grant::list_active(&db.reader().unwrap()).unwrap();
    assert!(active.is_empty(), "the close ended them: {active:?}");
    drop(db);
    let (code, stdout, stderr) = scenario.doctor(&[]);
    assert_eq!(code, 0, "{stdout}\n{stderr}");
    assert!(stdout.contains("no defects"), "{stdout}");
}

// A grant whose time passed while no host ran was ended by the clock, not by a
// host's death, and is listed for information.
#[test]
fn a_grant_that_lapsed_while_no_host_ran_is_information() {
    let scenario = Scenario::new();
    scenario.a_session();
    let (_db, writer) = scenario.store();
    let grant = a_lapsed_grant(&writer);
    drop(writer);
    let (code, stdout, _) = scenario.doctor(&["--json"]);
    assert_eq!(code, 0, "{stdout}");
    let report: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    let lapsed: Vec<_> = report["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|f| f["kind"] == "grant_lapsed")
        .collect();
    assert_eq!(lapsed.len(), 1, "{report}");
    assert_eq!(lapsed[0]["weight"], "information");
    assert!(
        lapsed[0]["subject"]
            .as_str()
            .unwrap()
            .contains(&grant.to_string())
    );
}

// A temporary is information, and `--repair` removes it.
#[test]
fn a_leftover_temporary_is_information_that_repair_removes() {
    let scenario = Scenario::new();
    scenario.a_session();
    let temporary = scenario.data().join("artifacts/tmp/half-written");
    std::fs::write(&temporary, b"half").unwrap();

    let (code, stdout, _) = scenario.doctor(&[]);
    assert_eq!(code, 0, "{stdout}");
    assert!(stdout.contains("artifact_temporary"), "{stdout}");
    assert!(temporary.exists(), "doctor alone removes nothing");

    let (code, stdout, _) = scenario.doctor(&["--repair"]);
    assert_eq!(code, 0, "{stdout}");
    assert!(
        stdout.contains("removed   1 artifact temporary"),
        "{stdout}"
    );
    assert!(!temporary.exists());
}

// Past the listing cap, a kind's findings are listed up to it and summed in one
// more line, and the report's totals count every one of them.
#[test]
fn the_totals_count_every_finding_past_the_listing_cap() {
    let scenario = Scenario::new();
    scenario.a_session();
    let listed = oath_store::doctor::LISTED_PER_KIND;
    let planted = listed + 50;
    for n in 0..planted {
        std::fs::write(
            scenario
                .data()
                .join(format!("artifacts/tmp/half-written-{n}")),
            b"half",
        )
        .unwrap();
    }

    let (code, stdout, _) = scenario.doctor(&["--json", "--quick"]);
    assert_eq!(code, 0, "{stdout}");
    let report: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    // Beside them, what the session's restore points hold, one finding for
    // its folder.
    let findings: Vec<&serde_json::Value> = report["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|finding| finding["kind"] != "restore_points_held")
        .collect();
    let held = report["findings"].as_array().unwrap().len() - findings.len();
    assert_eq!(held, 1, "{report}");
    assert_eq!(report["information"], planted + held, "{report}");
    assert_eq!(findings.len(), listed + 1, "the rest summed in one line");
    assert_eq!(
        findings[listed]["detail"],
        format!("and {} more of this kind", planted - listed)
    );
    let (_, stdout, _) = scenario.doctor(&["--quick"]);
    assert!(
        stdout.contains(&format!("no defects; {} for information", planted + held)),
        "{stdout}"
    );
}

// A look changes nothing it looks at, not even by making the artifact
// directories a store without content lacks.
#[test]
fn doctor_creates_no_artifact_directory() {
    let scenario = Scenario::new();
    let info = scenario.oath(&["store", "info"]);
    assert!(info.status.success(), "{info:?}");
    let artifacts = scenario.data().join("artifacts");
    assert!(!artifacts.exists(), "the store starts without content");

    let (code, stdout, stderr) = scenario.doctor(&[]);
    assert_eq!(code, 0, "{stdout}\n{stderr}");
    assert!(!artifacts.exists(), "doctor made {}", artifacts.display());
}

// A corrupt artifact is reported and never repaired.
#[test]
fn a_corrupt_artifact_fails_the_check_and_survives_repair() {
    let scenario = Scenario::new();
    scenario.a_session();
    let blobs = scenario.data().join("artifacts/blobs");
    let blob = std::fs::read_dir(&blobs)
        .unwrap()
        .flatten()
        .flat_map(|shard| std::fs::read_dir(shard.path()).unwrap().flatten())
        .map(|blob| blob.path())
        .find(|path| path.extension().is_some_and(|e| e == "bin"))
        .expect("an uncompressed blob");
    let mut bytes = std::fs::read(&blob).unwrap();
    bytes[0] ^= 0xff;
    std::fs::write(&blob, &bytes).unwrap();

    let (code, stdout, _) = scenario.doctor(&[]);
    assert_eq!(code, 1, "{stdout}");
    assert!(stdout.contains("artifact_corrupt"), "{stdout}");
    let (code, _, _) = scenario.doctor(&["--quick"]);
    assert_eq!(code, 0, "--quick checks sizes, and the size is unchanged");
    let (code, stdout, _) = scenario.doctor(&["--repair"]);
    assert_eq!(code, 1, "a digest mismatch is never repaired: {stdout}");
    assert_eq!(std::fs::read(&blob).unwrap(), bytes);
}

// `doctor` takes the host lock, and exits 2 when it cannot look.
#[test]
fn doctor_exits_two_when_it_cannot_look() {
    let scenario = Scenario::new();
    let (code, _, stderr) = scenario.doctor(&[]);
    assert_eq!(code, 2, "{stderr}");
    assert!(stderr.contains("could not look"), "{stderr}");
    assert!(!scenario.data().exists(), "and it created nothing");

    scenario.a_session();
    let held = oath_daemon::hold_host_lock(
        &scenario.data(),
        oath_daemon::HostRole::Command,
        std::sync::Arc::new(oath_core::time::SystemClock),
    )
    .unwrap();
    let (code, _, stderr) = scenario.doctor(&[]);
    assert_eq!(code, 2, "{stderr}");
    assert!(stderr.contains("another oath host"), "{stderr}");
    drop(held);
    let (code, _, _) = scenario.doctor(&[]);
    assert_eq!(code, 0);
}

//! `oath doctor` through the installed executable.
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
                        intent: None,
                        budget_id: None,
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
                    intent: None,
                    budget_id: None,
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
                        place: None,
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

// A stopped host's leavings are defects, each with what recovery would
// do; `doctor` records nothing; `--repair` runs the ordinary recovery, and what
// nobody can know stays, listed. Doctor says, for information, that the running
// kernel offers no Landlock restriction on connecting to a named socket exactly
// where the host's own probe says so, and says nothing of it where the kernel
// offers it, as this one may.
/// How many findings the running kernel adds to a store's check: one,
/// `socket_restriction_unavailable`, exactly where the host's own probe says
/// the kernel offers no Landlock restriction on connecting to a named socket
/// (CI's runner among them), and none where it does.
fn the_kernels_finding() -> usize {
    usize::from(oath_runtime::landlock_probe() == oath_runtime::LandlockProbe::Unavailable)
}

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
    // Beside them, the running kernel's own finding where it lacks
    // Landlock's socket restriction, as CI's runner does.
    assert!(
        stdout.contains(&format!(
            "no defects; {} for information",
            2 + the_kernels_finding()
        )),
        "{stdout}"
    );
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
    // its folder, and the running kernel's own where it lacks Landlock's socket
    // restriction.
    let machine = the_kernels_finding();
    let findings: Vec<&serde_json::Value> = report["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|finding| {
            finding["kind"] != "restore_points_held"
                && finding["kind"] != "socket_restriction_unavailable"
        })
        .collect();
    let held = report["findings"].as_array().unwrap().len() - findings.len() - machine;
    assert_eq!(held, 1, "{report}");
    assert_eq!(report["information"], planted + held + machine, "{report}");
    assert_eq!(findings.len(), listed + 1, "the rest summed in one line");
    assert_eq!(
        findings[listed]["detail"],
        format!("and {} more of this kind", planted - listed)
    );
    let (_, stdout, _) = scenario.doctor(&["--quick"]);
    assert!(
        stdout.contains(&format!(
            "no defects; {} for information",
            planted + held + machine
        )),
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

/// A host whose home is a directory of the test's, for the machine's checks:
/// its data, configuration, state, cache and runtime directories under that
/// home, each named, and a folder of its own.
struct Machine {
    dir: crate::scratch::Scratch,
}

/// A key shaped as a provider's, which no report may hold.
const TOKEN: &str = "sk-ant-api03-doctorDOCTORdoctorDOCTORdoctorDOCTOR0123456789";

impl Machine {
    fn new() -> Self {
        let dir = crate::scratch::tempdir().unwrap();
        for sub in [
            "home/.config/oath/policies",
            "home/.local/state",
            "run",
            "home/work",
        ] {
            std::fs::create_dir_all(dir.path().join(sub)).unwrap();
        }
        std::fs::write(dir.path().join("fix.json"), FIX_SCRIPT).unwrap();
        Self { dir }
    }

    fn path(&self, sub: &str) -> PathBuf {
        self.dir.path().join(sub)
    }

    fn home(&self) -> PathBuf {
        self.path("home")
    }

    /// `oath`, with no session bus, so nothing reaches the person's keyring.
    fn command(&self) -> std::process::Command {
        let mut command = self.with_bus();
        command.env_remove("DBUS_SESSION_BUS_ADDRESS");
        command
    }

    /// `oath`, with the session's bus, through which a host gets its
    /// sandboxes' cgroup: for a command that reads no key.
    fn with_bus(&self) -> std::process::Command {
        let mut command = crate::scratch::oath_command();
        command
            .arg("--data-dir")
            .arg(self.path("home/.local/share/oath"))
            .current_dir(self.path("home/work"))
            .env("HOME", self.home())
            .env("XDG_CONFIG_HOME", self.path("home/.config"))
            .env("XDG_DATA_HOME", self.path("home/.local/share"))
            .env("XDG_STATE_HOME", self.path("home/.local/state"))
            .env("XDG_CACHE_HOME", self.path("home/.cache"))
            .env("XDG_RUNTIME_DIR", self.path("run"))
            .env_remove("ANTHROPIC_API_KEY")
            .stdin(std::process::Stdio::null());
        command
    }

    fn oath(&self, arguments: &[&str]) -> Output {
        self.command().args(arguments).output().expect("run oath")
    }

    fn json(&self, arguments: &[&str]) -> (i32, serde_json::Value, String) {
        let output = self.oath(arguments);
        let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
        let value = serde_json::from_str(&stdout).unwrap_or_else(|e| {
            panic!("{e}: {stdout}\n{}", String::from_utf8_lossy(&output.stderr))
        });
        (output.status.code().unwrap(), value, stdout)
    }

    /// `oath model key set <binding> --stdin`: kept in its protected file,
    /// with no keyring to reach.
    fn store_key(&self, binding: &str) {
        let mut child = crate::scratch::Started::new(
            self.command()
                .args(["model", "key", "set", binding, "--stdin"])
                .stdin(std::process::Stdio::piped())
                .stdout(std::process::Stdio::piped())
                .stderr(std::process::Stdio::piped())
                .spawn()
                .unwrap(),
        );
        std::io::Write::write_all(&mut child.child().stdin.take().unwrap(), TOKEN.as_bytes())
            .unwrap();
        let output = child.wait_with_output();
        assert!(output.status.success(), "{output:?}");
    }
}

/// Every file under `root`, but `skip`'s, with its length and modification
/// time.
fn files_under(
    root: &std::path::Path,
    skip: &[&str],
) -> Vec<(PathBuf, u64, std::time::SystemTime)> {
    let mut out = Vec::new();
    let mut stack = vec![root.to_owned()];
    while let Some(dir) = stack.pop() {
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            if skip.iter().any(|skip| name.ends_with(skip)) {
                continue;
            }
            let meta = std::fs::symlink_metadata(entry.path()).unwrap();
            if meta.is_dir() {
                stack.push(entry.path());
            } else {
                out.push((entry.path(), meta.len(), meta.modified().unwrap()));
            }
        }
    }
    out.sort();
    out
}

// Beside a serving daemon, doctor no longer refuses: it runs the machine's
// checks, says the store's check waits for the daemon to stop, and changes
// nothing, the store, the configuration and the folder the same before and
// after; a `--repair` it cannot make is a look it could not take.
#[test]
fn doctor_beside_a_serving_daemon_checks_the_machine_and_leaves_the_store_waiting() {
    let scenario = Scenario::new();
    scenario.a_session();
    let daemon = scenario.dir.path().join("s");
    let started = crate::scratch::Started::new(
        crate::scratch::oath_command()
            .arg("--data-dir")
            .arg(scenario.data())
            .env("XDG_CONFIG_HOME", scenario.dir.path().join("config"))
            .env("XDG_STATE_HOME", scenario.dir.path().join("state"))
            .env("XDG_RUNTIME_DIR", scenario.dir.path().join("run"))
            .arg("--socket")
            .arg(&daemon)
            .args(["daemon", "run", "--workspace"])
            .arg(scenario.dir.path().join("repo"))
            .arg("--model-script")
            .arg(scenario.dir.path().join("fix.json"))
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .unwrap(),
    );
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
    while std::os::unix::net::UnixStream::connect(&daemon).is_err() {
        assert!(
            std::time::Instant::now() < deadline,
            "the daemon never served"
        );
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    // The data directory but the lock's heartbeat and the log's shared
    // memory, which the serving daemon writes; the configuration; the
    // folder.
    let watched = |scenario: &Scenario| {
        [
            files_under(&scenario.data(), &["host.lock", "-wal", "-shm"]),
            files_under(&scenario.dir.path().join("config"), &[]),
            files_under(&scenario.dir.path().join("repo"), &[]),
        ]
    };
    // Once the daemon's own start has settled: it finishes its start's work
    // after it serves.
    let mut before = watched(&scenario);
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
    loop {
        std::thread::sleep(std::time::Duration::from_millis(500));
        let again = watched(&scenario);
        if again == before || std::time::Instant::now() > deadline {
            break;
        }
        before = again;
    }
    let at = |extra: &[&str]| {
        let socket = daemon.display().to_string();
        let mut arguments = vec!["--socket", socket.as_str()];
        arguments.extend_from_slice(extra);
        scenario.doctor(&arguments)
    };

    let (code, stdout, stderr) = at(&[]);
    assert_eq!(code, 0, "{stdout}\n{stderr}");
    assert!(
        stdout.contains("a daemon serves at") && stdout.contains("`oath daemon stop`"),
        "{stdout}"
    );
    assert!(stdout.contains("machine      0 defect(s)"), "{stdout}");
    assert!(
        !stdout.contains("database  "),
        "the store was not looked at: {stdout}"
    );
    assert!(!stderr.contains("another oath host"), "{stderr}");

    let (code, stdout, _) = at(&["--json"]);
    assert_eq!(code, 0, "{stdout}");
    let report: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    assert!(
        report["store_waits"].as_str().unwrap().contains("waits"),
        "{report}"
    );
    assert_eq!(report["machine"]["defects"], 0, "{report}");
    assert!(report.get("findings").is_none(), "{report}");

    let (code, _, stderr) = at(&["--repair"]);
    assert_eq!(code, 2, "{stderr}");
    assert!(
        stderr.contains("--repair needs the daemon stopped"),
        "{stderr}"
    );

    assert_eq!(watched(&scenario), before, "doctor changed nothing");
    assert!(
        std::os::unix::net::UnixStream::connect(&daemon).is_ok(),
        "the daemon still serves"
    );
    drop(started);
}

// `--json --redact`, for a bug report, holds no path of the person's home, each
// folder's path a short digest of it, and no credential, where the report
// without it names them; a configuration file changed under a serving daemon is
// `configuration_changed`, information.
#[test]
fn the_redacted_report_holds_no_home_path_no_folder_and_no_token() {
    let machine = Machine::new();
    // A folder whose very name would be a credential in a report.
    let folder = machine.path(&format!("home/work/{TOKEN}"));
    std::fs::create_dir_all(folder.join(".oath/policies")).unwrap();
    let policy = folder.join(".oath/policies/ask.toml");
    std::fs::write(
        &policy,
        "schema_version = 1\n[[rule]]\neffect = \"deny\"\ncapability = \"network.connect\"\n",
    )
    .unwrap();
    std::fs::write(
        machine.path("home/.config/oath/models.toml"),
        "schema_version = 1\n[models.opus]\nfamily = \"claude\"\nversion = \"5\"\n\
         context_limit = 100000\noutput_limit = 1000\n\
         [deployments.closed]\nmodel = \"opus\"\nprovider = \"anthropic\"\n\
         provider_model = \"claude-opus-5-5\"\nendpoint = \"http://127.0.0.1:9/v1/messages\"\n\
         credential = \"closed\"\n",
    )
    .unwrap();
    std::fs::write(
        machine.path("home/.config/oath/credentials.toml"),
        "schema_version = 1\n[credentials.closed]\ndeployment = \"closed\"\n\
         keyring = { service = \"oath\", account = \"closed\" }\n",
    )
    .unwrap();
    machine.store_key("closed");
    let started = {
        let mut command = machine.command();
        command.current_dir(&folder);
        crate::scratch::Started::new(
            command
                .arg("--socket")
                .arg(machine.path("s"))
                .args(["daemon", "run", "--workspace"])
                .arg(&folder)
                .arg("--model-script")
                .arg(machine.path("fix.json"))
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .spawn()
                .unwrap(),
        )
    };
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
    while std::os::unix::net::UnixStream::connect(machine.path("s")).is_err() {
        assert!(
            std::time::Instant::now() < deadline,
            "the daemon never served"
        );
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    std::fs::write(
        &policy,
        "schema_version = 1\n[[rule]]\neffect = \"deny\"\ncapability = \"process.exec\"\n",
    )
    .unwrap();
    let socket = machine.path("s").display().to_string();
    let doctor = |redact: bool| {
        let mut arguments = vec![
            "--socket",
            socket.as_str(),
            "doctor",
            "--json",
            "--deployments",
        ];
        if redact {
            arguments.push("--redact");
        }
        machine.json(&arguments)
    };

    let (_, plain, plain_text) = doctor(false);
    let home = machine.home().display().to_string();
    assert!(plain_text.contains(&home), "{plain_text}");
    assert!(
        plain_text.contains(TOKEN),
        "the folder is named: {plain_text}"
    );
    let changed: Vec<&serde_json::Value> = plain["machine"]["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|f| f["kind"] == "configuration_changed")
        .collect();
    assert_eq!(changed.len(), 1, "{plain}");
    assert_eq!(changed[0]["subject"], policy.display().to_string());
    assert_eq!(changed[0]["weight"], "information");

    let (_, redacted, text) = doctor(true);
    assert!(!text.contains(&home), "{text}");
    assert!(!text.contains(TOKEN), "{text}");
    assert!(!text.contains("doctorDOCTOR"), "{text}");
    let findings = redacted["machine"]["findings"].as_array().unwrap();
    let changed = findings
        .iter()
        .find(|f| f["kind"] == "configuration_changed")
        .unwrap();
    let subject = changed["subject"].as_str().unwrap();
    assert!(
        subject.starts_with("<folder ") && subject.ends_with(">/.oath/policies/ask.toml"),
        "{subject}"
    );
    // The deployment was asked with the key, which no report holds.
    assert!(
        findings
            .iter()
            .any(|f| f["kind"] == "deployment_unreachable" && f["subject"] == "deployment closed"),
        "{redacted}"
    );
    drop(started);
}

// `--environment` runs the machine's checks alone, anywhere, needing no store
// and making none; `--run` runs each named program's `--version` in a sandbox,
// says whether it ran, and one that did not fails the look; a path is never a
// program's name.
#[test]
fn the_machine_alone_needs_no_store_and_says_whether_each_program_ran() {
    let machine = Machine::new();
    let data = machine.path("home/.local/share/oath");
    let ran = |arguments: &[&str]| machine.with_bus().args(arguments).output().unwrap();
    let output = ran(&[
        "doctor",
        "--environment",
        "--run",
        "ls",
        "--run",
        "no-such-program-for-doctor",
    ]);
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert_eq!(output.status.code(), Some(1), "{stdout}");
    assert!(
        stdout.contains("ran          ls --version: ls "),
        "{stdout}"
    );
    assert!(
        stdout.contains("did not run  no-such-program-for-doctor --version"),
        "{stdout}"
    );
    assert!(!stdout.contains("database  "), "{stdout}");
    assert!(!data.exists(), "no store was made");

    let output = ran(&["doctor", "--environment", "--json", "--run", "ls"]);
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["machine"]["ran"][0]["program"], "ls");
    assert_eq!(report["machine"]["ran"][0]["ran"], true);
    assert!(report.get("database").is_none(), "{report}");

    let refused = ran(&["doctor", "--environment", "--run", "/usr/bin/ls"]);
    assert_eq!(refused.status.code(), Some(2), "{refused:?}");
    assert!(String::from_utf8_lossy(&refused.stderr).contains("never a path"));
    let many: Vec<&str> = std::iter::repeat_n(["--run", "ls"], 17).flatten().collect();
    let refused = ran(&[&["doctor", "--environment"], many.as_slice()].concat());
    assert_eq!(refused.status.code(), Some(2), "{refused:?}");
    assert!(!data.exists(), "no store was made");
}

// `--deployments` asks each declared deployment's provider for its model
// listing, with its key, and nothing a provider charges for; one whose listing
// does not name its model, or that cannot be reached, is
// `deployment_unreachable`, information, in a provider error's terms.
#[test]
fn each_deployment_is_asked_for_its_listing_and_charged_nothing() {
    let machine = Machine::new();
    let stub = crate::stub_providers::Stub::start(
        crate::stub_providers::Wire::Messages,
        serde_json::json!([{ "id": "claude-opus-5-5" }]),
        Some(TOKEN),
        None,
    );
    let endpoint = stub.endpoint(crate::stub_providers::Wire::Messages);
    let deployment = |name: &str, model: &str, endpoint: &str| {
        format!(
            "[deployments.{name}]\nmodel = \"opus\"\nprovider = \"anthropic\"\n\
             provider_model = \"{model}\"\nendpoint = \"{endpoint}\"\ncredential = \"{name}\"\n"
        )
    };
    let binding = |name: &str| {
        format!(
            "[credentials.{name}]\ndeployment = \"{name}\"\n\
             keyring = {{ service = \"oath\", account = \"{name}\" }}\n"
        )
    };
    std::fs::write(
        machine.path("home/.config/oath/models.toml"),
        format!(
            "schema_version = 1\n[models.opus]\nfamily = \"claude\"\nversion = \"5\"\n\
             context_limit = 100000\noutput_limit = 1000\n{}{}{}",
            deployment("listed", "claude-opus-5-5", &endpoint),
            deployment("unlisted", "claude-gone-1", &endpoint),
            deployment(
                "closed",
                "claude-opus-5-5",
                "http://127.0.0.1:9/v1/messages"
            ),
        ),
    )
    .unwrap();
    std::fs::write(
        machine.path("home/.config/oath/credentials.toml"),
        format!(
            "schema_version = 1\n{}{}{}",
            binding("listed"),
            binding("unlisted"),
            binding("closed")
        ),
    )
    .unwrap();
    for name in ["listed", "unlisted", "closed"] {
        machine.store_key(name);
    }

    let (_, report, text) = machine.json(&["doctor", "--environment", "--deployments", "--json"]);
    assert!(!text.contains(TOKEN), "{text}");
    let machine_part = &report["machine"];
    assert_eq!(
        machine_part["deployments"]["reached"],
        serde_json::json!(["listed"])
    );
    let unreachable: Vec<&serde_json::Value> = machine_part["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|f| f["kind"] == "deployment_unreachable")
        .collect();
    assert_eq!(unreachable.len(), 2, "{report}");
    assert!(unreachable.iter().all(|f| f["weight"] == "information"));
    let of = |name: &str| {
        unreachable
            .iter()
            .find(|f| f["subject"] == format!("deployment {name}"))
            .unwrap_or_else(|| panic!("{name}: {report}"))
    };
    assert!(
        of("unlisted")["detail"]
            .as_str()
            .unwrap()
            .contains("NOT_FOUND")
    );
    assert!(
        of("unlisted")["fix"]
            .as_str()
            .unwrap()
            .contains("oath model discover unlisted")
    );
    let closed = of("closed")["detail"].as_str().unwrap();
    assert!(
        closed.contains("(127.0.0.1)") && closed.contains("NETWORK"),
        "{closed}"
    );
    assert!(!closed.contains("/v1/"), "the host alone: {closed}");
    // Asked with the key, for its listing, and for nothing a provider
    // charges for.
    let seen = stub.seen();
    assert!(!seen.is_empty());
    assert!(
        seen.iter()
            .all(|s| s.line.starts_with("GET ") && s.line.contains("/v1/models")),
        "{:?}",
        seen.iter().map(|s| &s.line).collect::<Vec<_>>()
    );
    assert!(
        seen.iter()
            .all(|s| s.headers.iter().any(|(_, value)| value.contains(TOKEN)))
    );
}

// `--redact` replaces each folder the store records by a digest of it, read as
// each folder's root and never a view's.
#[test]
fn doctor_records_each_folders_root_for_redaction() {
    let scenario = Scenario::new();
    scenario.a_session();
    let (db, _writer) = scenario.store();
    let roots = oath_store::repository::workspace::root_paths(&db.reader().unwrap()).unwrap();
    let repo = scenario.dir.path().join("repo").canonicalize().unwrap();
    assert_eq!(roots, [repo.display().to_string()]);
}

// The browser agents would have is started for real: one that ends as it starts is said, with why
// and what to do, and `--quick` starts none.
#[test]
fn doctor_starts_the_browser_agents_would_have() {
    let machine = Machine::new();
    let browser = machine.path("home/chrome");
    std::fs::copy("/usr/bin/true", &browser).unwrap();
    std::fs::write(
        machine.path("home/.config/oath/config.toml"),
        format!(
            "schema_version = 1\n[browser]\nexecutable = \"{}\"\n",
            browser.display()
        ),
    )
    .unwrap();
    let said = |arguments: &[&str]| {
        let output = machine.with_bus().args(arguments).output().unwrap();
        String::from_utf8_lossy(&output.stdout).into_owned()
    };
    let told = said(&["doctor", "--environment"]);
    assert!(
        told.contains("browser_unready")
            && told.contains("one is there and does not start for your agents: "),
        "{told}"
    );
    let told = said(&["doctor", "--environment", "--quick"]);
    assert!(!told.contains("browser_unready"), "{told}");
}

// A browser that refuses what it is asked as it starts, and does not end by itself, is ended before
// doctor goes on: what it said is told, and nothing doctor made to try it with is left behind.
#[test]
fn doctor_leaves_nothing_of_a_browser_that_did_not_start() {
    use std::os::unix::fs::PermissionsExt as _;
    let machine = Machine::new();
    let browser = machine.path("home/chrome");
    std::fs::write(
        &browser,
        "#!/bin/sh\necho 'no usable sandbox here' >&2\nhead -c 1 <&3 >/dev/null\n\
         while :; do\n\
         for n in 1 2 3 4 5 6 7 8 9; do\n\
         printf '{\"id\":%s,\"error\":{\"code\":-32000,\"message\":\"not here\"}}\\000' \"$n\" >&4\n\
         done\nsleep 0.1\ndone\n",
    )
    .unwrap();
    std::fs::set_permissions(&browser, std::fs::Permissions::from_mode(0o755)).unwrap();
    std::fs::write(
        machine.path("home/.config/oath/config.toml"),
        format!(
            "schema_version = 1\n[browser]\nexecutable = \"{}\"\n",
            browser.display()
        ),
    )
    .unwrap();
    let output = machine
        .with_bus()
        .args(["doctor", "--environment"])
        .output()
        .unwrap();
    let told = String::from_utf8_lossy(&output.stdout);
    assert!(
        told.contains("one is there and does not start for your agents: ")
            && told.contains("no usable sandbox here"),
        "{told}"
    );
    let left: Vec<_> = std::fs::read_dir(machine.path("run/oath/egress"))
        .expect("it was given a gateway")
        .flatten()
        .map(|entry| entry.path())
        .collect();
    assert!(left.is_empty(), "{left:?}");
}

// `--run` runs a program with the person's toolchain laid over its sandbox, its
// folders read-only and its `PATH` entries first, a secret path in a folder
// masked; doctor makes no build cache, and reports one that exists as
// information, `build_cache_size`, which `oath sandbox cache clear` empties;
// the inspection lists the toolchain.
#[test]
fn doctor_runs_a_program_from_the_persons_toolchain_and_reports_the_build_cache() {
    use std::os::unix::fs::PermissionsExt as _;
    let machine = Machine::new();
    let bin = machine.path("home/.cargo/bin");
    std::fs::create_dir_all(&bin).unwrap();
    std::fs::write(
        bin.join("toolchain-hello"),
        "#!/bin/sh\ncat /home/agent/.cargo/credentials.toml; echo \"toolchain-hello 1.2.3\"\n",
    )
    .unwrap();
    std::fs::set_permissions(
        bin.join("toolchain-hello"),
        std::fs::Permissions::from_mode(0o755),
    )
    .unwrap();
    std::fs::write(
        machine.path("home/.cargo/credentials.toml"),
        "CRED-CANARY\n",
    )
    .unwrap();
    std::fs::write(
        machine.path("home/.config/oath/config.toml"),
        "schema_version = 1\n[sandbox]\ntoolchains = [\"~/.cargo\"]\npath = [\"~/.cargo/bin\"]\n\
         cache = true\n",
    )
    .unwrap();
    let run = |arguments: &[&str]| machine.with_bus().args(arguments).output().unwrap();
    let output = run(&["doctor", "--environment", "--run", "toolchain-hello"]);
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("ran          toolchain-hello --version: toolchain-hello 1.2.3"),
        "{stdout}{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(!stdout.contains("CANARY"), "{stdout}");
    assert!(!stdout.contains("build_cache_size"), "{stdout}");
    assert!(
        !machine.path("home/.cache").exists(),
        "doctor makes no cache"
    );

    let cache = machine.path("home/.cache/oath/build-cache");
    std::fs::create_dir_all(cache.join("cargo/registry")).unwrap();
    std::fs::write(cache.join("cargo/registry/index"), vec![1_u8; 4096]).unwrap();
    let output = run(&["doctor", "--environment", "--json"]);
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    let found = report["machine"]["findings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["kind"] == "build_cache_size")
        .unwrap_or_else(|| panic!("{report}"))
        .clone();
    assert_eq!(found["weight"], "information");
    assert!(
        found["detail"].as_str().unwrap().contains("in 3 entries"),
        "{found}"
    );

    let cleared = run(&["sandbox", "cache", "clear"]);
    assert!(cleared.status.success(), "{cleared:?}");
    assert!(
        String::from_utf8_lossy(&cleared.stdout).contains("1 entry removed"),
        "{cleared:?}"
    );
    assert!(cache.is_dir());
    assert_eq!(std::fs::read_dir(&cache).unwrap().count(), 0);

    let shown = run(&["config", "show", "--json"]);
    let shown: serde_json::Value = serde_json::from_slice(&shown.stdout).unwrap();
    let toolchains = shown["values"]
        .as_array()
        .unwrap()
        .iter()
        .find(|v| v["key"] == "sandbox.toolchains")
        .unwrap_or_else(|| panic!("{shown}"))
        .clone();
    assert_eq!(
        toolchains["effective"],
        serde_json::json!(["~/.cargo"]),
        "{toolchains}"
    );
}

// As amended 2026-11-26: doctor reports each toolchain folder the person
// declares that a launch would leave out, `toolchain_folder_unbound`,
// information, naming the folder as declared and why; a folder a launch binds
// is not reported, and nothing declared reports nothing.
#[test]
fn doctor_reports_a_declared_toolchain_folder_no_sandbox_binds() {
    let machine = Machine::new();
    std::fs::create_dir_all(machine.path("home/.cargo/bin")).unwrap();
    let unbound = |machine: &Machine| -> Vec<serde_json::Value> {
        let output = machine
            .with_bus()
            .args(["doctor", "--environment", "--json"])
            .output()
            .unwrap();
        let report: serde_json::Value = serde_json::from_slice(&output.stdout)
            .unwrap_or_else(|e| panic!("{e}: {}", String::from_utf8_lossy(&output.stdout)));
        report["machine"]["findings"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|f| f["kind"] == "toolchain_folder_unbound")
            .cloned()
            .collect()
    };
    assert!(unbound(&machine).is_empty(), "nothing declared");

    std::fs::write(
        machine.path("home/.config/oath/config.toml"),
        "schema_version = 1\n[sandbox]\ntoolchains = [\"~/.cargo\", \"~/missing\"]\n",
    )
    .unwrap();
    let found = unbound(&machine);
    assert_eq!(found.len(), 1, "{found:?}");
    assert_eq!(found[0]["subject"], "~/missing");
    assert_eq!(found[0]["weight"], "information");
    let detail = found[0]["detail"].as_str().unwrap();
    assert!(
        detail.contains("no sandbox binds it") && detail.contains("cannot be found"),
        "{detail}"
    );
}

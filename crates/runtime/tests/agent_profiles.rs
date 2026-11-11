//! Agent profiles loaded from configuration: the root's and a child's profile
//! read from the person's files, each recorded once as the version it is, its
//! instructions compiled as its own fragment and never authority; a recorded
//! version given other content refused; and a lab's variant trying a version no
//! one adopted.

use std::collections::BTreeSet;
use std::path::Path;
use std::sync::Arc;

use oath_core::agent::EpistemicRole;
use oath_core::context::{ContextManifest, FragmentKind};
use oath_core::ids::{AgentId, SeededIds, SessionId, TaskId};
use oath_core::principal::LOCAL_USER;
use oath_core::session::LoopOutcome;
use oath_core::time::{FixedClock, Timestamp};
use oath_runtime::eval::{Identifiers, Lab as EvalLab};
use oath_runtime::profiles::ProfileDirectories;
use oath_runtime::{
    Cancellation, InProcessSessionRuntime, ModelSource, RuntimeConfig, SessionRuntime,
    tool_capabilities,
};
use oath_store::artifact::{ArtifactStore, LocalCasArtifactStore};
use oath_store::repository::{agent, inference, session};
use oath_store::{Database, DatabaseConfig, EventWriter};
use oath_telemetry::eval::{
    CaseBudgets, CaseSeeds, CaseSet, CaseSetup, EvalCase, Fixture, HarnessVariant, ModelFixture,
    Oracle, Timing, VariantSurface,
};
use oath_telemetry::redaction::TraceVisibility;
use oath_telemetry::trace::TraceAccess;

const REVIEWER: &str = "schema_version = 1\nname = \"reviewer\"\nversion = 1\n\
    role = \"Reviews a change and says what is wrong with it\"\n\
    epistemic_role = \"REVIEWER\"\n\
    capability_ceiling = [\"filesystem.read\", \"artifact.read\", \"memory.note\", \"agents.message\"]\n\
    instructions = \"Cite the file and the line of every finding.\"\n";

const ROOT: &str = "schema_version = 1\nname = \"root\"\nversion = 2\n\
    role = \"Works one task in one workspace\"\nepistemic_role = \"IMPLEMENTER\"\n\
    instructions = \"Plan before you act, and say the plan.\"\n";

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
        std::fs::write(dir.path().join("workspace/src/lib.rs"), "pub fn add() {}\n").unwrap();
        std::fs::create_dir_all(dir.path().join("profiles")).unwrap();
        let db =
            Arc::new(Database::open(DatabaseConfig::new(dir.path().join("state.db"))).unwrap());
        let clock = Arc::new(FixedClock::new(Timestamp::UNIX_EPOCH, 1_000_000));
        let writer = Arc::new(
            EventWriter::new(Arc::clone(&db), clock.clone(), 64)
                .with_ids(Arc::new(SeededIds::new(21))),
        );
        let artifacts: Arc<dyn ArtifactStore> = Arc::new(
            LocalCasArtifactStore::open(
                dir.path().join("artifacts"),
                Arc::clone(&db),
                clock.clone(),
            )
            .unwrap(),
        );
        Self {
            dir,
            db,
            writer,
            artifacts,
            clock,
        }
    }

    fn profile(&self, name: &str, text: &str) {
        std::fs::write(
            self.dir
                .path()
                .join("profiles")
                .join(format!("{name}.toml")),
            text,
        )
        .unwrap();
    }

    fn host(
        &self,
        turns: &[serde_json::Value],
    ) -> oath_runtime::RuntimeResult<InProcessSessionRuntime> {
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
        .with_state_dir(self.dir.path().join("state"))
        .with_profile_directories(ProfileDirectories {
            system: None,
            user: Some(self.dir.path().join("profiles")),
            project: false,
        });
        InProcessSessionRuntime::new(
            Arc::clone(&self.db),
            Arc::clone(&self.writer),
            Arc::clone(&self.artifacts),
            self.clock.clone(),
            config,
        )
    }

    fn root(&self, session_id: SessionId) -> AgentId {
        session::get(&self.db.reader().unwrap(), session_id)
            .unwrap()
            .unwrap()
            .root_agent_id
            .unwrap()
    }

    fn manifests_of(&self, session_id: SessionId, agent: AgentId) -> Vec<ContextManifest> {
        let reader = self.db.reader().unwrap();
        session::list_turns(&reader, session_id)
            .unwrap()
            .into_iter()
            .filter(|turn| turn.agent_id == Some(agent))
            .flat_map(|turn| inference::list_manifests_for_turn(&reader, turn.id).unwrap())
            .collect()
    }
}

fn answer(text: &str) -> serde_json::Value {
    serde_json::json!({ "kind": "RESPOND", "finish_reason": "STOP",
                        "items": [{ "kind": "ASSISTANT_TEXT", "text": text }] })
}

fn call(name: &str, arguments: serde_json::Value) -> serde_json::Value {
    serde_json::json!({
        "kind": "RESPOND", "finish_reason": "TOOL_CALL",
        "items": [{ "kind": "TOOL_CALL", "call_id": "1", "name": name,
                    "arguments": arguments.to_string() }]
    })
}

/// Each manifest's profile instruction fragments, by source.
fn instructions(manifests: &[ContextManifest]) -> Vec<String> {
    manifests
        .iter()
        .flat_map(|m| &m.selected_fragments)
        .filter(|f| f.kind == FragmentKind::ProfileInstruction)
        .map(|f| f.source_ref.clone())
        .collect()
}

// The root's profile is the version in effect, here the person's file's,
// recorded once, its instructions compiled for its turns.
#[tokio::test]
async fn the_root_runs_as_the_profile_in_effect_with_its_instructions() {
    let lab = Lab::new();
    lab.profile("root", ROOT);
    let host = lab.host(&[answer("one"), answer("two")]).unwrap();
    let first = host.create_session("work").await.unwrap();
    host.prompt(first, "hello", Cancellation::new())
        .await
        .unwrap();
    let reader = lab.db.reader().unwrap();
    let root = agent::get_agent(&reader, lab.root(first)).unwrap().unwrap();
    let profile = agent::get_profile(&reader, root.profile_id)
        .unwrap()
        .unwrap();
    assert_eq!(profile.qualified_name(), "root@2");
    assert_eq!(profile.instruction_refs.len(), 1);
    let shown = instructions(&lab.manifests_of(first, lab.root(first)));
    assert!(!shown.is_empty());
    assert!(shown.iter().all(|s| s == "profile:root@2"), "{shown:?}");

    // A second session reuses the record.
    let second = host.create_session("more").await.unwrap();
    let again = agent::get_agent(&reader, lab.root(second))
        .unwrap()
        .unwrap();
    assert_eq!(again.profile_id, root.profile_id);
}

/// Run `turns` twice: once to learn the child's task, once for real.
async fn delegate(turns: impl Fn(TaskId) -> Vec<serde_json::Value>) -> (Lab, SessionId) {
    let placeholder: TaskId = "task_00000000-0000-7000-8000-000000000000".parse().unwrap();
    let probe = Lab::new();
    probe.profile("reviewer", REVIEWER);
    let host = probe.host(&turns(placeholder)).unwrap();
    let session_id = host.create_session("review").await.unwrap();
    let _ = host
        .prompt(session_id, "review it", Cancellation::new())
        .await;
    let child_task = agent::list_children(&probe.db.reader().unwrap(), probe.root(session_id))
        .unwrap()[0]
        .task_id;
    let lab = Lab::new();
    lab.profile("reviewer", REVIEWER);
    let host = lab.host(&turns(child_task)).unwrap();
    let session_id = host.create_session("review").await.unwrap();
    let outcome = host
        .prompt(session_id, "review it", Cancellation::new())
        .await
        .unwrap();
    assert_eq!(outcome.outcome, LoopOutcome::TurnComplete, "{outcome:?}");
    (lab, session_id)
}

fn reviewed(child_task: TaskId) -> Vec<serde_json::Value> {
    vec![
        call(
            "agents.delegate",
            serde_json::json!({ "profile": "reviewer", "objective": "review add",
                                "success_criteria": ["every finding cites a line"] }),
        ),
        call("agents.join", serde_json::json!({})),
        serde_json::json!({
            "kind": "RESPOND", "finish_reason": "TOOL_CALL",
            "items": [
                { "kind": "STRUCTURED_OUTPUT", "value": {
                    "summary": "add is empty", "findings": [], "unresolved": [] } },
                { "kind": "TOOL_CALL", "call_id": "1", "name": "task.update",
                  "arguments": serde_json::json!({ "task_id": child_task.to_string(),
                                                   "expected_task_state_version": 2,
                                                   "status": "COMPLETED" }).to_string() }
            ]
        }),
        answer("done"),
        answer("reviewed"),
    ]
}

// `agents.delegate` names a profile only a file declares; the child is that
// version, a REVIEWER on a read-only snapshot, held to its ceiling, and its
// turns show its instructions.
#[tokio::test]
async fn a_child_is_made_from_a_profile_a_file_declares() {
    let (lab, session_id) = delegate(reviewed).await;
    let reader = lab.db.reader().unwrap();
    let child = agent::list_children(&reader, lab.root(session_id))
        .unwrap()
        .remove(0);
    let profile = agent::get_profile(&reader, child.profile_id)
        .unwrap()
        .unwrap();
    assert_eq!(profile.qualified_name(), "reviewer@1");
    assert_eq!(profile.epistemic_role, EpistemicRole::Reviewer);
    let ceiling: BTreeSet<String> = profile
        .capability_ceiling
        .allowed
        .iter()
        .map(ToString::to_string)
        .collect();
    assert_eq!(
        ceiling,
        [
            "agents.message",
            "artifact.read",
            "filesystem.read",
            "memory.note"
        ]
        .map(str::to_owned)
        .into()
    );
    let view = oath_store::repository::workspace::get(&reader, child.workspace_id.unwrap())
        .unwrap()
        .unwrap();
    assert_eq!(view.mode, oath_core::workspace::WorkspaceMode::SnapshotRo);
    let shown = instructions(&lab.manifests_of(session_id, child.id));
    assert!(shown.iter().any(|s| s == "profile:reviewer@1"), "{shown:?}");
}

// A version once recorded is that content for good; a file giving it other
// content is refused where it would be used.
#[tokio::test]
async fn a_recorded_version_given_other_content_is_refused() {
    let lab = Lab::new();
    lab.profile("root", ROOT);
    let host = lab.host(&[answer("one")]).unwrap();
    host.create_session("work").await.unwrap();
    drop(host);

    lab.profile("root", &ROOT.replace("say the plan", "keep it to yourself"));
    let host = lab.host(&[answer("one")]).unwrap();
    let refused = host.create_session("work").await;
    assert!(
        matches!(&refused, Err(oath_runtime::RuntimeError::Refused(why)) if why.contains("immutable")),
        "{refused:?}"
    );
}

fn case() -> EvalCase {
    EvalCase {
        format_version: 2,
        id: "profiled".into(),
        version: 1,
        set: CaseSet::Search,
        category: "profiles".into(),
        fixture: Fixture {
            files: [("README.md".to_owned(), "# fixture\n".to_owned())].into(),
        },
        setup: CaseSetup {
            objective: "greet".into(),
        },
        prompt: "say hello".into(),
        follow_ups: Vec::new(),
        constraints: Vec::new(),
        model: ModelFixture::Scripted {
            script: serde_json::json!({ "turns": [answer("hello")] }).to_string(),
        },
        requires: Default::default(),
        oracles: vec![Oracle::TurnOutcome {
            outcome: LoopOutcome::TurnComplete,
        }],
        critical_context: Vec::new(),
        protected_paths: Vec::new(),
        budgets: CaseBudgets::default(),
        labels: Vec::new(),
        seeds: CaseSeeds::default(),
        relevant_memories: Vec::new(),
        expected_memories: Vec::new(),
        forbidden_memories: Vec::new(),
        expected_supersessions: Vec::new(),
        person: None,
        max_questions: None,
    }
}

fn variant(name: &str, profiles: Vec<oath_core::agent::ProfileDefinition>) -> HarnessVariant {
    HarnessVariant {
        name: name.into(),
        surface: if profiles.is_empty() {
            VariantSurface::None
        } else {
            VariantSurface::Profile
        },
        harness_revision: env!("CARGO_PKG_VERSION").into(),
        granted_capabilities: vec!["filesystem.read".into()],
        system_policy: None,
        disabled: BTreeSet::new(),
        profiles,
        policy: None,
    }
}

fn lab_in(dir: &Path) -> EvalLab {
    EvalLab::open(
        dir,
        Arc::new(FixedClock::new(Timestamp::UNIX_EPOCH, 1_000_000)),
        Timing::Synthetic,
        Identifiers::Seeded(4),
    )
    .unwrap()
}

// A lab tries a profile version no one adopted, carried whole in its variant,
// and the comparison reads it as the declared change.
#[test]
fn a_variant_tries_a_profile_version_no_one_adopted() {
    let proposed = oath_runtime::profiles::parse(ROOT, None).unwrap();
    let dir = crate::scratch::tempdir().unwrap();
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let access = TraceAccess::new(LOCAL_USER).at(TraceVisibility::Full);
    let base_lab = lab_in(&dir.path().join("baseline"));
    let base = rt
        .block_on(base_lab.run(&case(), &variant("adopted", Vec::new()), &access, "run"))
        .unwrap();
    let try_lab = lab_in(&dir.path().join("candidate"));
    let tried = rt
        .block_on(try_lab.run(
            &case(),
            &variant("proposed", vec![proposed]),
            &access,
            "run",
        ))
        .unwrap();
    let shown = |lab: &EvalLab, run: &oath_telemetry::eval::EvalRunRecord| {
        lab.store()
            .load(run.session_id, run.task_id)
            .unwrap()
            .manifests
            .values()
            .flat_map(|m| m.selected_fragments.iter())
            .filter(|f| f.kind == FragmentKind::ProfileInstruction)
            .map(|f| f.source_ref.clone())
            .collect::<Vec<_>>()
    };
    assert!(shown(&base_lab, &base).is_empty());
    assert!(
        shown(&try_lab, &tried)
            .iter()
            .all(|s| s == "profile:root@2")
    );
    assert!(!shown(&try_lab, &tried).is_empty());

    let comparison = oath_telemetry::compare::compare(
        oath_telemetry::compare::RunSide {
            run: &base,
            bundle: &base_lab
                .exports()
                .open_bundle(&base_lab.store(), &access, &base.trace_bundle_id)
                .unwrap(),
        },
        oath_telemetry::compare::RunSide {
            run: &tried,
            bundle: &try_lab
                .exports()
                .open_bundle(&try_lab.store(), &access, &tried.trace_bundle_id)
                .unwrap(),
        },
    );
    let profile = comparison
        .comparability
        .checks
        .iter()
        .find(|c| c.dimension == "Profile")
        .unwrap();
    assert_eq!(
        profile.effect,
        oath_telemetry::compare::CheckEffect::Intended
    );

    // A variant may not lower a version or reach past a higher ceiling.
    let mut older = oath_runtime::profiles::parse(ROOT, None).unwrap();
    older.version = 1;
    let refused = rt.block_on(lab_in(&dir.path().join("older")).run(
        &case(),
        &variant("older", vec![older]),
        &access,
        "run",
    ));
    assert!(refused.is_err());
}

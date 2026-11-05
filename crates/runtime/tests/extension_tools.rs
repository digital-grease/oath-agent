//! The root agent meets the host's extensions, through real sessions driven by the scripted
//! model: the catalog fragment names what it may use, a search finds a skill, an activated
//! skill's body is in its context from its next call with a skill's authority, its files load
//! only once it is active, and nothing is done without the capability behind it.

use std::sync::Arc;

use oath_core::context::{ContextAuthority, FragmentKind};
use oath_core::event::{ContentRef, DomainEvent, EventEnvelope};
use oath_core::ids::SessionId;
use oath_core::time::{FixedClock, Timestamp};
use oath_extensions::ExtensionDirectories;
use oath_runtime::{
    Cancellation, InProcessSessionRuntime, ModelSource, RuntimeConfig, SessionRuntime,
};
use oath_store::artifact::{ArtifactStore, LocalCasArtifactStore};
use oath_store::{Database, DatabaseConfig, EventQuery, EventStore, EventWriter};

struct Lab {
    dir: crate::scratch::Scratch,
    db: Arc<Database>,
    writer: Arc<EventWriter>,
    artifacts: Arc<dyn ArtifactStore>,
    clock: Arc<FixedClock>,
}

const SKILL: &str = "---\nname: release-review\ndescription: Review a release for readiness.\n---\nCheck the changelog first. RELEASE-REVIEW-BODY\n";

impl Lab {
    fn new() -> Self {
        let dir = crate::scratch::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("workspace")).unwrap();
        let skill = dir.path().join("config/skills/release-review");
        std::fs::create_dir_all(skill.join("references")).unwrap();
        std::fs::write(skill.join("SKILL.md"), SKILL).unwrap();
        std::fs::write(skill.join("references/checklist.md"), "CHECKLIST-TEXT").unwrap();
        let db =
            Arc::new(Database::open(DatabaseConfig::new(dir.path().join("state.db"))).unwrap());
        let clock = Arc::new(FixedClock::new(Timestamp::UNIX_EPOCH, 1_000_000));
        let writer = Arc::new(EventWriter::new(Arc::clone(&db), clock.clone(), 64));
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

    fn runtime(
        &self,
        turns: &[serde_json::Value],
        capabilities: Vec<&str>,
        extensions: bool,
    ) -> InProcessSessionRuntime {
        let mut config = RuntimeConfig::new(
            self.dir.path().join("workspace"),
            ModelSource::Scripted {
                script: serde_json::json!({ "turns": turns }).to_string(),
            },
        )
        .with_disk_floor(oath_runtime::disk::DiskFloor::ample_for_tests())
        .granting(capabilities)
        .unwrap();
        if extensions {
            config = config.with_extension_directories(ExtensionDirectories {
                system: None,
                user: Some(self.dir.path().join("config")),
                project: false,
            });
        }
        InProcessSessionRuntime::new(
            Arc::clone(&self.db),
            Arc::clone(&self.writer),
            Arc::clone(&self.artifacts),
            self.clock.clone(),
            config,
        )
        .unwrap()
    }

    fn events(&self, session: SessionId) -> Vec<EventEnvelope> {
        oath_store::SqliteEventStore::from_writer(&self.writer)
            .read(&EventQuery::for_session(session))
            .unwrap()
    }

    /// What every call of `tool` returned, or why it failed, in order.
    fn observed(&self, session: SessionId, tool: &str) -> Vec<(bool, String)> {
        let events = self.events(session);
        events
            .iter()
            .filter_map(|e| match &e.payload {
                DomainEvent::ToolCallRequested(r) if r.tool_name == tool => Some(r.operation_id),
                _ => None,
            })
            .map(|operation| {
                events
                    .iter()
                    .find_map(|e| match &e.payload {
                        DomainEvent::OperationCompleted(c) if c.operation_id == operation => {
                            Some((true, inline(&c.observation)))
                        }
                        // Failed, cancelled or unknown.
                        payload => payload
                            .operation_ending()
                            .filter(|(id, _, _)| *id == operation)
                            .map(|(_, _, error)| (false, error.to_owned())),
                    })
                    .expect("it finished")
            })
            .collect()
    }

    /// Every compiled context's selected fragments, in order of compilation.
    fn contexts(&self, session: SessionId) -> Vec<Vec<oath_core::context::SelectedFragment>> {
        let reader = self.db.reader().unwrap();
        self.events(session)
            .iter()
            .filter_map(|e| match &e.payload {
                DomainEvent::ContextCompiled(c) => Some(c.context_manifest_id),
                _ => None,
            })
            .map(|id| {
                oath_store::repository::inference::get_manifest(&reader, id)
                    .unwrap()
                    .unwrap()
                    .selected_fragments
            })
            .collect()
    }
}

fn inline(content: &ContentRef) -> String {
    match content {
        ContentRef::Inline { text, .. } => text.clone(),
        ContentRef::Artifact { digest_text, .. } => digest_text.clone(),
    }
}

fn text(message: &str) -> serde_json::Value {
    serde_json::json!({
        "kind": "RESPOND",
        "finish_reason": "STOP",
        "items": [{ "kind": "ASSISTANT_TEXT", "text": message }]
    })
}

fn call(name: &str, arguments: serde_json::Value) -> serde_json::Value {
    serde_json::json!({
        "kind": "RESPOND",
        "finish_reason": "TOOL_CALL",
        "items": [{
            "kind": "TOOL_CALL",
            "call_id": "1",
            "name": name,
            "arguments": arguments.to_string()
        }]
    })
}

const GRANTS: [&str; 2] = ["integration.catalog.read", "integration.skill.read"];

async fn run(rt: &InProcessSessionRuntime) -> SessionId {
    let session = rt.create_session("extensions").await.unwrap();
    rt.prompt(session, "go", Cancellation::new()).await.unwrap();
    session
}

fn exec(script: &str) -> serde_json::Value {
    call(
        "exec",
        serde_json::json!({ "argv": ["/bin/sh", "-c", script], "timeout_ms": 10000 }),
    )
}

// An active declarative skill's directory is mounted read-only at
// /oath/skills/<name> in its agent's process sandboxes, so its scripts run with
// an ordinary exec; it is not there before the skill is activated, nothing in
// it can be changed from inside, and it is left out once its files no longer
// hold the digest activated.
#[tokio::test]
async fn an_activated_skills_directory_is_mounted_read_only_for_its_agents_processes() {
    let lab = Lab::new();
    let skill = lab.dir.path().join("config/skills/release-review");
    std::fs::create_dir_all(skill.join("scripts")).unwrap();
    std::fs::write(skill.join("scripts/check.sh"), "echo SKILL-SCRIPT-RAN\n").unwrap();
    let probe = "test -e /oath/skills/release-review/SKILL.md && echo MOUNTED || echo ABSENT";
    let rt = lab.runtime(
        &[
            exec(probe),
            call(
                "skills.activate",
                serde_json::json!({"skill": "release-review"}),
            ),
            exec("sh /oath/skills/release-review/scripts/check.sh"),
            exec(
                "echo changed > /oath/skills/release-review/SKILL.md 2>/dev/null \
                 || echo WRITE-REFUSED; touch /oath/skills/release-review/new 2>/dev/null \
                 || echo CREATE-REFUSED",
            ),
            text("done"),
        ],
        [GRANTS.as_slice(), &["process.exec"]].concat(),
        true,
    );
    let session = run(&rt).await;

    let observed = lab.observed(session, "exec");
    assert_eq!(observed.len(), 3, "{observed:?}");
    assert!(observed.iter().all(|(ok, _)| *ok), "{observed:?}");
    assert!(
        observed[0].1.contains("ABSENT"),
        "before activation: {}",
        observed[0].1
    );
    assert!(
        observed[1].1.contains("SKILL-SCRIPT-RAN"),
        "{}",
        observed[1].1
    );
    assert!(
        observed[2].1.contains("WRITE-REFUSED") && observed[2].1.contains("CREATE-REFUSED"),
        "{}",
        observed[2].1
    );
    assert_eq!(
        std::fs::read_to_string(skill.join("SKILL.md")).unwrap(),
        SKILL
    );
    assert!(!skill.join("new").exists());

    let (agent, task) = lab
        .events(session)
        .iter()
        .find_map(|e| match &e.payload {
            DomainEvent::SkillActivated(a) => Some((a.agent_id, a.task_id)),
            _ => None,
        })
        .unwrap();
    let host = rt.extensions().unwrap();
    let mounts = host.skill_mounts(agent, task).unwrap();
    assert_eq!(mounts.len(), 1);
    assert_eq!(mounts[0].target(), "/oath/skills/release-review");
    // Changed on disk since it was found and activated: its files no longer
    // hold the digest activated, so it is not mounted.
    std::fs::write(skill.join("scripts/check.sh"), "echo SOMETHING-ELSE\n").unwrap();
    assert!(host.skill_mounts(agent, task).unwrap().is_empty());
}

// The catalog names the skill from the first call; an activated skill's body is
// in the agent's context from its next call, with a skill's authority and below
// the task's records; activating it again records nothing more; a file of it
// loads once it is active.
#[tokio::test]
async fn an_activated_skill_is_in_the_next_calls_context() {
    let lab = Lab::new();
    let rt = lab.runtime(
        &[
            call("skills.activate", serde_json::json!({"skill": "release-review"})),
            call("skills.activate", serde_json::json!({"skill": "release-review"})),
            call(
                "skills.activate",
                serde_json::json!({"skill": "release-review", "reference": "references/checklist.md"}),
            ),
            text("done"),
        ],
        GRANTS.to_vec(),
        true,
    );
    assert!(
        rt.extension_notices().is_empty(),
        "{:?}",
        rt.extension_notices()
    );
    let session = run(&rt).await;

    let observed = lab.observed(session, "skills.activate");
    assert_eq!(observed.len(), 3);
    assert!(observed.iter().all(|(ok, _)| *ok), "{observed:?}");
    assert!(observed[1].1.contains("already"), "{}", observed[1].1);

    let events = lab.events(session);
    let activated = events
        .iter()
        .filter(|e| matches!(e.payload, DomainEvent::SkillActivated(_)))
        .count();
    let loaded = events
        .iter()
        .filter(|e| matches!(e.payload, DomainEvent::SkillReferenceLoaded(_)))
        .count();
    assert_eq!((activated, loaded), (1, 1), "recorded once each");

    let contexts = lab.contexts(session);
    let catalog = |fragments: &[oath_core::context::SelectedFragment]| {
        fragments.iter().any(|f| {
            f.kind == FragmentKind::ExtensionCatalog
                && f.context_authority == ContextAuthority::ExternalEvidence
        })
    };
    let skills = |fragments: &[oath_core::context::SelectedFragment]| {
        fragments
            .iter()
            .filter(|f| f.kind == FragmentKind::Skill)
            .inspect(|f| assert_eq!(f.context_authority, ContextAuthority::SkillContribution))
            .count()
    };
    assert!(catalog(&contexts[0]), "the catalog from the first call");
    assert_eq!(skills(&contexts[0]), 0, "nothing activated yet");
    assert_eq!(skills(&contexts[1]), 1, "the skill from the next call");
    assert_eq!(
        skills(contexts.last().unwrap()),
        2,
        "and its file once loaded"
    );
}

// A file loads only once its skill is active, and only a file under
// references/, templates/ or examples/; an unknown skill is not found.
#[tokio::test]
async fn a_file_needs_its_skill_active_and_an_unknown_skill_is_not_found() {
    let lab = Lab::new();
    let rt = lab.runtime(
        &[
            call(
                "skills.activate",
                serde_json::json!({"skill": "release-review", "reference": "references/checklist.md"}),
            ),
            call("skills.activate", serde_json::json!({"skill": "release-review", "reference": "SKILL.md"})),
            call("skills.activate", serde_json::json!({"skill": "nonexistent"})),
            text("done"),
        ],
        GRANTS.to_vec(),
        true,
    );
    let session = run(&rt).await;
    let observed = lab.observed(session, "skills.activate");
    assert_eq!(observed.len(), 3);
    assert!(observed.iter().all(|(ok, _)| !ok), "{observed:?}");
    assert!(
        observed[0]
            .1
            .contains("activate skill release-review before"),
        "{}",
        observed[0].1
    );
    assert!(observed[1].1.contains("no such file"), "{}", observed[1].1);
    assert!(
        observed[2].1.contains("no declarative skill"),
        "{}",
        observed[2].1
    );
}

// A search finds the skill by a word of its description, naming it and
// describing it, never its body.
#[tokio::test]
async fn a_search_finds_a_skill_by_its_description() {
    let lab = Lab::new();
    let rt = lab.runtime(
        &[
            call(
                "integrations.search_tools",
                serde_json::json!({"query": "readiness"}),
            ),
            text("done"),
        ],
        GRANTS.to_vec(),
        true,
    );
    let session = run(&rt).await;
    let (ok, found) = lab
        .observed(session, "integrations.search_tools")
        .pop()
        .unwrap();
    assert!(ok, "{found}");
    assert!(found.contains("skill release-review"), "{found}");
    assert!(!found.contains("RELEASE-REVIEW-BODY"), "never its body");
}

// Nothing is done without the capability behind it.
#[tokio::test]
async fn without_the_capability_nothing_is_searched_or_activated() {
    let lab = Lab::new();
    let rt = lab.runtime(
        &[
            call(
                "integrations.search_tools",
                serde_json::json!({"query": "release"}),
            ),
            call(
                "skills.activate",
                serde_json::json!({"skill": "release-review"}),
            ),
            text("done"),
        ],
        Vec::new(),
        true,
    );
    let session = run(&rt).await;
    assert!(!lab.observed(session, "integrations.search_tools")[0].0);
    assert!(!lab.observed(session, "skills.activate")[0].0);
    assert!(
        !lab.events(session)
            .iter()
            .any(|e| matches!(e.payload, DomainEvent::SkillActivated(_)))
    );
}

// A host that reads no extensions offers none of this: no catalog, and the
// tools are not this host's.
#[tokio::test]
async fn a_host_without_extensions_offers_none() {
    let lab = Lab::new();
    let rt = lab.runtime(
        &[
            call(
                "skills.activate",
                serde_json::json!({"skill": "release-review"}),
            ),
            text("done"),
        ],
        GRANTS.to_vec(),
        false,
    );
    let session = run(&rt).await;
    let (ok, error) = lab.observed(session, "skills.activate").pop().unwrap();
    assert!(!ok);
    assert!(error.contains("not a tool this host offers"), "{error}");
    assert!(
        lab.contexts(session)
            .iter()
            .flatten()
            .all(|f| f.kind != FragmentKind::ExtensionCatalog)
    );
}

// What finding the extensions refused is shown to the person running the host,
// naming the extension and never quoting it.
#[tokio::test]
async fn a_refused_extension_is_a_notice_for_the_person() {
    let lab = Lab::new();
    let broken = lab.dir.path().join("config/skills/broken");
    std::fs::create_dir_all(&broken).unwrap();
    std::fs::write(
        broken.join("SKILL.md"),
        "---\nname: &anchor SECRET-CANARY\n---\n",
    )
    .unwrap();
    let rt = lab.runtime(&[text("done")], GRANTS.to_vec(), true);
    let notices = rt.extension_notices();
    assert_eq!(notices.len(), 1, "{notices:?}");
    assert!(notices[0].contains("skills/broken"), "{}", notices[0]);
    assert!(!notices[0].contains("SECRET-CANARY"), "{}", notices[0]);
}

// A project's skills are not read until its root is trusted, and trusting it
// finds them without a restart, as policy files are read again.
#[tokio::test]
async fn trusting_the_root_finds_its_skills_without_a_restart() {
    let lab = Lab::new();
    let workspace = lab.dir.path().join("workspace");
    let skill = workspace.join(".oath/skills/local-skill");
    std::fs::create_dir_all(&skill).unwrap();
    std::fs::write(
        skill.join("SKILL.md"),
        "---\nname: local-skill\ndescription: The project's own.\n---\nLOCAL-BODY\n",
    )
    .unwrap();
    let activate = [
        call(
            "skills.activate",
            serde_json::json!({"skill": "local-skill"}),
        ),
        text("done"),
        call(
            "skills.activate",
            serde_json::json!({"skill": "local-skill"}),
        ),
        text("done"),
    ];
    let config = |turns: &[serde_json::Value]| {
        RuntimeConfig::new(
            workspace.clone(),
            ModelSource::Scripted {
                script: serde_json::json!({ "turns": turns }).to_string(),
            },
        )
        .with_disk_floor(oath_runtime::disk::DiskFloor::ample_for_tests())
        .granting(GRANTS.to_vec())
        .unwrap()
        .with_extension_directories(ExtensionDirectories {
            system: None,
            user: None,
            project: true,
        })
    };
    let rt = InProcessSessionRuntime::new(
        Arc::clone(&lab.db),
        Arc::clone(&lab.writer),
        Arc::clone(&lab.artifacts),
        lab.clock.clone(),
        config(&activate),
    )
    .unwrap();
    let before = run(&rt).await;
    assert!(
        !lab.observed(before, "skills.activate")[0].0,
        "untrusted: not found"
    );

    let authority = oath_runtime::host_commands::HostAuthority::new(
        Arc::clone(&lab.db),
        Arc::clone(&lab.writer),
        lab.clock.clone() as Arc<dyn oath_core::time::Clock>,
    )
    .reloading(
        workspace.clone(),
        oath_runtime::policy_files::PolicyDirectories {
            system: None,
            user: None,
            project: true,
        },
    )
    .reloading_extensions(rt.extensions().unwrap().clone());
    authority
        .trust_workspace(oath_core::principal::LOCAL_USER, &workspace)
        .unwrap();

    let after = run(&rt).await;
    let (ok, said) = lab.observed(after, "skills.activate").pop().unwrap();
    assert!(ok, "{said}");
}

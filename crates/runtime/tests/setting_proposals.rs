//! A change of a person's settings that their agent proposes, through real sessions of the scripted
//! model: nothing is changed by proposing; a yes is to what was shown and nothing else, and to nothing
//! that is the person's own to make; what is applied is gone by from the next turn on, and nothing
//! else that waits in the file with it; what is undone leaves what its person wrote since; and the
//! agent hears what became of it, and proposes nothing more after a no.

use std::path::PathBuf;
use std::sync::Arc;

use oath_core::event::{ContentRef, DomainEvent, EventEnvelope};
use oath_core::ids::{PrincipalId, SessionId};
use oath_core::setting::{SettingAct, SettingNeeds, SettingProposalStatus as Status};
use oath_core::time::{FixedClock, Timestamp};
use oath_runtime::effective::{HostDirectories, Overrides, Shared, Sources, Watch};
use oath_runtime::extensions::ExtensionDirectories;
use oath_runtime::instructions::ConfigFiles;
use oath_runtime::{
    Cancellation, InProcessSessionRuntime, ModelSource, RuntimeConfig, SessionRuntime,
};
use oath_store::artifact::LocalCasArtifactStore;
use oath_store::{Database, DatabaseConfig, EventQuery, EventStore, EventWriter};
use serde_json::{Value, json};

struct Lab {
    dir: crate::scratch::Scratch,
    db: Arc<Database>,
    writer: Arc<EventWriter>,
    clock: Arc<FixedClock>,
    /// What the latest host holds of its person's files.
    files: std::sync::Mutex<Option<Shared>>,
}

/// One turn's calls of `oath`, each its arguments, and its end.
fn calls(all: &[Value]) -> Vec<Value> {
    let mut turns: Vec<Value> = (all.iter().enumerate())
        .map(|(nth, arguments)| {
            json!({ "kind": "RESPOND", "finish_reason": "TOOL_CALL", "items": [
                { "kind": "TOOL_CALL", "call_id": nth.to_string(), "name": "oath",
                  "arguments": arguments.to_string() } ] })
        })
        .collect();
    turns.push(
        json!({ "kind": "RESPOND", "finish_reason": "STOP", "items": [
            { "kind": "ASSISTANT_TEXT", "text": "done" } ] }),
    );
    turns
}

fn propose(changes: Value) -> Value {
    json!({ "propose": { "changes": changes, "why": "you asked" } })
}

impl Lab {
    fn new(config: &str) -> Self {
        let dir = crate::scratch::tempdir().unwrap();
        for sub in ["work", "config", "data"] {
            std::fs::create_dir_all(dir.path().join(sub)).unwrap();
        }
        let db =
            Arc::new(Database::open(DatabaseConfig::new(dir.path().join("state.db"))).unwrap());
        let clock = Arc::new(FixedClock::new(Timestamp::UNIX_EPOCH, 1_000_000));
        let writer = Arc::new(EventWriter::new(Arc::clone(&db), clock.clone(), 64));
        let lab = Self {
            dir,
            db,
            writer,
            clock,
            files: std::sync::Mutex::default(),
        };
        lab.save(config);
        lab
    }

    fn path(&self, sub: &str) -> PathBuf {
        self.dir.path().join(sub)
    }

    fn save(&self, config: &str) {
        let text = format!("schema_version = 1\n{config}");
        std::fs::write(self.path("config/config.toml"), text).unwrap();
    }

    fn config(&self) -> String {
        std::fs::read_to_string(self.path("config/config.toml")).unwrap()
    }

    /// A host over the person's files, whose agent's model follows `turns`.
    fn host(&self, turns: &[Value]) -> InProcessSessionRuntime {
        let files = ConfigFiles {
            system: None,
            user: Some(self.path("config/config.toml")),
        };
        let loaded = oath_runtime::instructions::load(&files);
        let extensions = ExtensionDirectories {
            system: None,
            user: Some(self.path("config")),
            project: false,
        };
        let mut config = RuntimeConfig::new(
            self.path("work"),
            ModelSource::Scripted {
                script: json!({ "turns": turns }).to_string(),
            },
        )
        .with_disk_floor(oath_runtime::disk::DiskFloor::ample_for_tests())
        .with_state_dir(self.path("data"))
        .with_extension_directories(extensions.clone())
        .with_config_files(files.clone(), &loaded)
        .unwrap();
        let policy = oath_runtime::policy_files::PolicyDirectories {
            system: None,
            user: Some(self.path("config/policies")),
            project: true,
        };
        config = config.with_policy_directories(policy.clone());
        config.own_files = Some(Shared::new(Watch::start(
            Sources {
                config: files,
                extensions,
                policy,
                ..Sources::default()
            },
            Overrides::default(),
            HostDirectories::default(),
        )));
        self.files.lock().unwrap().clone_from(&config.own_files);
        let artifacts = LocalCasArtifactStore::open(
            self.path("artifacts"),
            Arc::clone(&self.db),
            self.clock.clone(),
        )
        .unwrap();
        InProcessSessionRuntime::new(
            Arc::clone(&self.db),
            Arc::clone(&self.writer),
            Arc::new(artifacts),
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

    /// What each call of `oath` came to, in order.
    fn said(&self, session: SessionId) -> Vec<String> {
        self.events(session)
            .iter()
            .filter_map(|event| match &event.payload {
                DomainEvent::OperationCompleted(done) => match &done.observation {
                    ContentRef::Inline { text, .. } => Some(text.clone()),
                    _ => None,
                },
                payload => payload
                    .operation_ending()
                    .map(|(_, _, error)| error.to_owned()),
            })
            .collect()
    }

    fn by(&self, session: SessionId) -> PrincipalId {
        oath_store::repository::session::get(&self.db.reader().unwrap(), session)
            .unwrap()
            .unwrap()
            .principal_id
    }
}

async fn asked(host: &InProcessSessionRuntime, session: SessionId) {
    host.prompt(session, "go", Cancellation::new())
        .await
        .unwrap();
}

/// Its person looks at proposal `number` and says yes to what they are shown.
fn yes(
    host: &InProcessSessionRuntime,
    by: PrincipalId,
    number: u32,
) -> oath_runtime::RuntimeResult<oath_runtime::session::proposals::Settled> {
    let shown = host
        .look_at_proposal(by, number)?
        .shown
        .digest()
        .to_string();
    host.apply_proposal(
        by,
        number,
        &shown,
        SettingAct::Yes,
        Some("a test".to_owned()),
    )
}

// Proposing changes nothing and waits for nothing; a yes writes what was shown, keeps the rest of the
// file, and is gone by from the next turn on; and the agent hears of it.
#[tokio::test]
async fn a_change_is_made_on_its_persons_yes_and_not_before() {
    const FILE: &str = "# mine\n[notify]\nbell = false # quiet\n";
    let lab = Lab::new(FILE);
    let change = propose(json!([{ "key": "notify.bell", "to": true }]));
    let mut turns = calls(&[change]);
    turns.extend(calls(&[]));
    let host = lab.host(&turns);
    let session = host.create_session("work").await.unwrap();
    asked(&host, session).await;
    let by = lab.by(session);

    let told = &lab.said(session)[0];
    assert!(
        told.contains("shown this as proposal 1, to apply by a yes"),
        "{told}"
    );
    assert!(told.contains("`notify.bell`: no -> yes"), "{told}");
    assert!(lab.config().ends_with(FILE) && !host.held().now().notify.bell);
    let waiting = host.setting_proposals(Some(session), true).unwrap();
    assert_eq!(waiting.len(), 1);
    assert_eq!(
        (waiting[0].number, waiting[0].needs),
        (1, SettingNeeds::Yes)
    );
    let looked = host.look_at_proposal(by, 1).unwrap();
    assert!(
        !looked.changed && looked.shown.reason == "you asked",
        "{looked:?}"
    );

    let settled = yes(&host, by, 1).unwrap();
    assert!(settled.taken_up, "{settled:?}");
    assert!(
        lab.config()
            .ends_with("# mine\n[notify]\nbell = true # quiet\n")
    );
    assert!(host.held().now().notify.bell);
    assert!(
        yes(&host, by, 1)
            .unwrap_err()
            .to_string()
            .contains("was applied")
    );

    asked(&host, session).await;
    let entries = oath_runtime::situation::recent_from(&lab.events(session), &[], None, 50).tail;
    assert!(
        entries.iter().any(|entry| entry.speaker == "host"
            && entry
                .text
                .contains("applied proposal 1: `notify.bell`, from the next turn on")),
        "{entries:?}"
    );
}

// What gives more than there was is its person's own to apply: no yes does, whatever client it comes
// from, and a command they type does.
#[tokio::test]
async fn what_is_a_persons_own_to_make_is_made_by_no_yes() {
    let lab = Lab::new("[turn]\nmax_cost = 2.0\n");
    let host = lab.host(&calls(&[propose(json!([
        { "key": "turn.max_cost", "to": 9 },
        { "key": "shell.mouse", "to": false }
    ]))]));
    let session = host.create_session("work").await.unwrap();
    asked(&host, session).await;
    let by = lab.by(session);
    assert!(lab.said(session)[0].contains("`oath proposal apply 1`"));
    let refused = yes(&host, by, 1).unwrap_err().to_string();
    assert!(refused.contains("yours to apply by hand"), "{refused}");
    assert!(lab.config().contains("max_cost = 2.0"));

    let shown = host.look_at_proposal(by, 1).unwrap().shown;
    assert_eq!(shown.needs, SettingNeeds::Hand);
    host.apply_proposal(
        by,
        1,
        &shown.digest().to_string(),
        SettingAct::Command,
        None,
    )
    .unwrap();
    assert!(lab.config().contains("max_cost = 9"), "{}", lab.config());
    assert_eq!(
        host.held().now().limits.resources.max_cost_micros,
        Some(9_000_000)
    );
}

// A yes is to what was shown: where the files say something else since, it applies nothing; and what
// else waits in a file goes on waiting when a change of it is taken up.
#[tokio::test]
async fn a_yes_is_to_what_was_shown_and_takes_up_nothing_else() {
    let lab = Lab::new("[notify]\nbell = false\n");
    let host = lab.host(&calls(&[propose(
        json!([{ "key": "undo.keep_turns", "to": 60 }]),
    )]));
    let session = host.create_session("work").await.unwrap();
    asked(&host, session).await;
    let by = lab.by(session);
    let before = host
        .look_at_proposal(by, 1)
        .unwrap()
        .shown
        .digest()
        .to_string();

    lab.save("[notify]\nbell = true\n[undo]\nkeep_turns = 55\n");
    let old = host.apply_proposal(by, 1, &before, SettingAct::Command, None);
    assert!(old.unwrap_err().to_string().contains("look at it again"));
    assert!(lab.config().contains("keep_turns = 55"));

    let looked = host.look_at_proposal(by, 1).unwrap();
    assert!(looked.changed);
    let lines = looked.shown.lines.join("\n");
    assert!(
        lines.contains("`undo.keep_turns`: 55 -> 60 (oath goes by 50"),
        "{lines}"
    );
    assert!(
        lines.contains("also say something new of `notify.bell`"),
        "{lines}"
    );
    let shown = looked.shown.digest().to_string();
    let settled = host
        .apply_proposal(by, 1, &shown, SettingAct::Command, None)
        .unwrap();
    assert!(settled.taken_up, "{settled:?}");
    let held = host.held().now();
    assert_eq!(held.undo.as_ref().unwrap().keep_turns, 60);
    assert!(!held.notify.bell, "what else waited goes on waiting");
    // And is taken up when its person says so.
    host.take_files().unwrap();
    assert!(host.held().now().notify.bell);
}

// Undoing puts back what the change replaced and leaves what its person made of the rest since; it
// is shown first, as applying is.
#[tokio::test]
async fn what_is_undone_leaves_what_its_person_wrote_since() {
    let lab = Lab::new("[shell]\nmouse = true\n");
    let host = lab.host(&calls(&[propose(json!([
        { "key": "shell.mouse", "to": false },
        { "key": "shell.title", "to": false },
        { "key": "notify.bell", "to": true }
    ]))]));
    let session = host.create_session("work").await.unwrap();
    asked(&host, session).await;
    let by = lab.by(session);
    assert!(host.look_at_undoing(1).is_err(), "it is not applied");
    yes(&host, by, 1).unwrap();
    let theirs = lab.config().replace("title = false", "title = true # mine");
    std::fs::write(lab.path("config/config.toml"), &theirs).unwrap();

    let undoing = host.look_at_undoing(1).unwrap();
    let lines = undoing.lines.join("\n");
    assert!(lines.contains("`shell.mouse`: false -> true"), "{lines}");
    assert!(lines.contains("`notify.bell`: true -> not set"), "{lines}");
    assert!(
        lines.contains("`shell.title` is true since, which you made it"),
        "{lines}"
    );
    let settled = host
        .undo_proposal(by, 1, &undoing.digest.to_string(), None)
        .unwrap();
    assert_eq!(settled.left, ["shell.title"]);
    let config = lab.config();
    assert!(
        config.contains("mouse = true") && config.contains("title = true # mine"),
        "{config}"
    );
    assert!(
        !config.contains("bell") && !host.held().now().notify.bell,
        "{config}"
    );
    let kept = host.setting_proposals(Some(session), false).unwrap();
    assert_eq!(kept[0].status, Status::Undone);
    assert!(host.look_at_undoing(1).is_err(), "once");
}

// After a no nothing more is proposed until its person has written; one takes the place of the one
// before; and a session's own is no file's.
#[tokio::test]
async fn after_a_no_nothing_is_proposed_until_its_person_writes() {
    let lab = Lab::new("");
    let bell = propose(json!([{ "key": "notify.bell", "to": true }]));
    let theme = propose(json!([{ "key": "shell.mouse", "to": false }]));
    let harder = json!({ "propose": { "reach": "session", "changes": [
        { "key": "turn.reasoning", "to": "high" } ] } });
    let mut turns = calls(&[bell.clone(), theme.clone()]);
    turns.extend(calls(&[harder]));
    let host = lab.host(&turns);
    let session = host.create_session("work").await.unwrap();
    asked(&host, session).await;
    let by = lab.by(session);
    let all = host.setting_proposals(None, false).unwrap();
    let was: Vec<(u32, Status)> = all.iter().map(|one| (one.number, one.status)).collect();
    assert_eq!(was, [(2, Status::Waiting), (1, Status::Dismissed)]);

    host.refuse_proposal(2).unwrap();
    assert!(
        host.look_at_proposal(by, 2)
            .unwrap_err()
            .to_string()
            .contains("was let go")
    );
    // They write, and may be asked again: of this session alone, which writes no file.
    asked(&host, session).await;
    let before = lab.config();
    let settled = yes(&host, by, 3).unwrap();
    assert!(settled.taken_up);
    assert_eq!(lab.config(), before);
    let own = |of: SessionId| {
        oath_store::repository::session::get(&lab.db.reader().unwrap(), of)
            .unwrap()
            .unwrap()
            .reasoning
            .map(|own| own.level)
    };
    assert_eq!(
        own(session),
        Some(oath_core::inference::ReasoningIntensity::High)
    );
    let undoing = host.look_at_undoing(3).unwrap().digest.to_string();
    host.undo_proposal(by, 3, &undoing, None).unwrap();
    assert_eq!(own(session), None);
}

// A turn that fails with none having answered since a change was applied says which change that was,
// and how to undo it: the change may be why. One that fails before any, or after one that answered,
// says nothing of it.
#[tokio::test]
async fn a_turn_that_fails_first_after_a_change_says_how_to_undo_it() {
    let lab = Lab::new("");
    let change = propose(json!([{ "key": "notify.bell", "to": true }]));
    let mut turns = calls(&[change]);
    let endings = |session: SessionId| -> Vec<Option<String>> {
        lab.events(session)
            .into_iter()
            .filter_map(|event| match event.payload {
                DomainEvent::TurnCompleted(ended) => Some(ended.ending.map(|ending| ending.detail)),
                _ => None,
            })
            .collect()
    };
    let answers = turns.last().unwrap().clone();
    let host = lab.host(&turns);
    let session = host.create_session("work").await.unwrap();
    asked(&host, session).await;
    let _ = host.prompt(session, "go", Cancellation::new()).await;
    let before = endings(session)[1].clone().unwrap();
    assert!(!before.contains("proposal"), "{before}");
    yes(&host, lab.by(session), 1).unwrap();
    // A host whose model answers nothing.
    let host = lab.host(&[]);
    for nth in [2, 3] {
        let _ = host.prompt(session, "go", Cancellation::new()).await;
        let said = endings(session)[nth].clone().unwrap();
        assert!(
            said.contains("since you applied proposal 1, of `notify.bell`")
                && said.contains("`oath proposal undo 1`"),
            "{said}"
        );
    }
    // Once one has answered, no later failure is laid at its door.
    turns = vec![answers];
    let host = lab.host(&turns);
    asked(&host, session).await;
    let _ = host.prompt(session, "go", Cancellation::new()).await;
    let after = endings(session)[5].clone().unwrap();
    assert!(!after.contains("proposal"), "{after}");
}

/// Two servers of one kind of work: `first`, at OpenAI, whose model is said to be `quality`, and
/// `second`, elsewhere, whose is said to be 40.
fn two_servers(lab: &Lab, quality: u32) {
    let model = |name: &str, quality: u32| {
        format!(
            "[models.{name}]\nfamily = \"{name}\"\nversion = \"1\"\ncontext_limit = 128000\n\
             output_limit = 8192\ntools = true\nquality = {{ AGENT_FOREGROUND = {quality} }}\n"
        )
    };
    let models = format!(
        "schema_version = 1\n{}{}\
         [deployments.first]\nmodel = \"a\"\nprovider = \"openai\"\nprovider_model = \"a\"\n\
         credential = \"first\"\n\
         [deployments.second]\nmodel = \"b\"\nprovider = \"openai_compatible\"\n\
         provider_model = \"b\"\nendpoint = \"http://127.0.0.1:9/v1/chat/completions\"\n",
        model("a", quality),
        model("b", 40)
    );
    std::fs::write(lab.path("config/models.toml"), models).unwrap();
    let bindings = "schema_version = 1\n[credentials.first]\ndeployment = \"first\"\n\
                    environment = \"FIRST_KEY\"\n";
    std::fs::write(lab.path("config/credentials.toml"), bindings).unwrap();
}

// What moves work is its person's own to make whichever way it does: a rule that only denies, where it
// denies who does the work; and a setting that would leave the work where it is by what the file says,
// and move it by what the host goes by, which has not taken the file up.
#[tokio::test]
async fn work_that_would_move_is_told_whichever_way_it_does() {
    let lab = Lab::new("");
    two_servers(&lab, 50);
    let refuse = json!({ "propose": { "file": { "kind": "policy", "name": "no-openai", "with": {
        "rule": [{ "effect": "deny", "setting": "inference.provider.openai" }] } } } });
    let better =
        propose(json!([{ "key": "model.quality", "of": "b", "to": { "AGENT_FOREGROUND": 90 } }]));
    let mut turns = calls(&[refuse]);
    turns.extend(calls(&[better]));
    let host = lab.host(&turns);
    let session = host.create_session("work").await.unwrap();
    asked(&host, session).await;
    let by = lab.by(session);
    let moved = "  Your conversation would go to `second` instead of `first`.";
    assert!(
        lab.said(session)[0].contains("proposal 1"),
        "{:?}",
        lab.said(session)
    );
    let shown = host.look_at_proposal(by, 1).unwrap().shown;
    assert_eq!(shown.needs, SettingNeeds::Hand, "{shown:#?}");
    assert!(shown.lines.iter().any(|line| line == moved), "{shown:#?}");

    // Their edit, which waits, would keep it where it is.
    two_servers(&lab, 95);
    asked(&host, session).await;
    let shown = host.look_at_proposal(by, 2).unwrap().shown;
    assert_eq!(shown.needs, SettingNeeds::Hand, "{shown:#?}");
    assert!(shown.lines.iter().any(|line| line == moved), "{shown:#?}");
}

// A rule taken away, or put in the place of another, is told by who would then be asked: by what there
// would be, and not by what there is with the new beside it.
#[tokio::test]
async fn work_that_a_rule_let_go_would_move_is_told_too() {
    let lab = Lab::new("");
    two_servers(&lab, 50);
    let policy = |of: &str| {
        format!(
            "schema_version = 1\n[[rule]]\neffect = \"deny\"\nsetting = \"inference.provider.{of}\"\n"
        )
    };
    std::fs::create_dir_all(lab.path("config/policies")).unwrap();
    std::fs::write(lab.path("config/policies/who.toml"), policy("openai")).unwrap();
    let file = |with: Value| {
        let mut file = json!({ "kind": "policy", "name": "who" });
        if !with.is_null() {
            file["with"] = with;
        }
        json!({ "propose": { "file": file } })
    };
    let other = json!({ "rule": [
        { "effect": "deny", "setting": "inference.provider.openai_compatible" } ] });
    let mut turns = calls(&[file(Value::Null)]);
    turns.extend(calls(&[file(other)]));
    let host = lab.host(&turns);
    let session = host.create_session("work").await.unwrap();
    for number in [1, 2] {
        asked(&host, session).await;
        let shown = host
            .look_at_proposal(lab.by(session), number)
            .unwrap()
            .shown;
        let moved = "  Your conversation would go to `first` instead of `second`.";
        assert!(
            shown.lines.iter().any(|line| line == moved),
            "{number}: {shown:#?}"
        );
    }
}

// A file the host goes on without, mended since and not taken up, is no reason to refuse a change of
// what it says now.
#[tokio::test]
async fn a_change_is_proposed_over_a_file_mended_since_the_host_started() {
    let lab = Lab::new("[shell]\nhistory = \"many\"\n");
    let bell = propose(json!([{ "key": "notify.bell", "to": true }]));
    let host = lab.host(&calls(&[bell]));
    lab.save("[shell]\nhistory = 5\n");
    let session = host.create_session("work").await.unwrap();
    asked(&host, session).await;
    let shown = host.look_at_proposal(lab.by(session), 1).unwrap().shown;
    assert_eq!(shown.needs, SettingNeeds::Yes, "{shown:#?}");
}

// Where a folder the host has opened cannot be read by what a change says, nothing of it is taken up,
// and nothing else that waits is either: the host goes on by what it held.
#[tokio::test]
async fn a_change_that_cannot_be_taken_up_leaves_what_is_held_whole() {
    let lab = Lab::new("");
    let rule = json!({ "rule": [{ "effect": "deny", "capability": "process.exec" }] });
    let policy =
        json!({ "propose": { "file": { "kind": "policy", "name": "mine", "with": rule } } });
    let host = lab.host(&calls(&[policy]));
    let session = host.create_session("work").await.unwrap();
    asked(&host, session).await;
    let broken = lab.path("work/.oath/policies/broken.toml");
    std::fs::create_dir_all(broken.parent().unwrap()).unwrap();
    std::fs::write(&broken, "rule = 1\n").unwrap();
    let settled = yes(&host, lab.by(session), 1).unwrap();
    assert!(
        !settled.taken_up && settled.notices[0].contains("does not go by it yet"),
        "{settled:?}"
    );
    assert!(
        lab.path("config/policies/mine.toml").exists(),
        "it is written all the same"
    );
    let in_force = || {
        oath_store::repository::policy::list_in_force(&lab.db.reader().unwrap())
            .unwrap()
            .len()
    };
    assert_eq!(in_force(), 0);
    // Once that is put right it is taken up as any other change that waits is.
    std::fs::remove_file(&broken).unwrap();
    host.take_files().unwrap();
    assert_eq!(in_force(), 1);
}

// Another file of its person's is proposed whole. A policy that only denies is written on a yes and
// binds the next turn; one that waits beside it goes on waiting; and undone it is gone again. A
// server's file is its person's own to make, and is taken up as they do.
#[tokio::test]
async fn a_whole_file_is_made_gone_by_and_undone() {
    let lab = Lab::new("");
    let rule = |effect: &str, of: &str| json!({ "rule": [{ "effect": effect, "capability": of }] });
    let file = |kind: &str, name: &str, with: Value| {
        json!({ "propose": {
        "file": { "kind": kind, "name": name, "with": with }, "why": "you asked" } })
    };
    let host = lab.host(&calls(&[file(
        "policy",
        "no-commands",
        rule("deny", "process.exec"),
    )]));
    let session = host.create_session("work").await.unwrap();
    asked(&host, session).await;
    let by = lab.by(session);
    let policy = lab.path("config/policies/no-commands.toml");
    let shown = host.look_at_proposal(by, 1).unwrap().shown;
    assert_eq!(shown.needs, SettingNeeds::Yes, "{shown:?}");
    assert!(
        shown
            .lines
            .iter()
            .any(|line| line.contains("A new file, `policies/no-commands.toml`"))
    );
    assert!(!policy.exists());
    // Another, written by hand and not taken up.
    let theirs = lab.path("config/policies/theirs.toml");
    std::fs::create_dir_all(theirs.parent().unwrap()).unwrap();
    let text = "schema_version = 1\n[[rule]]\neffect = \"deny\"\ncapability = \"memory.read\"\n";
    std::fs::write(&theirs, text).unwrap();

    let settled = yes(&host, by, 1).unwrap();
    assert!(settled.taken_up, "{settled:?}");
    assert!(policy.exists());
    let denied = || -> Vec<String> {
        oath_store::repository::policy::list_in_force(&lab.db.reader().unwrap())
            .unwrap()
            .into_iter()
            .filter(|rule| rule.effect == oath_core::capability::PolicyEffect::Deny)
            .map(|rule| format!("{:?}", rule.matcher))
            .collect()
    };
    let binds = denied();
    assert!(binds.len() == 1 && binds[0].contains("exec"), "{binds:?}");
    let waits = || -> Vec<PathBuf> {
        let files = lab.files.lock().unwrap().clone().unwrap();
        let mut watch = files.lock();
        watch.look();
        watch
            .changed()
            .iter()
            .map(|file| file.path.clone())
            .collect()
    };
    assert_eq!(waits(), std::slice::from_ref(&theirs));

    let undoing = host.look_at_undoing(1).unwrap();
    assert!(
        undoing
            .lines
            .iter()
            .any(|line| line.contains("is taken away: there was none"))
    );
    host.undo_proposal(by, 1, &undoing.digest.to_string(), None)
        .unwrap();
    assert!(!policy.exists());
    assert!(denied().is_empty());
    assert_eq!(waits(), [theirs]);
}

// A deployment with a key of its own is judged as one without: who does which work is worked out
// with the way it signs in, so that what is applied on a yes elsewhere is here.
#[tokio::test]
async fn a_change_beside_a_key_is_judged_as_any_other_is() {
    let lab = Lab::new("");
    let server = |name: &str| {
        format!(
            "[deployments.{name}]\nmodel = \"m\"\nprovider = \"openai_compatible\"\n\
             provider_model = \"m\"\nendpoint = \"http://127.0.0.1:9/v1/chat/completions\"\n\
             credential = \"{name}\"\n"
        )
    };
    let models = format!(
        "schema_version = 1\n[models.m]\nfamily = \"m\"\nversion = \"1\"\ncontext_limit = 128000\n\
         output_limit = 8192\ntools = true\n{}{}",
        server("one"),
        server("two")
    );
    let bindings = "schema_version = 1\n[credentials.one]\ndeployment = \"one\"\n\
                    environment = \"ONE_KEY\"\n[credentials.two]\ndeployment = \"two\"\n\
                    environment = \"TWO_KEY\"\n";
    std::fs::write(lab.path("config/models.toml"), models).unwrap();
    std::fs::write(lab.path("config/credentials.toml"), bindings).unwrap();
    let slots = json!([{ "key": "deployment.slots", "of": "one", "to": 2 }]);
    let host = lab.host(&calls(&[propose(slots)]));
    let session = host.create_session("work").await.unwrap();
    asked(&host, session).await;
    let shown = host.look_at_proposal(lab.by(session), 1).unwrap().shown;
    assert_eq!(shown.needs, SettingNeeds::Yes, "{shown:#?}");
}

// What is proposed again after a no says so; and one whose change its person made in an editor is let
// go once their files are taken up, and its agent hears why.
#[tokio::test]
async fn what_was_refused_is_said_and_what_was_made_by_hand_is_let_go() {
    let lab = Lab::new("");
    let bell = propose(json!([{ "key": "notify.bell", "to": true }]));
    let mut turns = calls(std::slice::from_ref(&bell));
    turns.extend(calls(&[bell]));
    let host = lab.host(&turns);
    let session = host.create_session("work").await.unwrap();
    asked(&host, session).await;
    host.refuse_proposal(1).unwrap();
    asked(&host, session).await;
    let shown = host.look_at_proposal(lab.by(session), 2).unwrap().shown;
    assert!(
        shown.beside[0].starts_with("You said no to proposal 1, of the same, at "),
        "{shown:?}"
    );
    lab.save("[notify]\nbell = true\n");
    host.let_go_of_made().unwrap();
    let kept = host.setting_proposals(None, false).unwrap();
    assert!(
        kept.iter().all(|one| one.status == Status::Dismissed),
        "{kept:?}"
    );
    let why = lab
        .events(session)
        .into_iter()
        .rev()
        .find_map(|event| match event.payload {
            DomainEvent::SettingDismissed(dismissed) => Some(dismissed.why),
            _ => None,
        });
    assert_eq!(
        why,
        Some(oath_core::setting::SettingDismissal::MadeElsewhere)
    );
}

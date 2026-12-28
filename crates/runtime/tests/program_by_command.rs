//! An agent program its person gives the command of, as a worker: signed in the
//! way it says by its protocol, or given a key it never sees; its commands run
//! apart from it at terminals of this host's; and its conversation kept, in
//! files only it knows the names of, for its task to be gone on with.

use async_trait::async_trait;
use oath_core::event::DomainEvent;
use oath_core::program_agent::ProgramTaskEnding;
use oath_core::session::LoopOutcome;
use oath_execution::account::TokenPlace;
use oath_execution::program_agent::sign_in::Talks;
use oath_runtime::SessionRuntime as _;
use oath_runtime::program_access::{SignedOut, Zeroizing};
use serde_json::json;

use crate::model_answers::said;
use crate::program_delegation::{Lab, call, fixed, model, task_in};

const OWN: &str = include_str!("fixtures/stand_in_own.py");

const CONFIGURED: &str = "schema_version = 1\nprotocol = \"program\"\nprogram = \"acp\"\n\
                          commands = true\nwall_time_minutes = 5\n";

/// A person at a terminal of so many rows and columns, who types a word once
/// they are asked for it, and what was drawn there.
struct AtTheirs {
    word: &'static str,
    drawn: String,
    typed: bool,
}

impl AtTheirs {
    fn typing(word: &'static str) -> Self {
        Self {
            word,
            drawn: String::new(),
            typed: false,
        }
    }
}

#[async_trait]
impl Talks for AtTheirs {
    async fn hears(&mut self, printed: &[u8]) {
        self.drawn.push_str(&String::from_utf8_lossy(printed));
    }

    async fn says(&mut self) -> Option<Zeroizing<Vec<u8>>> {
        if self.typed || !self.drawn.contains("The word: ") {
            return std::future::pending().await;
        }
        self.typed = true;
        Some(Zeroizing::new(format!("{}\r", self.word).into_bytes()))
    }

    fn size(&self) -> (u16, u16) {
        (30, 97)
    }
}

/// A host's folders, with the stand-in configured as `own` by its command and
/// `more`, and nobody signed in to it.
fn lab(more: &str) -> Lab {
    let lab = Lab::with_nothing();
    lab.executable("bin/own", OWN);
    std::fs::write(
        lab.at("config/integrations/own.toml"),
        format!(
            "{CONFIGURED}command = [\"{program}\", \"acp\"]\ndirectory = \"{folder}\"\n{more}",
            program = lab.at("bin/own").display(),
            folder = lab.at("bin").display(),
        ),
    )
    .unwrap();
    lab
}

fn give(objective: &[&str], more: serde_json::Value) -> serde_json::Value {
    let mut asked = json!({"program": "own", "role": "implementer",
                           "objective": objective.join("\n")});
    asked
        .as_object_mut()
        .unwrap()
        .extend(more.as_object().cloned().unwrap_or_default());
    call("agents.delegate_program", asked)
}

// Its protocol says how it signs a person in, at a terminal: it is run there as
// its person would run it, what it left is its sign-in, and every run after
// starts from that. Its commands run apart from it, and a task of its is gone on
// with in the conversation it kept in files of its own naming.
#[tokio::test(flavor = "multi_thread")]
async fn a_program_signs_its_person_in_as_it_says_and_its_tasks_are_gone_on_with() {
    let lab =
        lab("own_files = [\".own/settings.json\"]\nconversations = \".own/sessions\"\n[sign_in]\n");
    std::fs::create_dir_all(lab.at("person/.own")).unwrap();
    std::fs::write(lab.at("person/.own/settings.json"), "{\"brief\": true}").unwrap();
    let (name, config) = lab.configuration();
    let access = lab.access();
    // A wrong word signs nobody in and keeps nothing.
    let refused = access
        .sign_in(
            &name,
            &config,
            TokenPlace::File,
            None,
            &mut AtTheirs::typing("shut"),
        )
        .await
        .unwrap_err();
    assert!(refused.to_string().contains("did not sign in"), "{refused}");
    assert!(
        !access
            .standing(&name, &config)
            .await
            .unwrap()
            .signed_in
            .unwrap()
    );
    let mut theirs = AtTheirs::typing("open");
    let signed = access
        .sign_in(&name, &config, TokenPlace::File, None, &mut theirs)
        .await
        .unwrap();
    assert_eq!(signed.record.program_version.as_deref(), Some("0.3"));
    assert!(theirs.drawn.contains("Own, 97 wide."), "{:?}", theirs.drawn);
    let standing = access.standing(&name, &config).await.unwrap();
    assert_eq!(
        (standing.version.as_deref(), standing.signed_in),
        (Some("0.3"), Some(true))
    );

    let model = model(vec![
        fixed(give(
            &[
                "Write a note.",
                "DO shown .own/settings.json",
                "DO write note.txt one",
                "DO terminal cat note.txt; ls ~/.own 2>&1; exit 4",
                "DO report The note is written.",
            ],
            json!({}),
        )),
        fixed(call("agents.join", json!({}))),
        Box::new(|body| {
            give(
                &[
                    "Say more.",
                    "DO heard",
                    "DO write note.txt two",
                    "DO report More.",
                ],
                json!({"continues": task_in(body)}),
            )
        }),
        fixed(call("agents.join", json!({}))),
        fixed(said("done")),
    ])
    .await;
    let host = lab.host(&model);
    let session = host.create_session("a note").await.unwrap();
    let outcome = lab.say(&host, session, "have it written").await;
    assert_eq!(outcome.outcome, LoopOutcome::TurnComplete, "{outcome:?}");
    let tasks = lab.tasks(session);
    let [first, second] = tasks.as_slice() else {
        panic!("{:?}", lab.observed(session, "agents.delegate_program"));
    };
    for task in [first, second] {
        assert_eq!(
            task.ending,
            Some(ProgramTaskEnding::Finished),
            "{:?}",
            lab.result(task)
        );
    }
    let told = lab.said(session).join("\n");
    assert!(told.contains("{\"brief\": true}"), "its settings: {told}");
    // Its command saw the file it wrote and nothing of its sign-in.
    assert!(
        told.contains("it ended 4 and showed \"one") && told.contains("No such file"),
        "{told}"
    );
    assert!(told.contains("heard 2 prompts"), "{told}");
    assert_eq!(first.conversation_id, second.conversation_id);
    // What it signed in with is in no record and none of what it kept.
    let recorded = format!("{:?}", lab.events(session));
    assert!(!recorded.contains("made-up-token-3Rv"));
    assert!(
        !lab.left("state/program-tasks")
            .contains("made-up-token-3Rv")
    );

    assert_eq!(
        access.sign_out(&name, Some(&config)).await.unwrap(),
        SignedOut::ByTheProgram
    );
    assert_eq!(
        access.sign_out(&name, Some(&config)).await.unwrap(),
        SignedOut::AlreadySignedOut
    );
}

// Given a key by its configuration, a program holds a stand-in and never the
// key, and is asked to take it as its sign-in where it says it wants to be.
// Without a folder for its conversations a task of its is one run's: nothing
// goes on from it, and its delegator is told why.
#[tokio::test(flavor = "multi_thread")]
async fn a_program_given_a_key_holds_a_stand_in_and_its_task_ends_with_its_run() {
    let lab = lab("[env]\nOWN_KEY = \"gh-token\"\n");
    std::fs::write(
        lab.at("config/credentials.toml"),
        "schema_version = 1\n[credentials.gh-token]\nprocess = true\n\
         destinations = [\"api.example.com:443\"]\ninject = \"bearer\"\n\
         environment = \"NOT_READ_BY_THE_TEST_RESOLVER\"\n",
    )
    .unwrap();
    let model = model(vec![
        fixed(give(
            &["Say what you have.", "DO key", "DO report Said."],
            json!({}),
        )),
        fixed(call("agents.join", json!({}))),
        Box::new(|body| give(&["Say more."], json!({"continues": task_in(body)}))),
        fixed(said("done")),
    ])
    .await;
    let host = lab.host(&model);
    let session = host.create_session("a key").await.unwrap();
    let outcome = lab.say(&host, session, "have it said").await;
    assert_eq!(outcome.outcome, LoopOutcome::TurnComplete, "{outcome:?}");
    let tasks = lab.tasks(session);
    let [task] = tasks.as_slice() else {
        panic!("{:?}", lab.observed(session, "agents.delegate_program"));
    };
    assert_eq!(
        task.ending,
        Some(ProgramTaskEnding::Finished),
        "{:?}",
        lab.result(task)
    );
    let told = lab.said(session).join("\n");
    let key = crate::extension_network::CREDENTIAL;
    assert!(
        told.contains("the key it has: ") && !told.contains("the key it has: None"),
        "{told}"
    );
    assert!(
        !format!("{:?}", lab.events(session)).contains(key),
        "never the key"
    );
    // Its process alone held the use of it, and no longer does.
    let events = lab.events(session);
    let granted = events
        .iter()
        .find_map(|event| match &event.payload {
            DomainEvent::CapabilityGrantIssued(issued)
                if issued.capability.to_string() == "secrets.use" =>
            {
                Some(issued.grant_id)
            }
            _ => None,
        })
        .expect("its use is a grant of its own");
    assert!(events.iter().any(|event| matches!(
        &event.payload,
        DomainEvent::CapabilityGrantInvalidated(ended) if ended.grant_id == granted
    )));
    let refused = &lab.observed(session, "agents.delegate_program")[1];
    assert!(
        !refused.0 && refused.1.contains("`conversations`"),
        "{refused:?}"
    );
}

/// A program that speaks nothing: told its task as it starts, it works and
/// prints what came of it.
const SILENT: &str = "#!/bin/sh\ntask=$(cat)\necho \"$task\" > said.txt\n\
    case $task in *FAIL*) echo 'it broke' >&2; exit 3;; esac\necho 'Did as told.'\n";

// One that speaks nothing is given its task on its input, and what it prints is
// its answer; what it changed is read from its view. It is told nothing more and
// asked nothing, and one that ends badly says why.
#[tokio::test(flavor = "multi_thread")]
async fn a_program_that_speaks_nothing_does_one_task_and_answers_by_what_it_prints() {
    let lab = Lab::with_nothing();
    lab.executable("bin/silent", SILENT);
    std::fs::write(
        lab.at("config/integrations/own.toml"),
        format!(
            "schema_version = 1\nprotocol = \"program\"\nprogram = \"command\"\n\
             commands = false\nwall_time_minutes = 5\ntask_input = \"stdin\"\n\
             command = [\"{program}\"]\ndirectory = \"{folder}\"\n",
            program = lab.at("bin/silent").display(),
            folder = lab.at("bin").display(),
        ),
    )
    .unwrap();
    let model = model(vec![
        fixed(give(&["Write what you are told: marzipan."], json!({}))),
        fixed(call("agents.join", json!({}))),
        Box::new(|body| {
            call(
                "agents.message",
                json!({"to_program_task": task_in(body), "type": "COORDINATION", "body": "More."}),
            )
        }),
        fixed(give(&["FAIL at it."], json!({}))),
        fixed(call("agents.join", json!({}))),
        fixed(said("done")),
    ])
    .await;
    let host = lab.host(&model);
    let session = host.create_session("one task").await.unwrap();
    let outcome = lab.say(&host, session, "have it done").await;
    assert_eq!(outcome.outcome, LoopOutcome::TurnComplete, "{outcome:?}");
    let tasks = lab.tasks(session);
    let [did, broke] = tasks.as_slice() else {
        panic!("{:?}", lab.observed(session, "agents.delegate_program"));
    };
    assert_eq!(did.ending, Some(ProgramTaskEnding::Finished));
    assert_eq!(broke.ending, Some(ProgramTaskEnding::Failed));
    assert_eq!(lab.changes(did)[0].file_changes.len(), 1);
    let joins = lab.observed(session, "agents.join");
    assert!(joins[0].1.contains("Did as told."), "{joins:?}");
    assert!(joins[1].1.contains("it broke"), "{joins:?}");
    let told = &lab.observed(session, "agents.message")[0];
    assert!(!told.0, "it is over, and could not have heard: {told:?}");
    host.shutdown().await;
}

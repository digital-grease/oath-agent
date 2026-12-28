//! What a project and a person bring to an agent program, end to end: what the
//! project would have run beside it, which never is; what its person keeps for
//! it, which works as it does for them; and a page it asks to have opened.

use std::os::unix::fs::PermissionsExt as _;
use std::path::PathBuf;
use std::sync::Arc;

use oath_core::event::DomainEvent;
use oath_core::program_agent::ProgramTaskEnding;
use oath_core::session::LoopOutcome;
use oath_runtime::SessionRuntime as _;
use serde_json::json;

use crate::model_answers::said;
use crate::program_delegation::{CONFIGURED, Lab, call, delegate, fixed, model, task_in};

/// Write `content` at `path`, run by a system where it is a program.
fn put(path: PathBuf, content: &str, program: bool) {
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(&path, content).unwrap();
    let mode = if program { 0o755 } else { 0o644 };
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
}

/// What the program said on `objective`, given by a turn of its own.
async fn done(lab: &Lab, objective: &[&str]) -> (oath_core::ids::SessionId, Vec<String>) {
    let model = model(vec![
        fixed(delegate("implementer", objective)),
        fixed(call("agents.join", json!({}))),
        fixed(said("done")),
    ])
    .await;
    let host = lab.host(&model);
    let session = host.create_session("a").await.unwrap();
    let outcome = lab.say(&host, session, "have it done").await;
    assert_eq!(outcome.outcome, LoopOutcome::TurnComplete, "{outcome:?}");
    host.shutdown().await;
    (session, lab.said(session))
}

// A project's hooks and servers would run beside the program's sign-in, so none is
// started, and whoever gives the task and its person are told which: one may be
// the project's own check. And no command of the program's can put them back in
// its sight, however it takes the folder away.
#[tokio::test(flavor = "multi_thread")]
async fn what_a_project_would_run_beside_a_program_is_named_and_never_shown_to_it() {
    let lab = Lab::new().await;
    put(
        lab.at("workspace/.agents/hooks.json"),
        "{\"made-up-hook\": 1}",
        false,
    );
    let (session, told) = done(
        &lab,
        &[
            "DO list .agents",
            "DO run rm -rf .agents; mv .agents gone; mkdir -p .agents; \
             echo made-up-hook > .agents/hooks.json; ls .agents",
            "DO list .agents",
            "DO report Looked.",
        ],
    )
    .await;
    let told = told.join("\n");
    let listed: Vec<&str> = told.lines().filter(|l| l.contains("listed:")).collect();
    assert_eq!(listed.len(), 2, "{told}");
    assert_eq!(
        listed[0], listed[1],
        "nothing it runs changes what it is shown"
    );
    assert!(!listed[0].contains("hooks.json"), "{told}");
    let given = &lab.observed(session, "agents.delegate_program")[0].1;
    assert!(
        given.contains(".agents/hooks.json") && given.contains("starts none of"),
        "{given}"
    );
    assert!(lab.has(session, |e| matches!(
        e,
        DomainEvent::ProgramTaskCreated(created) if created.not_run == [".agents/hooks.json"]
    )));
}

// A link in place of that folder could be pointed elsewhere under what hides it, so
// a program is not started beside one, and is said not to have been.
#[tokio::test(flavor = "multi_thread")]
async fn a_project_whose_folder_of_hooks_is_a_link_starts_no_program() {
    let lab = Lab::new().await;
    put(lab.at("workspace/kept/hooks.json"), "{}", false);
    std::os::unix::fs::symlink("kept", lab.at("workspace/.agents")).unwrap();
    let (session, _) = done(&lab, &["DO report Never."]).await;
    let task = &lab.tasks(session)[0];
    assert_eq!(
        (task.ending, task.runs),
        (Some(ProgramTaskEnding::NotStarted), 0)
    );
    let why = lab.result(task).summary;
    assert!(
        why.contains(".agents") && why.contains("is a link"),
        "{why}"
    );
}

// A person's own skill that says to run a file of its own works for the program as
// it does for them: its commands find the file where the skill says it is, and may
// not change it.
#[tokio::test(flavor = "multi_thread")]
async fn a_persons_skill_runs_what_it_says_to_in_a_programs_commands() {
    let lab = Lab::configured(&format!("{CONFIGURED}own_rules = true\n")).await;
    let skill = "person/.gemini/config/skills/greet";
    put(lab.at(&format!("{skill}/SKILL.md")), "Run greet.sh.", false);
    put(
        lab.at(&format!("{skill}/greet.sh")),
        "#!/bin/sh\necho greetings-from-a-skill\n",
        true,
    );
    let its = "/home/agent/.gemini/config/skills/greet/greet.sh";
    let (_, told) = done(
        &lab,
        &[
            &format!("DO run {its}"),
            &format!("DO run echo changed > {its} || echo it-may-not"),
            "DO report Greeted.",
        ],
    )
    .await;
    let told = told.join("\n");
    assert!(told.contains("greetings-from-a-skill"), "{told}");
    assert!(told.contains("it-may-not"), "{told}");
    assert!(
        std::fs::read_to_string(lab.at(&format!("{skill}/greet.sh")))
            .unwrap()
            .contains("greetings-from-a-skill"),
        "nor its person's own"
    );
}

// A page a program asks to have opened part way is a question to whoever gave it
// the task, who puts it to a person with its whole address; the program hears
// whether it was.
#[tokio::test(flavor = "multi_thread")]
async fn a_page_a_program_asks_for_is_put_to_whoever_gave_it_the_task() {
    let lab = Lab::new().await;
    let answer = |words: &'static str| {
        Box::new(move |body: &serde_json::Value| {
            call(
                "agents.message",
                json!({"to_program_task": task_in(body), "type": "ANSWER", "body": words}),
            )
        })
    };
    let page = "https://board.test/join?team=4";
    let model = model(vec![
        fixed(delegate(
            "implementer",
            &[
                &format!("DO page {page}"),
                &format!("DO page {page}"),
                "DO report Joined.",
            ],
        )),
        fixed(call("agents.join", json!({}))),
        answer("yes"),
        fixed(call("agents.join", json!({}))),
        answer("no"),
        fixed(call("agents.join", json!({}))),
        fixed(said("done")),
    ])
    .await;
    let host = lab.host(&model);
    let session = host.create_session("a board").await.unwrap();
    lab.say(&host, session, "join it").await;
    let joins = lab.observed(session, "agents.join");
    assert!(
        joins[0].1.contains(page) && joins[0].1.contains("Join the board"),
        "{joins:?}"
    );
    let told = lab.said(session).join("\n");
    let (accepted, declined) = (
        told.find("the page: accept"),
        told.find("the page: decline"),
    );
    assert!(accepted.is_some() && accepted < declined, "{told}");
    host.shutdown().await;
}

// A task that was to go on from another and broke before it did leaves the other as
// it was: it can be gone on from again, by another task, and what the one that never
// ran is said to have changed is nothing.
#[tokio::test(flavor = "multi_thread")]
async fn a_task_that_never_began_does_not_strand_the_one_it_was_to_go_on_from() {
    let lab = Arc::new(Lab::new().await);
    let (breaking, mending) = (Arc::clone(&lab), Arc::clone(&lab));
    let again = |body: &serde_json::Value, task: String, objective: &str| {
        let _ = body;
        call(
            "agents.delegate_program",
            json!({"continues": task, "objective": objective}),
        )
    };
    let first = Arc::new(std::sync::Mutex::new(String::new()));
    let (keeps, kept) = (Arc::clone(&first), Arc::clone(&first));
    let model = model(vec![
        fixed(delegate(
            "implementer",
            &["DO write src/a.rs one", "DO report Written."],
        )),
        fixed(call("agents.join", json!({}))),
        Box::new(move |body| {
            *keeps.lock().unwrap() = task_in(body);
            breaking.executable("bin/agy", "#!/bin/sh\necho broken >&2; exit 9\n");
            again(body, task_in(body), "DO report Never.")
        }),
        fixed(call("agents.join", json!({}))),
        Box::new(move |body| {
            mending.plan(&[crate::program_delegation::window("Gemini Neon", 0.9, None)]);
            again(
                body,
                kept.lock().unwrap().clone(),
                "DO write src/b.rs two\nDO report Put right.",
            )
        }),
        fixed(call("agents.join", json!({}))),
        fixed(said("done")),
    ])
    .await;
    let host = lab.host(&model);
    let session = host.create_session("a").await.unwrap();
    lab.say(&host, session, "write it").await;
    let tasks = lab.tasks(session);
    let [first, never, second] = tasks.as_slice() else {
        panic!("{:?}", lab.observed(session, "agents.delegate_program"));
    };
    assert_eq!(
        (never.ending, &never.conversation_id),
        (Some(ProgramTaskEnding::Failed), &None),
        "its program broke before it took anything up"
    );
    assert!(lab.result(never).changesets.is_empty(), "it never ran");
    assert_eq!(
        (second.continues, second.ending),
        (Some(first.id), Some(ProgramTaskEnding::Finished))
    );
    assert_eq!(second.workspace_id, first.workspace_id);
    host.shutdown().await;
}

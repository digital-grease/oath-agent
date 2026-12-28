//! What bounds an agent program's task and who may stop it, end to end: its
//! share of a plan and its cost across every pause, the words of its person and
//! its delegator, and a stop while it is still starting.

use std::sync::Arc;
use std::time::Duration;

use oath_core::event::DomainEvent;
use oath_core::principal::LOCAL_USER;
use oath_core::program_agent::{ProgramPauseReason, ProgramTaskEnding};
use oath_runtime::SessionRuntime as _;
use oath_runtime::session::GoingOn;
use serde_json::json;

use crate::model_answers::said;
use crate::program_delegation::{
    CONFIGURED, Lab, PATIENCE, begun, call, delegate, fixed, going, model, task_in, until, window,
};

/// Whether `event` is the end of the step `title`.
fn step(event: &DomainEvent, title: &str) -> bool {
    matches!(event, DomainEvent::ProgramStepEnded(ended) if ended.step.title == title)
}

// The share of its plan a task may use is of the whole task: what it used before a
// pause counts after it.
#[tokio::test(flavor = "multi_thread")]
async fn what_a_task_used_of_its_plan_before_a_pause_counts_after_it() {
    let mut lab = Lab::new().await;
    lab.timing.looks = Duration::from_millis(200);
    let lab = Arc::new(lab);
    let left = |share: f64| [window("Gemini Neon", share, None)];
    let used = |lab: &Lab, session| {
        let task = lab.tasks(session).remove(0);
        task.report.and_then(|report| report.plan_permille)
    };
    let (host, session) = begun(&lab, &["DO step one", "DO wait", "DO step two", "DO wait"]).await;
    let (_stop, turn) = going(&host, session);
    until("one", || lab.has(session, |e| step(e, "one"))).await;
    lab.plan(&left(0.85));
    // Long enough for a look at it, however loaded this is.
    tokio::time::sleep(Duration::from_secs(4)).await;
    host.pause_session(LOCAL_USER, session).unwrap();
    until("its pause", || lab.tasks(session)[0].pause.is_some()).await;
    assert_eq!(used(&lab, session), Some(50));
    let _ = tokio::time::timeout(PATIENCE, turn)
        .await
        .expect("it stops");
    let resumed = {
        let host = host.clone();
        tokio::spawn(async move {
            let _ = host
                .resume_as(LOCAL_USER, session, oath_runtime::Cancellation::new())
                .await;
        })
    };
    until("two", || lab.has(session, |e| step(e, "two"))).await;
    lab.plan(&left(0.82));
    tokio::time::sleep(Duration::from_secs(4)).await;
    let task = lab.tasks(session)[0].id;
    host.end_program_as(LOCAL_USER, task).await.unwrap();
    assert_eq!(used(&lab, session), Some(80));
    let _ = tokio::time::timeout(PATIENCE, resumed)
        .await
        .expect("it ends");
    host.shutdown().await;
}

// What its person answered themselves is answered: the agent that gave the task is
// told so, rather than its answer sent after theirs.
#[tokio::test(flavor = "multi_thread")]
async fn a_question_its_person_answered_is_not_answered_again() {
    let lab = Arc::new(Lab::new().await);
    let looking = Arc::clone(&lab);
    let model = model(vec![
        fixed(delegate(
            "implementer",
            &["DO ask Which?|red|green", "DO wait"],
        )),
        fixed(call("agents.join", json!({}))),
        Box::new(move |body| {
            looking.wait_for("their answer", |event| {
                matches!(event, DomainEvent::ProgramQuestionSettled(settled) if settled.answered)
            });
            call(
                "agents.message",
                json!({"to_program_task": task_in(body), "type": "ANSWER", "body": "red"}),
            )
        }),
        Box::new(|body| call("agents.cancel", json!({"program_task_id": task_in(body)}))),
        fixed(said("theirs, then")),
    ])
    .await;
    let host = lab.host(&model);
    let session = host.create_session("a colour").await.unwrap();
    let speaking = {
        let (lab, host) = (Arc::clone(&lab), host.clone());
        tokio::spawn(async move {
            until("its question", || {
                lab.has(session, |e| matches!(e, DomainEvent::AgentMessageRead(_)))
            })
            .await;
            let task = lab.tasks(session)[0].clone();
            host.tell_program_as(LOCAL_USER, task.id, "green")
                .await
                .unwrap();
        })
    };
    lab.say(&host, session, "choose one").await;
    speaking.await.unwrap();
    let sent = &lab.observed(session, "agents.message")[0];
    assert!(
        !sent.0 && sent.1.contains("its person has answered"),
        "{sent:?}"
    );
    let task = &lab.tasks(session)[0];
    assert_eq!(lab.conversation(task)["answered"], "green");
    host.shutdown().await;
}

// A program told something part way may answer what it was told last before what it
// was told first: its turn has ended once it has answered both.
#[tokio::test(flavor = "multi_thread")]
async fn a_program_that_answers_its_prompts_out_of_order_is_still_heard_to_end() {
    let lab = Arc::new(Lab::new().await);
    let (host, session) = begun(&lab, &["DO step one", "DO late"]).await;
    let (_stop, turn) = going(&host, session);
    until("one", || lab.has(session, |e| step(e, "one"))).await;
    let task = lab.tasks(session)[0].clone();
    host.tell_program_as(LOCAL_USER, task.id, "DO report Told.")
        .await
        .unwrap();
    let _ = tokio::time::timeout(PATIENCE, turn).await.expect("it ends");
    let task = &lab.tasks(session)[0];
    assert_eq!(task.ending, Some(ProgramTaskEnding::Finished), "{task:?}");
    host.shutdown().await;
}

// A program is stopped as soon as it is told to be, though it has not got as far
// as its task.
#[tokio::test(flavor = "multi_thread")]
async fn a_program_still_starting_is_stopped_when_it_is_told_to_be() {
    let lab = Arc::new(Lab::new().await);
    let (host, session) = begun(&lab, &["DO report Never."]).await;
    let slow = std::fs::read_to_string(lab.at("bin/agy")).unwrap().replace(
        "if method == \"initialize\":",
        "if method == \"initialize\":\n        time.sleep(90)",
    );
    lab.executable("bin/agy", &slow);
    let (_stop, turn) = going(&host, session);
    until("it starts", || {
        lab.has(session, |e| matches!(e, DomainEvent::ProgramTaskStarted(_)))
    })
    .await;
    let began = std::time::Instant::now();
    let task = lab.tasks(session)[0].clone();
    host.end_program_as(LOCAL_USER, task.id).await.unwrap();
    assert!(
        began.elapsed() < Duration::from_secs(30),
        "{:?}",
        began.elapsed()
    );
    let _ = tokio::time::timeout(PATIENCE, turn).await.expect("it ends");
    assert!(lab.tasks(session)[0].ended_at.is_some());
    host.shutdown().await;
}

// One its person set to work again outside any turn is stopped with its session and
// goes on with it, though no turn waits on it.
#[tokio::test(flavor = "multi_thread")]
async fn a_program_no_turn_waits_on_goes_on_with_its_session() {
    let mut lab = Lab::new().await;
    lab.timing.counted = 30;
    let lab = Arc::new(lab);
    let model = model(vec![
        fixed(call(
            "agents.delegate_program",
            json!({"program": "antigravity", "role": "implementer", "objective": "DO sleep 600",
                   "budget": {"max_wall_time_ms": 60_000}}),
        )),
        fixed(call("agents.join", json!({}))),
        fixed(said("it needs longer")),
        fixed(said("it is done")),
    ])
    .await;
    let host = lab.host(&model);
    let session = host.create_session("a").await.unwrap();
    lab.say(&host, session, "do it").await;
    let task = lab.tasks(session)[0].clone();
    assert_eq!(
        task.pause.map(|p| p.reason),
        Some(ProgramPauseReason::OutOfTime)
    );
    host.go_on_with_program_as(
        LOCAL_USER,
        task.id,
        &GoingOn {
            more_time_ms: Some(3_600_000),
            say: Some("DO step again\nDO wait\nDO report Done.".into()),
            ..GoingOn::default()
        },
    )
    .await
    .unwrap();
    until("again", || lab.has(session, |e| step(e, "again"))).await;
    host.pause_session(LOCAL_USER, session).unwrap();
    until("its pause", || {
        lab.tasks(session)[0].pause.map(|p| p.reason) == Some(ProgramPauseReason::SessionPaused)
    })
    .await;
    let resumed = host
        .resume_as(LOCAL_USER, session, oath_runtime::Cancellation::new())
        .await;
    until("it goes on", || lab.tasks(session)[0].ended_at.is_some()).await;
    drop(resumed);
    assert_eq!(
        lab.tasks(session)[0].ending,
        Some(ProgramTaskEnding::Finished)
    );
    host.shutdown().await;
}

// A model its person set for a program is what every task of its uses, and no agent
// chooses another; they themselves may, when they have a task go on.
#[tokio::test(flavor = "multi_thread")]
async fn only_its_person_has_a_task_use_another_model_than_the_one_they_set() {
    let lab = Lab::configured(&format!("{CONFIGURED}model = \"gemini-4-neon\"\n")).await;
    let model = model(vec![
        fixed(call(
            "agents.delegate_program",
            json!({"program": "antigravity", "role": "implementer",
                   "objective": "DO use 900 200\nDO sleep 600",
                   "budget": {"max_tokens": 1_000}}),
        )),
        fixed(call("agents.join", json!({}))),
        Box::new(|body| {
            call(
                "agents.restart",
                json!({"program_task_id": task_in(body), "model": "claude-opus-9",
                       "more": {"tokens": 5_000}}),
            )
        }),
        fixed(said("it is theirs to say")),
    ])
    .await;
    let host = lab.host(&model);
    let session = host.create_session("a").await.unwrap();
    lab.say(&host, session, "do it").await;
    let refused = &lab.observed(session, "agents.restart")[0];
    assert!(
        !refused.0
            && refused
                .1
                .contains("pins antigravity's model to gemini-4-neon"),
        "{refused:?}"
    );
    let task = lab.tasks(session)[0].clone();
    assert_eq!(
        task.pause.map(|p| p.reason),
        Some(ProgramPauseReason::BudgetSpent)
    );
    host.go_on_with_program_as(
        LOCAL_USER,
        task.id,
        &GoingOn {
            more_tokens: Some(50_000),
            model: Some("claude-opus-9".into()),
            say: Some("DO report Done.".into()),
            ..GoingOn::default()
        },
    )
    .await
    .unwrap();
    host.program_settled(task.id).await;
    let task = &lab.tasks(session)[0];
    assert_eq!(
        (task.ending, task.model.as_deref()),
        (Some(ProgramTaskEnding::Finished), Some("claude-opus-9"))
    );
    assert_eq!(lab.conversation(task)["set"]["model"], "claude-opus-9");
    host.shutdown().await;
}

//! Waiting inside an execution ('s), in a real kernel in a real sandbox: a call
//! from Python that needs its person's approval asks and waits for the answer
//! inside its execution, the time waited not counted against the execution's
//! timeout, one question at a time; a denial raises; an execution that ends
//! first, by its turn's cancellation or its kernel's end, withdraws its
//! question; and a join and a process's wait from code wait inside the execution
//! for what they name.
//!
//! The person is a thread beside the turn, answering through the approval
//! desk over the host's own ledger, as a daemon's client is answered; an
//! answer another process gives, as `oath approval resolve` beside an
//! embedded command does, is `apps/cli/tests/execution_waits.rs`'. The
//! daemon's own wake over its socket is `apps/daemon/tests/execution_waits.rs`'.
//! A host killed while a call waits is the fault matrix's row.

use std::sync::Arc;
use std::time::{Duration, Instant};

use oath_core::capability::{ApprovalResolution, ApprovalStatus, PolicyEffect};
use oath_core::event::DomainEvent;
use oath_core::ids::{ApprovalRequestId, OperationId, SessionId};
use oath_core::operation::OperationStatus;
use oath_core::principal::LOCAL_USER;
use oath_core::session::LoopOutcome;
use oath_core::time::Clock;
use oath_runtime::{Cancellation, SessionRuntime as _};
use oath_store::repository::{approval, operation};
use serde_json::json;

use crate::sdk_host::{Kind, Lab, Servers, block_on, call, printed, probe, python, text};

/// What the person saw when they answered a question.
#[derive(Debug, Clone)]
struct Asked {
    approval_id: ApprovalRequestId,
    /// Questions of the session pending as they answered: the one they
    /// answered, and any other.
    pending: usize,
    reason: String,
}

/// A person beside the turn, answering each question `session_id` asks with
/// `answers` in turn, `after` each appears, as a client of the host would.
fn person(
    lab: &Lab,
    session_id: SessionId,
    answers: Vec<ApprovalResolution>,
    after: Duration,
) -> std::thread::JoinHandle<Vec<Asked>> {
    let db = Arc::clone(&lab.db);
    let writer = Arc::clone(&lab.writer);
    let clock: Arc<dyn Clock> = lab.clock.clone();
    std::thread::spawn(move || {
        let desk = oath_execution::ApprovalDesk::new(Arc::clone(&db), writer, clock);
        let pending =
            || approval::list_pending_for_session(&db.reader().unwrap(), session_id).unwrap();
        let mut asked = Vec::new();
        for answer in answers {
            // A kernel's first start, its runtime provisioned again for a
            // changed SDK, is slower than a question's usual wait.
            let deadline = Instant::now() + Duration::from_secs(180);
            let question = loop {
                if let Some(question) = pending().into_iter().next() {
                    break question;
                }
                assert!(Instant::now() < deadline, "no question was asked");
                std::thread::sleep(Duration::from_millis(20));
            };
            std::thread::sleep(after);
            asked.push(Asked {
                approval_id: question.id,
                pending: pending().len(),
                reason: question.reason.clone(),
            });
            desk.resolve(question.id, answer, LOCAL_USER).unwrap();
        }
        asked
    })
}

/// A person who, if the test has not finished its turn `after` from now,
/// denies whatever question of `session_id` is still pending, so a host
/// that failed to withdraw it is seen to have left it standing rather than
/// holding the test until it lapses. Dropping the sender says the turn is
/// over.
fn denying_late(
    lab: &Lab,
    session_id: SessionId,
    after: Duration,
) -> (std::sync::mpsc::Sender<()>, std::thread::JoinHandle<()>) {
    let db = Arc::clone(&lab.db);
    let writer = Arc::clone(&lab.writer);
    let clock: Arc<dyn Clock> = lab.clock.clone();
    let (over, told) = std::sync::mpsc::channel::<()>();
    let late = std::thread::spawn(move || {
        if told.recv_timeout(after) != Err(std::sync::mpsc::RecvTimeoutError::Timeout) {
            return;
        }
        let desk = oath_execution::ApprovalDesk::new(Arc::clone(&db), writer, clock);
        for question in
            approval::list_pending_for_session(&db.reader().unwrap(), session_id).unwrap()
        {
            let _ = desk.resolve(question.id, ApprovalResolution::Denied, LOCAL_USER);
        }
    });
    (over, late)
}

/// The operations of `tool`'s calls in `session_id`, in order.
fn operations(
    lab: &Lab,
    session_id: SessionId,
    tool: &str,
) -> Vec<oath_core::operation::Operation> {
    let reader = lab.db.reader().unwrap();
    lab.events(session_id)
        .iter()
        .filter_map(|e| match &e.payload {
            DomainEvent::ToolCallRequested(r) if r.tool_name == tool => Some(r.operation_id),
            _ => None,
        })
        .map(|id: OperationId| operation::get(&reader, id).unwrap().unwrap())
        .collect()
}

/// The event types recorded in `session_id`.
fn types(lab: &Lab, session_id: SessionId) -> Vec<String> {
    lab.events(session_id)
        .iter()
        .map(|e| e.event_type.as_str().to_owned())
        .collect()
}

/// Whether `operation_id` was ever authorized: a call never run never was.
fn authorized(lab: &Lab, session_id: SessionId, operation_id: OperationId) -> bool {
    lab.events(session_id).iter().any(|e| {
        matches!(&e.payload, DomainEvent::OperationAuthorized(a) if a.operation_id == operation_id)
    })
}

fn questions(lab: &Lab, session_id: SessionId) -> Vec<oath_core::capability::ApprovalRequest> {
    let reader = lab.db.reader().unwrap();
    lab.events(session_id)
        .iter()
        .filter_map(|e| match &e.payload {
            DomainEvent::ApprovalRequested(r) => Some(r.approval_id),
            _ => None,
        })
        .map(|id| approval::get(&reader, id).unwrap().unwrap())
        .collect()
}

/// A probe of `fs.read`, which a rule makes ask the person.
fn read_probe() -> String {
    probe("fs", "read", &json!({"path": "src/lib.rs"}))
}

/// A lab whose rule asks the person before any file is read.
fn asking_to_read() -> Lab {
    let lab = Lab::new();
    lab.rule("filesystem.read", PolicyEffect::RequireApproval);
    lab
}

// A call from Python that needs approval asks the person as a direct call does,
// saying it comes from Python, and waits inside its execution, never in the
// turn; allowed once, it runs once, in the same execution, under the grant the
// answer minted, which that call alone spends.
#[test]
fn a_call_from_python_that_needs_approval_waits_for_its_answer_and_runs_once() {
    let lab = asking_to_read();
    let seeded = lab.seed();
    let answering = person(
        &lab,
        seeded.session_id,
        vec![ApprovalResolution::AllowedOnce],
        Duration::from_millis(100),
    );
    let outcome = lab.turn(
        &seeded,
        &[python(&read_probe()), text("done")],
        lab.grants(),
    );
    let asked = answering.join().unwrap();
    assert_eq!(outcome, LoopOutcome::TurnComplete);
    let (_, result, observation) = lab.execution(seeded.session_id);
    assert_eq!(
        result["ok"], true,
        "the call ran once allowed: {observation}"
    );
    assert!(
        asked[0]
            .reason
            .contains("`inspect.file` from Python needs filesystem.read"),
        "{asked:?}"
    );
    let reads = operations(&lab, seeded.session_id, "inspect.file");
    assert_eq!(reads.len(), 1, "one call, asked once and run once");
    assert_eq!(reads[0].status, OperationStatus::Completed);
    let questions = questions(&lab, seeded.session_id);
    assert_eq!(questions.len(), 1);
    assert_eq!(questions[0].operation_id, Some(reads[0].id));
    assert_eq!(questions[0].status, ApprovalStatus::Resolved);
    // The answer's grant was held for this call and spent by it alone.
    let grants =
        oath_store::repository::grant::list_held_for(&lab.db.reader().unwrap(), reads[0].id)
            .unwrap();
    assert!(grants.is_empty(), "nothing still held for it: {grants:?}");
    // The turn never waited: its execution did.
    assert!(
        !types(&lab, seeded.session_id).contains(&"turn.waiting".to_owned()),
        "no turn.waiting"
    );
}

// Denied, the call is not run and raises `oath.CapabilityDenied` in the code;
// and the same refusal refuses the same request again without asking.
#[test]
fn a_call_from_python_its_person_denies_raises_capability_denied_and_is_not_asked_again() {
    let lab = asking_to_read();
    let seeded = lab.seed();
    let answering = person(
        &lab,
        seeded.session_id,
        vec![ApprovalResolution::Denied],
        Duration::ZERO,
    );
    let code = "import json, oath\n\
                said = []\n\
                for _ in range(2):\n    \
                    try:\n        \
                        await oath.fs.read('src/lib.rs')\n        \
                        said.append('ran')\n    \
                    except oath.OathError as e:\n        \
                        said.append(type(e).__name__)\n\
                print('said=' + json.dumps(said))\n";
    let outcome = lab.turn(&seeded, &[python(code), text("done")], lab.grants());
    answering.join().unwrap();
    assert_eq!(outcome, LoopOutcome::TurnComplete);
    let (_, _, observation) = lab.execution(seeded.session_id);
    assert_eq!(
        printed(&observation, "said="),
        json!(["CapabilityDenied", "CapabilityDenied"]),
        "{observation}"
    );
    assert_eq!(
        questions(&lab, seeded.session_id).len(),
        1,
        "the repeat is refused by the denial, not asked"
    );
    let reads = operations(&lab, seeded.session_id, "inspect.file");
    assert_eq!(reads.len(), 2);
    for read in &reads {
        assert_ne!(read.status, OperationStatus::Completed);
        assert!(!authorized(&lab, seeded.session_id, read.id), "never run");
    }
}

// ("The clock"): time spent waiting for the person is added to the execution's
// deadline, and nothing else is. An execution allowed one and a half seconds
// waits three for its person's answer and finishes; one that sleeps that long
// on its own is interrupted.
#[test]
fn time_waiting_for_a_person_is_not_counted_against_the_executions_timeout() {
    let lab = asking_to_read();
    let seeded = lab.seed();
    let answering = person(
        &lab,
        seeded.session_id,
        vec![ApprovalResolution::AllowedOnce],
        Duration::from_secs(3),
    );
    let waited = call(
        "python.execute",
        &json!({"code": read_probe(), "timeout_ms": 1500}),
    );
    let slept = call(
        "python.execute",
        &json!({"code": "import asyncio\nawait asyncio.sleep(3)\nprint('slept')",
                "timeout_ms": 1500}),
    );
    let outcome = lab.turn(&seeded, &[waited, slept, text("done")], lab.grants());
    answering.join().unwrap();
    assert_eq!(outcome, LoopOutcome::TurnComplete);
    let executions = operations(&lab, seeded.session_id, "python.execute");
    assert_eq!(executions.len(), 2);
    assert_eq!(
        executions[0].status,
        OperationStatus::Completed,
        "the wait for the person was not counted: {:?}",
        executions[0]
    );
    let (_, result, _) = lab.execution_of(seeded.session_id, executions[0].id);
    assert_eq!(result["ok"], true);
    // Stopped part way, the code's own time counted: `UNKNOWN`.
    assert_eq!(executions[1].status, OperationStatus::Unknown);
    assert!(
        executions[1]
            .error
            .as_deref()
            .is_some_and(|why| why.contains("ran past its timeout")),
        "{:?}",
        executions[1]
    );
}

// ("One question at a time"): an execution's calls may be made together, and a
// second that needs an approval while one waits waits to ask until the first is
// answered, so the person is never shown a burst from one loop. Each is asked
// and answered in turn, and each runs.
#[test]
fn a_second_question_in_the_same_execution_waits_its_turn() {
    let lab = asking_to_read();
    let seeded = lab.seed();
    let answering = person(
        &lab,
        seeded.session_id,
        vec![
            ApprovalResolution::AllowedOnce,
            ApprovalResolution::AllowedOnce,
        ],
        Duration::from_millis(400),
    );
    let code = "import asyncio, json, oath\n\
                got = await asyncio.gather(oath.fs.read('src/lib.rs'), oath.fs.read('src/lib.rs'))\n\
                print('got=' + json.dumps(len(got)))\n";
    let outcome = lab.turn(&seeded, &[python(code), text("done")], lab.grants());
    let asked = answering.join().unwrap();
    assert_eq!(outcome, LoopOutcome::TurnComplete);
    let (_, _, observation) = lab.execution(seeded.session_id);
    assert_eq!(printed(&observation, "got="), json!(2), "{observation}");
    assert_eq!(asked.len(), 2);
    for one in &asked {
        assert_eq!(one.pending, 1, "one question at a time: {asked:?}");
    }
    assert_ne!(asked[0].approval_id, asked[1].approval_id);
    // The second was asked only after the first was answered.
    let events = lab.events(seeded.session_id);
    let at = |wanted: &dyn Fn(&DomainEvent) -> bool| {
        events
            .iter()
            .find(|e| wanted(&e.payload))
            .map(|e| e.global_seq)
            .unwrap()
    };
    let first_answered = at(
        &|p| matches!(p, DomainEvent::ApprovalGranted(g) if g.approval_id == asked[0].approval_id),
    );
    let second_asked = at(
        &|p| matches!(p, DomainEvent::ApprovalRequested(r) if r.approval_id == asked[1].approval_id),
    );
    assert!(first_answered < second_asked);
    let reads = operations(&lab, seeded.session_id, "inspect.file");
    assert!(reads.iter().all(|r| r.status == OperationStatus::Completed));
}

// ("Ending first"): a turn cancelled while its execution's call waits withdraws
// the question and ends the call `CANCELLED`, never run.
#[test]
fn a_turn_cancelled_while_its_call_waits_withdraws_the_question() {
    let lab = asking_to_read();
    let seeded = lab.seed();
    let cancellation = Cancellation::new();
    let cancelling = {
        let db = Arc::clone(&lab.db);
        let cancellation = cancellation.clone();
        let session_id = seeded.session_id;
        std::thread::spawn(move || {
            let deadline = Instant::now() + Duration::from_secs(180);
            while approval::list_pending_for_session(&db.reader().unwrap(), session_id)
                .unwrap()
                .is_empty()
            {
                assert!(Instant::now() < deadline, "no question was asked");
                std::thread::sleep(Duration::from_millis(20));
            }
            cancellation.cancel();
        })
    };
    let runtime = lab.runtime(&[python(&read_probe()), text("done")], lab.grants());
    let outcome = block_on(async {
        let outcome = runtime
            .prompt(seeded.session_id, "go on", cancellation)
            .await
            .unwrap();
        runtime.shutdown().await;
        outcome
    });
    cancelling.join().unwrap();
    assert_eq!(outcome.outcome, LoopOutcome::Cancelled);
    let questions = questions(&lab, seeded.session_id);
    assert_eq!(questions.len(), 1);
    assert_eq!(questions[0].status, ApprovalStatus::Cancelled, "withdrawn");
    let reads = operations(&lab, seeded.session_id, "inspect.file");
    assert_eq!(reads[0].status, OperationStatus::Cancelled);
    assert!(!authorized(&lab, seeded.session_id, reads[0].id));
}

// ("Ending first"): a kernel that ends while its call waits leaves the
// execution `UNKNOWN`, as one whose kernel was lost does, its question
// withdrawn and its call never run; and the turn goes on.
#[test]
fn a_kernel_that_ends_while_its_call_waits_leaves_the_execution_unknown_and_withdraws_the_question()
{
    let lab = asking_to_read();
    let seeded = lab.seed();
    let code = "import os, threading, oath\n\
                threading.Timer(1.0, lambda: os._exit(1)).start()\n\
                await oath.fs.read('src/lib.rs')\n";
    let (over, late) = denying_late(&lab, seeded.session_id, Duration::from_secs(60));
    let outcome = lab.turn(
        &seeded,
        &[python(code), text("the kernel was lost; going on")],
        lab.grants(),
    );
    drop(over);
    late.join().unwrap();
    assert_eq!(outcome, LoopOutcome::TurnComplete);
    let executions = operations(&lab, seeded.session_id, "python.execute");
    assert_eq!(executions[0].status, OperationStatus::Unknown);
    let questions = questions(&lab, seeded.session_id);
    assert_eq!(questions.len(), 1);
    assert_eq!(questions[0].status, ApprovalStatus::Cancelled, "withdrawn");
    let reads = operations(&lab, seeded.session_id, "inspect.file");
    assert_eq!(reads[0].status, OperationStatus::Cancelled);
    assert!(!authorized(&lab, seeded.session_id, reads[0].id));
}

// ("Other waits"): `ProcessHandle.wait()` waits inside its execution until its
// process ends, and answers how it did; one still running when the execution's
// time runs out raises, the wait never run, and the process goes on.
#[test]
fn a_process_wait_from_python_waits_inside_its_execution() {
    let lab = Lab::new();
    let seeded = lab.seed();
    let ended = "import json, time, oath\n\
                 h = await oath.proc.start(['sh', '-c', 'sleep 1; exit 3'])\n\
                 began = time.monotonic()\n\
                 r = await h.wait()\n\
                 p = r['processes'][0]\n\
                 print('w=' + json.dumps([p['status'], p['exit_code'], time.monotonic() - began >= 0.5]))\n";
    let running = "import json, oath\n\
                   h = await oath.proc.start(['sleep', '30'])\n\
                   try:\n    \
                       await h.wait()\n    \
                       print('w=' + json.dumps('ended'))\n\
                   except oath.OathError as e:\n    \
                       print('w=' + json.dumps(type(e).__name__))\n";
    let outcome = lab.turn(
        &seeded,
        &[
            python(ended),
            call(
                "python.execute",
                &json!({"code": running, "timeout_ms": 1500}),
            ),
            text("done"),
        ],
        lab.grants(),
    );
    assert_eq!(outcome, LoopOutcome::TurnComplete);
    let waits = operations(&lab, seeded.session_id, "process.wait");
    assert_eq!(waits.len(), 2);
    assert_eq!(waits[0].status, OperationStatus::Completed);
    assert_eq!(waits[1].status, OperationStatus::Cancelled);
    assert!(
        !authorized(&lab, seeded.session_id, waits[1].id),
        "never run"
    );
    let executions = operations(&lab, seeded.session_id, "python.execute");
    let (_, _, observation) = lab.execution_of(seeded.session_id, executions[0].id);
    assert_eq!(
        printed(&observation, "w="),
        json!(["EXITED", 3, true]),
        "{observation}"
    );
    // The second ran out of time waiting: its code was told, the wait
    // never run, and the execution interrupted.
    assert_eq!(executions[1].status, OperationStatus::Unknown);
    assert!(
        !types(&lab, seeded.session_id).contains(&"turn.waiting".to_owned()),
        "the turn never waited"
    );
}

// ("Other waits"), invariant 8: a join from Python waits inside its execution
// while the child it names runs, as a child runs while its parent waits, and
// answers with its result; the turn never waits, and the loop's own join at its
// end has nothing left to wait for. A group's block, left normally, joins its
// children the same way.
#[test]
fn a_join_from_python_waits_inside_its_execution_while_its_children_run() {
    let servers = Servers::start();
    let lab = Lab::on(servers.host(Kind::Children));
    let seeded = lab.seed();
    let code = "import json, oath\n\
                from oath import agents\n\
                child = await agents.delegate('find where answer is defined', 'explorer', \
                budget={'max_calls': 2})\n\
                joined = await agents.join(child)\n\
                async with agents.group() as g:\n    \
                    await g.delegate('read the tests', 'explorer', budget={'max_calls': 2})\n\
                print('j=' + json.dumps([[r.status for r in joined], joined.still_running, \
                [r.status for r in g.joined]]))\n";
    // Bounded, so code whose children never ran is told so in a minute.
    let outcome = lab.turn(
        &seeded,
        &[
            call(
                "python.execute",
                &json!({"code": code, "timeout_ms": 60_000}),
            ),
            text("nothing to add"),
            text("nothing more to add"),
            text("done"),
            text("done"),
        ],
        lab.grants(),
    );
    assert_eq!(outcome, LoopOutcome::TurnComplete);
    let (started, _, observation) = lab.execution(seeded.session_id);
    let j = printed(&observation, "j=");
    // Each child ran to its end while the code waited: an explorer that
    // answers in words alone ends its loop without completing its task.
    assert_eq!(j[0], json!(["FAILED"]), "{observation}");
    assert_eq!(j[1], json!({"agent_ids": [], "remote_task_ids": []}));
    assert_eq!(j[2], json!(["FAILED"]), "{observation}");
    for child in lab.children_of(seeded.session_id, "explorer") {
        assert!(child.status.is_terminal(), "{child:?}");
    }
    let joins = operations(&lab, seeded.session_id, "agents.join");
    assert!(
        joins.iter().all(|j| j.status == OperationStatus::Completed),
        "{joins:?}"
    );
    let root = lab.root(seeded.session_id);
    assert!(
        !lab.events(seeded.session_id).iter().any(|e| {
            e.global_seq > started.global_seq
                && e.agent_id == Some(root)
                && e.event_type.as_str() == "turn.waiting"
        }),
        "the root's turn never waited"
    );
}

// A child's question ends a join from Python early, as it ends the model's,
// with the child's turn waiting for the answer and none left running; the code
// answers it and joins again, and the child, its wait over, runs on to its end
// while the code waits.
#[test]
fn a_childs_question_wakes_a_join_from_python_which_answers_and_joins_again() {
    let servers = Servers::start();
    let lab = Lab::on(servers.host(Kind::Children));
    let seeded = lab.seed();
    let root = lab.root(seeded.session_id);
    let code = "import json, oath\n\
                from oath import agents\n\
                child = await agents.delegate('find where answer is defined', 'explorer', \
                budget={'max_calls': 3})\n\
                first = await agents.join(child)\n\
                asked = [m.type for m in first.messages]\n\
                running = list(first.still_running['agent_ids'])\n\
                await agents.message(child, 'ANSWER', 'it is in src/lib.rs', \
                in_reply_to=first.messages[0])\n\
                second = await agents.join(child)\n\
                print('j=' + json.dumps([asked, running == [child.id], \
                [r.status for r in second], second.still_running['agent_ids']]))\n";
    let ask = call(
        "agents.message",
        &json!({"to": root.to_string(), "type": "QUESTION", "body": "which file holds it?",
                "await_answer": true}),
    );
    let outcome = lab.turn(
        &seeded,
        &[
            call(
                "python.execute",
                &json!({"code": code, "timeout_ms": 60_000}),
            ),
            ask,
            text("thanks, that is all"),
            text("done"),
            text("done"),
        ],
        lab.grants(),
    );
    assert_eq!(outcome, LoopOutcome::TurnComplete);
    let (_, _, observation) = lab.execution(seeded.session_id);
    let j = printed(&observation, "j=");
    assert_eq!(j[0], json!(["QUESTION"]), "{observation}");
    assert_eq!(
        j[1],
        json!(true),
        "the child still ran when its question woke the join"
    );
    assert_eq!(j[2], json!(["FAILED"]), "{observation}");
    assert_eq!(j[3], json!([]));
    assert!(
        observation.contains("[QUESTION]") && observation.contains("which file holds it?"),
        "the model is told what the code's join read: {observation}"
    );
}

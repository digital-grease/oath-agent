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
use serde_json::{Value, json};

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

// (its items 1 and 6), ("allowed, it runs once ... under the grant the answer
// minted"): a person's answer is never seen allowed before what it minted is
// there, so the call waiting on it, which reads the answer and is authorized
// again at once, finds its grant and is never asked a second time. The mint is
// held back by the store refusing every grant, as a commit not yet landed would
// be absent: the answer then stands with it or not at all, and the person,
// answering again once the mint can land, is asked once in all. A defect it
// would catch: the answer committed before its mint, so the waiting call, woken
// by `approval.granted`, finds no grant and raises a second
// `approval.requested` for a call already allowed.
#[test]
fn an_answer_is_never_seen_before_what_it_minted_so_a_waiting_call_is_asked_once() {
    let lab = asking_to_read();
    let seeded = lab.seed();
    let session_id = seeded.session_id;
    let db = Arc::clone(&lab.db);
    let writer = Arc::clone(&lab.writer);
    let clock: Arc<dyn Clock> = lab.clock.clone();
    let answering = std::thread::spawn(move || {
        let desk = oath_execution::ApprovalDesk::new(Arc::clone(&db), writer, clock);
        let pending =
            || approval::list_pending_for_session(&db.reader().unwrap(), session_id).unwrap();
        let deadline = Instant::now() + Duration::from_secs(180);
        let question = loop {
            if let Some(question) = pending().into_iter().next() {
                break question;
            }
            assert!(Instant::now() < deadline, "no question was asked");
            std::thread::sleep(Duration::from_millis(20));
        };
        // The mint held back: the store refuses every grant until let go.
        let store = rusqlite::Connection::open(db.path()).unwrap();
        store
            .execute_batch(
                "CREATE TRIGGER mint_held_back BEFORE INSERT ON capability_grants \
                 BEGIN SELECT RAISE(ABORT, 'the mint is held back'); END;",
            )
            .unwrap();
        let first = desk.resolve(question.id, ApprovalResolution::AllowedOnce, LOCAL_USER);
        // Time for a call that read an answer to be authorized again, and,
        // finding nothing minted, to ask again: it hears an answer at once
        // on the bus, and looks every quarter second besides.
        std::thread::sleep(Duration::from_secs(1));
        let asked_meanwhile = pending()
            .into_iter()
            .filter(|q| q.id != question.id)
            .count();
        store.execute_batch("DROP TRIGGER mint_held_back;").unwrap();
        // The person answers whatever is still asked, as a client would.
        for still in pending() {
            desk.resolve(still.id, ApprovalResolution::AllowedOnce, LOCAL_USER)
                .unwrap();
        }
        (first.is_err(), asked_meanwhile)
    });
    let outcome = lab.turn(
        &seeded,
        &[python(&read_probe()), text("done")],
        lab.grants(),
    );
    let (first_refused, asked_meanwhile) = answering.join().unwrap();
    assert_eq!(outcome, LoopOutcome::TurnComplete);
    assert!(first_refused, "an answer whose mint failed is not recorded");
    assert_eq!(
        asked_meanwhile, 0,
        "no second question while the mint was held"
    );
    let questions = questions(&lab, session_id);
    assert_eq!(questions.len(), 1, "asked once in all: {questions:?}");
    assert_eq!(questions[0].status, ApprovalStatus::Resolved);
    let (_, result, observation) = lab.execution(session_id);
    assert_eq!(
        result["ok"], true,
        "the call ran once allowed: {observation}"
    );
    let reads = operations(&lab, session_id, "inspect.file");
    assert_eq!(reads.len(), 1, "one call, run once");
    assert_eq!(reads[0].status, OperationStatus::Completed);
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

// (its items 5 and 12), (a method is its tool), item 13: the model's join of
// two children is woken early by one's question, and both pause at their next
// step while the root works. Its code then joins one of them: the paused
// children go on while the code waits, as they would had the model made that
// join and its turn waited, and the join answers with the child's result long
// before the execution's time. A defect it would catch: a join from code in a
// turn a wake resumed starts a loop of its own, which cannot move a child
// parked on the wake's gate, so it waits out the execution's timeout and ends
// `CANCELLED`.
#[test]
fn a_join_from_code_in_a_woken_turn_lets_the_children_its_wake_paused_go_on() {
    let servers = Servers::start();
    let lab = Lab::on(servers.host(Kind::Children));
    let seeded = lab.seed();
    let root = lab.root(seeded.session_id);
    let delegate = "from oath import agents\n\
                    a = await agents.delegate('find where answer is defined', 'explorer', \
                    budget={'max_calls': 3})\n\
                    b = await agents.delegate('read the tests', 'explorer', \
                    budget={'max_calls': 3})\n\
                    print('delegated')\n";
    let join = "import json\n\
                from oath import agents\n\
                j = await agents.join(b)\n\
                print('j=' + json.dumps([[r.agent_id == b.id for r in j], \
                [r.status for r in j]]))\n";
    // Whichever child is asked first asks its parent a question, and the
    // other reads a file: either way both still run when the question
    // wakes the model's join, and each answers in words when it goes on.
    let started = Instant::now();
    let outcome = lab.turn(
        &seeded,
        &[
            python(delegate),
            call("agents.join", &json!({})),
            call(
                "agents.message",
                &json!({"to": root.to_string(), "type": "QUESTION",
                        "body": "which file holds it?", "await_answer": false}),
            ),
            call("inspect.file", &json!({"path": "src/lib.rs"})),
            call(
                "python.execute",
                &json!({"code": join, "timeout_ms": 60_000}),
            ),
            text("nothing to add"),
            text("nothing to add"),
            text("done"),
            text("done"),
        ],
        lab.grants(),
    );
    assert!(
        matches!(
            outcome,
            LoopOutcome::TurnComplete | LoopOutcome::TaskComplete
        ),
        "{outcome:?}"
    );
    let (_, _, observation) = lab.execution(seeded.session_id);
    let j = printed(&observation, "j=");
    assert_eq!(j[0], json!([true]), "{observation}");
    assert_eq!(
        j[1],
        json!(["FAILED"]),
        "its child ran to its end: {observation}"
    );
    let joins = operations(&lab, seeded.session_id, "agents.join");
    let from_code = joins.last().unwrap();
    assert_eq!(
        from_code.status,
        OperationStatus::Completed,
        "never waited out its execution: {joins:?}"
    );
    assert!(
        started.elapsed() < Duration::from_secs(60),
        "answered well before the execution's time"
    );
}

/// The script of a turn whose model delegates two children from code,
/// joins them itself and is woken by one's question, both still running;
/// then `after`, the woken turn's and the children's answers.
fn woken_by_a_question(
    root: oath_core::ids::AgentId,
    delegate: &str,
    after: &[Value],
) -> Vec<Value> {
    let mut turns = vec![
        python(delegate),
        call("agents.join", &json!({})),
        call(
            "agents.message",
            &json!({"to": root.to_string(), "type": "QUESTION",
                    "body": "which file holds it?", "await_answer": false}),
        ),
        call("inspect.file", &json!({"path": "src/lib.rs"})),
    ];
    turns.extend_from_slice(after);
    turns
}

// (its items 5 and 12): the children a wake paused, lent to a join from the
// woken root's code, go on only while it waits. Once it has what it waits for,
// one still mid-turn parks again at its next step, as it was before the join,
// and takes no step while the root works on; it goes on once the root's turn
// waits again, in the host's own join at its end. A defect it would catch: the
// gate left open, so a child runs beside its parent's work, or the join waiting
// for it to finish its whole turn before the code goes on.
#[test]
fn a_child_lent_to_a_join_from_code_parks_again_once_the_join_has_what_it_waits_for() {
    let servers = Servers::start();
    let lab = Lab::on(servers.host(Kind::Children));
    let seeded = lab.seed();
    let root = lab.root(seeded.session_id);
    let delegate = "import json\n\
                    from oath import agents\n\
                    a = await agents.delegate('find where answer is defined', 'explorer', \
                    budget={'max_calls': 6})\n\
                    b = await agents.delegate('read the tests', 'explorer', \
                    budget={'max_calls': 2})\n\
                    print('ids=' + json.dumps([a.id, b.id]))\n";
    let join = "from oath import agents\n\
                await agents.join(b)\n\
                print('joined')\n";
    // After the wake, every child's call reads a file: `b`'s second is its
    // last, and `a`, with calls to spare, is mid-turn when `b` ends. The
    // root's later calls read too, until it is told it is done.
    let mut after = vec![call(
        "python.execute",
        &json!({"code": join, "timeout_ms": 60_000}),
    )];
    after.extend(std::iter::repeat_n(
        call("inspect.file", &json!({"path": "src/lib.rs"})),
        4,
    ));
    after.extend(std::iter::repeat_n(text("done"), 3));
    let outcome = lab.turn(
        &seeded,
        &woken_by_a_question(root, delegate, &after),
        lab.grants(),
    );
    assert!(
        matches!(
            outcome,
            LoopOutcome::TurnComplete | LoopOutcome::TaskComplete
        ),
        "{outcome:?}"
    );
    let executions = operations(&lab, seeded.session_id, "python.execute");
    let ids = {
        let (_, _, first) = lab.execution_of(seeded.session_id, executions[0].id);
        printed(&first, "ids=")
    };
    let a: oath_core::ids::AgentId = ids[0].as_str().unwrap().parse().unwrap();
    let joins = operations(&lab, seeded.session_id, "agents.join");
    assert_eq!(
        joins.last().unwrap().status,
        OperationStatus::Completed,
        "{joins:?}"
    );
    let events = lab.events(seeded.session_id);
    let joined = events
        .iter()
        .position(|e| {
            matches!(&e.payload, DomainEvent::OperationCompleted(c)
                     if c.operation_id == executions[1].id)
        })
        .expect("the join's execution completed");
    // The root works from its code's join until its turn waits again, in
    // the host's own join at its end, which lets its children go on.
    let works = joined
        + events[joined..]
            .iter()
            .position(|e| {
                e.agent_id == Some(root)
                    && matches!(
                        e.payload,
                        DomainEvent::TurnWaiting(_) | DomainEvent::TurnCompleted(_)
                    )
            })
            .expect("the root's turn waited or ended");
    let stepped: Vec<&str> = events[joined..works]
        .iter()
        .filter(|e| e.agent_id == Some(a))
        .map(|e| e.event_type.as_str())
        .collect();
    assert!(
        stepped.is_empty(),
        "the lent child, parked, did nothing while its parent worked: {stepped:?}"
    );
    let ended = events
        .iter()
        .position(|e| matches!(&e.payload, DomainEvent::AgentEnded(end) if end.agent_id == a))
        .expect("the lent child ended");
    assert!(
        ended > works,
        "it was parked mid-turn when the join had what it waited for, not run to its end"
    );
}

// (its item 12), ("a paused child keeps its running slot"): a join from the
// woken root's code that starts children of its own counts the children the
// wake paused against the root's running slots, so no more run at once than the
// root may run. A defect it would catch: the join's loop counting its slots
// from none, starting three more beside the two paused, five at once.
//
// Run on a thread of the stack a host gives every thread that polls a turn
// (`HOST_THREAD_STACK_BYTES`), as a host runs it: the test harness's 2 MiB
// thread no longer holds this, the suite's deepest path, in a debug build
// (its "As built"), and the test below holds the path to half the host's stack,
// the bound a host keeps.
#[test]
fn a_join_from_code_in_a_woken_turn_counts_the_paused_children_against_its_slots() {
    std::thread::Builder::new()
        .name("a-hosts-thread".to_owned())
        .stack_size(oath_runtime::HOST_THREAD_STACK_BYTES)
        .spawn(join_counting_the_paused_children)
        .unwrap()
        .join()
        .expect("the join counted its paused children");
}

// 's "As built": the deepest path the suite has, the join above, runs within
// half the stack a host gives every thread of its async runtime
// (`HOST_THREAD_STACK_BYTES`), so a host keeps at least that margin on it. A
// change that grows it past half overflows here, and is the one to box a future
// or raise the stack. Measured when it was written: just under 2 MiB in a debug
// build, and far less in a release one.
#[test]
fn the_deepest_path_runs_within_half_the_stack_a_hosts_threads_are_given() {
    let half = oath_runtime::HOST_THREAD_STACK_BYTES / 2;
    assert_eq!(
        half,
        4 << 20,
        "provisional, the fifth unit's: 8 MiB a thread"
    );
    std::thread::Builder::new()
        .name("half-the-host-stack".to_owned())
        .stack_size(half)
        .spawn(join_counting_the_paused_children)
        .unwrap()
        .join()
        .expect("the deepest path ran within half the host's thread stack");
}

/// The join of [`a_join_from_code_in_a_woken_turn_counts_the_paused_children_against_its_slots`].
fn join_counting_the_paused_children() {
    let servers = Servers::start();
    let lab = Lab::on(servers.host(Kind::Children));
    let seeded = lab.seed();
    let root = lab.root(seeded.session_id);
    let delegate = "from oath import agents\n\
                    a = await agents.delegate('find where answer is defined', 'explorer', \
                    budget={'max_calls': 2})\n\
                    b = await agents.delegate('read the tests', 'explorer', \
                    budget={'max_calls': 2})\n\
                    print('delegated')\n";
    let more = "import json\n\
                from oath import agents\n\
                for objective in ('read the docs', 'read the examples', 'read the build'):\n    \
                    await agents.delegate(objective, 'explorer', budget={'max_calls': 1})\n\
                j = await agents.join()\n\
                print('j=' + json.dumps(len(j)))\n";
    let mut after = vec![call(
        "python.execute",
        &json!({"code": more, "timeout_ms": 60_000}),
    )];
    after.extend(std::iter::repeat_n(text("nothing to add"), 5));
    after.extend(std::iter::repeat_n(text("done"), 3));
    let outcome = lab.turn(
        &seeded,
        &woken_by_a_question(root, delegate, &after),
        lab.grants(),
    );
    assert!(
        matches!(
            outcome,
            LoopOutcome::TurnComplete | LoopOutcome::TaskComplete
        ),
        "{outcome:?}"
    );
    let (_, _, observation) = lab.execution(seeded.session_id);
    assert_eq!(printed(&observation, "j="), json!(5), "{observation}");
    // How many of the session's children ran at once, at most.
    let mut running = std::collections::BTreeSet::new();
    let mut most = 0;
    for event in lab.events(seeded.session_id) {
        match &event.payload {
            DomainEvent::AgentStarted(started) if started.agent_id != root => {
                running.insert(started.agent_id);
            }
            DomainEvent::AgentEnded(ended) => {
                running.remove(&ended.agent_id);
            }
            _ => {}
        }
        most = most.max(running.len());
    }
    assert_eq!(
        most,
        oath_runtime::budget::ROOT_MAX_RUNNING_CHILDREN as usize,
        "never more than the root's running slots at once"
    );
}

/// How many grants an answer to a question minted, in the whole store.
fn minted_by_answers(lab: &Lab) -> usize {
    oath_store::EventStore::read(
        &oath_store::SqliteEventStore::from_writer(&lab.writer),
        &oath_store::EventQuery::default(),
    )
    .unwrap()
    .iter()
    .filter(|e| {
        matches!(&e.payload, DomainEvent::CapabilityGrantIssued(issued)
                if matches!(issued.issued_by, oath_core::capability::GrantIssuer::Approval { .. }))
    })
    .count()
}

/// The session's person, who may restart its kernel.
fn its_person(lab: &Lab, session_id: SessionId) -> oath_core::ids::PrincipalId {
    oath_store::repository::session::get(&lab.db.reader().unwrap(), session_id)
        .unwrap()
        .unwrap()
        .principal_id
}

/// The question pending in `session_id`, once one is.
async fn pending_question(lab: &Lab, session_id: SessionId) -> ApprovalRequestId {
    let deadline = Instant::now() + Duration::from_secs(180);
    loop {
        if let Some(question) =
            approval::list_pending_for_session(&lab.db.reader().unwrap(), session_id)
                .unwrap()
                .into_iter()
                .next()
        {
            return question.id;
        }
        assert!(Instant::now() < deadline, "no question was asked");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

// 's adversarial suite, ("Ending first"): a person restarts the kernel while a call
// from its code waits for their answer. The question is withdrawn and the call ends
// `CANCELLED`, never authorized; the execution ends `UNKNOWN`, its turn told the
// person restarted the kernel; the kernel ends `REQUESTED`, naming who asked; and the
// namespace is saved, so the next kernel restores it. An answer the person gives
// afterwards, to a question no longer standing, is refused, mints nothing and runs
// nothing. A defect it would catch: a restart that waits out the call's question for
// its five seconds and then stops the kernel under it, leaving the question standing
// for an execution already ended, so a late "allow" would mint a grant, or run the
// call outside any execution.
#[test]
fn a_restart_while_a_call_waits_withdraws_the_question_and_the_call_never_runs() {
    let lab = asking_to_read();
    let seeded = lab.seed();
    let person = its_person(&lab, seeded.session_id);
    let code = "kept = 5\nimport oath\nawait oath.fs.read('src/lib.rs')\nprint('read')";
    let runtime = lab.runtime(&[python(code), text("restarted under it")], lab.grants());
    let (outcome, restarted, asked) = block_on(async {
        let turn = runtime.prompt(seeded.session_id, "go on", Cancellation::new());
        let restart = async {
            let asked = pending_question(&lab, seeded.session_id).await;
            let restarted = runtime
                .restart_kernel(person, seeded.session_id, false)
                .await
                .unwrap();
            (restarted, asked)
        };
        let (outcome, (restarted, asked)) = tokio::join!(turn, restart);
        let outcome = outcome.unwrap().outcome;
        runtime.shutdown().await;
        (outcome, restarted, asked)
    });
    assert_eq!(outcome, LoopOutcome::TurnComplete);
    let question = approval::get(&lab.db.reader().unwrap(), asked)
        .unwrap()
        .unwrap();
    assert_eq!(question.status, ApprovalStatus::Cancelled, "withdrawn");
    let reads = operations(&lab, seeded.session_id, "inspect.file");
    assert_eq!(reads.len(), 1);
    assert_eq!(reads[0].status, OperationStatus::Cancelled);
    assert!(
        !authorized(&lab, seeded.session_id, reads[0].id),
        "never run"
    );

    let executions = operations(&lab, seeded.session_id, "python.execute");
    assert_eq!(restarted.interrupted, Some(executions[0].id));
    assert_eq!(executions[0].status, OperationStatus::Unknown);
    let why = lab
        .events(seeded.session_id)
        .into_iter()
        .find_map(|e| match e.payload {
            DomainEvent::OperationUnknown(unknown) if unknown.operation_id == executions[0].id => {
                Some(unknown.reason)
            }
            _ => None,
        })
        .expect("operation.unknown");
    assert!(why.contains("the person restarted the kernel"), "{why}");
    assert!(restarted.saved.is_some(), "the namespace was saved");
    let ends: Vec<_> = lab
        .events(seeded.session_id)
        .into_iter()
        .filter_map(|e| match e.payload {
            DomainEvent::KernelEnded(ended) => Some(ended),
            _ => None,
        })
        .collect();
    assert_eq!(
        ends[0].reason,
        oath_core::kernel::KernelEndReason::Requested
    );
    assert_eq!(ends[0].requested_by, Some(person));

    // The person, late, allows what is no longer asked.
    let desk = oath_execution::ApprovalDesk::new(
        Arc::clone(&lab.db),
        Arc::clone(&lab.writer),
        lab.clock.clone() as Arc<dyn Clock>,
    );
    assert!(matches!(
        desk.resolve(asked, ApprovalResolution::AllowedSession, LOCAL_USER),
        Err(oath_execution::ApprovalError::NotPending { .. })
    ));
    assert!(
        oath_store::repository::grant::list_held_for(&lab.db.reader().unwrap(), reads[0].id)
            .unwrap()
            .is_empty()
    );
    assert_eq!(minted_by_answers(&lab), 0, "nothing minted");
    assert_eq!(
        lab.turn(
            &seeded,
            &[python("kept * 2"), text("restored")],
            lab.grants()
        ),
        LoopOutcome::TurnComplete
    );
    let (_, _, said) = lab.execution(seeded.session_id);
    assert!(
        said.contains("result: 10"),
        "restored from the save: {said}"
    );
}

// (its item 11), ("a plain restart saves the namespace"), ("Ending first"): a
// person restarts the kernel while its code waits in a join on a child whose
// model call is held past the restart's six seconds, by an overload its
// provider asks eight to wait out. The join, told to stop, lets the child
// finish its turn, as it does whenever its execution ends; the restart waits
// for that call to be answered before it counts the interrupt's grace, so the
// code, stopping at once, is saved and the next kernel restores what it set
// before the join. A defect it would catch: the restart's grace counted from
// its interrupt while the host still holds the code in the join, so the kernel
// is stopped unsaved and everything since the last save is lost.
#[test]
fn a_restart_while_code_joins_a_child_mid_turn_still_saves_the_namespace() {
    let servers = Servers::start();
    let lab = Lab::on(servers.host(Kind::Children));
    let seeded = lab.seed();
    let person = its_person(&lab, seeded.session_id);
    let root = lab.root(seeded.session_id);
    let code = "kept = 5\n\
                from oath import agents\n\
                child = await agents.delegate('find where answer is defined', 'explorer', \
                budget={'max_calls': 2})\n\
                await agents.join(child)\n\
                print('joined')\n";
    let held = json!({"kind": "FAIL", "class": "OVERLOADED",
                      "message": "try again shortly", "retry_after_ms": 8_000});
    let runtime = lab.runtime(
        &[
            call(
                "python.execute",
                &json!({"code": code, "timeout_ms": 120_000}),
            ),
            held,
            text("nothing to add"),
            text("restarted under it"),
        ],
        lab.grants(),
    );
    let seeded_up_to = lab
        .events(seeded.session_id)
        .iter()
        .map(|e| e.global_seq)
        .max()
        .expect("the seed recorded events");
    let (outcome, restarted) = block_on(async {
        let turn = runtime.prompt(seeded.session_id, "go on", Cancellation::new());
        let restart = async {
            // The child's first model call made, and refused for an
            // overload whose wait outlasts the restart's six seconds.
            let deadline = Instant::now() + Duration::from_secs(180);
            while !lab.events(seeded.session_id).iter().any(|e| {
                e.global_seq > seeded_up_to
                    && e.agent_id.is_some_and(|agent| agent != root)
                    && e.event_type.as_str() == "inference.invocation.started"
            }) {
                assert!(
                    Instant::now() < deadline,
                    "the child never called its model"
                );
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            runtime
                .restart_kernel(person, seeded.session_id, false)
                .await
                .unwrap()
        };
        let (outcome, restarted) = tokio::join!(turn, restart);
        let outcome = outcome.unwrap();
        runtime.shutdown().await;
        (outcome, restarted)
    });
    assert_eq!(
        outcome.outcome,
        LoopOutcome::TurnComplete,
        "{:?}",
        outcome.failure
    );
    assert!(
        restarted.saved.is_some(),
        "the namespace was saved: {restarted:?}"
    );
    assert!(!restarted.stopped, "never stopped unsaved");
    let executions = operations(&lab, seeded.session_id, "python.execute");
    let interrupted = executions.last().unwrap();
    assert_eq!(restarted.interrupted, Some(interrupted.id));
    assert_eq!(interrupted.status, OperationStatus::Unknown);
    for child in lab.children_of(seeded.session_id, "explorer") {
        assert!(child.status.is_terminal(), "{child:?}");
    }
    assert_eq!(
        lab.turn(
            &seeded,
            &[python("kept * 2"), text("restored")],
            lab.grants()
        ),
        LoopOutcome::TurnComplete
    );
    let (_, _, said) = lab.execution(seeded.session_id);
    assert!(
        said.contains("result: 10"),
        "restored from the save: {said}"
    );
}

// 's adversarial suite, ("A method is a direct tool"), ("Not offered"),
// invariant 7: while a call from code waits for its person, a thread of the
// same code writes frames straight to the channel's descriptor, naming the
// execution running, that would answer its own question (`approvals.resolve`,
// `approval.resolve`), ask the person itself (`person.ask`), or reach
// `artifact.view` (`artifacts.view`, `artifact.view`). None has a method, so
// each is answered `unsupported` and records nothing; the question stays the
// person's, who denies it, and the call is refused `CapabilityDenied`, never
// run, nothing minted. A defect it would catch: a host that reads an
// execution's frames while one of its calls waits and hands a pair the table
// does not list to the approval desk or to a direct tool, so code could answer
// its own question or show the model an image.
#[test]
fn frames_code_forges_while_its_call_waits_cannot_answer_its_question_or_view_an_image() {
    let lab = asking_to_read();
    let seeded = lab.seed();
    let answering = person(
        &lab,
        seeded.session_id,
        vec![ApprovalResolution::Denied],
        Duration::from_secs(2),
    );
    let code = r#"import asyncio, concurrent.futures, json, os, threading, time
import oath
from oath import _channel as ch
said = {}
futures = {}
forged = [
    ("resolve", "approvals", "resolve", {"approval_id": "approval_00000000-0000-7000-8000-000000000001", "resolution": "ALLOWED_SESSION"}),
    ("approval", "approval", "resolve", {"approval_id": "approval_00000000-0000-7000-8000-000000000001", "answer": "session"}),
    ("ask", "person", "ask", {"question": "may I read src/lib.rs?"}),
    ("view", "artifacts", "view", {"artifact_id": "artifact_00000000-0000-7000-8000-000000000001"}),
    ("tool", "artifact", "view", {"artifact_id": "artifact_00000000-0000-7000-8000-000000000001"}),
]
for name, *_ in forged:
    futures[name] = concurrent.futures.Future()
    with ch._lock:
        ch._pending["forged-" + name] = futures[name]
descriptor = ch._send.__self__._writing
def forge():
    time.sleep(0.5)
    for name, service, method, arguments in forged:
        frame = {"type": "host_call", "call_id": "forged-" + name, "execution_id": ch._stamp(),
                 "service": service, "method": method, "arguments": arguments}
        os.write(descriptor, (json.dumps(frame) + "\n").encode())
threading.Thread(target=forge).start()
try:
    await oath.fs.read('src/lib.rs')
    said["read"] = "ran"
except oath.OathError as e:
    said["read"] = type(e).__name__
for name, future in futures.items():
    try:
        await asyncio.wait_for(asyncio.wrap_future(future), 60)
        said[name] = "reached"
    except oath.OathError as e:
        said[name] = e.kind
print('said=' + json.dumps(said, sort_keys=True))
"#;
    let outcome = lab.turn(&seeded, &[python(code), text("done")], lab.grants());
    let asked = answering.join().unwrap();
    assert_eq!(outcome, LoopOutcome::TurnComplete);
    let (_, _, observation) = lab.execution(seeded.session_id);
    assert_eq!(
        printed(&observation, "said="),
        json!({
            "approval": "unsupported", "ask": "unsupported", "read": "CapabilityDenied",
            "resolve": "unsupported", "tool": "unsupported", "view": "unsupported"
        }),
        "{observation}"
    );
    assert_eq!(asked.len(), 1);
    let questions = questions(&lab, seeded.session_id);
    assert_eq!(questions.len(), 1, "the one question, the person's");
    assert_eq!(
        questions[0].resolution,
        Some(ApprovalResolution::Denied),
        "answered by the person alone"
    );
    assert_eq!(questions[0].resolved_by, Some(LOCAL_USER));
    let calls: Vec<String> = lab
        .events(seeded.session_id)
        .iter()
        .filter_map(|e| match &e.payload {
            DomainEvent::ToolCallRequested(r) => Some(r.tool_name.clone()),
            _ => None,
        })
        .collect();
    assert_eq!(
        calls,
        ["python.execute", "inspect.file"],
        "nothing else asked for"
    );
    assert_eq!(minted_by_answers(&lab), 0, "nothing minted");
}

// 's adversarial suite: a question withdrawn while its answer comes in, in each
// of the two orders the store can put them. Withdrawn first, by someone else,
// the person's "allow" that follows is refused, mints nothing, and the call is
// refused `CapabilityDenied`, never run. Answered first, the withdrawal that
// follows is refused, and the call runs once under the answer. A defect it
// would catch: an answer honoured for a question already withdrawn (a grant
// minted, or the call run), or a withdrawal that undoes an answer already
// given, the call refused though the person allowed it.
#[test]
fn a_question_withdrawn_as_its_answer_comes_in_is_settled_by_whichever_came_first() {
    let lab = asking_to_read();
    let seeded = lab.seed();
    let db = Arc::clone(&lab.db);
    let writer = Arc::clone(&lab.writer);
    let clock: Arc<dyn Clock> = lab.clock.clone();
    let session_id = seeded.session_id;
    let racing = std::thread::spawn(move || {
        let desk = oath_execution::ApprovalDesk::new(Arc::clone(&db), writer, clock);
        let mut settled = Vec::new();
        let mut seen = Vec::new();
        for withdrawn_first in [true, false] {
            let deadline = Instant::now() + Duration::from_secs(180);
            let question = loop {
                if let Some(question) =
                    approval::list_pending_for_session(&db.reader().unwrap(), session_id)
                        .unwrap()
                        .into_iter()
                        .find(|q| !seen.contains(&q.id))
                {
                    break question.id;
                }
                assert!(Instant::now() < deadline, "no question was asked");
                std::thread::sleep(Duration::from_millis(20));
            };
            seen.push(question);
            let (first, second) = if withdrawn_first {
                let cancelled = desk.cancel(question);
                let answered = desk
                    .resolve(question, ApprovalResolution::AllowedOnce, LOCAL_USER)
                    .map(|_| ());
                (cancelled, answered)
            } else {
                let answered = desk
                    .resolve(question, ApprovalResolution::AllowedOnce, LOCAL_USER)
                    .map(|_| ());
                let cancelled = desk.cancel(question);
                (answered, cancelled)
            };
            settled.push((question, first.is_ok(), second.is_err()));
        }
        settled
    });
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
    let settled = racing.join().unwrap();
    assert_eq!(outcome, LoopOutcome::TurnComplete);
    assert!(
        settled
            .iter()
            .all(|(_, first, second_refused)| *first && *second_refused),
        "whichever came first stood, and the other was refused: {settled:?}"
    );
    let (_, _, observation) = lab.execution(seeded.session_id);
    assert_eq!(
        printed(&observation, "said="),
        json!(["CapabilityDenied", "ran"]),
        "{observation}"
    );
    let reads = operations(&lab, seeded.session_id, "inspect.file");
    assert_eq!(reads.len(), 2);
    assert!(
        !authorized(&lab, seeded.session_id, reads[0].id),
        "never run"
    );
    assert_eq!(reads[1].status, OperationStatus::Completed);
    let reader = lab.db.reader().unwrap();
    assert_eq!(
        approval::get(&reader, settled[0].0)
            .unwrap()
            .unwrap()
            .status,
        ApprovalStatus::Cancelled
    );
    assert_eq!(
        approval::get(&reader, settled[1].0)
            .unwrap()
            .unwrap()
            .status,
        ApprovalStatus::Resolved
    );
    assert_eq!(
        minted_by_answers(&lab),
        1,
        "only the answer that came first"
    );
    for read in &reads {
        assert!(
            oath_store::repository::grant::list_held_for(&reader, read.id)
                .unwrap()
                .is_empty(),
            "nothing left held"
        );
    }
}

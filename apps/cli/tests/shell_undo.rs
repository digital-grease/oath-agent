//! Undo in the shell, against a real daemon on a real socket: `:undo` prints
//! the host's plan and `:restore` makes the plan the shell printed, at its
//! digest, and no plan it has not printed; after a restore the shell attaches
//! to the session the conversation continues in, the fork after an undo and the
//! original after a redo, its replay that session's history; a span that
//! changed paths says so, and a directory left out of the folder's restore
//! points is named once, with its line.

use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use oath_core::ids::SessionId;
use oath_protocol::client::Client;
use oath_protocol::command::{Request, Response, SessionCreateParams, SessionRestorePointsParams};
use oath_protocol::dto::RestorePointListing;
use serde_json::json;
use tokio::io::AsyncWriteExt as _;

use crate::acp::Host;

const WAIT: Duration = Duration::from_secs(60);

/// A renderer that keeps what the shell drew.
#[derive(Debug, Clone, Default)]
struct Drawn(Arc<Mutex<Vec<String>>>);

impl oath_tui::Renderer for Drawn {
    fn line(&mut self, text: &str) {
        self.0.lock().unwrap().push(text.to_owned());
    }
}

impl Drawn {
    fn lines(&self) -> Vec<String> {
        self.0.lock().unwrap().clone()
    }

    fn text(&self) -> String {
        self.lines().join("\n")
    }

    /// How many lines hold `wanted`.
    fn count(&self, wanted: &str) -> usize {
        self.lines()
            .iter()
            .filter(|line| line.contains(wanted))
            .count()
    }

    /// Wait until a line after the first `after` holds `wanted`.
    async fn until_after(&self, after: usize, wanted: &str) {
        let deadline = tokio::time::Instant::now() + WAIT;
        while !self
            .lines()
            .iter()
            .skip(after)
            .any(|line| line.contains(wanted))
        {
            assert!(
                tokio::time::Instant::now() < deadline,
                "waited for {wanted:?} after line {after}:\n{}",
                self.text()
            );
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    }

    /// Wait until `times` lines hold `wanted`.
    async fn until(&self, wanted: &str, times: usize) {
        let deadline = tokio::time::Instant::now() + WAIT;
        while self.count(wanted) < times {
            assert!(
                tokio::time::Instant::now() < deadline,
                "waited for {times} of {wanted:?}:\n{}",
                self.text()
            );
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    }
}

/// A turn that makes `path` holding `content`, then answers `said`.
fn making(path: &str, content: &str, said: &str) -> [serde_json::Value; 2] {
    [
        json!({ "kind": "RESPOND", "finish_reason": "TOOL_CALL",
                "items": [{ "kind": "TOOL_CALL", "call_id": "1", "name": "patch",
                            "arguments": json!({ "path": path, "operations": [
                                { "op": "CREATE_FILE", "content": content }] }).to_string() }] }),
        json!({ "kind": "RESPOND", "finish_reason": "STOP",
                "items": [{ "kind": "ASSISTANT_TEXT", "text": said }] }),
    ]
}

async fn session(person: &Client, folder: &Path) -> SessionId {
    let Response::SessionCreate(created) = person
        .call(Request::SessionCreate(SessionCreateParams {
            principal_id: None,
            objective: "undo in the shell".into(),
            workspace: Some(folder.to_str().unwrap().to_owned()),
        }))
        .await
        .unwrap()
    else {
        panic!("not a session")
    };
    created.session.session_id
}

async fn listing(person: &Client, session_id: SessionId) -> RestorePointListing {
    match person
        .call(Request::SessionRestorePoints(SessionRestorePointsParams {
            session_id,
        }))
        .await
        .unwrap()
    {
        Response::SessionRestorePoints(listing) => *listing,
        other => panic!("{other:?}"),
    }
}

/// The shell on `session_id`, typed into through the writer answered.
fn shell(
    person: Client,
    events: oath_protocol::client::EventStream,
    session_id: SessionId,
    drawn: &Drawn,
) -> (
    tokio::io::DuplexStream,
    tokio::task::JoinHandle<oath_tui::ShellOutcome>,
) {
    let (typing, keyboard) = tokio::io::duplex(4096);
    let mut renderer = drawn.clone();
    let running = tokio::spawn(async move {
        oath_tui::Shell::new(Arc::new(person), session_id)
            .run(events, keyboard, &mut renderer, None)
            .await
            .unwrap()
    });
    (typing, running)
}

// `:restore` makes only the plan the shell printed last, at its digest: with
// none printed it restores nothing; a plan printed and then made stale by the
// person's edit is refused by the host rather than planned again, and once
// refused is no longer the shell's to make; a plan asked for anew, whether or
// not it is printed, leaves nothing to make until it is; and a plan printed
// anew is made. After an undo the shell attaches to the fork and says so, its
// replay the fork's history, the undone turn gone from it, and hands the fork's
// position back; a shell on the archived original is told where its
// conversation continues and asks a redo of it; after a redo the shell attaches
// to the original, the turn back in its replay. A span that changed a path says
// so, with `:undo`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_shell_restores_only_the_plan_it_printed() {
    let [a, b] = making("made.txt", "made\n", "made it");
    let [c, d] = making("second.txt", "second\n", "made the second");
    let script = json!({ "turns": [a, b, c, d] }).to_string();
    let host = Host::start_with_undo(&script, crate::acp::undo_settings()).await;
    let folder = host.folder("shell-undo", false).await;
    let (person, events) = host.person().await;
    let (checking, _) = host.person().await;
    let original = session(&person, &folder).await;
    let drawn = Drawn::default();
    let (mut typing, running) = shell(person, events, original, &drawn);
    const UNPRINTED: &str = "nothing was restored: `:undo`";
    const PRINTED: &str = "which makes this plan, at";

    typing.write_all(b"make the file\n").await.unwrap();
    drawn.until("made it", 1).await;
    drawn
        .until("this turn changed 1 path in the folder", 1)
        .await;
    typing.write_all(b"and a second\n").await.unwrap();
    drawn.until("made the second", 1).await;
    let second = folder.join("second.txt");
    assert!(second.exists());

    // Nothing printed, nothing made.
    typing.write_all(b":restore\n").await.unwrap();
    drawn.until(UNPRINTED, 1).await;

    // A plan asked for as the turn ends, before its span's close, which
    // the shell asks for again until the close lets the host plan it; then
    // the folder changed: refused, never planned anew.
    typing.write_all(b":undo\n").await.unwrap();
    drawn.until(PRINTED, 1).await;
    drawn
        .until("this turn changed 1 path in the folder", 2)
        .await;
    assert!(drawn.text().contains("`:undo`"), "{}", drawn.text());
    assert!(drawn.text().contains("second.txt"), "{}", drawn.text());
    std::fs::write(&second, "the person's\n").unwrap();
    typing.write_all(b":restore\n").await.unwrap();
    drawn.until("(nothing was restored: ", 2).await;
    assert_eq!(
        std::fs::read_to_string(&second).unwrap(),
        "the person's\n",
        "a stale plan writes nothing"
    );
    assert!(listing(&checking, original).await.restores.is_empty());
    // Refused, it is no longer the shell's to make.
    std::fs::write(&second, "second\n").unwrap();
    typing.write_all(b":restore\n").await.unwrap();
    drawn.until(UNPRINTED, 2).await;

    // A plan asked for that is not printed leaves nothing to make, and its
    // turn's name is said revealed.
    typing.write_all(b":undo\n").await.unwrap();
    drawn.until(PRINTED, 2).await;
    typing
        .write_all(":undo #9\u{202E}\n".as_bytes())
        .await
        .unwrap();
    drawn.until("no listed turn is named #9\\u{202E}", 1).await;
    assert!(!drawn.text().contains('\u{202E}'), "{}", drawn.text());
    typing.write_all(b":restore\n").await.unwrap();
    drawn.until(UNPRINTED, 3).await;
    // Nor does one asked for and not yet printed.
    typing.write_all(b":undo\n").await.unwrap();
    drawn.until(PRINTED, 3).await;
    typing.write_all(b":undo\n:restore\n").await.unwrap();
    drawn.until(UNPRINTED, 4).await;
    drawn.until(PRINTED, 4).await;
    assert!(second.exists(), "nothing was restored");

    // Printed anew and made: the shell goes to the fork.
    let before_restore = drawn.lines().len();
    typing.write_all(b":restore\n").await.unwrap();
    drawn.until("the shell is attached to it now", 1).await;
    drawn
        .until_after(before_restore, "(caught up; what follows is live)")
        .await;
    assert!(!second.exists(), "the undone turn's file is gone");
    assert!(folder.join("made.txt").exists(), "the kept turn's stays");
    let fork = listing(&checking, original)
        .await
        .continued_in
        .expect("the conversation continues in a fork");
    let lines = drawn.lines();
    let attached = lines
        .iter()
        .position(|line| line.contains("the shell is attached to it now"))
        .unwrap();
    assert!(attached > before_restore);
    assert!(
        lines[attached].contains(&format!("continues in session {fork}")),
        "{}",
        lines[attached]
    );
    assert!(lines[attached].contains("without the undone turns"));
    let replay = &lines[attached..];
    assert!(
        replay
            .iter()
            .any(|line| line.contains(&format!("session   {fork}"))),
        "the fork's snapshot: {replay:?}"
    );
    assert!(
        replay.iter().any(|line| line == "> make the file"),
        "the kept turn is in the fork's history: {replay:?}"
    );
    assert!(
        !replay.iter().any(|line| line == "> and a second"),
        "the undone turn is not: {replay:?}"
    );
    drop(typing);
    let outcome = tokio::time::timeout(WAIT, running).await.unwrap().unwrap();
    assert_eq!(
        outcome.session_id, fork,
        "the position handed back is the fork's"
    );

    // A shell on the archived original is told where its conversation
    // continues, and asks a redo of that session.
    let (person, events) = host.person().await;
    let drawn = Drawn::default();
    let (mut typing, running) = shell(person, events, original, &drawn);
    drawn
        .until(&format!("its conversation continues in session {fork}"), 1)
        .await;
    typing.write_all(b":redo\n").await.unwrap();
    drawn.until(PRINTED, 1).await;
    assert!(
        drawn.text().contains(&format!(
            "continues in session {fork}; the redo is asked of it"
        )),
        "{}",
        drawn.text()
    );
    typing.write_all(b":quit\n").await.unwrap();
    let _ = tokio::time::timeout(WAIT, running).await.unwrap().unwrap();

    // A redo, printed and made from the fork, brings the original back, and
    // the shell with it.
    let (person, events) = host.person().await;
    let drawn = Drawn::default();
    let (mut typing, running) = shell(person, events, fork, &drawn);
    typing.write_all(b":redo\n").await.unwrap();
    drawn.until(PRINTED, 1).await;
    let before_redo = drawn.lines().len();
    typing.write_all(b":restore\n").await.unwrap();
    drawn.until("which the redo brought back", 1).await;
    drawn
        .until_after(before_redo, "(caught up; what follows is live)")
        .await;
    assert!(second.exists(), "the redo put the file back");
    let lines = drawn.lines();
    let back = lines
        .iter()
        .position(|line| line.contains("which the redo brought back"))
        .unwrap();
    assert!(
        lines[back].contains(&format!("continues in session {original}")),
        "{}",
        lines[back]
    );
    let replay = &lines[back..];
    assert!(
        replay.iter().any(|line| line == "> and a second"),
        "the original's history has the turn again: {replay:?}"
    );
    assert!(
        listing(&checking, original).await.continued_in.is_none(),
        "the original is the conversation again"
    );
    drop(typing);
    let outcome = tokio::time::timeout(WAIT, running).await.unwrap().unwrap();
    assert_eq!(
        outcome.session_id, original,
        "the position handed back is the original's"
    );
    host.stop().await;
}

// A turn's restore point that leaves out a large directory Git ignores is said
// as the turn begins, the directory named with the `[undo]` line that would
// keep it, and named once in a run, however many turns leave it out.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_directory_left_out_is_named_once_with_the_line_that_keeps_it() {
    let answer = |said: &str| {
        json!({ "kind": "RESPOND", "finish_reason": "STOP",
                "items": [{ "kind": "ASSISTANT_TEXT", "text": said }] })
    };
    let script = json!({ "turns": [answer("first"), answer("second")] }).to_string();
    let mut settings = crate::acp::undo_settings();
    settings.bounds.ignored_directory_entries = 2;
    let host = Host::start_with_undo(&script, settings).await;
    let folder = host.folder("left-out", false).await;
    let git = std::process::Command::new("git")
        .args(["init", "-q"])
        .current_dir(&folder)
        .status()
        .unwrap();
    assert!(git.success());
    std::fs::write(folder.join(".gitignore"), "big/\n").unwrap();
    std::fs::create_dir(folder.join("big")).unwrap();
    for n in 0..3 {
        std::fs::write(folder.join(format!("big/{n}.o")), "built\n").unwrap();
    }
    let (person, events) = host.person().await;
    let original = session(&person, &folder).await;
    let drawn = Drawn::default();
    let (mut typing, running) = shell(person, events, original, &drawn);

    typing.write_all(b"look around\n").await.unwrap();
    drawn.until("< first", 1).await;
    drawn
        .until("big is left out of this folder's restore points", 1)
        .await;
    assert!(
        drawn.text().contains("include = [\"big/\"]"),
        "{}",
        drawn.text()
    );
    typing.write_all(b"and again\n").await.unwrap();
    drawn.until("< second", 1).await;
    // Asked after the second turn's restore point was shown, so its own
    // look at what is left out has been answered by then.
    typing.write_all(b":undo list\n").await.unwrap();
    drawn.until("undo reaches back to", 1).await;
    drop(typing);
    let _ = tokio::time::timeout(WAIT, running).await.unwrap().unwrap();
    assert_eq!(
        drawn.count("big is left out of this folder's restore points"),
        1,
        "named once: {}",
        drawn.text()
    );
    host.stop().await;
}

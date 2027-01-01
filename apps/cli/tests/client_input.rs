//! The full-screen client's input through a pseudo-terminal, the installed
//! executable at its other end: a bracketed paste and lines added by Alt-Enter
//! and Ctrl-J each one prompt; a prompt composed in the person's editor sent
//! once and an empty one nothing, the screen taken again; the history kept
//! across clients in a file of the person's alone, and none kept with `[shell]
//! history = 0`; a changed file opened in the person's editor at its line and a
//! path outside the folder refused; Ctrl-C clearing, cancelling and leaving;
//! Ctrl-Z giving the screen back and taking it again; Ctrl-C twice leaving with
//! the output kept. The screens themselves are held by `oath-tui`'s
//! `TestBackend` tests; the lab and the terminal are `client`'s.

use std::os::unix::fs::PermissionsExt as _;
use std::path::Path;
use std::time::{Duration, Instant};

use crate::client::{ALTERNATE, Lab, NORMAL, PATIENCE, Terminal, count, printing_on_exit};

/// The client opened in the lab's folder, waiting for its first prompt.
///
/// What a test waits for is one word: the terminal is written only the
/// cells that changed, so two words can arrive apart.
fn opened(lab: &Lab, command: std::process::Command, rows: u16) -> Terminal {
    let terminal = Terminal::open(command, 80, rows);
    terminal.wait_for(ALTERNATE, 1);
    terminal.wait_for(b"first", 1);
    let _ = lab;
    terminal
}

/// `:quit`, and the client left with the terminal given back.
fn quit(terminal: &mut Terminal) {
    terminal.type_in(b":quit\r");
    let (status, after) = terminal.wait();
    assert!(status.success(), "{status}\n{}", terminal.text());
    terminal.given_back(&after, true);
}

/// A script standing in for the person's editor: it writes its arguments
/// to `args` and runs `then` on the file it was given, as `$1`.
fn editor(lab: &Lab, name: &str, then: &str) -> std::path::PathBuf {
    let script = lab.path(name);
    let args = lab.path(&format!("{name}.args"));
    std::fs::write(
        &script,
        format!(
            "#!/bin/sh\nprintf '%s\\n' \"$@\" > '{}'\n{then}\n",
            args.display()
        ),
    )
    .unwrap();
    std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
    script
}

fn wait_until(what: &str, terminal: &Terminal, done: impl Fn() -> bool) {
    let deadline = Instant::now() + PATIENCE;
    while !done() {
        assert!(Instant::now() < deadline, "{what}:\n{}", terminal.text());
        std::thread::sleep(Duration::from_millis(20));
    }
}

// A bracketed paste of ten lines is one prompt holding all ten, never sent by
// its own line breaks; Alt-Enter and Ctrl-J add a line and Enter sends all of
// them.
#[test]
fn a_paste_and_added_lines_are_each_one_prompt() {
    let lab = Lab::new();
    printing_on_exit(&lab);
    let _daemon = lab.daemon();
    let mut terminal = opened(&lab, lab.command(&[], true), 40);
    let block: Vec<String> = (1..=10).map(|n| format!("pasted line {n}")).collect();
    // A terminal writes a paste's line breaks as carriage returns.
    terminal.type_in(format!("\x1b[200~{}\x1b[201~", block.join("\r")).as_bytes());
    terminal.type_in(b"\r");
    terminal.wait_for(b"fixed", 1);
    terminal.type_in(b"first\x1b\rsecond\nthird\r");
    terminal.wait_for(b"again", 1);
    quit(&mut terminal);
    let printed = terminal.printed_after();
    assert!(printed.contains("› pasted line 1\r\n"), "{printed}");
    for line in &block[1..] {
        assert!(
            printed.contains(&format!("\n{line}\r")),
            "{line}: {printed}"
        );
        assert!(!printed.contains(&format!("› {line}")), "{line}: {printed}");
    }
    assert!(printed.contains("› first\r\nsecond\r\nthird"), "{printed}");
    // Two prompts, however many lines each held.
    assert_eq!(printed.matches("\n› ").count(), 2, "{printed}");
}

// `:edit` leaves the screen for the person's editor, `$VISUAL` here before
// `$EDITOR`, on a file holding the buffer; what it saved is sent once and the
// screen drawn again; Ctrl-X Ctrl-E on a file the editor empties sends nothing;
// the files are removed.
#[test]
fn a_prompt_composed_in_the_editor_is_sent_once_and_an_empty_one_sends_nothing() {
    let lab = Lab::new();
    printing_on_exit(&lab);
    let _daemon = lab.daemon();
    let count_file = lab.path("compose.count");
    let script = editor(
        &lab,
        "compose",
        &format!(
            "n=$(cat '{0}' 2>/dev/null || echo 0); n=$((n+1)); echo $n > '{0}'\n\
             if [ \"$n\" = 1 ]; then printf 'composed in the editor\\n' > \"$1\"; \
             else cat \"$1\" > '{1}'; : > \"$1\"; fi",
            count_file.display(),
            lab.path("compose.held").display()
        ),
    );
    // `$VISUAL` before `$EDITOR`.
    let mut command = lab.command(&[], true);
    command.env("VISUAL", &script).env("EDITOR", "false");
    let mut terminal = opened(&lab, command, 24);
    terminal.type_in(b":edit\r");
    terminal.wait_for(b"fixed", 1);
    // The screen given back for the editor and taken again after it.
    assert!(count(&terminal.seen(), NORMAL) >= 1);
    assert!(count(&terminal.seen(), ALTERNATE) >= 2);
    terminal.type_in(b"a draft\x18\x05");
    terminal.wait_for(b"empty", 1);
    assert!(count(&terminal.seen(), ALTERNATE) >= 3);
    // The editor was given the buffer.
    assert_eq!(
        std::fs::read_to_string(lab.path("compose.held")).unwrap(),
        "a draft"
    );
    let args = std::fs::read_to_string(lab.path("compose.args")).unwrap();
    let file = Path::new(args.trim());
    assert!(file.starts_with(lab.path("run/oath")), "{args}");
    assert!(!file.exists());
    let left: Vec<_> = std::fs::read_dir(lab.path("run/oath"))
        .unwrap()
        .filter_map(Result::ok)
        .filter(|entry| entry.file_name().to_string_lossy().starts_with("prompt-"))
        .collect();
    assert!(left.is_empty(), "{left:?}");
    quit(&mut terminal);
    let printed = terminal.printed_after();
    assert!(printed.contains("› composed in the editor"), "{printed}");
    // Sent once: one prompt, one answer.
    assert_eq!(printed.matches("› ").count(), 1, "{printed}");
    assert_eq!(
        printed.matches("the build is fixed").count(),
        1,
        "{printed}"
    );
}

// What a person types while their editor closes, their window resized
// meanwhile, is taken as the client takes the terminal back, not at the next
// key after it.
#[test]
fn keys_typed_before_the_client_has_the_terminal_back_are_taken_at_once() {
    let lab = Lab::new();
    let _daemon = lab.daemon();
    let (begun, end) = (lab.path("typed.begun"), lab.path("typed.end"));
    // The terminal as an editor holds it, so that Enter is the byte it is.
    let script = editor(
        &lab,
        "typed",
        &format!(
            "had=$(stty -g); stty raw -echo; : > '{}'; while [ ! -e '{}' ]; do sleep 0.02; done; \
             : > \"$1\"; stty \"$had\"",
            begun.display(),
            end.display()
        ),
    );
    let mut command = lab.command(&[], true);
    command.env("VISUAL", &script);
    let mut terminal = opened(&lab, command, 24);
    terminal.type_in(b"a draft\x18\x05");
    wait_until("the editor never ran", &terminal, || begun.exists());
    terminal.type_in(b":quit\r");
    terminal.resize(100, 30);
    std::fs::write(&end, "").unwrap();
    let (status, after) = terminal.wait();
    assert!(status.success(), "{status}\n{}", terminal.text());
    terminal.given_back(&after, true);
}

// The history survives the client, kept in
// `$XDG_STATE_HOME/oath/shell_history`, `0600` in a directory `0700`; the next
// client's Up walks it; `[shell] history = 0` keeps none.
#[test]
fn the_history_is_kept_across_two_clients_and_history_zero_keeps_none() {
    let lab = Lab::new();
    let _daemon = lab.daemon();
    let file = lab.path("state/oath/shell_history");
    let mut first = opened(&lab, lab.command(&[], true), 24);
    first.type_in(b"fix the build\r");
    first.wait_for(b"fixed", 1);
    quit(&mut first);
    let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode(&file), 0o600);
    assert_eq!(mode(file.parent().unwrap()), 0o700);
    let kept = std::fs::read_to_string(&file).unwrap();
    assert_eq!(kept, "\"fix the build\"\n\":quit\"\n");

    // The second client opens the session, its recap first.
    let mut second = Terminal::open(lab.command(&[], true), 80, 24);
    second.wait_for(ALTERNATE, 1);
    second.wait_for(b"fixed", 1);
    // Up twice: `:quit`, then the prompt, sent again.
    second.type_in(b"\x1b[A\x1b[A\r");
    second.wait_for(b"again", 1);
    quit(&mut second);
    let kept = std::fs::read_to_string(&file).unwrap();
    assert_eq!(
        kept,
        "\"fix the build\"\n\":quit\"\n\"fix the build\"\n\":quit\"\n"
    );

    std::fs::write(
        lab.path("config/oath/config.toml"),
        "schema_version = 1\n[shell]\nhistory = 0\n",
    )
    .unwrap();
    let mut third = Terminal::open(lab.command(&[], true), 80, 24);
    third.wait_for(ALTERNATE, 1);
    third.wait_for(b"again", 1);
    third.type_in(b":sessions\r");
    third.wait_for(b"newest", 1);
    quit(&mut third);
    assert_eq!(std::fs::read_to_string(&file).unwrap(), kept);
}

// `o` on a tool call that changed a file runs the person's editor, `$EDITOR`
// here, with `+12` and the file's absolute path, the first line the change
// touched; a path resolving outside the session's folder is refused, nothing
// run.
#[test]
fn o_opens_a_changed_file_at_its_line_and_a_path_outside_the_folder_is_refused() {
    let lab = Lab::new();
    std::fs::create_dir_all(lab.path("ws/src")).unwrap();
    let lines: String = (1..=20).map(|n| format!("line {n}\n")).collect();
    std::fs::write(lab.path("ws/src/lib.rs"), lines).unwrap();
    std::fs::write(lab.path("outside.txt"), "not the session's").unwrap();
    let patch = serde_json::json!({ "path": "src/lib.rs", "operations": [
        { "op": "REPLACE_RANGE", "first_line": 12, "last_line": 12, "content": "changed\n" }
    ] });
    std::fs::write(
        lab.path("m.json"),
        serde_json::json!({ "turns": [
            { "kind": "RESPOND", "finish_reason": "TOOL_CALL",
              "items": [{ "kind": "TOOL_CALL", "call_id": "1", "name": "patch",
                          "arguments": patch.to_string() }] },
            { "kind": "RESPOND", "finish_reason": "STOP",
              "items": [{ "kind": "ASSISTANT_TEXT", "text": "finished" }] }
        ] })
        .to_string(),
    )
    .unwrap();
    let _daemon = lab.daemon();
    let script = editor(&lab, "open", ":");
    let args = lab.path("open.args");
    let mut command = lab.command(&[], true);
    command.env("EDITOR", &script).env_remove("VISUAL");
    let mut terminal = opened(&lab, command, 40);
    terminal.type_in(b"change line 12\r");
    terminal.wait_for(b"finished", 1);
    // The transcript focused, its messages selected from the end until the
    // call's, which `o` opens.
    terminal.type_in(b"\t");
    for _ in 0..15 {
        terminal.type_in(b"\x1b[Ao");
        std::thread::sleep(Duration::from_millis(200));
        if args.exists() {
            break;
        }
    }
    wait_until("the editor never ran", &terminal, || args.exists());
    let file = std::fs::canonicalize(lab.path("ws/src/lib.rs")).unwrap();
    wait_until("the editor's arguments", &terminal, || {
        std::fs::read_to_string(&args).is_ok_and(|said| said.lines().count() == 2)
    });
    assert_eq!(
        std::fs::read_to_string(&args).unwrap(),
        format!("+12\n{}\n", file.display())
    );
    std::fs::remove_file(&args).unwrap();
    // Back to the input box: Tab, since an Esc and the next key together
    // read as Alt with it.
    terminal.type_in(b"\t");
    // And a link out of the folder; each refused before the `:quit` after
    // it is read, the editor never run (the refusal's words are held by
    // `oath-tui`'s tests: a terminal draws only the cells that changed).
    std::os::unix::fs::symlink(lab.path("outside.txt"), lab.path("ws/out")).unwrap();
    terminal.type_in(b":open ../outside.txt\r:open out:3\r");
    quit(&mut terminal);
    assert!(!args.exists());
    assert!(terminal.text().contains("not"), "{}", terminal.text());
}

// Ctrl-C clears a buffer with text; on an empty one, a turn running, it cancels
// the turn as `:cancel` does; a second within two seconds leaves the client,
// the terminal given back.
#[test]
fn ctrl_c_clears_then_cancels_then_a_second_within_two_seconds_leaves() {
    let lab = Lab::new();
    printing_on_exit(&lab);
    std::fs::write(
        lab.path("m.json"),
        serde_json::json!({ "turns": [
            { "kind": "RESPOND", "finish_reason": "TOOL_CALL",
              "items": [{ "kind": "TOOL_CALL", "call_id": "1", "name": "person.ask",
                          "arguments": serde_json::json!({ "question": "Which branch?" })
                              .to_string() }] }
        ] })
        .to_string(),
    )
    .unwrap();
    let _daemon = lab.daemon();
    let mut terminal = opened(&lab, lab.command(&[], true), 24);
    terminal.type_in(b"pick a branch\r");
    terminal.wait_for(b"Which", 1);
    terminal.type_in(b"half typed\x03");
    terminal.wait_for(b"cleared", 1);
    terminal.type_in(b"\x03\x03");
    let (status, after) = terminal.wait();
    assert!(status.success(), "{status}\n{}", terminal.text());
    terminal.given_back(&after, true);
    let printed = terminal.printed_after();
    assert!(printed.contains("(cancelling the turn)"), "{printed}");
    assert!(!printed.contains("half typed"), "{printed}");
}

// Ctrl-Z gives the screen back and takes it again once continued; Ctrl-C twice
// on an empty buffer leaves the client, the output kept in the scrollback and
// the session going on.
#[test]
fn ctrl_z_gives_the_screen_back_and_ctrl_c_twice_leaves_with_the_output_kept() {
    let lab = Lab::new();
    printing_on_exit(&lab);
    let _daemon = lab.daemon();
    let mut terminal = opened(&lab, lab.command(&[], true), 24);
    terminal.type_in(b"fix the build\r");
    terminal.wait_for(b"fixed", 1);
    // Its answer is drawn before its turn has ended, and leaving a turn that is
    // still running cancels it.
    wait_until("the turn never ended", &terminal, || {
        lab.has(|event| matches!(event, oath_core::event::DomainEvent::TurnCompleted(_)))
    });
    terminal.type_in(b"\x1a");
    terminal.wait_for(NORMAL, 1);
    // A stop a terminal's job control would make, continued; where the
    // process group has no shell to stop it for, the stop is not made.
    terminal.signal(rustix::process::Signal::CONT);
    terminal.wait_for(ALTERNATE, 2);
    terminal.type_in(b"\x03\x03");
    let (status, after) = terminal.wait();
    assert!(status.success(), "{status}\n{}", terminal.text());
    terminal.given_back(&after, true);
    let printed = terminal.printed_after();
    assert!(printed.contains("\nthe build is fixed"), "{printed}");
    assert!(
        printed.contains("for the rest: oath session show session_"),
        "{printed}"
    );
}

// `[shell] open` names the editor, its `{line}` and `{path}` filled; with
// `open_wait = false` it is started and the client goes on, its screen kept.
#[test]
fn shell_open_without_waiting_starts_the_editor_and_keeps_the_screen() {
    let lab = Lab::new();
    std::fs::create_dir_all(lab.path("ws/src")).unwrap();
    std::fs::write(lab.path("ws/src/lib.rs"), "fn main() {}\n").unwrap();
    let script = editor(&lab, "graphical", ":");
    std::fs::write(
        lab.path("config/oath/config.toml"),
        format!(
            "schema_version = 1\n[shell]\nopen = [\"{}\", \"--line={{line}}\", \"{{path}}\"]\n\
             open_wait = false\n",
            script.display()
        ),
    )
    .unwrap();
    let _daemon = lab.daemon();
    let mut command = lab.command(&[], true);
    command.env("EDITOR", "false").env_remove("VISUAL");
    let mut terminal = opened(&lab, command, 24);
    terminal.type_in(b"fix the build\r");
    terminal.wait_for(b"fixed", 1);
    terminal.type_in(b":open src/lib.rs:3\r");
    let args = lab.path("graphical.args");
    wait_until("the editor never ran", &terminal, || {
        std::fs::read_to_string(&args).is_ok_and(|said| said.lines().count() == 2)
    });
    let file = std::fs::canonicalize(lab.path("ws/src/lib.rs")).unwrap();
    assert_eq!(
        std::fs::read_to_string(&args).unwrap(),
        format!("--line=3\n{}\n", file.display())
    );
    // The screen was never given up.
    assert_eq!(count(&terminal.seen(), ALTERNATE), 1);
    assert_eq!(count(&terminal.seen(), NORMAL), 0);
    quit(&mut terminal);
}

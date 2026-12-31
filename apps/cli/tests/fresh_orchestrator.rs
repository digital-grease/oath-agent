//! The full-screen client as Fresh's orchestrator runs it, with no Fresh.
//!
//! Fresh (v0.5.4) runs a terminal coding agent of the person's own in a
//! workspace: "Run Agent… launches claude, codex, opencode, aider or any
//! command you like". So the guide's command, `oath`, runs here in a
//! pseudo-terminal as Fresh's embedded terminal runs it: in the
//! workspace's folder, the pseudo-terminal its controlling terminal, its
//! environment the person's with `FRESH_SESSION` set, as Fresh sets it in
//! its terminals (`fresh --skill`). Fresh's documentation gives no `TERM`
//! and no size, so `TERM=xterm-256color` at 80 by 24 is assumed
//! (**Provisional**). It ends the client as Fresh does: its terminal page says
//! only that a restart terminates running processes, and its plugin API's
//! `signalWindow` names the signals it sends a workspace's process groups, so
//! the client is ended by a hang-up, what the pseudo-terminal closing sends,
//! and then by a terminate. Fresh brings a terminal back by its agent's resume
//! command, else by the command it was started with (its terminal page), so the
//! same command run again reopens the session.

use std::path::{Path, PathBuf};

use crate::client::{ALTERNATE, Terminal, count};

/// The command `guide/editor.md` gives Fresh's Run Agent: the smoke test
/// runs it, and a test and the conformance script hold the guide to it.
pub(crate) const FRESH_COMMAND: &[&str] = &["oath"];

/// The terminal Fresh's documentation does not name, assumed.
const FRESH_TERM: &str = "xterm-256color";

/// The size the smoke test starts at, assumed for the same reason.
const FRESH_SIZE: (u16, u16) = (80, 24);

/// The keys Fresh's terminal keeps for itself while it has the focus, as
/// Fresh v0.5.4 writes them: its default keymap's `global` and `terminal`
/// bindings, which apply with the terminal focused (the keybinding
/// editor's page on contexts), and detach in daemon mode (its terminal and
/// daemon pages). Keyboard capture (`F9`) sends every other key to the
/// program.
pub(crate) const FRESH_KEEPS: &[&str] = &[
    "Ctrl+P",
    "Ctrl+'",
    "Ctrl+;",
    "F10",
    "Alt+F",
    "Alt+E",
    "Alt+V",
    "Alt+S",
    "Alt+G",
    "Alt+H",
    "Alt+X",
    "F6",
    "Ctrl+Space",
    "Ctrl+]",
    "F9",
    "Ctrl+V",
    "Alt+O",
    "Alt+Shift+N",
    "Alt+Shift+P",
    "Ctrl+Shift+D",
];

/// The client's keys Fresh keeps, each reported rather than rebound: Alt-F, a
/// word forward, which Ctrl-Right also is; and Ctrl-V, the clipboard's picture,
/// which Ctrl-X Ctrl-V also attaches.
const CLASHES: &[&str] = &["Alt-F", "Ctrl-V"];

/// A key as Fresh writes it, as the client's table writes it.
fn as_the_client_writes(key: &str) -> String {
    key.replace("Space", " ").replace('+', "-")
}

/// The guide's Fresh command: the first `text` block of its Fresh section.
pub(crate) fn guide_fresh_command(guide: &str) -> Vec<String> {
    let start = guide.find("\n## Fresh").expect("the guide's Fresh section");
    let section = &guide[start..];
    let block = section
        .split("```text\n")
        .nth(1)
        .expect("a text block in the Fresh section");
    let block = &block[..block.find("```").expect("a closed block")];
    block.split_whitespace().map(str::to_owned).collect()
}

fn guide() -> String {
    std::fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("../../guide/editor.md"))
        .unwrap()
}

// The guide's Fresh command is the one the smoke test runs.
#[test]
fn the_guides_fresh_command_is_the_one_the_smoke_test_runs() {
    assert_eq!(guide_fresh_command(&guide()), FRESH_COMMAND);
}

// The client's keys checked against those Fresh's terminal keeps. Every clash
// is one reported, every action a clash takes has another key Fresh passes on,
// and the guide's table of Fresh's keys names each.
#[test]
fn every_client_key_fresh_keeps_is_a_reported_clash_with_another_way() {
    let kept: Vec<String> = FRESH_KEEPS
        .iter()
        .map(|key| as_the_client_writes(key))
        .collect();
    let mut clashes = Vec::new();
    for binding in oath_tui::KEY_BINDINGS {
        let sequences: Vec<String> = binding
            .chords
            .iter()
            .map(|sequence| {
                sequence
                    .iter()
                    .map(oath_tui::client::keys::chord_name)
                    .collect::<Vec<_>>()
                    .join(" ")
            })
            .collect();
        // A sequence is Fresh's when its first key is: the second never
        // reaches the client.
        let (taken, passed): (Vec<&String>, Vec<&String>) = sequences.iter().partition(|keys| {
            kept.iter()
                .any(|key| keys.split(' ').next() == Some(key.as_str()))
        });
        if !taken.is_empty() {
            assert!(
                !passed.is_empty(),
                "{}: every key of it is Fresh's ({taken:?})",
                binding.keys
            );
            clashes.extend(taken.into_iter().cloned());
        }
    }
    clashes.sort();
    clashes.dedup();
    assert_eq!(clashes, CLASHES, "the client's keys Fresh keeps");
    let guide = guide();
    let table = &guide[guide
        .find("### Keys Fresh keeps")
        .expect("the guide's table")..];
    for key in FRESH_KEEPS {
        assert!(
            table.contains(&format!("`{key}`")),
            "{key} not in the guide's table"
        );
    }
}

/// The person's directories, the workspace Fresh's agent runs in, and the
/// model the deployment serves.
struct Workspace {
    dir: crate::scratch::Scratch,
}

impl Workspace {
    fn new(script: &str) -> Self {
        let dir = crate::scratch::tempdir().unwrap();
        let workspace = Self { dir };
        for sub in [
            "home",
            "config/oath/policies",
            "data",
            "state",
            "run",
            "project",
        ] {
            std::fs::create_dir_all(workspace.path(sub)).unwrap();
        }
        std::fs::write(workspace.path("turns.json"), script).unwrap();
        std::fs::write(
            workspace.path("config/oath/models.toml"),
            format!(
                "schema_version = 1\n[models.fake]\nfamily = \"scripted\"\nversion = \"1\"\n\
                 context_limit = 200000\noutput_limit = 8192\ntools = true\n\
                 reasoning = [\"OFF\"]\n[deployments.fake]\nmodel = \"fake\"\n\
                 provider = \"scripted\"\nscript = \"{}\"\n",
                workspace.path("turns.json").display()
            ),
        )
        .unwrap();
        // The person's policy asks before a program runs.
        std::fs::write(
            workspace.path("config/oath/policies/ask.toml"),
            "schema_version = 1\n[[rule]]\neffect = \"require_approval\"\n\
             capability = \"process.exec\"\n",
        )
        .unwrap();
        workspace
    }

    fn path(&self, sub: &str) -> PathBuf {
        std::fs::canonicalize(self.dir.path()).unwrap().join(sub)
    }

    /// The person's environment, this test's own with its directories the
    /// test's and `oath` on its `PATH`: what Fresh's terminal inherits.
    fn environment(&self) -> Vec<(String, String)> {
        let binary = Path::new(env!("CARGO_BIN_EXE_oath")).parent().unwrap();
        let mut environment: Vec<(String, String)> = std::env::vars()
            .filter(|(key, _)| {
                !key.starts_with("XDG_")
                    && !matches!(
                        key.as_str(),
                        "PATH"
                            | "HOME"
                            | "TERM"
                            | "COLORTERM"
                            | "NO_COLOR"
                            | "DBUS_SESSION_BUS_ADDRESS"
                    )
            })
            .collect();
        // The test build's own seams, a person's routing kept.
        for (key, value) in crate::scratch::oath_routed().get_envs() {
            match value {
                Some(value) => environment.push((
                    key.to_string_lossy().into_owned(),
                    value.to_string_lossy().into_owned(),
                )),
                None => environment.retain(|(held, _)| held.as_str() != key),
            }
        }
        for (key, sub) in [
            ("HOME", "home"),
            ("XDG_CONFIG_HOME", "config"),
            ("XDG_DATA_HOME", "data"),
            ("XDG_STATE_HOME", "state"),
            ("XDG_RUNTIME_DIR", "run"),
        ] {
            environment.push((key.to_owned(), self.path(sub).display().to_string()));
        }
        let mut searched = std::ffi::OsString::from(binary);
        searched.push(":");
        searched.push(std::env::var_os("PATH").unwrap_or_default());
        environment.push(("PATH".to_owned(), searched.to_string_lossy().into_owned()));
        environment
    }

    /// The guide's command as Fresh's terminal runs it: in the workspace's
    /// folder, a session leader whose controlling terminal is the
    /// pseudo-terminal, `FRESH_SESSION` and `TERM` set.
    fn agent(&self) -> std::process::Command {
        let (program, arguments) = FRESH_COMMAND.split_first().unwrap();
        let mut command = std::process::Command::new("setsid");
        command
            .arg("-c")
            .arg(program)
            .args(arguments)
            .current_dir(self.path("project"))
            .env_clear()
            .envs(self.environment())
            .env("TERM", FRESH_TERM)
            .env("FRESH_SESSION", "orchestrator");
        command
    }

    /// `oath` with `arguments`, through the daemon the agent started.
    fn oath(&self, arguments: &[&str]) -> std::process::Output {
        let mut command = crate::scratch::oath_routed();
        command
            .args(arguments)
            .current_dir(self.path("project"))
            .env_clear()
            .envs(self.environment())
            .output()
            .unwrap()
    }
}

/// The characters the long answer's lines are made of, one a line, none a
/// letter of the prompt: a terminal is written only the cells that changed,
/// so a line drawn where another was is written whole only when no cell of
/// it is the same.
const LINES: &str = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZcdfghijklnqsuv";

/// The prompt, of letters no line of the answer holds.
const PROMPT: &str = "zebraprompt";

/// The answer's last line.
const LAST: &str = "vvvvvvvvvvvv";

/// A turn that runs a program, which the person's policy asks before; then
/// an answer longer than the screen at either size, its last line [`LAST`].
fn script() -> String {
    let long: String = LINES
        .chars()
        .map(|c| format!("{}\n", c.to_string().repeat(12)))
        .collect();
    serde_json::json!({ "turns": [
        { "kind": "RESPOND", "finish_reason": "TOOL_CALL",
          "items": [{ "kind": "TOOL_CALL", "call_id": "1", "name": "exec",
                      "arguments": serde_json::json!({ "argv": ["true"] }).to_string() }] },
        { "kind": "RESPOND", "finish_reason": "STOP",
          "items": [{ "kind": "ASSISTANT_TEXT", "text": format!("built\n{long}") }] }
    ]})
    .to_string()
}

/// The mouse's wheel turned up once at column 10, row 5, as a terminal
/// reports it to a program that asked for SGR reports, which the client
/// does and Fresh forwards to one that asked.
const WHEEL_UP: &[u8] = b"\x1b[<64;10;5M";

// Fresh's agent, the full-screen client, run as Fresh runs it. It draws its
// first screen, takes a prompt by bytes, answers an approval from the panel and
// shows the answer; after a resize to 120 by 40 it draws at the new size; a
// wheel report scrolls the transcript; ended as Fresh ends it, it gives the
// terminal back and the session's records are whole; and the same command run
// again in the same folder reopens the same session with its recap.
#[test]
fn fresh_runs_the_client_as_its_agent_and_the_same_command_resumes_it() {
    let workspace = Workspace::new(&script());
    // The daemon the agent starts, found by its data directory.
    let _daemon = crate::acp::Started(workspace.path("data/oath"));
    let (columns, rows) = FRESH_SIZE;
    let mut terminal = Terminal::open(workspace.agent(), columns, rows);
    terminal.wait_for(ALTERNATE, 1);
    terminal.wait_for(b"first", 1);

    // A prompt, by bytes, and its command's approval answered from the
    // panel: Ctrl-Q moves there, `o` allows it once.
    terminal.type_in(format!("{PROMPT}\r").as_bytes());
    terminal.wait_for(b"question waiting", 1);
    terminal.type_in(b"\x11o");
    terminal.wait_for(LAST.as_bytes(), 1);
    // Drawn whole, and the prompt's line scrolled out of view.
    std::thread::sleep(std::time::Duration::from_millis(300));
    let prompted = count(&terminal.seen(), PROMPT.as_bytes());

    // A resize to 120 by 40: drawn at the new size, its last row's own.
    terminal.resize(120, 40);
    terminal.wait_for(b"\x1b[40;", 1);

    // The wheel, turned up: the transcript scrolls back to the prompt.
    for _ in 0..20 {
        terminal.type_in(WHEEL_UP);
    }
    terminal.wait_for(PROMPT.as_bytes(), prompted + 1);

    // Ended as the pseudo-terminal closing ends it.
    terminal.signal(rustix::process::Signal::HUP);
    let (_, after) = terminal.wait();
    terminal.given_back(&after, true);
    // Named by the closing line, which the client prints as it leaves
    // whatever `[shell] print_on_exit` says: the session's identity, whose
    // last eight digits are its short form.
    let printed = terminal.printed_after();
    let short = printed
        .split("oath session show ")
        .nth(1)
        .and_then(|rest| rest.split_whitespace().next())
        .and_then(|id| id.get(id.len().saturating_sub(8)..))
        .unwrap_or_else(|| panic!("no session named:\n{printed}"))
        .to_owned();
    drop(terminal);

    // Its records whole, through the daemon the agent started: the prompt
    // its objective, both calls of its turn counted, and the turn ended,
    // not left running by the client's end.
    let shown = workspace.oath(&["session", "show", &short]);
    let shown_text = String::from_utf8_lossy(&shown.stdout);
    assert!(
        shown.status.success(),
        "{shown_text}\n{}",
        String::from_utf8_lossy(&shown.stderr)
    );
    for said in [
        format!("objective {PROMPT}"),
        "none running".to_owned(),
        "over 2 invocation(s)".to_owned(),
    ] {
        assert!(
            shown_text.contains(&said),
            "{said} not recorded:\n{shown_text}"
        );
    }

    // The same command again, as Fresh brings its agent back: the same
    // session, its recap of the last exchange first; then ended by a
    // terminate.
    let mut terminal = Terminal::open(workspace.agent(), columns, rows);
    terminal.wait_for(ALTERNATE, 1);
    terminal.wait_for(short.as_bytes(), 1);
    terminal.wait_for(b"exchange)", 1);
    terminal.wait_for(LAST.as_bytes(), 1);
    terminal.signal(rustix::process::Signal::TERM);
    let (_, after) = terminal.wait();
    terminal.given_back(&after, true);
    let listed = workspace.oath(&["session", "list"]);
    let listed = String::from_utf8_lossy(&listed.stdout);
    assert_eq!(
        listed.matches(&short).count(),
        1,
        "one session, reopened:\n{listed}"
    );
}

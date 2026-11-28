//! The full-screen client through a pseudo-terminal, the installed
//! executable at its other end: raw mode, the alternate screen, mouse reporting
//! and bracketed paste taken and given back on every way out, `:quit`, a
//! hang-up, a terminate, the daemon going away and a panic, the terminal's
//! modes read back with `tcgetattr`; the transcript left in the terminal's
//! scrollback; a copy reaching the terminal as its clipboard escape; a resize;
//! and the line shell for `TERM=dumb` and `--plain`. The screens themselves are
//! held by `oath-tui`'s `TestBackend` tests. Its lab and its terminal are the
//! input's tests' too (`client_input`).

use std::io::{Read as _, Write as _};
use std::os::fd::{AsFd as _, OwnedFd};
use std::path::PathBuf;
use std::process::{Command, ExitStatus, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use base64::Engine as _;
use rustix::termios::{InputModes, LocalModes, Termios};

/// The escapes that take the terminal, and those that give it back.
pub(crate) const ALTERNATE: &[u8] = b"\x1b[?1049h";
pub(crate) const NORMAL: &[u8] = b"\x1b[?1049l";
const PASTE_OFF: &[u8] = b"\x1b[?2004l";
const PASTE_ON: &[u8] = b"\x1b[?2004h";
const MOUSE_ON: &[u8] = b"\x1b[?1000h";
const MOUSE_OFF: &[u8] = b"\x1b[?1000l";
const CURSOR_SHOWN: &[u8] = b"\x1b[?25h";
/// Mouse reporting of the pointer's every motion, which the client never
/// asks for.
const MOUSE_MOTION: &[u8] = b"\x1b[?1003h";
/// A colour of the sixteen, as crossterm writes one.
const COLOURED: &[u8] = b"\x1b[38;5;";

/// How long a step may take before the test fails.
pub(crate) const PATIENCE: Duration = Duration::from_secs(60);

const SCRIPT: &str = r#"{
  "turns": [
    { "kind": "RESPOND", "finish_reason": "STOP",
      "items": [{ "kind": "ASSISTANT_TEXT", "text": "the build is fixed" }] },
    { "kind": "RESPOND", "finish_reason": "STOP",
      "items": [{ "kind": "ASSISTANT_TEXT", "text": "answered again" }] }
  ]
}"#;

/// A data directory, the folder a session works in and the person's
/// configuration, and a daemon serving them.
pub(crate) struct Lab {
    dir: crate::scratch::Scratch,
}

impl Lab {
    pub(crate) fn new() -> Self {
        let dir = crate::scratch::tempdir().unwrap();
        for sub in ["data", "ws", "run", "state", "home", "config/oath"] {
            std::fs::create_dir_all(dir.path().join(sub)).unwrap();
        }
        std::fs::write(dir.path().join("m.json"), SCRIPT).unwrap();
        Self { dir }
    }

    pub(crate) fn path(&self, sub: &str) -> PathBuf {
        std::fs::canonicalize(self.dir.path()).unwrap().join(sub)
    }

    fn socket(&self) -> PathBuf {
        self.path("run/s")
    }

    /// `oath` with `arguments`, its environment the lab's, run as `program`
    /// would be: the installed executable, or it under `setsid -c`, so the
    /// pseudo-terminal is its controlling terminal as a person's is.
    pub(crate) fn command(&self, arguments: &[&str], session_leader: bool) -> Command {
        let oath = crate::scratch::oath_command();
        let mut command = if session_leader {
            let mut command = Command::new("setsid");
            command.arg("-c").arg(oath.get_program());
            command
        } else {
            Command::new(oath.get_program())
        };
        for (key, value) in oath.get_envs() {
            match value {
                Some(value) => command.env(key, value),
                None => command.env_remove(key),
            };
        }
        command.arg("--data-dir").arg(self.path("data"));
        if !arguments.starts_with(&["model"]) {
            command.arg("--socket").arg(self.socket());
        }
        command
            .args(arguments)
            .current_dir(self.path("ws"))
            .env("HOME", self.path("home"))
            .env("XDG_CONFIG_HOME", self.path("config"))
            .env("XDG_RUNTIME_DIR", self.path("run"))
            .env("XDG_STATE_HOME", self.path("state"))
            .env("TERM", "xterm-256color")
            .env_remove("NO_COLOR")
            .env_remove("COLORTERM")
            .env_remove("DBUS_SESSION_BUS_ADDRESS");
        command
    }

    /// A daemon serving the lab, its model the script.
    pub(crate) fn daemon(&self) -> crate::scratch::Started {
        let script = self.path("m.json").display().to_string();
        let workspace = self.path("ws").display().to_string();
        let daemon = crate::scratch::Started::new(
            self.command(
                &[
                    "daemon",
                    "run",
                    "--workspace",
                    &workspace,
                    "--model-script",
                    &script,
                ],
                false,
            )
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("start the daemon"),
        );
        let deadline = Instant::now() + PATIENCE;
        while !self.socket().exists() {
            assert!(
                Instant::now() < deadline,
                "the daemon never bound its socket"
            );
            std::thread::sleep(Duration::from_millis(20));
        }
        daemon
    }
}

/// A pseudo-terminal with `oath` at its other end: what it wrote, kept as
/// it arrives, and the terminal's modes as they were before it ran.
pub(crate) struct Terminal {
    master: std::fs::File,
    slave: Option<OwnedFd>,
    seen: Arc<Mutex<Vec<u8>>>,
    reader: Option<std::thread::JoinHandle<()>>,
    child: crate::scratch::Started,
    before: Termios,
}

impl Terminal {
    /// `command` run at a terminal of `columns` by `rows`.
    pub(crate) fn open(mut command: Command, columns: u16, rows: u16) -> Self {
        use rustix::pty::{OpenptFlags, grantpt, openpt, ptsname, unlockpt};
        let master = openpt(OpenptFlags::RDWR | OpenptFlags::NOCTTY | OpenptFlags::CLOEXEC)
            .expect("a pseudo-terminal");
        grantpt(&master).unwrap();
        unlockpt(&master).unwrap();
        let name = ptsname(&master, Vec::new()).unwrap();
        let slave = rustix::fs::open(
            name.as_c_str(),
            rustix::fs::OFlags::RDWR | rustix::fs::OFlags::NOCTTY | rustix::fs::OFlags::CLOEXEC,
            rustix::fs::Mode::empty(),
        )
        .expect("the terminal's end");
        size(&slave, columns, rows);
        let before = rustix::termios::tcgetattr(&slave).unwrap();
        let child = crate::scratch::Started::new(
            command
                .stdin(Stdio::from(slave.try_clone().unwrap()))
                .stdout(Stdio::from(slave.try_clone().unwrap()))
                .stderr(Stdio::from(slave.try_clone().unwrap()))
                .spawn()
                .expect("run oath"),
        );
        let master = std::fs::File::from(master);
        let seen = Arc::new(Mutex::new(Vec::new()));
        let reader = {
            let mut master = master.try_clone().unwrap();
            let seen = Arc::clone(&seen);
            std::thread::spawn(move || {
                let mut chunk = [0u8; 4096];
                // Ends once no end of the terminal is open but this one.
                while let Ok(read) = master.read(&mut chunk) {
                    if read == 0 {
                        break;
                    }
                    seen.lock().unwrap().extend_from_slice(&chunk[..read]);
                }
            })
        };
        Self {
            master,
            slave: Some(slave),
            seen,
            reader: Some(reader),
            child,
            before,
        }
    }

    /// The terminal's modes now.
    fn modes(&self) -> Termios {
        rustix::termios::tcgetattr(self.slave.as_ref().unwrap()).unwrap()
    }

    pub(crate) fn seen(&self) -> Vec<u8> {
        self.seen.lock().unwrap().clone()
    }

    pub(crate) fn text(&self) -> String {
        String::from_utf8_lossy(&self.seen()).into_owned()
    }

    /// Wait until what `oath` wrote holds `needle` `times` times.
    pub(crate) fn wait_for(&self, needle: &[u8], times: usize) {
        let deadline = Instant::now() + PATIENCE;
        while count(&self.seen(), needle) < times {
            assert!(
                Instant::now() < deadline,
                "never drawn: {:?}\n{}",
                String::from_utf8_lossy(needle),
                self.text()
            );
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    pub(crate) fn type_in(&mut self, bytes: &[u8]) {
        self.master.write_all(bytes).unwrap();
        self.master.flush().unwrap();
    }

    pub(crate) fn signal(&mut self, signal: rustix::process::Signal) {
        let pid = rustix::process::Pid::from_raw(i32::try_from(self.child.id()).unwrap()).unwrap();
        rustix::process::kill_process(pid, signal).unwrap();
    }

    pub(crate) fn resize(&mut self, columns: u16, rows: u16) {
        size(self.slave.as_ref().unwrap(), columns, rows);
        // What the terminal tells its foreground process when it resizes.
        self.signal(rustix::process::Signal::WINCH);
    }

    /// Wait for `oath` to end; then the terminal's modes as it left them.
    pub(crate) fn wait(&mut self) -> (ExitStatus, Termios) {
        let deadline = Instant::now() + PATIENCE;
        let status = loop {
            if let Some(status) = self.child.child().try_wait().unwrap() {
                break status;
            }
            assert!(
                Instant::now() < deadline,
                "oath did not leave:\n{}",
                self.text()
            );
            std::thread::sleep(Duration::from_millis(20));
        };
        let after = rustix::termios::tcgetattr(self.slave.as_ref().unwrap()).unwrap();
        // Its last words, then no end open but the reader's.
        std::thread::sleep(Duration::from_millis(100));
        self.slave = None;
        (status, after)
    }

    /// The terminal was left as it was found: not raw, echoing, its keys
    /// signalling, its lines cooked; and every escape that took it undone
    /// after the last that took it.
    pub(crate) fn given_back(&self, after: &Termios, mouse: bool) {
        for flag in [
            LocalModes::ICANON,
            LocalModes::ECHO,
            LocalModes::ISIG,
            LocalModes::IEXTEN,
        ] {
            assert_eq!(
                after.local_modes.contains(flag),
                self.before.local_modes.contains(flag),
                "{flag:?} left changed"
            );
        }
        assert_eq!(after.local_modes, self.before.local_modes);
        assert_eq!(after.input_modes, self.before.input_modes);
        assert_eq!(after.output_modes, self.before.output_modes);
        assert!(self.before.input_modes.contains(InputModes::ICRNL));
        let seen = self.seen();
        let taken = last(&seen, ALTERNATE).expect("the client took the screen");
        let tail = &seen[taken..];
        for undone in [NORMAL, PASTE_OFF, CURSOR_SHOWN] {
            assert!(
                count(tail, undone) > 0,
                "{:?} never given back:\n{}",
                String::from_utf8_lossy(undone),
                String::from_utf8_lossy(tail)
            );
        }
        assert_eq!(count(tail, MOUSE_OFF) > 0, mouse, "the mouse given back");
    }

    /// What `oath` wrote to the normal screen after it gave the alternate
    /// one back.
    pub(crate) fn printed_after(&self) -> String {
        let seen = self.seen();
        let normal = last(&seen, NORMAL).expect("the normal screen");
        String::from_utf8_lossy(&seen[normal..]).into_owned()
    }
}

impl Drop for Terminal {
    fn drop(&mut self) {
        self.slave = None;
        // The client is ended by its guard; the reader ends with it.
        let _ = self.reader.take();
    }
}

fn size(slave: &OwnedFd, columns: u16, rows: u16) {
    rustix::termios::tcsetwinsize(
        slave.as_fd(),
        rustix::termios::Winsize {
            ws_row: rows,
            ws_col: columns,
            ws_xpixel: 0,
            ws_ypixel: 0,
        },
    )
    .unwrap();
}

pub(crate) fn count(hay: &[u8], needle: &[u8]) -> usize {
    hay.windows(needle.len()).filter(|w| *w == needle).count()
}

pub(crate) fn last(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).rposition(|w| w == needle)
}

/// Whether `bytes` hold a cursor's move to a place, `ESC [ row ; column
/// H`, as a drawing writes and a printed line never does.
fn moves_the_cursor(bytes: &[u8]) -> bool {
    bytes.windows(2).enumerate().any(|(at, pair)| {
        pair == b"\x1b["
            && bytes[at + 2..]
                .iter()
                .find(|byte| !(byte.is_ascii_digit() || **byte == b';'))
                == Some(&b'H')
    })
}

/// The client opened in the lab's folder and its first prompt answered:
/// the drawn answer's last word, whose letters ratatui writes in one run.
fn answered(lab: &Lab, arguments: &[&str]) -> Terminal {
    let mut terminal = Terminal::open(lab.command(arguments, true), 80, 24);
    terminal.wait_for(ALTERNATE, 1);
    // The input box's title: drawn in the first frame, a session or none.
    terminal.wait_for(b"prompt", 1);
    terminal.type_in(b"fix the build\r");
    terminal.wait_for(b"fixed", 1);
    terminal
}

/// `[shell] print_on_exit = true` in the person's configuration: the
/// transcript printed as the client leaves, as a person who wants it in
/// their scrollback sets, the default being only the closing line.
pub(crate) fn printing_on_exit(lab: &Lab) {
    std::fs::write(
        lab.path("config/oath/config.toml"),
        "schema_version = 1\n[shell]\nprint_on_exit = true\n",
    )
    .unwrap();
}

// `:quit` gives the terminal back, its modes as they were and every escape
// undone, and with `print_on_exit = true` leaves the transcript in the
// terminal's normal screen, headed by the session's short id and closed by the
// command that shows the rest.
#[test]
fn quitting_gives_the_terminal_back_and_leaves_the_transcript_in_the_scrollback() {
    let lab = Lab::new();
    printing_on_exit(&lab);
    let _daemon = lab.daemon();
    let mut terminal = answered(&lab, &[]);
    assert!(count(&terminal.seen(), PASTE_ON) > 0);
    assert!(count(&terminal.seen(), MOUSE_ON) > 0);
    assert_eq!(count(&terminal.seen(), MOUSE_MOTION), 0);
    assert!(count(&terminal.seen(), COLOURED) > 0, "{}", terminal.text());
    terminal.type_in(b":quit\r");
    let (status, after) = terminal.wait();
    assert!(status.success(), "{status}\n{}", terminal.text());
    terminal.given_back(&after, true);
    let printed = terminal.printed_after();
    let header = printed
        .lines()
        .find_map(|line| {
            line.contains("what this run showed")
                .then(|| &line[line.find("session …").unwrap_or(0)..])
        })
        .unwrap_or_else(|| panic!("no header:\n{printed}"));
    assert!(header.starts_with("session …"), "{header}");
    for line in ["› fix the build", "\nthe build is fixed"] {
        assert!(printed.contains(line), "{line:?} not printed:\n{printed}");
    }
    let closing = printed.trim_end().lines().last().unwrap();
    assert!(
        closing.starts_with("for the rest: oath session show session_"),
        "{closing}"
    );
    assert!(closing.ends_with(&header["session …".len()..header.find(',').unwrap()]));
}

// A hang-up and a terminate from outside each leave as `:quit` does, the
// terminal given back and the transcript printed.
#[test]
fn a_hangup_and_a_terminate_give_the_terminal_back() {
    let lab = Lab::new();
    printing_on_exit(&lab);
    let _daemon = lab.daemon();
    for signal in [rustix::process::Signal::HUP, rustix::process::Signal::TERM] {
        let mut terminal = answered(&lab, &[]);
        terminal.signal(signal);
        let (_, after) = terminal.wait();
        terminal.given_back(&after, true);
        assert!(
            terminal.printed_after().contains("\nthe build is fixed"),
            "{signal:?}: {}",
            terminal.printed_after()
        );
    }
}

// The daemon going away leaves the client, the terminal given back and the
// host's closing in what it prints, though by default the transcript is not: a
// person is told why the client closed.
#[test]
fn the_daemon_going_away_gives_the_terminal_back() {
    let lab = Lab::new();
    let daemon = lab.daemon();
    let mut terminal = answered(&lab, &[]);
    drop(daemon);
    let (_, after) = terminal.wait();
    terminal.given_back(&after, true);
    let printed = terminal.printed_after();
    assert!(
        printed.contains("(the host closed the connection)"),
        "{printed}"
    );
    assert!(!printed.contains("the build is fixed"), "{printed}");
    assert!(
        printed.contains("for the rest: oath session show session_"),
        "{printed}"
    );
}

// A panic gives the terminal back before its message prints, so the message is
// read on a terminal that works, and then prints the transcript to the normal
// screen as every other way out does, the panic named and the `oath session
// show` line closing it: a panic in the screen's loop and one in the session
// loop it draws.
#[test]
fn a_panic_gives_the_terminal_back_before_its_message_then_prints_the_transcript() {
    for (variable, payload) in [
        (
            "OATH_TEST_CLIENT_PANIC",
            "the client panicked, as OATH_TEST_CLIENT_PANIC asked",
        ),
        (
            "OATH_TEST_SESSION_PANIC",
            "the session loop panicked, as OATH_TEST_SESSION_PANIC asked",
        ),
    ] {
        let lab = Lab::new();
        printing_on_exit(&lab);
        let _daemon = lab.daemon();
        let mut command = lab.command(&[], true);
        command.env(variable, "the build is fixed");
        let mut terminal = Terminal::open(command, 80, 24);
        terminal.wait_for(b"first", 1);
        terminal.type_in(b"fix the build\r");
        let (status, after) = terminal.wait();
        assert!(!status.success(), "{variable}: {status}");
        terminal.given_back(&after, true);
        let seen = terminal.seen();
        let given_back = last(&seen, NORMAL).unwrap();
        let message = last(&seen, b"panicked at").expect("the panic's message");
        assert!(given_back < message, "{variable}: {}", terminal.text());
        // The transcript after the message, on the normal screen, which
        // the screen never takes or draws on again.
        let printed = String::from_utf8_lossy(&seen[message..]).into_owned();
        assert_eq!(
            count(&seen[message..], ALTERNATE),
            0,
            "{variable}:\n{printed}"
        );
        assert!(
            !moves_the_cursor(&seen[message..]),
            "{variable}: drawn on the normal screen:\n{printed}"
        );
        for line in [
            "what this run showed:",
            "› fix the build",
            "the build is fixed",
            &format!("the client ended on a panic: {payload}"),
        ] {
            assert!(
                printed.contains(line),
                "{variable}: {line:?} not printed:\n{printed}"
            );
        }
        let closing = printed.trim_end().lines().last().unwrap();
        assert!(
            closing.starts_with("for the rest: oath session show session_"),
            "{variable}: {closing}"
        );
    }
}

// `Y` with the transcript focused copies the latest answer whole, by the
// terminal's clipboard escape, OSC 52.
#[test]
fn a_copy_reaches_the_terminal_as_its_clipboard_escape() {
    let lab = Lab::new();
    let _daemon = lab.daemon();
    let mut terminal = answered(&lab, &[]);
    terminal.type_in(b"\tY");
    // What was said, without the answer's mark.
    let encoded = base64::engine::general_purpose::STANDARD.encode("the build is fixed");
    let escape = format!("\x1b]52;c;{encoded}");
    terminal.wait_for(escape.as_bytes(), 1);
    // Back to the input box, past the panel a narrow terminal has not.
    terminal.type_in(b"\t");
    terminal.type_in(b":quit\r");
    let (status, after) = terminal.wait();
    assert!(status.success());
    terminal.given_back(&after, true);
}

// A resize draws at once at the new size, the too-small screen below the least,
// and the whole client again above it; `[shell] mouse = false` leaves the mouse
// to the terminal, `color = false` draws no colour, and `print_on_exit` unset,
// false by default, prints only the closing line. (`NO_COLOR` is held by
// `oath-tui`'s `no_colour_draws_no_colour`: crossterm itself writes no colour
// where it is set, so the terminal cannot tell.)
#[test]
fn a_resize_redraws_at_once_and_the_settings_are_followed() {
    let lab = Lab::new();
    std::fs::write(
        lab.path("config/oath/config.toml"),
        "schema_version = 1\n[shell]\nmouse = false\ncolor = false\n",
    )
    .unwrap();
    let _daemon = lab.daemon();
    let mut terminal = Terminal::open(lab.command(&[], true), 80, 24);
    terminal.wait_for(ALTERNATE, 1);
    terminal.wait_for(b"first", 1);
    terminal.type_in(b"fix the build\r");
    terminal.wait_for(b"fixed", 1);
    assert_eq!(count(&terminal.seen(), MOUSE_ON), 0, "{}", terminal.text());
    assert_eq!(count(&terminal.seen(), COLOURED), 0, "{}", terminal.text());
    terminal.resize(30, 8);
    terminal.wait_for(b"small", 1);
    let drawn = count(&terminal.seen(), b"fixed");
    terminal.resize(80, 24);
    terminal.wait_for(b"fixed", drawn + 1);
    terminal.type_in(b":quit\r");
    let (status, after) = terminal.wait();
    assert!(status.success());
    terminal.given_back(&after, false);
    let printed = terminal.printed_after();
    assert!(!printed.contains("the build is fixed"), "{printed}");
    assert!(
        printed.contains("for the rest: oath session show session_"),
        "{printed}"
    );
}

// With `TERM=dumb`, or `--plain`, `oath` on a terminal is the line shell, a
// line per prompt, and takes nothing of the terminal.
#[test]
fn a_dumb_terminal_and_plain_get_the_line_shell() {
    let lab = Lab::new();
    let _daemon = lab.daemon();
    for (arguments, term) in [
        (&["--new"][..], "dumb"),
        (&["--new", "--plain"][..], "xterm-256color"),
    ] {
        let mut command = lab.command(arguments, true);
        command.env("TERM", term);
        let mut terminal = Terminal::open(command, 80, 24);
        terminal.wait_for(b"your first prompt starts one", 1);
        terminal.type_in(b"fix the build\r");
        // The answer, at a line's start.
        terminal.wait_for(b"\n< ", 1);
        terminal.type_in(b":quit\r");
        let (status, after) = terminal.wait();
        assert!(status.success(), "{}", terminal.text());
        assert_eq!(after.local_modes, terminal.before.local_modes);
        let seen = terminal.seen();
        for escape in [ALTERNATE, PASTE_ON, MOUSE_ON] {
            assert_eq!(count(&seen, escape), 0, "{term}: {}", terminal.text());
        }
    }
}

// Held here by the pseudo-terminal: a key typed at `oath model key set` is read
// with the terminal's echo off, so no byte of it is drawn, and the echo is back
// once it is read.
#[test]
fn a_key_typed_at_the_terminal_is_never_echoed() {
    const KEY: &str = "sk-typed-0123456789-ECHO-NEVER";
    let lab = Lab::new();
    let mut command = lab.command(&["model", "key", "set", "typed"], true);
    command.env_remove(oath_runtime::first_run::UNCONFIGURED_FOR_TESTS_VARIABLE);
    let mut terminal = Terminal::open(command, 80, 24);
    terminal.wait_for(b"key", 1);
    // Typed only once the echo is off, as a person types after the prompt.
    let deadline = Instant::now() + PATIENCE;
    while terminal.modes().local_modes.contains(LocalModes::ECHO) {
        assert!(Instant::now() < deadline, "the echo was never turned off");
        std::thread::sleep(Duration::from_millis(10));
    }
    terminal.type_in(format!("{KEY}\r").as_bytes());
    let (status, after) = terminal.wait();
    assert!(status.success(), "{}", terminal.text());
    assert!(!terminal.text().contains(KEY), "{}", terminal.text());
    assert!(after.local_modes.contains(LocalModes::ECHO));
    assert_eq!(
        std::fs::read_to_string(lab.path("state/oath/keys/typed.key")).unwrap(),
        KEY
    );
}

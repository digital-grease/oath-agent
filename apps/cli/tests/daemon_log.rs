//! The daemon's log, a change noticed, and the executable bound by its
//! descriptor, through the installed executable: a daemon however started
//! writes its log to its own file, never its standard output, holding no
//! credential; a configuration file edited under a serving daemon is said by
//! `oath status` and told to an attached client once; and the executable
//! replaced on disk is said, its sandboxes running the build it started from or
//! refused, never another.

use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};
use std::process::{Output, Stdio};
use std::time::{Duration, Instant};

use crate::scratch::{Scratch, Started};

/// A data directory, a folder, and the person's directories, all the
/// test's own.
pub(crate) struct Lab {
    dir: Scratch,
    /// Whether its processes have no session bus: a test that keeps a key would
    /// otherwise keep it in the machine's own keyring.
    pub(crate) no_keyring: std::cell::Cell<bool>,
}

impl Lab {
    pub(crate) fn new() -> Self {
        let dir = crate::scratch::tempdir().unwrap();
        for sub in ["data", "ws", "config/oath", "run", "state", "home"] {
            std::fs::create_dir_all(dir.path().join(sub)).unwrap();
        }
        Self {
            dir,
            no_keyring: std::cell::Cell::new(false),
        }
    }

    pub(crate) fn path(&self, sub: &str) -> PathBuf {
        self.dir.path().join(sub)
    }

    /// Where the daemon's log is: the lab's state directory's.
    fn log(&self) -> PathBuf {
        self.path("state/oath/log/daemon.log")
    }

    fn logged(&self) -> String {
        std::fs::read_to_string(self.log()).unwrap_or_default()
    }

    fn socket(&self) -> PathBuf {
        oath_store::paths::socket_path(&self.path("run/oath"))
    }

    /// `program`, routed as a person's command is, with the lab's
    /// directories and nothing else of the test's environment but `PATH`
    /// and the session bus, which a host's sandboxes reach their cgroup
    /// through.
    fn command_of(&self, program: &Path) -> std::process::Command {
        let mut command = std::process::Command::new(program);
        command.env_clear();
        if let Some(bus) = std::env::var_os("DBUS_SESSION_BUS_ADDRESS")
            && !self.no_keyring.get()
        {
            command.env("DBUS_SESSION_BUS_ADDRESS", bus);
        }
        command
            .env(oath_runtime::disk::AMPLE_FOR_TESTS_VARIABLE, "1")
            .env("PATH", "/usr/bin:/bin")
            .env("HOME", self.path("home"))
            .env("XDG_CONFIG_HOME", self.path("config"))
            .env("XDG_RUNTIME_DIR", self.path("run"))
            .env("XDG_STATE_HOME", self.path("state"))
            .current_dir(self.path("ws"))
            .arg("--data-dir")
            .arg(self.path("data"))
            .stdin(Stdio::null());
        command
    }

    pub(crate) fn command(&self) -> std::process::Command {
        self.command_of(Path::new(env!("CARGO_BIN_EXE_oath")))
    }

    pub(crate) fn oath(&self, arguments: &[&str]) -> Output {
        self.command().args(arguments).output().expect("run oath")
    }

    pub(crate) fn succeed(&self, arguments: &[&str]) -> String {
        let output = self.oath(arguments);
        assert!(
            output.status.success(),
            "{arguments:?}:\nstdout: {}\nstderr: {}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        String::from_utf8_lossy(&output.stdout).into_owned()
    }

    pub(crate) fn script(&self, name: &str, turns: &[serde_json::Value]) -> String {
        let path = self.path(name);
        std::fs::write(&path, serde_json::json!({ "turns": turns }).to_string()).unwrap();
        path.display().to_string()
    }

    fn models(&self) -> PathBuf {
        self.path("config/oath/models.toml")
    }

    /// The person's `models.toml` declaring one scripted deployment over
    /// `script`.
    pub(crate) fn declare(&self, script: &str) {
        std::fs::write(
            self.models(),
            format!(
                "schema_version = 1\n[models.plain]\nfamily = \"scripted\"\nversion = \"1\"\n\
                 context_limit = 128000\noutput_limit = 8192\ntools = true\n\
                 [deployments.here]\nmodel = \"plain\"\nprovider = \"scripted\"\n\
                 script = \"{script}\"\n"
            ),
        )
        .unwrap();
    }

    /// `program daemon run` over `script` as the test's own process, its
    /// standard output and error kept, and waited for until it serves.
    pub(crate) fn daemon_from(&self, program: &Path, script: Option<&str>) -> Started {
        let mut command = self.command_of(program);
        command
            .args(["daemon", "run", "--workspace"])
            .arg(self.path("ws"));
        if let Some(script) = script {
            command.args(["--model-script", script]);
        }
        let child = command
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let started = Started::new(child);
        self.serving();
        started
    }

    /// Wait until the daemon serves and its first mining pass, which a
    /// daemon runs as it begins serving, is over: `oath status` reads the
    /// evaluation store that pass makes, and two hosts making it at once
    /// is a race of its own, not this file's.
    fn serving(&self) {
        until("the daemon serves", || {
            std::os::unix::net::UnixStream::connect(self.socket()).is_ok()
        });
        until("its first mining pass is over", || {
            let logged = self.logged();
            logged.contains("mined the sessions") || logged.contains("could not mine")
        });
    }

    fn daemon(&self, script: &str) -> Started {
        self.declare(script);
        self.daemon_from(Path::new(env!("CARGO_BIN_EXE_oath")), Some(script))
    }

    pub(crate) fn session(&self) -> String {
        let here = self.path("ws").display().to_string();
        self.succeed(&["session", "new", "--objective", "x", "--workspace", &here])
            .trim()
            .to_owned()
    }
}

/// A daemon this test did not start as its child, ended with `SIGTERM`
/// when dropped if the lock's record still names it running.
struct Detached(PathBuf);

impl Drop for Detached {
    fn drop(&mut self) {
        let Some(record) = oath_daemon::HostRecord::read(&self.0) else {
            return;
        };
        if !record.is_running() {
            return;
        }
        if let Some(pid) = i32::try_from(record.pid)
            .ok()
            .and_then(rustix::process::Pid::from_raw)
        {
            let _ = rustix::process::kill_process(pid, rustix::process::Signal::TERM);
        }
        let deadline = Instant::now() + Duration::from_secs(30);
        while record.is_running() && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(20));
        }
    }
}

pub(crate) fn until(what: &str, done: impl Fn() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(60);
    while !done() {
        assert!(Instant::now() < deadline, "timed out until {what}");
        std::thread::sleep(Duration::from_millis(25));
    }
}

pub(crate) fn answer(text: &str) -> serde_json::Value {
    serde_json::json!({ "kind": "RESPOND", "finish_reason": "STOP",
                        "items": [{ "kind": "ASSISTANT_TEXT", "text": text }] })
}

fn shell_call(script: &str) -> serde_json::Value {
    let arguments = serde_json::json!({ "argv": ["sh", "-c", script], "timeout_ms": 60_000 });
    serde_json::json!({ "kind": "RESPOND", "finish_reason": "TOOL_CALL",
                        "items": [{ "kind": "TOOL_CALL", "call_id": "1", "name": "exec",
                                    "arguments": arguments.to_string() }] })
}

/// Stop the daemon `started` holds, and give back what it wrote on its
/// standard output.
fn stopped_output(lab: &Lab, started: Started) -> String {
    lab.succeed(&["daemon", "stop"]);
    let output = started.wait_with_output();
    String::from_utf8_lossy(&output.stdout).into_owned()
}

// A daemon writes its log to its own file in the state directory, the directory
// `0700` and the file `0600`, each line with its time and target, never to its
// standard output, which says only where it serves; `oath daemon log` prints
// it, and `oath status`, `oath daemon status` and `oath config show` name it.
#[test]
fn a_daemon_logs_to_its_own_file_the_persons_alone_and_never_its_output() {
    let lab = Lab::new();
    let script = lab.script("m.json", &[answer("hi")]);
    let daemon = lab.daemon(&script);
    until("the daemon logs that it serves", || {
        lab.logged().contains("serving the client protocol")
    });
    let mode = |path: &Path| std::fs::metadata(path).unwrap().mode() & 0o777;
    assert_eq!(mode(lab.log().parent().unwrap()), 0o700);
    assert_eq!(mode(&lab.log()), 0o600);
    let serving = lab
        .logged()
        .lines()
        .find(|l| l.contains("serving the client protocol"))
        .unwrap()
        .to_owned();
    assert!(serving.contains(" INFO oath_daemon::server:"), "{serving}");
    assert!(serving.starts_with("20"), "its time first: {serving}");

    let printed = lab.succeed(&["daemon", "log", "--lines", "50"]);
    assert!(printed.contains("serving the client protocol"), "{printed}");
    let shown = lab.log().display().to_string();
    assert!(
        lab.succeed(&["status"])
            .contains(&format!("log       {shown}")),
        "oath status names it"
    );
    assert!(
        lab.succeed(&["daemon", "status"])
            .contains(&format!("log      {shown}"))
    );
    assert!(
        lab.succeed(&["config", "show"])
            .contains(&format!("daemon log       {shown}"))
    );

    let output = stopped_output(&lab, daemon);
    assert!(
        output
            .lines()
            .all(|line| line.starts_with("serving ") || line.is_empty()),
        "its standard output holds no log line: {output}"
    );
}

// A daemon `oath acp` starts writes its later warnings to its log: the adapter
// sends the daemon's standard output nowhere, and its log was lost with it
// before.
#[test]
fn a_daemon_oath_acp_starts_writes_its_later_warnings_to_its_log() {
    use std::io::{BufRead as _, Write as _};
    let lab = Lab::new();
    let script = lab.script("m.json", &[answer("from the editor's daemon")]);
    lab.declare(&script);
    let _stopped = Detached(lab.path("data"));
    let mut adapter = lab
        .command()
        .arg("acp")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let mut input = adapter.stdin.take().unwrap();
    let mut output = std::io::BufReader::new(adapter.stdout.take().unwrap());
    let mut ask = |id: i64, method: &str, params: serde_json::Value| -> serde_json::Value {
        writeln!(
            input,
            "{}",
            serde_json::json!({ "jsonrpc": "2.0", "id": id, "method": method, "params": params })
        )
        .unwrap();
        loop {
            let mut line = String::new();
            assert!(
                output.read_line(&mut line).unwrap() > 0,
                "the adapter ended"
            );
            let message: serde_json::Value =
                serde_json::from_str(&line).expect("only ACP on its standard output");
            if message["id"] == id && message.get("method").is_none() {
                return message;
            }
        }
    };
    ask(1, "initialize", serde_json::json!({ "protocolVersion": 1 }));
    let created = ask(
        2,
        "session/new",
        serde_json::json!({ "cwd": lab.path("ws"), "mcpServers": [] }),
    );
    assert!(created["result"]["sessionId"].is_string(), "{created}");
    lab.serving();

    // A warning well after its start: its configuration edited under it,
    // noticed when a person asks.
    std::fs::write(
        lab.models(),
        std::fs::read_to_string(lab.models())
            .unwrap()
            .replace("8192", "4096"),
    )
    .unwrap();
    lab.succeed(&["status"]);
    until("the change is logged", || {
        lab.logged()
            .lines()
            .any(|l| l.contains(" WARN ") && l.contains("changed since it was read"))
    });
    drop(input);
    assert!(adapter.wait().unwrap().success());
}

// `models.toml` edited under a serving daemon is said by `oath status`, `oath
// daemon status` and `oath config show`, with what applies it, and told to an
// attached client once: a second look at the same change tells no one again,
// and another change is told.
#[test]
fn an_edit_under_a_serving_daemon_is_said_by_status_and_told_to_a_client_once() {
    let lab = Lab::new();
    let script = lab.script("m.json", &[answer("hi")]);
    let _daemon = lab.daemon(&script);
    assert!(
        !lab.succeed(&["status"]).contains("changed "),
        "nothing yet"
    );

    let runtime = tokio::runtime::Runtime::new().unwrap();
    let endpoint = oath_protocol::transport::Endpoint::UnixSocket(lab.socket());
    let (client, mut events) = runtime
        .block_on(oath_protocol::client::Client::connect(
            &endpoint,
            "a client",
            Vec::new(),
        ))
        .unwrap();
    let told = |events: &mut oath_protocol::client::EventStream, within: Duration| {
        runtime.block_on(async {
            let mut frames = Vec::new();
            let deadline = tokio::time::Instant::now() + within;
            while let Ok(Some(frame)) = tokio::time::timeout_at(deadline, events.next()).await {
                if frame.event == oath_protocol::event_name::PublicEvent::DaemonConfigurationChanged
                {
                    frames.push(frame);
                }
            }
            frames
        })
    };

    let models = lab.models().display().to_string();
    std::fs::write(
        lab.models(),
        std::fs::read_to_string(lab.models())
            .unwrap()
            .replace("8192", "4096"),
    )
    .unwrap();
    let status = lab.succeed(&["status"]);
    assert!(
        status.contains(&format!("changed   models.toml {models}")),
        "{status}"
    );
    assert!(status.contains(oath_daemon::RELOAD_TO_APPLY));
    let daemon_status = lab.succeed(&["daemon", "status"]);
    assert!(
        daemon_status.contains(&format!("changed   models.toml {models}")),
        "{daemon_status}"
    );
    let shown = lab.succeed(&["config", "show"]);
    assert!(
        shown
            .lines()
            .any(|l| l.contains(&models) && l.contains("(changed since the daemon read it)")),
        "{shown}"
    );
    let frames = told(&mut events, Duration::from_secs(3));
    assert_eq!(frames.len(), 1, "told once though asked three times");
    assert!(frames[0].cursor.is_none() && frames[0].session_id.is_none());
    let body: oath_protocol::dto::ConfigurationChanged =
        serde_json::from_value(frames[0].data.clone()).unwrap();
    assert_eq!(body.files.len(), 1);
    assert_eq!(body.files[0].path, models);
    assert!(body.files[0].changed);
    assert!(!body.executable_replaced && !body.taken);
    assert_eq!(body.restart, oath_daemon::RELOAD_TO_APPLY);

    // Another change, another notice.
    std::fs::write(
        lab.path("config/oath/config.toml"),
        "schema_version = 1\n[shell]\nhistory = 5\n",
    )
    .unwrap();
    lab.succeed(&["status"]);
    let frames = told(&mut events, Duration::from_secs(3));
    assert_eq!(frames.len(), 1);
    let body: oath_protocol::dto::ConfigurationChanged =
        serde_json::from_value(frames[0].data.clone()).unwrap();
    assert_eq!(body.files.len(), 2, "both changes, since the start");
    runtime.block_on(client.close());
}

// What a person's files say is taken up by a running daemon at their word: `oath config reload`
// shows each value that is another than what it goes by, asks, and takes up nothing of a set with
// a file that cannot be read; an answer to what was shown before is no answer to what is there
// now; and once taken up it holds from the next turn, nothing says a change waits, and an attached
// client is told.
#[test]
fn a_running_daemon_takes_up_what_its_persons_files_say_at_their_word_alone() {
    let lab = Lab::new();
    let first = lab.script("first.json", &vec![answer("first"); 6]);
    let second = lab.script("second.json", &[answer("second"), answer("second")]);
    lab.declare(&first);
    let _daemon = lab.daemon_from(Path::new(env!("CARGO_BIN_EXE_oath")), None);
    let session = lab.session();
    let said = || lab.succeed(&["session", "prompt", &session, "who are you?"]);
    assert_eq!(
        lab.succeed(&["config", "reload"]).trim(),
        "the daemon goes by what the files say"
    );
    assert!(said().contains("first"));

    let runtime = tokio::runtime::Runtime::new().unwrap();
    let endpoint = oath_protocol::transport::Endpoint::UnixSocket(lab.socket());
    let (client, mut events) = runtime
        .block_on(oath_protocol::client::Client::connect(
            &endpoint,
            "a client",
            Vec::new(),
        ))
        .unwrap();

    lab.declare(&second);
    let config = lab.path("config/oath/config.toml");
    let settings = "schema_version = 1\n[turn]\nmax_tool_calls = 3\n";
    std::fs::write(&config, settings).unwrap();
    // Shown, and not taken up: there is no one here to say yes.
    let shown = lab.oath(&["config", "reload"]);
    let out = String::from_utf8_lossy(&shown.stdout).into_owned();
    assert!(!shown.status.success());
    for line in [
        config.display().to_string(),
        "  turn.max_tool_calls: not set, now 3".to_owned(),
        lab.models().display().to_string(),
        format!("  deployments.here.script: \"{first}\", now \"{second}\""),
    ] {
        assert!(out.lines().any(|l| l == line), "{line}\nin: {out}");
    }
    assert!(String::from_utf8_lossy(&shown.stderr).contains("`--yes`"));
    assert!(said().contains("first"));

    // A key put where its name belongs is not shown, and that its binding is left out is.
    let credentials = lab.path("config/oath/credentials.toml");
    let unshaped = "correct horse battery u6canary";
    std::fs::write(
        &credentials,
        format!("schema_version = 1\n[credentials.mine]\nkey = \"{unshaped}\"\n"),
    )
    .unwrap();
    let words = |output: &Output| {
        format!(
            "{}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        )
    };
    let warned = words(&lab.oath(&["config", "reload"]));
    assert!(!warned.contains("u6canary"), "{warned}");
    assert!(
        warned.contains("  credentials.mine.key: not set, now something (not shown"),
        "{warned}"
    );
    assert!(
        warned.contains("a binding never holds the material")
            && warned.contains("nothing was taken up"),
        "{warned}"
    );
    std::fs::remove_file(&credentials).unwrap();

    // One file of them that cannot be read, and none is taken up: not one a start would go on
    // without, either.
    let shell = format!("{settings}[shell]\nhistory = \"u6canary\"\n");
    for (file, text, line) in [
        (
            "policies/mine.toml",
            "schema_version = 1\nrule = \"u6canary\"\n",
            2,
        ),
        ("config.toml", &shell, 5),
        ("profiles/mine.toml", "schema_version = \"u6canary\"\n", 1),
    ] {
        let path = lab.path("config/oath").join(file);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, text).unwrap();
        let refused = lab.oath(&["config", "reload", "--yes"]);
        let (taken, said_so) = (refused.status.success(), words(&refused));
        assert!(!taken, "{said_so}");
        for said in ["nothing was taken up", &format!("{file}:{line}:")] {
            assert!(said_so.contains(said), "{said}: {said_so}");
        }
        assert!(!said_so.contains("u6canary"), "{said_so}");
        assert!(said().contains("first"));
        std::fs::remove_file(&path).unwrap();
    }
    std::fs::write(&config, settings).unwrap();

    // A yes is to what was shown, and to nothing written since.
    let reload = |changes| {
        runtime.block_on(client.call(oath_protocol::command::Request::ConfigReload(
            oath_protocol::command::ConfigReloadParams { changes },
        )))
    };
    let Ok(oath_protocol::command::Response::ConfigReload(before)) = reload(None) else {
        panic!("it answers with what differs");
    };
    assert!(!before.taken && !before.differs.is_empty());
    std::fs::write(&config, settings.replace('3', "300")).unwrap();
    let stale = reload(Some(before.changes)).unwrap_err().to_string();
    assert!(stale.contains("look again"), "{stale}");
    std::fs::write(&config, settings).unwrap();

    let taken = lab.succeed(&["config", "reload", "--yes"]);
    assert!(taken.contains("taken up"), "{taken}");
    assert!(said().contains("second"));
    assert!(!lab.succeed(&["status"]).contains("changed "));
    assert!(!lab.succeed(&["config", "show"]).contains("(changed since"));
    assert_eq!(
        lab.succeed(&["config", "reload"]).trim(),
        "the daemon goes by what the files say"
    );
    let told: Vec<oath_protocol::dto::ConfigurationChanged> = runtime.block_on(async {
        let mut told = Vec::new();
        let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
        while let Ok(Some(frame)) = tokio::time::timeout_at(deadline, events.next()).await {
            if frame.event == oath_protocol::event_name::PublicEvent::DaemonConfigurationChanged {
                told.push(serde_json::from_value(frame.data).unwrap());
            }
        }
        told
    });
    let last = told.last().expect("told");
    assert!(last.taken && last.files.len() == 2, "{told:?}");
    assert_eq!(told.iter().filter(|one| one.taken).count(), 1);
    // What changes after is told as changed since then.
    std::fs::write(&config, "schema_version = 1\n").unwrap();
    let status = lab.succeed(&["status"]);
    assert!(status.contains("changed   config.toml"), "{status}");
    assert!(!status.contains("changed   models.toml"), "{status}");
    runtime.block_on(client.close());
}

/// A key shaped as a provider's, which the secret gate's patterns know.
/// (One no pattern knows is kept out by the scrubber of what the
/// resolver handed out: `oath-execution`'s
/// `credential::tests::a_value_the_resolver_handed_out_is_scrubbed_from_the_log`
/// and `oath-telemetry`'s `log::tests::a_line_never_holds_a_credential`.)
const KEY: &str = "sk-ant-api03-u6canary7f3a9b2c4d5e6f70819293a4b5c6d7e8f9";

// A credential value injected into a failing call, a provider's words naming
// the key it was sent, never reaches the daemon's log, which says the call
// failed, where and why.
#[test]
fn a_credential_in_a_failing_call_never_reaches_the_daemons_log() {
    let lab = Lab::new();
    let script = lab.script(
        "m.json",
        &[
            serde_json::json!({ "kind": "FAIL", "class": "AUTHENTICATION",
                              "message": format!("this key is not valid here: {KEY}") }),
        ],
    );
    let _daemon = lab.daemon(&script);
    let session = lab.session();
    let _ = lab.oath(&["session", "prompt", &session, "hello"]);
    until("the failed call is logged", || {
        lab.logged().contains("a model call failed")
    });
    let logged = lab.logged();
    assert!(!logged.contains(KEY), "the key reached the log:\n{logged}");
    assert!(!logged.contains("u6canary"), "{logged}");
    let failed = logged
        .lines()
        .find(|l| l.contains("a model call failed"))
        .unwrap();
    assert!(failed.contains("[secret redacted"), "{failed}");
    assert!(
        failed.contains(" WARN ") && failed.contains("class=AUTHENTICATION"),
        "{failed}"
    );
}

// The oath on disk replaced while a daemon serves is said by `oath
// status` and `oath daemon status`, and the daemon's sandboxes keep binding the
// build it started from, its Landlock step bound from the descriptor it opened
// at its start: moved aside and another file put at its path, a command runs
// under the host's own step; replaced by a rename over the name it was opened
// by, which bubblewrap cannot bind from the descriptor, the next sandbox runs
// the host's own build from a private copy of it under the state directory,
// made from the descriptor, `oath status` still saying it was replaced, and
// nothing else is bound in its place.
//
// **Needs a kernel offering Landlock's restriction**, as the step is bound
// only where it is applied; elsewhere this says so and checks the status
// alone.
#[test]
fn the_executable_replaced_under_a_serving_daemon_is_said_and_its_own_build_runs_from_a_copy() {
    let lab = Lab::new();
    let installed = PathBuf::from(env!("CARGO_BIN_EXE_oath"));
    // A second name for the installed binary on its own filesystem, so the
    // build stays on disk under its first name whatever becomes of this.
    let beside = tempfile::Builder::new()
        .prefix(".u23-installed-")
        .tempdir_in(installed.parent().unwrap())
        .unwrap();
    let started_from = beside.path().join("oath");
    std::fs::hard_link(&installed, &started_from).unwrap();
    let script = lab.script(
        "m.json",
        &[
            shell_call("echo RAN-UNDER-ITS-OWN-STEP"),
            answer("first"),
            shell_call("echo RAN-FROM-THE-COPY"),
            answer("second"),
        ],
    );
    lab.declare(&script);
    let daemon = lab.daemon_from(&started_from, Some(&script));
    assert!(!lab.succeed(&["status"]).contains("replaced  "));

    // Moved aside, another file at its path.
    let aside = beside.path().join("oath.aside");
    std::fs::rename(&started_from, &aside).unwrap();
    let other = |at: &Path| {
        std::fs::write(at, "#!/bin/sh\necho OTHER-BUILD\nexit 97\n").unwrap();
        std::fs::set_permissions(at, std::fs::Permissions::from_mode(0o755)).unwrap();
    };
    other(&started_from);
    let status = lab.succeed(&["status"]);
    assert!(
        status.contains("replaced  the oath on disk is not the one running; restart to use it"),
        "{status}"
    );
    assert!(
        lab.succeed(&["daemon", "status"])
            .contains("(replaced on disk since it started)")
    );

    let landlock = oath_runtime::landlock_probe() == oath_runtime::LandlockProbe::Offered;
    let session = lab.session();
    let first = lab.oath(&["session", "prompt", &session, "run it"]);
    assert!(
        first.status.success(),
        "{}",
        String::from_utf8_lossy(&first.stderr)
    );
    let shown = lab.succeed(&["session", "show", &session]);
    assert!(!shown.contains("OTHER-BUILD"), "{shown}");
    if !landlock {
        use std::io::Write as _;
        let _ = writeln!(
            std::io::stderr(),
            "skipped: this kernel offers no Landlock restriction, so no step is bound"
        );
        stopped_output(&lab, daemon);
        return;
    }
    assert!(
        operation_said(&lab, "RAN-UNDER-ITS-OWN-STEP"),
        "the command ran under the host's own step"
    );

    // Replaced by a rename over the name it was opened by: the host's own
    // build, from its private copy.
    let newer = beside.path().join("oath.newer");
    other(&newer);
    std::fs::rename(&newer, &aside).unwrap();
    let second = lab.oath(&["session", "prompt", &session, "again"]);
    assert!(
        second.status.success(),
        "{}",
        String::from_utf8_lossy(&second.stderr)
    );
    assert!(
        operation_said(&lab, "RAN-FROM-THE-COPY"),
        "the command ran under the host's own step, from its copy"
    );
    assert!(!operation_said(&lab, "OTHER-BUILD"), "no other build ran");
    assert!(
        !lab.events()
            .iter()
            .any(|e| e.event_type.as_str() == "sandbox.denied"),
        "no sandbox was refused"
    );
    let copies: Vec<_> = std::fs::read_dir(lab.path("state/oath/executables"))
        .unwrap()
        .map(|entry| entry.unwrap().file_name())
        .collect();
    assert_eq!(copies.len(), 1, "{copies:?}");
    assert!(
        lab.succeed(&["status"])
            .contains("replaced  the oath on disk is not the one running; restart to use it")
    );
    stopped_output(&lab, daemon);
}

impl Lab {
    fn events(&self) -> Vec<oath_core::event::EventEnvelope> {
        use oath_store::EventStore as _;
        let db = oath_store::Database::open(oath_store::DatabaseConfig::new(
            oath_store::paths::database_path(&self.path("data")),
        ))
        .unwrap();
        oath_store::SqliteEventStore::new(
            std::sync::Arc::new(db),
            std::sync::Arc::new(oath_core::event::UpcasterRegistry::builtin()),
        )
        .read(&oath_store::EventQuery::default())
        .unwrap()
    }
}

/// Whether a recorded operation's outcome holds `text`: what a command
/// printed, never the call's own words.
fn operation_said(lab: &Lab, text: &str) -> bool {
    lab.events().iter().any(|e| {
        let kind = e.event_type.as_str();
        (kind.starts_with("operation.") || kind.starts_with("process."))
            && serde_json::to_string(&e.payload).is_ok_and(|p| p.contains(text))
    })
}

// A command's log goes to standard error, never its standard output, which is
// its answer, and holds no credential: a failed call's warning, the provider's
// words naming a key, said redacted.
#[test]
fn a_commands_log_goes_to_standard_error_and_holds_no_credential() {
    let lab = Lab::new();
    let script = lab.script(
        "m.json",
        &[
            serde_json::json!({ "kind": "FAIL", "class": "AUTHENTICATION",
                              "message": format!("this key is not valid here: {KEY}") }),
        ],
    );
    lab.declare(&script);
    let here = lab.path("ws").display().to_string();
    let session = lab
        .succeed(&[
            "--in-process",
            "session",
            "new",
            "--objective",
            "x",
            "--workspace",
            &here,
        ])
        .trim()
        .to_owned();
    let output = lab.oath(&[
        "--in-process",
        "session",
        "prompt",
        &session,
        "hello",
        "--model-script",
        &script,
    ]);
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("a model call failed"), "{stderr}");
    assert!(!stdout.contains("a model call failed"), "{stdout}");
    assert!(
        !stdout.contains(" WARN "),
        "no log line on its answer: {stdout}"
    );
    // Its log lines; the turn's own ending, which the command prints after
    // them, is not the log's.
    let logged: Vec<&str> = stderr
        .lines()
        .filter(|l| l.contains("WARN") || l.contains("INFO") || l.contains("ERROR"))
        .collect();
    assert!(!logged.is_empty());
    assert!(logged.iter().all(|l| !l.contains(KEY)), "{stderr}");
    assert!(!lab.log().exists(), "a command writes no daemon's log");
}

// A daemon a command started that stops before serving has the lines it logged
// in that start shown by the command, its reason the last of them.
#[test]
fn a_daemon_that_stops_before_serving_has_its_logged_lines_shown_by_its_starter() {
    let lab = Lab::new();
    let base = lab.dir.path().display().to_string();
    let long = format!("{base}/{}", "s".repeat(120 - base.len() - 1));
    let script = lab.script("m.json", &[]);
    lab.declare(&script);
    let started = lab.oath(&["--socket", &long, "session", "new", "--objective", "x"]);
    assert!(!started.status.success());
    let said = String::from_utf8_lossy(&started.stderr);
    let shown = lab.log().display().to_string();
    assert!(said.contains(&format!("its log, {shown}, ends:")), "{said}");
    let ends = said.split("ends:").nth(1).unwrap_or_default();
    assert!(
        ends.contains("ERROR")
            && ends.contains("the daemon stopped")
            && ends.contains("is 120 bytes"),
        "{said}"
    );
    assert!(
        lab.logged()
            .lines()
            .last()
            .unwrap_or_default()
            .contains("the daemon stopped")
    );
}

// A daemon whose log is a link, never written through, does not start, and says
// why on its standard error.
#[test]
fn a_daemon_whose_log_is_a_link_does_not_start() {
    let lab = Lab::new();
    let elsewhere = lab.path("elsewhere");
    std::fs::create_dir_all(&elsewhere).unwrap();
    std::fs::create_dir_all(lab.path("state/oath")).unwrap();
    std::os::unix::fs::symlink(&elsewhere, lab.path("state/oath/log")).unwrap();
    let script = lab.script("m.json", &[]);
    lab.declare(&script);
    let mut command = lab.command();
    command
        .args(["daemon", "run", "--model-script", &script])
        .stdout(Stdio::null())
        .stderr(Stdio::piped());
    let mut started = Started::new(command.spawn().unwrap());
    let deadline = Instant::now() + Duration::from_secs(30);
    let status = loop {
        if let Some(status) = started.child().try_wait().unwrap() {
            break status;
        }
        assert!(
            Instant::now() < deadline,
            "a daemon with its log a link served"
        );
        std::thread::sleep(Duration::from_millis(25));
    };
    assert!(!status.success());
    let output = started.wait_with_output();
    let said = String::from_utf8_lossy(&output.stderr);
    assert!(
        said.contains("refused to start: the daemon's log"),
        "{said}"
    );
    assert!(
        std::fs::read_dir(&elsewhere).unwrap().next().is_none(),
        "nothing written through it"
    );
    assert!(!lab.socket().exists());
}

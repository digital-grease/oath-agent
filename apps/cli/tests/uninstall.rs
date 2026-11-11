//! `oath uninstall` after a person's whole first run, through the
//! installed executable: every file the walk made is on the list, the dry run's
//! list is the real run's, and after the real run nothing of oath's is left but
//! `/etc/oath`, which it lists and never removes.
//!
//! The walk has no session bus, as every test here, so no keyring is
//! reached: its keys are in their protected files, on the list, and the
//! list says the keyring was not searched. The keyring's search and
//! removal are held by `uninstall`'s own tests, over a keyring in memory.

#[path = "scratch.rs"]
mod scratch;
#[path = "stub_providers.rs"]
mod stub_providers;

use std::collections::BTreeSet;
use std::io::{BufRead as _, BufReader, Read as _, Write as _};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

use oath_runtime::accounts::testing::FakeIssuer;
use serde_json::json;

use crate::scratch::Started;
use crate::stub_providers::{Stub, Wire};

/// A key no real provider issued.
const KEY: &str = "sk-uninstall-0123456789-abcdefghij-KEY";

/// A person's directories, every one the test's own.
struct Person {
    dir: crate::scratch::Scratch,
    issuer: String,
    fake: Arc<FakeIssuer>,
    _runtime: tokio::runtime::Runtime,
}

impl Person {
    fn new() -> Self {
        let runtime = tokio::runtime::Runtime::new().unwrap();
        let fake = Arc::new(FakeIssuer::default());
        let issuer = runtime.block_on(fake.serve());
        let dir = crate::scratch::tempdir().unwrap();
        for sub in ["home", "config", "state", "run", "share", "cache", "work"] {
            std::fs::create_dir_all(dir.path().join(sub)).unwrap();
        }
        Self {
            dir,
            issuer,
            fake,
            _runtime: runtime,
        }
    }

    fn path(&self, sub: &str) -> PathBuf {
        self.dir.path().join(sub)
    }

    /// The data directory, the default one under `XDG_DATA_HOME`.
    fn data(&self) -> PathBuf {
        self.path("share/oath")
    }

    /// `oath` as the person runs it, routed through a daemon as theirs is
    /// when `routed`.
    fn command(&self, routed: bool) -> Command {
        let mut command = if routed {
            crate::scratch::oath_routed()
        } else {
            crate::scratch::oath_command()
        };
        command
            .current_dir(self.path("work"))
            .env("HOME", self.path("home"))
            .env("XDG_CONFIG_HOME", self.path("config"))
            .env("XDG_STATE_HOME", self.path("state"))
            .env("XDG_RUNTIME_DIR", self.path("run"))
            .env("XDG_DATA_HOME", self.path("share"))
            .env("XDG_CACHE_HOME", self.path("cache"))
            .env("OATH_TEST_ISSUER", &self.issuer)
            .env_remove("DBUS_SESSION_BUS_ADDRESS")
            .env_remove("ANTHROPIC_API_KEY")
            .env_remove("OPENAI_API_KEY")
            .env_remove(oath_runtime::first_run::UNCONFIGURED_FOR_TESTS_VARIABLE)
            .stdin(Stdio::null());
        command
    }

    fn run(&self, routed: bool, args: &[&str], stdin: Option<&str>) -> Output {
        let mut command = self.command(routed);
        command.args(args);
        let Some(input) = stdin else {
            return command.output().expect("run oath");
        };
        let mut child = Started::new(
            command
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .unwrap(),
        );
        child
            .child()
            .stdin
            .take()
            .unwrap()
            .write_all(input.as_bytes())
            .unwrap();
        child.wait_with_output()
    }

    /// Sign in to a ChatGPT account at the test issuer, playing the
    /// browser.
    fn sign_in(&self) -> String {
        let mut command = self.command(false);
        command.args([
            "model",
            "login",
            "--account",
            "chatgpt",
            "--no-browser",
            "--store",
            "file",
        ]);
        let mut login = Started::new(
            command
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .unwrap(),
        );
        let child = login.child();
        let mut stdout = BufReader::new(child.stdout.take().unwrap());
        let mut shown = String::new();
        let url = loop {
            let mut line = String::new();
            assert!(
                stdout.read_line(&mut line).unwrap() > 0,
                "no address was shown: {shown}"
            );
            shown.push_str(&line);
            if line.starts_with("http") {
                break line.trim().to_owned();
            }
        };
        let target = self.fake.authorize(&url);
        let port: u16 = url
            .split("redirect_uri=http%3A%2F%2F127.0.0.1%3A")
            .nth(1)
            .and_then(|r| r.split("%2F").next())
            .and_then(|p| p.parse().ok())
            .expect("the redirect names a loopback port");
        let mut browser = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
        write!(browser, "GET {target} HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n").unwrap();
        let mut page = String::new();
        browser.read_to_string(&mut page).unwrap();
        let mut rest = String::new();
        stdout.read_to_string(&mut rest).unwrap();
        assert!(child.wait().unwrap().success(), "{shown}{rest}");
        format!("{shown}{rest}")
    }
}

fn said(output: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    )
}

fn ok(output: &Output) -> String {
    assert!(output.status.success(), "{}", said(output));
    String::from_utf8_lossy(&output.stdout).into_owned()
}

/// Every path under `root`, directories and files, links not followed.
fn tree(root: &Path) -> BTreeSet<PathBuf> {
    let mut out = BTreeSet::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if entry.file_type().is_ok_and(|t| t.is_dir()) {
                stack.push(path.clone());
            }
            out.insert(path);
        }
    }
    out
}

/// The directories a printed list removes, by their lines.
fn listed(list: &str) -> Vec<PathBuf> {
    list.lines()
        .take_while(|line| !line.starts_with("and keeps:"))
        .filter_map(|line| {
            let line = line.strip_prefix("  ")?;
            let (what, rest) = line.split_once(' ')?;
            matches!(
                what,
                "config" | "data" | "state" | "runtime" | "cache" | "service" | "replaced"
            )
            .then(|| PathBuf::from(rest.trim().trim_end_matches(", stopped and disabled first")))
        })
        .collect()
}

/// A daemon a command started, ended when dropped if it still runs.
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

// After a full first run (setup with a key, a ChatGPT sign-in at the test
// issuer, a Python execution, and a session through the daemon a command
// started), every file it made is on `oath uninstall --dry-run`'s list; the
// real run prints the same list, stops the daemon and removes exactly it,
// leaving nothing of oath's; and the program and `/etc/oath` are named, never
// removed.
#[test]
fn after_a_whole_first_run_uninstall_lists_and_removes_everything_it_made() {
    let person = Person::new();
    let before = tree(person.dir.path());
    let _daemon = Detached(person.data());

    // Setup, the key on standard input, kept in its protected file.
    let stub = Stub::start(
        Wire::Messages,
        json!([{ "id": "claude-opus-5-5", "display_name": "Claude Opus 5.5" }]),
        Some(KEY),
        None,
    );
    let endpoint = stub.endpoint(Wire::Messages);
    ok(&person.run(
        false,
        &[
            "setup",
            "--provider",
            "anthropic",
            "--model",
            "claude-opus-5-5",
            "--endpoint",
            &endpoint,
            "--key-stdin",
            "--yes",
        ],
        Some(&format!("{KEY}\n")),
    ));
    // A ChatGPT account.
    let signed = person.sign_in();
    assert!(signed.contains("Signed in to ChatGPT"), "{signed}");

    // A Python execution, in process, over the managed runtime.
    static SHARED: std::sync::OnceLock<PathBuf> = std::sync::OnceLock::new();
    let shared = SHARED.get_or_init(|| {
        let data = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("oath-python");
        oath_runtime::python::install(&data)
            .expect("the managed Python runtime provisions (needs uv, and the network once)");
        data.join("python")
    });
    std::fs::create_dir_all(person.data()).unwrap();
    std::os::unix::fs::symlink(shared, person.data().join("python")).unwrap();
    let work = person.path("work").display().to_string();
    let session = ok(&person.run(
        false,
        &[
            "session",
            "new",
            "--objective",
            "everything",
            "--workspace",
            &work,
        ],
        None,
    ))
    .trim()
    .to_owned();
    let script = person.path("python.json");
    std::fs::write(
        &script,
        json!({ "turns": [
            { "kind": "RESPOND", "finish_reason": "TOOL_CALL",
              "items": [{ "kind": "TOOL_CALL", "call_id": "1", "name": "python.execute",
                          "arguments": json!({ "code": "6 * 7" }).to_string() }] },
            { "kind": "RESPOND", "finish_reason": "STOP",
              "items": [{ "kind": "ASSISTANT_TEXT", "text": "computed" }] }
        ]})
        .to_string(),
    )
    .unwrap();
    let computed = ok(&person.run(
        false,
        &[
            "session",
            "prompt",
            &session,
            "compute",
            "--workspace",
            &work,
            "--model-script",
            script.to_str().unwrap(),
        ],
        None,
    ));
    assert!(computed.contains("computed"), "{computed}");
    std::fs::remove_file(&script).unwrap();

    // A session through the daemon the command starts, answered by the
    // deployment setup declared.
    let answered = person.run(true, &["session", "prompt", &session, "say hello"], None);
    assert!(said(&answered).contains("READY"), "{}", said(&answered));
    assert!(
        String::from_utf8_lossy(&answered.stderr).contains("started a daemon"),
        "{}",
        said(&answered)
    );
    // What a restore leaves, as `oath restore` names it: a store it moved
    // aside beside the data directory, and its staging inside it.
    let replaced = person.path("share/oath.replaced-20261110T000000Z");
    std::fs::create_dir_all(&replaced).unwrap();
    std::fs::write(replaced.join("state.db"), b"a replaced store").unwrap();
    let staging = person.data().join(".restore-20261110T000001Z");
    std::fs::create_dir_all(&staging).unwrap();
    std::fs::write(staging.join("state.db"), b"a staged store").unwrap();

    let made: BTreeSet<PathBuf> = tree(person.dir.path())
        .difference(&before)
        .cloned()
        .collect();
    assert!(!made.is_empty());

    let dry = ok(&person.run(false, &["uninstall", "--dry-run"], None));
    let directories = listed(&dry);
    for path in &made {
        assert!(
            directories.iter().any(|listed| path.starts_with(listed)),
            "{} was made and is not on the list:\n{dry}",
            path.display()
        );
    }
    assert!(dry.contains("  daemon    the one serving at "), "{dry}");
    assert!(
        dry.contains("not searched"),
        "no keyring was reached: {dry}"
    );
    assert!(
        dry.contains("/etc/oath: the system's configuration, never removed"),
        "{dry}"
    );
    assert!(
        dry.contains(&format!("  program: {}", env!("CARGO_BIN_EXE_oath"))),
        "the program's removal is named, and left to the last: {dry}"
    );
    for name in ["keys/", "accounts/", "log/", "python"] {
        assert!(
            dry.contains(&format!("              {name}")),
            "{name}: {dry}"
        );
    }
    assert!(
        dry.contains(&format!("  replaced  {}", replaced.display())),
        "{dry}"
    );
    assert!(
        dry.contains("              .restore-20261110T000001Z/"),
        "{dry}"
    );
    assert!(
        person.data().join("state.db").exists(),
        "a dry run removes nothing"
    );

    // Nothing is removed without a yes where there is no terminal to ask.
    let unasked = person.run(false, &["uninstall"], None);
    assert!(!unasked.status.success(), "{}", said(&unasked));
    assert!(person.data().join("state.db").exists());

    let real = ok(&person.run(false, &["uninstall", "--yes"], None));
    assert!(
        real.starts_with(&dry),
        "the real run lists what the dry run listed:\n{dry}\n---\n{real}"
    );
    assert!(real.contains("stopped the daemon"), "{real}");
    let left: Vec<PathBuf> = tree(person.dir.path())
        .difference(&before)
        .filter(|path| made.contains(*path))
        .cloned()
        .collect();
    assert!(left.is_empty(), "left behind: {left:?}\n{real}");
    assert!(
        shared.join("bin").exists() || shared.exists(),
        "the link's target is kept"
    );
}

//! `oath config` and the daily settings through the installed binary: a daily
//! setting applying in an in-process command and in the daemon alike, a
//! `[grants]` narrowing never dropped, `oath config validate` beside a serving
//! daemon changing nothing and refusing a broken file, and `show` and `paths`
//! saying what is in effect and where.

use std::path::{Path, PathBuf};
use std::process::{Child, Output, Stdio};

const SCRIPT: &str = r#"{
  "turns": [
    { "kind": "RESPOND", "finish_reason": "STOP",
      "items": [{ "kind": "ASSISTANT_TEXT", "text": "answered" }] },
    { "kind": "RESPOND", "finish_reason": "STOP",
      "items": [{ "kind": "ASSISTANT_TEXT", "text": "answered again" }] }
  ]
}"#;

/// A host's directories of its own: configuration, data, state, runtime.
struct Lab {
    dir: crate::scratch::Scratch,
}

impl Lab {
    fn new() -> Self {
        let dir = crate::scratch::tempdir().unwrap();
        for sub in ["config/oath", "data", "state", "run", "ws"] {
            std::fs::create_dir_all(dir.path().join(sub)).unwrap();
        }
        std::fs::write(dir.path().join("m.json"), SCRIPT).unwrap();
        Self { dir }
    }

    fn path(&self, sub: &str) -> PathBuf {
        self.dir.path().join(sub)
    }

    fn config(&self, name: &str, text: &str) -> PathBuf {
        let path = self.path("config/oath").join(name);
        std::fs::write(&path, text).unwrap();
        path
    }

    fn command(&self) -> std::process::Command {
        let mut command = crate::scratch::oath_command();
        command
            .env("XDG_CONFIG_HOME", self.path("config"))
            .env("XDG_STATE_HOME", self.path("state"))
            .env("XDG_RUNTIME_DIR", self.path("run"))
            .env("XDG_CACHE_HOME", self.path("cache"))
            .current_dir(self.path("ws"))
            .arg("--data-dir")
            .arg(self.path("data"));
        command
    }

    fn oath(&self, arguments: &[&str]) -> Output {
        self.command().args(arguments).output().expect("oath runs")
    }

    /// A prompt in process: the grants the host printed before it ran.
    fn granted(&self) -> String {
        let ws = self.path("ws").display().to_string();
        let session = ok(&self.oath(&[
            "session",
            "new",
            "--objective",
            "answer",
            "--workspace",
            &ws,
        ]))
        .trim()
        .to_owned();
        let ran = ok(&self.oath(&[
            "session",
            "prompt",
            &session,
            "say something",
            "--workspace",
            &ws,
            "--model-script",
            &self.path("m.json").display().to_string(),
        ]));
        ran.lines()
            .find(|l| l.starts_with("granted: "))
            .unwrap_or_else(|| panic!("no grants printed: {ran}"))
            .to_owned()
    }

    /// A daemon serving this lab's socket, held until dropped.
    fn daemon(&self, extra: &[&str]) -> Daemon {
        let child = self
            .command()
            .arg("--socket")
            .arg(self.path("s"))
            .args(["daemon", "run", "--workspace"])
            .arg(self.path("ws"))
            .arg("--model-script")
            .arg(self.path("m.json"))
            .args(extra)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("start the daemon");
        let daemon = Daemon(child);
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
        while !self.path("s").exists() {
            assert!(
                std::time::Instant::now() < deadline,
                "the daemon never bound its socket"
            );
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        daemon
    }
}

/// A daemon this test started, ended and waited for however the test ends.
struct Daemon(Child);

impl Drop for Daemon {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn ok(output: &Output) -> String {
    assert!(
        output.status.success(),
        "stdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8_lossy(&output.stdout).into_owned()
}

fn value<'v>(shown: &'v serde_json::Value, key: &str) -> &'v serde_json::Value {
    shown["values"]
        .as_array()
        .unwrap()
        .iter()
        .find(|v| v["key"] == key)
        .unwrap_or_else(|| panic!("no {key}: {shown}"))
}

// `[grants] default` is the set `--allow` gives, in an in-process command and
// in the daemon alike: absent, the built-in tool set as before; a list, that
// list; `default = []`, no tool; and the daemon's inspection shows the person's
// file and its flag over it.
#[test]
fn a_daily_setting_applies_in_process_and_through_the_daemon_alike() {
    let lab = Lab::new();
    let all = lab.granted();
    assert!(all.contains("process.exec"), "today's set: {all}");

    lab.config(
        "config.toml",
        "schema_version = 1\n[grants]\ndefault = [\"filesystem.read\"]\n",
    );
    assert_eq!(lab.granted(), "granted: filesystem.read");
    lab.config(
        "config.toml",
        "schema_version = 1\n[grants]\ndefault = []\n",
    );
    assert_eq!(
        lab.granted(),
        "granted: nothing",
        "an empty list grants none"
    );

    lab.config(
        "config.toml",
        "schema_version = 1\n[grants]\ndefault = [\"filesystem.read\"]\n\
         [memory]\nidle_consolidation_minutes = 5\n",
    );
    let _daemon = lab.daemon(&["--allow", "filesystem.read,process.exec"]);
    let shown: serde_json::Value = serde_json::from_str(&ok(&lab.oath(&[
        "--socket",
        &lab.path("s").display().to_string(),
        "config",
        "show",
        "--json",
    ])))
    .unwrap();
    let grants = value(&shown, "grants.default");
    let sources: Vec<&str> = grants["layers"]
        .as_array()
        .unwrap()
        .iter()
        .map(|l| l["source"].as_str().unwrap())
        .collect();
    assert_eq!(sources, ["DEFAULT", "PERSON", "FLAG"], "{grants}");
    assert_eq!(
        grants["effective"],
        serde_json::json!(["filesystem.read", "process.exec"])
    );
    let idle = value(&shown, "memory.idle_consolidation_minutes");
    assert_eq!(idle["effective"], serde_json::json!(5), "{idle}");
}

// A `config.toml` naming `[grants]` that cannot be read refuses the host, in
// process and as the daemon, naming the file, its line and the key, rather than
// dropping the narrowing it held and granting the whole tool set.
#[test]
fn a_grants_file_that_cannot_be_read_refuses_every_host() {
    let lab = Lab::new();
    let path = lab.config(
        "config.toml",
        "schema_version = 1\n[grants]\ndefault = \"filesystem.read\"\n",
    );
    let ws = lab.path("ws").display().to_string();
    // A command that builds a host in process: `session new` records its
    // session through one.
    let refused = lab.oath(&["session", "new", "--objective", "x", "--workspace", &ws]);
    assert!(!refused.status.success());
    let stderr = String::from_utf8_lossy(&refused.stderr);
    assert!(
        stderr.contains(&format!("{}:3:1: grants.default: ", path.display())),
        "{stderr}"
    );
    let daemon = lab
        .command()
        .arg("--socket")
        .arg(lab.path("s"))
        .args(["daemon", "run", "--workspace", &ws, "--model-script"])
        .arg(lab.path("m.json"))
        .output()
        .unwrap();
    assert!(!daemon.status.success(), "the daemon refused to start too");
    assert!(
        String::from_utf8_lossy(&daemon.stderr).contains("grants.default"),
        "{}",
        String::from_utf8_lossy(&daemon.stderr)
    );
}

/// Every file under `root`, with its length and modification time.
fn snapshot(root: &Path) -> Vec<(PathBuf, u64, std::time::SystemTime)> {
    let mut out = Vec::new();
    let mut stack = vec![root.to_owned()];
    while let Some(dir) = stack.pop() {
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let meta = std::fs::symlink_metadata(entry.path()).unwrap();
            if meta.is_dir() {
                stack.push(entry.path());
            } else {
                out.push((entry.path(), meta.len(), meta.modified().unwrap()));
            }
        }
    }
    out.sort();
    out
}

// `oath config validate` runs beside a serving daemon, reads every file with
// the host's own readers, changes nothing in the data, state or configuration
// directories, and exits non-zero on a file a start would refuse, naming its
// line and the nearest key.
#[test]
fn validate_beside_a_serving_daemon_changes_nothing_and_refuses_a_broken_file() {
    let lab = Lab::new();
    let _daemon = lab.daemon(&[]);
    let models = lab.config(
        "models.toml",
        "schema_version = 1\n[models.box]\nfamily = \"f\"\nversion = \"1\"\ncontxt_limit = 5\n",
    );
    // The configuration, state and folder; the data and runtime directories
    // are the serving daemon's to write, and validate opens neither: a data
    // directory that does not exist is not made. So is the daemon's own
    // log under the state directory, which it writes as it goes on with its
    // start after its socket answers and as it looks again at what changed, and
    // which validate never opens.
    let log = lab.path("state/oath/log");
    let mine = ["config", "state", "ws"].map(|d| lab.path(d));
    let theirs = |files: Vec<(PathBuf, u64, std::time::SystemTime)>| {
        files
            .into_iter()
            .filter(|(path, _, _)| !path.starts_with(&log))
            .collect::<Vec<_>>()
    };
    let before: Vec<_> = mine.iter().map(|d| theirs(snapshot(d))).collect();
    let checked = lab.oath(&["config", "validate"]);
    let after: Vec<_> = mine.iter().map(|d| theirs(snapshot(d))).collect();
    assert_eq!(before, after, "validate changed nothing");
    let elsewhere = lab.path("nothere");
    let again = crate::scratch::oath_command()
        .env("XDG_CONFIG_HOME", lab.path("config"))
        .env("XDG_STATE_HOME", lab.path("state"))
        .env("XDG_RUNTIME_DIR", lab.path("run"))
        .arg("--data-dir")
        .arg(&elsewhere)
        .args(["config", "validate"])
        .output()
        .unwrap();
    assert!(!again.status.success());
    assert!(!elsewhere.exists(), "no store was opened or made");
    assert!(!checked.status.success(), "a broken models.toml fails it");
    let stdout = String::from_utf8_lossy(&checked.stdout);
    assert!(stdout.contains("REFUSES A START"), "{stdout}");
    assert!(
        stdout.contains(&format!(
            "{}:5:1: models.box: unknown key \"contxt_limit\"; did you mean \"context_limit\"?",
            models.display()
        )),
        "{stdout}"
    );
    assert!(lab.path("s").exists(), "the daemon still serves");

    std::fs::remove_file(&models).unwrap();
    let fine = ok(&lab.oath(&["config", "validate"]));
    assert!(fine.contains("nothing here would refuse a start"), "{fine}");
}

// `show` lists every file looked for, a file set aside with its reason, every
// value with its layers, and every directory; `paths` the directories alone.
#[test]
fn show_names_a_file_set_aside_and_paths_every_directory() {
    let lab = Lab::new();
    let config = lab.config("config.toml", "schema_version = 1\n[shell]\nmouse = 3\n");
    let shown = ok(&lab.oath(&["config", "show"]));
    assert!(
        shown.contains(&format!(
            "set aside yours   config.toml      {}",
            config.display()
        )),
        "{shown}"
    );
    assert!(
        shown.contains(&format!("{}:3:1: shell.mouse: ", config.display())),
        "{shown}"
    );
    assert!(
        shown.contains("  shell.mouse = true\n      default  true\n"),
        "{shown}"
    );
    let paths = ok(&lab.oath(&["config", "paths"]));
    for (what, path) in [
        ("config (yours)", lab.path("config/oath")),
        ("data", lab.path("data")),
        ("state", lab.path("state/oath")),
        ("runtime", lab.path("run/oath")),
        ("socket", lab.path("run/oath/oath.sock")),
        ("cache", lab.path("cache/oath")),
    ] {
        assert!(
            paths.contains(&format!("{what:16} {}", path.display())),
            "{what}: {paths}"
        );
    }
}

/// A command building a host in process that the host refuses: its
/// standard error. `session new` records its session through one.
fn refused_prompt(lab: &Lab) -> String {
    let ws = lab.path("ws").display().to_string();
    let refused = lab.oath(&["session", "new", "--objective", "x", "--workspace", &ws]);
    assert!(!refused.status.success(), "the host was refused");
    String::from_utf8_lossy(&refused.stderr).into_owned()
}

// `[memory]`'s sources are read by the host an in-process command builds: a
// local embedder named and not installed, and a curator no models.toml
// declares, each refuse it as their flags would.
#[test]
fn the_memory_settings_reach_the_host_a_command_builds() {
    let lab = Lab::new();
    lab.config(
        "config.toml",
        "schema_version = 1\n[memory]\nembedding = { local = true }\n",
    );
    let stderr = refused_prompt(&lab);
    assert!(
        stderr.contains("the local embedding model is not installed"),
        "{stderr}"
    );
    lab.config(
        "config.toml",
        "schema_version = 1\n[memory]\ncurator = \"nobody\"\n",
    );
    let stderr = refused_prompt(&lab);
    assert!(
        stderr.contains("memory.curator names deployment `nobody`"),
        "{stderr}"
    );
}

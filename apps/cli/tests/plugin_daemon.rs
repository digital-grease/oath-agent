//! Runtime plugins as the daemon runs them, through the installed executable: a
//! person installs a plugin and enables it over the socket, and the daemon
//! starts it at once; a daemon killed with it running leaves its run to the
//! next daemon's recovery, which stops it and starts a new one; a disable stops
//! it at once.
//!
//! These need bubblewrap and `/usr/bin/python3`, as the plugin host's own
//! tests do.

use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

use oath_core::plugin::{PluginInstance, PluginInstanceStatus};
use oath_store::{Database, DatabaseConfig};

/// An exporter that answers everything and is always well.
const EXPORTER: &str = r#"#!/usr/bin/python3
import json, sys
for line in sys.stdin:
    message = json.loads(line)
    if "id" not in message:
        continue
    method = message["method"]
    if method == "initialize":
        result = {"interfaces": [{"name": "TELEMETRY_EXPORTER", "versions": [1]}]}
    elif method == "health":
        result = {"healthy": True}
    else:
        result = {}
    sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": message["id"], "result": result}) + "\n")
    sys.stdout.flush()
"#;

const MANIFEST: &str = r#"schema_version = 1
name = "exporter"
version = "1.0.0"
description = "Exports nothing yet."

[launch]
program = "bin/exporter"

[[interfaces]]
name = "TELEMETRY_EXPORTER"
versions = [1]
"#;

const SCRIPT: &str = r#"{ "turns": [] }"#;

struct Lab {
    dir: crate::scratch::Scratch,
}

/// A daemon serving the lab, killed when dropped, as a host that dies is.
struct Daemon(Child);

impl Drop for Daemon {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

impl Lab {
    fn new() -> Self {
        assert!(Path::new("/usr/bin/python3").exists());
        let dir = crate::scratch::tempdir().unwrap();
        let plugin = dir.path().join("config/oath/plugins/exporter");
        std::fs::create_dir_all(plugin.join("bin")).unwrap();
        std::fs::write(plugin.join("plugin.toml"), MANIFEST).unwrap();
        std::fs::write(plugin.join("bin/exporter"), EXPORTER).unwrap();
        std::fs::set_permissions(
            plugin.join("bin/exporter"),
            std::os::unix::fs::PermissionsExt::from_mode(0o755),
        )
        .unwrap();
        for sub in ["data", "ws", "run"] {
            std::fs::create_dir_all(dir.path().join(sub)).unwrap();
        }
        std::fs::write(dir.path().join("m.json"), SCRIPT).unwrap();
        Self { dir }
    }

    fn path(&self, sub: &str) -> PathBuf {
        self.dir.path().join(sub)
    }

    fn command(&self) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_oath"));
        command
            .arg("--data-dir")
            .arg(self.path("data"))
            .env("XDG_CONFIG_HOME", self.path("config"))
            .env("XDG_RUNTIME_DIR", self.path("run"));
        command
    }

    fn run(&self, arguments: &[&str], socket: bool) -> String {
        let mut command = self.command();
        if socket {
            command.arg("--socket").arg(self.path("s"));
        }
        let output: Output = command.args(arguments).output().unwrap();
        assert!(
            output.status.success(),
            "{arguments:?} failed:\n{}\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        String::from_utf8_lossy(&output.stdout).into_owned()
    }

    fn daemon(&self) -> Daemon {
        let _ = std::fs::remove_file(self.path("s"));
        let child = self
            .command()
            .arg("--socket")
            .arg(self.path("s"))
            .args(["daemon", "run", "--workspace"])
            .arg(self.path("ws"))
            .arg("--model-script")
            .arg(self.path("m.json"))
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let daemon = Daemon(child);
        let deadline = Instant::now() + Duration::from_secs(30);
        while std::os::unix::net::UnixStream::connect(self.path("s")).is_err() {
            assert!(Instant::now() < deadline, "the daemon never served");
            std::thread::sleep(Duration::from_millis(20));
        }
        daemon
    }

    /// Every run of a plugin, oldest first, read from the store beside the
    /// daemon.
    fn runs(&self) -> Vec<PluginInstance> {
        let db = Arc::new(
            Database::open(DatabaseConfig::new(oath_store::paths::database_path(
                &self.path("data"),
            )))
            .unwrap(),
        );
        let reader = db.reader().unwrap();
        let mut statement = reader
            .prepare("SELECT id FROM plugin_instances ORDER BY started_at, id")
            .unwrap();
        let ids: Vec<String> = statement
            .query_map([], |row| row.get(0))
            .unwrap()
            .map(Result::unwrap)
            .collect();
        ids.iter()
            .map(|id| {
                oath_store::repository::plugin::get(&reader, id.parse().unwrap())
                    .unwrap()
                    .unwrap()
            })
            .collect()
    }

    fn until(&self, what: &str, done: impl Fn(&[PluginInstance]) -> bool) {
        let deadline = Instant::now() + Duration::from_secs(30);
        loop {
            if done(&self.runs()) {
                return;
            }
            assert!(
                Instant::now() < deadline,
                "timed out waiting until {what}: {:?}",
                self.runs()
            );
            std::thread::sleep(Duration::from_millis(50));
        }
    }
}

fn field<'a>(output: &'a str, name: &str) -> &'a str {
    output
        .lines()
        .find_map(|line| line.strip_prefix(name))
        .map(str::trim)
        .unwrap_or_else(|| panic!("no {name} in:\n{output}"))
}

#[test]
fn the_daemon_runs_a_plugin_a_person_enables_and_recovers_it_after_a_kill() {
    let lab = Lab::new();
    let plugin = lab.path("config/oath/plugins/exporter");
    let installed = lab.run(
        &["extension", "install", &plugin.display().to_string()],
        false,
    );
    let id = field(&installed, "extension ").to_owned();
    let digest = field(&installed, "digest ").to_owned();

    // Installed, not enabled: the daemon runs nothing.
    let daemon = lab.daemon();
    std::thread::sleep(Duration::from_millis(300));
    assert!(lab.runs().is_empty());

    // Enabled over the socket: the daemon starts it at once.
    lab.run(
        &[
            "extension",
            "enable",
            &id,
            "--digest",
            &digest,
            "--visibility",
            "metadata",
        ],
        true,
    );
    lab.until("it runs", |runs| {
        runs.len() == 1 && runs[0].status == PluginInstanceStatus::Running
    });

    // Killed with it running: the next daemon's recovery stops the run its
    // predecessor left, and the daemon starts a new one.
    drop(daemon);
    assert_eq!(lab.runs()[0].status, PluginInstanceStatus::Running);
    let _daemon = lab.daemon();
    lab.until("a new run runs", |runs| {
        runs.len() == 2
            && runs[0].status == PluginInstanceStatus::Stopped
            && runs[1].status == PluginInstanceStatus::Running
    });

    // Disabled over the socket: stopped at once.
    lab.run(&["extension", "disable", &id], true);
    lab.until("it stopped", |runs| {
        runs.len() == 2 && runs[1].status == PluginInstanceStatus::Stopped
    });
}

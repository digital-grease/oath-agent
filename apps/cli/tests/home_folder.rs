//! A host started in the home, or in a folder holding or within the host's
//! own directories, through the installed executable.
//!
//! No session works there; the host still runs its commands, and says
//! where to start one. Every directory the host keeps is the test's own:
//! `HOME`, the data directory and every XDG directory are under its
//! temporary directory, so nothing here reaches the machine's state.

use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

struct Lab {
    dir: crate::scratch::Scratch,
}

impl Lab {
    fn new() -> Self {
        let dir = crate::scratch::tempdir().unwrap();
        for sub in ["home/projects/app", "data", "config", "run", "state"] {
            std::fs::create_dir_all(dir.path().join(sub)).unwrap();
        }
        Self { dir }
    }

    fn path(&self, relative: &str) -> PathBuf {
        self.dir.path().join(relative)
    }

    /// `oath` run in `cwd`, with this lab's home and directories.
    fn oath(&self, cwd: &Path, arguments: &[&str]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_oath"))
            .current_dir(cwd)
            .arg("--data-dir")
            .arg(self.path("data"))
            .env("HOME", self.path("home"))
            .env("XDG_CONFIG_HOME", self.path("config"))
            .env("XDG_RUNTIME_DIR", self.path("run"))
            .env("XDG_STATE_HOME", self.path("state"))
            .env("XDG_DATA_HOME", self.path("data-home"))
            .stdin(Stdio::null())
            .args(arguments)
            .output()
            .expect("run oath")
    }
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

fn refused_for_its_place(output: &Output, what: &str) {
    assert!(!output.status.success(), "{what} was not refused");
    let said = stderr(output);
    assert!(
        said.contains("a session cannot work in this folder"),
        "{what}: {said}"
    );
    assert!(
        said.contains("Start one in a project's folder"),
        "{what} says where to start one: {said}"
    );
}

// `oath` typed in the home starts no session there and says where to start one;
// its other commands still run there; a project within the home is a folder
// like any other.
#[test]
fn a_host_started_in_the_home_runs_its_commands_and_starts_no_session_there() {
    let lab = Lab::new();
    let home = lab.path("home");
    let refused = lab.oath(&home, &["session", "new", "--objective", "work here"]);
    refused_for_its_place(&refused, "a session in the home");
    assert!(
        stderr(&refused).contains("the home folder"),
        "{}",
        stderr(&refused)
    );

    let version = lab.oath(&home, &["version"]);
    assert!(version.status.success(), "{}", stderr(&version));
    let doctor = lab.oath(&home, &["doctor"]);
    assert!(doctor.status.success(), "doctor: {}", stderr(&doctor));
    // A repair starts a host there, which says why it starts no session.
    let repaired = lab.oath(&home, &["doctor", "--repair"]);
    assert!(
        repaired.status.success(),
        "doctor --repair: {}",
        stderr(&repaired)
    );
    assert!(
        stderr(&repaired).contains("Start one in a project's folder"),
        "the host says so when it starts: {}",
        stderr(&repaired)
    );

    let app = lab.path("home/projects/app");
    let made = lab.oath(&app, &["session", "new", "--objective", "work in the app"]);
    assert!(made.status.success(), "{}", stderr(&made));
}

// A folder holding the data directory, and one within the state directory, are
// refused, whether the host was started there or the folder was named.
#[test]
fn a_session_is_refused_in_a_folder_holding_the_data_directory_or_within_the_state_directory() {
    let lab = Lab::new();
    let holding = lab.oath(lab.dir.path(), &["session", "new", "--objective", "x"]);
    refused_for_its_place(&holding, "a folder holding the data directory");
    assert!(stderr(&holding).contains("holds"), "{}", stderr(&holding));

    let within = lab.path("state/oath/inside");
    std::fs::create_dir_all(&within).unwrap();
    let named = lab.oath(
        &lab.path("home/projects/app"),
        &[
            "session",
            "new",
            "--objective",
            "x",
            "--workspace",
            &within.display().to_string(),
        ],
    );
    refused_for_its_place(&named, "a folder within the state directory");
    assert!(stderr(&named).contains("lies within"), "{}", stderr(&named));
}

//! `oath python add`, `remove` and `packages` through the installed
//! executable.
//!
//! A person adds a folder's packages at their terminal; a requirement that
//! names a URL, a path, a repository or an option is refused saying why; a
//! repository's file installs nothing unless the person names it; a daemon
//! serving the folder sees a change at its next execution without being
//! told; and `oath doctor` reports an environment that is not on the host as
//! recorded. Every package comes from wheels the test writes, so nothing
//! reaches the network.

use std::path::PathBuf;
use std::process::{Child, Command, Output, Stdio};
use std::sync::Arc;

use oath_core::event::{DomainEvent, EventEnvelope};
use oath_core::ids::SessionId;
use oath_core::kernel::KernelEndReason;
use oath_store::{Database, DatabaseConfig, EventQuery, EventStore, SqliteEventStore};
use serde_json::Value;

#[path = "../../../crates/execution/tests/fixtures/wheels.rs"]
mod wheels;
use wheels::Wheel;

pub(crate) struct Lab {
    dir: crate::scratch::Scratch,
    /// The data directory's, on the filesystem the shared runtime and
    /// `uv`'s cache are on, as a host's data directory holds its
    /// environments and its cache together. The rest stays in the system's
    /// temporary directory: the folder would otherwise be inside this
    /// repository's checkout, and the daemon's socket path too long.
    data: crate::scratch::Scratch,
}

impl Lab {
    pub(crate) fn new() -> Self {
        let dir = crate::scratch::tempdir().unwrap();
        for sub in ["repo", "run", "state", "config"] {
            std::fs::create_dir_all(dir.path().join(sub)).unwrap();
        }
        let data = crate::scratch::tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
        std::fs::create_dir_all(data.path().join("data")).unwrap();
        static SHARED: std::sync::OnceLock<PathBuf> = std::sync::OnceLock::new();
        let shared = SHARED.get_or_init(|| {
            let data = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("oath-python");
            oath_runtime::python::install(&data)
                .expect("the managed Python runtime provisions (needs uv, and the network once)");
            data.join("python")
        });
        std::os::unix::fs::symlink(shared, data.path().join("data/python")).unwrap();
        let lab = Self { dir, data };
        Wheel {
            name: "alpha",
            version: "1.0",
            requires: &["beta>=2"],
            files: &[("alpha/__init__.py", "WHERE = 'the folder'\n")],
        }
        .write(&lab.path("wheels"));
        Wheel::module("beta", "2.1", &[("beta/__init__.py", "")]).write(&lab.path("wheels"));
        Wheel::module("gamma", "3.0", &[("gamma/__init__.py", "")]).write(&lab.path("wheels"));
        lab
    }

    pub(crate) fn path(&self, sub: &str) -> PathBuf {
        self.dir.path().join(sub)
    }

    pub(crate) fn data(&self) -> PathBuf {
        self.data.path().join("data")
    }

    pub(crate) fn repo(&self) -> String {
        self.path("repo").display().to_string()
    }

    pub(crate) fn oath(&self, arguments: &[&str]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_oath"))
            .arg("--data-dir")
            .arg(self.data())
            .env("XDG_CONFIG_HOME", self.path("config"))
            .env("XDG_RUNTIME_DIR", self.path("run"))
            .env("XDG_STATE_HOME", self.path("state"))
            .stdin(Stdio::null())
            .args(arguments)
            .output()
            .expect("run oath")
    }

    /// `oath python <command> ...` on the lab's folder, from its wheels.
    pub(crate) fn python(&self, command: &str, arguments: &[&str]) -> Output {
        let mut all = vec!["python", command];
        all.extend_from_slice(arguments);
        let repo = self.repo();
        let wheels = self.path("wheels").display().to_string();
        all.extend_from_slice(&["--workspace", &repo]);
        if command != "packages" {
            all.extend_from_slice(&["--wheels", &wheels]);
        }
        self.oath(&all)
    }

    fn doctor(&self) -> Value {
        let output = self.oath(&["doctor", "--json"]);
        serde_json::from_slice(&output.stdout).unwrap_or_else(|e| {
            panic!(
                "doctor's report: {e}: {}{}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            )
        })
    }

    pub(crate) fn environments(&self) -> Vec<PathBuf> {
        std::fs::read_dir(self.data().join("kernel-environments"))
            .map(|entries| {
                entries
                    .flatten()
                    .map(|e| e.path())
                    .filter(|p| !p.file_name().unwrap().to_string_lossy().starts_with('.'))
                    .collect()
            })
            .unwrap_or_default()
    }

    pub(crate) fn events(&self) -> Vec<EventEnvelope> {
        SqliteEventStore::new(
            Arc::new(Database::open(DatabaseConfig::new(self.data().join("state.db"))).unwrap()),
            Arc::new(oath_core::event::UpcasterRegistry::builtin()),
        )
        .read(&EventQuery::default())
        .unwrap()
    }

    pub(crate) fn script(&self, name: &str, turns: &[Value]) -> String {
        let path = self.path(name);
        std::fs::write(&path, serde_json::json!({ "turns": turns }).to_string()).unwrap();
        path.display().to_string()
    }

    fn daemon(&self, turns: &[Value]) -> Daemon {
        let script = self.script("daemon.json", turns);
        let child = Command::new(env!("CARGO_BIN_EXE_oath"))
            .arg("--data-dir")
            .arg(self.data())
            .env("XDG_CONFIG_HOME", self.path("config"))
            .env("XDG_RUNTIME_DIR", self.path("run"))
            .env("XDG_STATE_HOME", self.path("state"))
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .args(["daemon", "run", "--workspace", &self.repo()])
            .args(["--model-script", &script])
            .spawn()
            .unwrap();
        let daemon = Daemon(child);
        let socket = oath_store::paths::socket_path(&self.path("run/oath"));
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
        while std::os::unix::net::UnixStream::connect(&socket).is_err() {
            assert!(
                std::time::Instant::now() < deadline,
                "the daemon never served"
            );
            std::thread::sleep(std::time::Duration::from_millis(25));
        }
        daemon
    }
}

/// A daemon, stopped as a service manager stops it when dropped.
struct Daemon(Child);

impl Drop for Daemon {
    fn drop(&mut self) {
        let _ = Command::new("kill")
            .args(["-TERM", &self.0.id().to_string()])
            .status();
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
        while self.0.try_wait().ok().flatten().is_none() {
            if std::time::Instant::now() > deadline {
                let _ = self.0.kill();
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(25));
        }
        let _ = self.0.wait();
    }
}

fn succeed(output: Output, what: &str) -> String {
    let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
    assert!(
        output.status.success(),
        "{what} failed:\nstdout: {stdout}\nstderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    stdout
}

fn fail(output: Output, what: &str) -> String {
    assert!(!output.status.success(), "{what} succeeded");
    String::from_utf8_lossy(&output.stderr).into_owned()
}

fn findings(report: &Value, kind: &str) -> Vec<Value> {
    report["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|finding| finding["kind"] == kind)
        .cloned()
        .collect()
}

fn python(code: &str) -> Value {
    serde_json::json!({
        "kind": "RESPOND", "finish_reason": "TOOL_CALL",
        "items": [{ "kind": "TOOL_CALL", "call_id": "1", "name": "python.execute",
                    "arguments": serde_json::json!({ "code": code }).to_string() }]
    })
}

fn answer(text: &str) -> Value {
    serde_json::json!({
        "kind": "RESPOND", "finish_reason": "STOP",
        "items": [{ "kind": "ASSISTANT_TEXT", "text": text }]
    })
}

// A person adds packages for a folder at their terminal, sees them with what
// they are locked to, and removes them; each act is recorded as theirs on the
// folder's stream.
#[test]
fn a_person_adds_lists_and_removes_a_folders_packages_at_their_terminal() {
    let lab = Lab::new();
    let none = succeed(lab.python("packages", &[]), "packages before");
    assert!(none.contains("packages  none"), "{none}");

    let added = succeed(lab.python("add", &["alpha"]), "add");
    assert!(added.contains("packages  alpha"), "{added}");
    assert!(added.contains("locked    alpha==1.0"), "{added}");
    assert!(added.contains("locked    beta==2.1"), "{added}");
    let listed = succeed(lab.python("packages", &[]), "packages");
    assert!(listed.contains("state     made"), "{listed}");
    assert_eq!(lab.environments().len(), 1);

    let same = succeed(lab.python("add", &["alpha"]), "the same again");
    assert!(same.contains("unchanged"), "{same}");

    let more = succeed(lab.python("add", &["gamma==3.0"]), "add another");
    assert!(more.contains("packages  alpha, gamma==3.0"), "{more}");
    let fewer = succeed(lab.python("remove", &["ALPHA"]), "remove");
    assert!(fewer.contains("packages  gamma==3.0"), "{fewer}");
    assert!(!fewer.contains("beta"), "{fewer}");
    let refused = fail(lab.python("remove", &["delta"]), "remove what is not there");
    assert!(refused.contains("no requirement for delta"), "{refused}");
    let gone = succeed(lab.python("remove", &["gamma"]), "remove the last");
    assert!(gone.contains("packages  none"), "{gone}");

    let recorded: Vec<_> = lab
        .events()
        .into_iter()
        .filter_map(|e| match e.payload {
            DomainEvent::KernelEnvironmentRecorded(recorded) => {
                assert_eq!(e.principal_id, Some(oath_core::principal::LOCAL_USER));
                assert_eq!(e.stream.kind(), oath_core::event::StreamKind::Workspace);
                Some(recorded.requirements)
            }
            _ => None,
        })
        .collect();
    assert_eq!(
        recorded,
        vec![
            vec!["alpha".to_owned()],
            vec!["alpha".to_owned(), "gamma==3.0".to_owned()],
            vec!["gamma==3.0".to_owned()],
            Vec::new(),
        ]
    );
}

// Wheels only and hash-locked imply packages from an index, so a requirement
// naming a URL, a path or a repository is refused, as is an option, each saying
// why, and nothing is recorded or made.
#[test]
fn a_refused_requirement_names_why_and_nothing_is_recorded() {
    let lab = Lab::new();
    for (requirement, why) in [
        ("x @ https://example.com/x.whl", "names a URL"),
        ("https://example.com/x-1.0-py3-none-any.whl", "names a URL"),
        ("./wheels/alpha-1.0-py3-none-any.whl", "names a path"),
        (
            "git+https://example.com/x.git",
            "names a version-control repository",
        ),
        ("--index-url=https://evil.example", "is an option"),
        ("alpha; os.system('id')", "a marker"),
    ] {
        let said = fail(
            lab.oath(&[
                "python",
                "add",
                "--workspace",
                &lab.repo(),
                "--",
                requirement,
            ]),
            requirement,
        );
        assert!(said.contains(why), "{requirement}: {said}");
    }
    let file = lab.path("reqs.txt");
    std::fs::write(&file, "alpha\n-r /etc/other.txt\n").unwrap();
    let said = fail(
        lab.python("add", &["-r", &file.display().to_string()]),
        "a file naming another",
    );
    assert!(said.contains("line 2"), "{said}");
    assert!(said.contains("is an option"), "{said}");
    let none = succeed(lab.python("packages", &[]), "packages");
    assert!(none.contains("packages  none"), "{none}");
    assert!(lab.environments().is_empty());
}

// Invariant 13: a repository's file naming packages installs nothing: a session
// working in the folder has none until the person points `-r` at the file,
// whose hashes are dropped and relocked.
#[test]
fn a_repositorys_requirements_file_installs_nothing_unless_the_person_names_it() {
    let lab = Lab::new();
    let file = lab.path("repo/requirements.txt");
    std::fs::write(
        &file,
        "# the project's\nalpha==1.0 \\\n    --hash=sha256:0000000000000000000000000000000000000000000000000000000000000000\n",
    )
    .unwrap();
    std::fs::create_dir_all(lab.path("repo/.oath")).unwrap();
    std::fs::write(lab.path("repo/.oath/requirements.txt"), "gamma\n").unwrap();
    let none = succeed(lab.python("packages", &[]), "packages");
    assert!(none.contains("packages  none"), "{none}");
    let named = succeed(
        lab.python("add", &["-r", &file.display().to_string()]),
        "the file, named",
    );
    assert!(named.contains("packages  alpha==1.0"), "{named}");
    assert!(!named.contains("gamma"), "{named}");
}

// Packages are a folder's whose kernels may run, and no session works in the
// host's own directories, so none of them has packages.
#[test]
fn a_folder_no_session_may_work_in_has_no_packages() {
    let lab = Lab::new();
    let data = lab.data().display().to_string();
    let said = fail(
        lab.oath(&["python", "add", "alpha", "--workspace", &data]),
        "the data directory",
    );
    assert!(said.contains("no kernel works in this folder"), "{said}");
    assert!(lab.environments().is_empty());
}

// A daemon serving the folder is not told; it reads the folder's record at each
// execution, so its session's next execution has the package, its kernel
// replaced, saved and restored, ended `RESTARTED`.
#[test]
fn a_daemon_serving_the_folder_sees_a_package_added_at_its_next_execution() {
    let lab = Lab::new();
    let session: SessionId = succeed(
        lab.oath(&[
            "session",
            "new",
            "--objective",
            "packages",
            "--workspace",
            &lab.repo(),
        ]),
        "new",
    )
    .trim()
    .parse()
    .unwrap();
    let daemon = lab.daemon(&[
        python("kept = 41"),
        answer("set"),
        python("import alpha\n(alpha.WHERE, kept + 1)"),
        answer("done"),
    ]);
    let id = session.to_string();
    succeed(
        lab.oath(&["--daemon", "session", "prompt", &id, "set it"]),
        "the first prompt",
    );
    // At the person's terminal, while the daemon serves.
    succeed(lab.python("add", &["alpha"]), "add");
    succeed(
        lab.oath(&["--daemon", "session", "prompt", &id, "use it"]),
        "the second prompt",
    );
    drop(daemon);
    let events = lab.events();
    let said = events
        .iter()
        .rev()
        .find_map(|e| match &e.payload {
            DomainEvent::OperationCompleted(completed) => {
                let said = format!("{:?}", completed.observation);
                said.contains("kernel kernel_").then_some(said)
            }
            _ => None,
        })
        .expect("an execution completed");
    assert!(said.contains("result: ('the folder', 42)"), "{said}");
    let ends: Vec<_> = events
        .iter()
        .filter_map(|e| match &e.payload {
            DomainEvent::KernelEnded(ended) => Some(ended.reason),
            _ => None,
        })
        .collect();
    assert_eq!(ends.first(), Some(&KernelEndReason::Restarted), "{ends:?}");
}

// Doctor reports a folder's environment whose directory is gone or holds
// another list as a defect, one made for another runtime as information, and
// makes nothing: the person's `oath python add` makes it again, an altered one
// in place, where the add had reported the folder unchanged and left it
// altered.
#[test]
fn doctor_reports_an_environment_missing_altered_or_for_another_runtime() {
    let lab = Lab::new();
    succeed(lab.python("add", &["alpha"]), "add");
    let report = lab.doctor();
    assert!(
        findings(&report, "kernel_environment_missing").is_empty()
            && findings(&report, "kernel_environment_altered").is_empty(),
        "{report}"
    );
    let environment = lab.environments().pop().unwrap();

    std::fs::write(environment.join("requirements.lock"), "something else\n").unwrap();
    let altered = findings(&lab.doctor(), "kernel_environment_altered");
    assert_eq!(altered.len(), 1, "{altered:?}");
    assert_eq!(altered[0]["weight"], "defect");
    let listed = succeed(lab.python("packages", &[]), "packages");
    assert!(listed.contains("state     altered"), "{listed}");

    // Made again by the person, in place, with nothing named.
    let repaired = succeed(lab.python("add", &[]), "made again in place");
    assert!(repaired.contains("made      now"), "{repaired}");
    assert!(repaired.contains("was made again"), "{repaired}");
    let report = lab.doctor();
    assert!(
        findings(&report, "kernel_environment_altered").is_empty(),
        "{report}"
    );
    let listed = succeed(lab.python("packages", &[]), "packages");
    assert!(listed.contains("state     made"), "{listed}");
    assert_eq!(lab.environments(), vec![environment.clone()]);
    // The altered one set aside, never removed by the command, since a
    // kernel may have it mounted; a host's start removes it.
    let set_aside = || -> Vec<String> {
        std::fs::read_dir(lab.data().join("kernel-environments"))
            .unwrap()
            .flatten()
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .filter(|name| name.starts_with(".retired-"))
            .collect()
    };
    assert_eq!(set_aside().len(), 1, "{:?}", set_aside());
    succeed(lab.oath(&["doctor", "--repair"]), "a host's start");
    assert!(set_aside().is_empty(), "{:?}", set_aside());
    assert!(environment.join("COMPLETE").is_file());

    std::fs::remove_dir_all(&environment).unwrap();
    let output = lab.oath(&["doctor", "--json"]);
    assert_eq!(output.status.code(), Some(1), "a defect");
    let report: Value = serde_json::from_slice(&output.stdout).unwrap();
    let missing = findings(&report, "kernel_environment_missing");
    assert_eq!(missing.len(), 1, "{report}");
    assert!(
        missing[0]["detail"]
            .as_str()
            .unwrap()
            .contains("oath python add"),
        "{missing:?}"
    );
    assert!(!environment.exists(), "doctor makes nothing");

    // Made again by the person, with nothing named.
    let again = succeed(lab.python("add", &[]), "made again");
    assert!(again.contains("unchanged"), "{again}");
    assert!(again.contains("made      now"), "{again}");
    assert!(environment.is_dir());
    assert!(findings(&lab.doctor(), "kernel_environment_missing").is_empty());

    // A record whose digest this runtime would not give its list, as one
    // an earlier build recorded.
    let connection = rusqlite::Connection::open(lab.data().join("state.db")).unwrap();
    connection
        .execute(
            "UPDATE kernel_environments SET digest = ?1 WHERE replaced_at IS NULL",
            [format!("blake3:{}", "ab".repeat(32))],
        )
        .unwrap();
    drop(connection);
    let other = findings(&lab.doctor(), "kernel_environment_other_runtime");
    assert_eq!(other.len(), 1);
    assert_eq!(other[0]["weight"], "information");
    let listed = succeed(lab.python("packages", &[]), "packages");
    assert!(listed.contains("state     other runtime"), "{listed}");
}

// A folder's environment one of whose files is `uv`'s cache's own inode, as
// `uv` linked them before every install copied, is named by `oath doctor` as
// `environment_linked_to_cache`, information, with the folder it serves, doctor
// exiting 0 and changing nothing.
#[test]
fn doctor_names_an_environment_linked_to_uvs_cache_as_information() {
    use std::os::unix::fs::MetadataExt as _;
    let lab = Lab::new();
    succeed(lab.python("add", &["alpha"]), "add");
    assert!(
        findings(&lab.doctor(), "environment_linked_to_cache").is_empty(),
        "files of its own"
    );
    let environment = lab.environments().pop().unwrap();
    let cached = lab.data().join(format!(
        "python/cache/oath-test-linked-{}.py",
        std::process::id()
    ));
    std::fs::write(&cached, "LINKED = 1\n").unwrap();
    struct Gone(PathBuf);
    impl Drop for Gone {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.0);
        }
    }
    let _gone = Gone(cached.clone());
    std::fs::hard_link(&cached, environment.join("site/linked.py")).unwrap();

    let output = lab.oath(&["doctor", "--json"]);
    assert_eq!(output.status.code(), Some(0), "information only");
    let report: Value = serde_json::from_slice(&output.stdout).unwrap();
    let linked = findings(&report, "environment_linked_to_cache");
    assert_eq!(linked.len(), 1, "{report}");
    assert_eq!(linked[0]["weight"], "information");
    let folder = std::fs::canonicalize(lab.repo()).unwrap();
    assert!(
        linked[0]["subject"]
            .as_str()
            .unwrap()
            .ends_with(&format!(" of {}", folder.display())),
        "{linked:?}"
    );
    assert!(
        linked[0]["detail"]
            .as_str()
            .unwrap()
            .contains("site/linked.py the first by name"),
        "{linked:?}"
    );
    assert_eq!(
        std::fs::metadata(environment.join("site/linked.py"))
            .unwrap()
            .ino(),
        std::fs::metadata(&cached).unwrap().ino(),
        "doctor changed nothing"
    );
}

//! The Landlock step as the installed binary's hidden subcommand.
//!
//! The execution crate's tests run the step's body from their own test
//! binary; these run it as a host does, `oath __landlock`, inside a sandbox
//! built by hand with bubblewrap, before a command connecting to a socket a
//! program outside it made. They need bubblewrap and `/usr/bin/python3`, and
//! fail without them; the restriction itself needs a kernel offering
//! Landlock's ninth ABI, and where the host's probe says it is unavailable
//! the restricted case says so and checks nothing, never failing.

use std::os::unix::net::UnixListener;
use std::process::{Command, Output, Stdio};

use oath_execution::sandbox::landlock::TARGET;

const BWRAP: &str = "/usr/bin/bwrap";

/// A client connecting to the socket at `/run/host/host.sock`.
const CLIENT: &str = "import socket\n\
client = socket.socket(socket.AF_UNIX)\n\
try:\n    \
    client.connect('/run/host/host.sock')\n    \
    print('CONNECTED')\n\
except OSError as error:\n    \
    print('REFUSED', error.errno)\n";

/// Run `command` in a sandbox built by hand: the host's `/` read-only, the
/// directory holding the host's socket at `/run/host`, and the installed
/// binary at the step's place.
fn sandboxed(dir: &std::path::Path, command: &[&str]) -> Output {
    Command::new(BWRAP)
        .args([
            "--unshare-user",
            "--unshare-pid",
            "--unshare-net",
            "--die-with-parent",
            "--ro-bind",
            "/",
            "/",
            "--dev",
            "/dev",
            "--proc",
            "/proc",
            "--tmpfs",
            "/run",
            "--tmpfs",
            "/opt",
        ])
        .arg("--bind")
        .arg(dir)
        .arg("/run/host")
        .arg("--ro-bind")
        .arg(env!("CARGO_BIN_EXE_oath"))
        .arg(oath_runtime::LandlockStep::installed("/").command(TARGET, &[])[0].clone())
        .args(command)
        .env_clear()
        .stdin(Stdio::null())
        .output()
        .unwrap()
}

// `oath __landlock restrict 0 <command>` inside a sandbox restricts itself and
// becomes the command, whose words, `-c` among them, reach it as they were
// given: a socket a program outside made is refused to it where the kernel
// offers the restriction, and the same command run without the step reaches it.
#[test]
fn the_installed_binarys_step_refuses_a_socket_made_outside_and_runs_the_command() {
    let dir = crate::scratch::tempdir().unwrap();
    let listener = UnixListener::bind(dir.path().join("host.sock")).unwrap();
    listener.set_nonblocking(true).unwrap();
    let plain = sandboxed(dir.path(), &["/usr/bin/python3", "-c", CLIENT]);
    assert_eq!(
        String::from_utf8_lossy(&plain.stdout).trim(),
        "CONNECTED",
        "{}",
        String::from_utf8_lossy(&plain.stderr)
    );
    if oath_runtime::landlock_probe() == oath_runtime::LandlockProbe::Unavailable {
        use std::io::Write as _;
        let _ = writeln!(
            std::io::stderr(),
            "skipped: this kernel offers no Landlock restriction on named sockets"
        );
        return;
    }
    let target = oath_runtime::LandlockStep::installed("/").command(TARGET, &[]);
    let restricted = sandboxed(
        dir.path(),
        &[
            target[0].to_str().unwrap(),
            oath_runtime::LANDLOCK_SUBCOMMAND,
            "restrict",
            "0",
            "/usr/bin/python3",
            "-c",
            CLIENT,
        ],
    );
    assert!(
        restricted.status.success(),
        "{:?}: {}",
        restricted.status,
        String::from_utf8_lossy(&restricted.stderr)
    );
    assert_eq!(
        String::from_utf8_lossy(&restricted.stdout).trim(),
        "REFUSED 13"
    );
}

// The step is for a sandbox's launch alone: hidden from the help, and run
// by hand without its words it refuses, with the trampoline's status, and
// runs nothing.
#[test]
fn the_step_is_hidden_and_refuses_without_its_words() {
    let help = crate::scratch::oath_command()
        .arg("--help")
        .output()
        .unwrap();
    assert!(!String::from_utf8_lossy(&help.stdout).contains("landlock"));
    for words in [vec![], vec!["restrict"], vec!["restrict", "0"]] {
        let refused = crate::scratch::oath_command()
            .arg(oath_runtime::LANDLOCK_SUBCOMMAND)
            .args(&words)
            .output()
            .unwrap();
        assert_eq!(refused.status.code(), Some(125), "{words:?}");
        assert!(
            String::from_utf8_lossy(&refused.stderr).contains("could not be applied"),
            "{words:?}"
        );
    }
}

/// One `exec` that runs `true`.
const RUN_SCRIPT: &str = r#"{
  "turns": [
    { "kind": "RESPOND", "finish_reason": "TOOL_CALL",
      "items": [{ "kind": "TOOL_CALL", "call_id": "1", "name": "exec",
                  "arguments": "{\"argv\":[\"true\"],\"timeout_ms\":10000}" }] },
    { "kind": "RESPOND", "finish_reason": "STOP",
      "items": [{ "kind": "ASSISTANT_TEXT", "text": "ran" }] }
  ]
}"#;

// A host the command line starts names its own binary as the Landlock step and
// asks the kernel at its start, so a process it runs is restricted where the
// kernel offers the restriction, its spec saying APPLIED and naming the step it
// ran, and said UNAVAILABLE where the kernel offers none.
#[test]
fn a_host_the_command_line_starts_restricts_its_sandboxes_where_the_kernel_offers_it() {
    use oath_store::EventStore as _;
    let dir = crate::scratch::tempdir().unwrap();
    let (data, repo) = (dir.path().join("data"), dir.path().join("repo"));
    std::fs::create_dir_all(&repo).unwrap();
    let script = dir.path().join("run.json");
    std::fs::write(&script, RUN_SCRIPT).unwrap();
    let oath = |arguments: &[&str]| {
        let output = crate::scratch::oath_command()
            .arg("--data-dir")
            .arg(&data)
            .env("XDG_CONFIG_HOME", dir.path().join("config"))
            .env("XDG_STATE_HOME", dir.path().join("state"))
            .env("XDG_RUNTIME_DIR", dir.path().join("run"))
            .args(arguments)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{arguments:?}: {}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        String::from_utf8_lossy(&output.stdout).into_owned()
    };
    let workspace = repo.display().to_string();
    let session = oath(&[
        "session",
        "new",
        "--objective",
        "run",
        "--workspace",
        &workspace,
    ])
    .trim()
    .to_owned();
    oath(&[
        "session",
        "prompt",
        &session,
        "run true",
        "--workspace",
        &workspace,
        "--model-script",
        &script.display().to_string(),
    ]);
    let db = std::sync::Arc::new(
        oath_store::Database::open(oath_store::DatabaseConfig::new(data.join("state.db"))).unwrap(),
    );
    let writer = oath_store::EventWriter::new(
        std::sync::Arc::clone(&db),
        std::sync::Arc::new(oath_core::time::SystemClock),
        16,
    );
    let sandbox_id = oath_store::SqliteEventStore::from_writer(&writer)
        .read(&oath_store::EventQuery::default())
        .unwrap()
        .into_iter()
        .find_map(|e| match e.payload {
            oath_core::event::DomainEvent::ProcessStarted(started) => Some(started.sandbox_id),
            _ => None,
        })
        .expect("a process ran");
    let spec = oath_store::repository::sandbox::get(&db.reader().unwrap(), sandbox_id)
        .unwrap()
        .unwrap()
        .spec;
    let step = &oath_runtime::LandlockStep::installed("/").command(TARGET, &[])[0];
    match oath_runtime::landlock_probe() {
        oath_runtime::LandlockProbe::Offered => {
            assert_eq!(
                spec.landlock,
                Some(oath_core::sandbox::LandlockRestriction::Applied)
            );
            assert_eq!(
                spec.mount_at(step.to_str().unwrap()).unwrap().source,
                oath_core::sandbox::MountSource::HostBinary
            );
        }
        oath_runtime::LandlockProbe::Unavailable => {
            assert_eq!(
                spec.landlock,
                Some(oath_core::sandbox::LandlockRestriction::Unavailable)
            );
            assert!(spec.mount_at(step.to_str().unwrap()).is_none());
        }
    }
}

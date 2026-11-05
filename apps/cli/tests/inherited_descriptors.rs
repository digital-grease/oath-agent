//! A descriptor the binary inherits open never reaches the sandbox
//! (child inheritance).
//!
//! The installed executable is started the way a shell, a CI runner or a
//! service manager might start it: holding a descriptor without
//! close-on-exec. A sandboxed `exec` then lists its own descriptors into the
//! workspace, and the inherited one is not among them.

use std::os::fd::AsRawFd;
use std::process::Command;

use rustix::io::{FdFlags, fcntl_dupfd_cloexec, fcntl_setfd};

/// One `exec` that lists the sandbox's descriptors into the workspace.
const LIST_SCRIPT: &str = r#"{
  "turns": [
    { "kind": "RESPOND", "finish_reason": "TOOL_CALL",
      "items": [{ "kind": "TOOL_CALL", "call_id": "1", "name": "exec",
                  "arguments": "{\"argv\":[\"/bin/sh\",\"-c\",\"ls /proc/self/fd > fds.txt\"],\"timeout_ms\":10000}" }] },
    { "kind": "RESPOND", "finish_reason": "STOP",
      "items": [{ "kind": "ASSISTANT_TEXT", "text": "listed" }] }
  ]
}"#;

// To close inherited descriptors at the host's start: the binary marks them
// before anything else.
#[test]
fn a_descriptor_the_binary_inherits_never_reaches_the_sandbox() {
    let dir = crate::scratch::tempdir().unwrap();
    let (data, repo) = (dir.path().join("data"), dir.path().join("repo"));
    std::fs::create_dir_all(&data).unwrap();
    std::fs::create_dir_all(&repo).unwrap();
    let script = dir.path().join("list.json");
    std::fs::write(&script, LIST_SCRIPT).unwrap();

    let oath = |arguments: &[&str]| {
        let output = Command::new(env!("CARGO_BIN_EXE_oath"))
            .arg("--data-dir")
            .arg(&data)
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
    oath(&["store", "init"]);
    let workspace = repo.display().to_string();
    let session = oath(&[
        "session",
        "new",
        "--objective",
        "list descriptors",
        "--workspace",
        &workspace,
    ])
    .trim()
    .to_owned();

    // Held without close-on-exec, far above anything the sandbox opens for
    // itself, so every process this test starts inherits it, `oath` included.
    let leaked = fcntl_dupfd_cloexec(tempfile::tempfile().unwrap(), 211).unwrap();
    fcntl_setfd(&leaked, FdFlags::empty()).unwrap();
    let number = leaked.as_raw_fd().to_string();
    oath(&[
        "session",
        "prompt",
        &session,
        "list your descriptors",
        "--workspace",
        &workspace,
        "--model-script",
        &script.display().to_string(),
    ]);
    drop(leaked);

    let listed = std::fs::read_to_string(repo.join("fds.txt")).unwrap();
    let fds: Vec<&str> = listed.split_whitespace().collect();
    assert!(fds.contains(&"0"), "the listing ran: {fds:?}");
    assert!(
        !fds.contains(&number.as_str()),
        "descriptor {number} reached the sandbox: {fds:?}"
    );
}

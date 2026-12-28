//! The egress forwarder as the installed binary's hidden subcommand.
//!
//! The execution crate's tests run the forwarder's body from their own test
//! binary; these run it as a host does, `oath __egress-forwarder`, inside a
//! network namespace of its own with loopback alone, relaying the proxy's
//! port to a socket bound where a sandbox's gateway is; and, beside it, `oath
//! __program-tools`, which an agent program's sandbox reaches the host's tools
//! by. They need bubblewrap and `/usr/bin/python3`, and fail without them.

use std::io::{BufRead as _, BufReader, Write as _};
use std::os::unix::net::UnixListener;
use std::process::{Command, Stdio};

const BWRAP: &str = "/usr/bin/bwrap";

/// Run `script` in a shell, `client` its first argument, in a network namespace
/// with loopback alone where the installed binary is `/opt/oath/bin/oath` and
/// `socket` is at `target`, and return what it printed, line by line.
fn inside(socket: &std::path::Path, target: &str, script: &str, client: &str) -> Vec<String> {
    let output = Command::new(BWRAP)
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
        .arg("--ro-bind")
        .arg(socket)
        .arg(target)
        .arg("--ro-bind")
        .arg(env!("CARGO_BIN_EXE_oath"))
        .arg("/opt/oath/bin/oath")
        .args(["/bin/sh", "-c", script, "probe", client])
        .env_clear()
        .stdin(Stdio::null())
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        output.status.success(),
        "{:?}\n{stdout}\n{}",
        output.status,
        String::from_utf8_lossy(&output.stderr)
    );
    stdout.lines().map(str::to_owned).collect()
}

/// A host's end of `socket`, which answers one line with what it heard.
fn hearing(socket: &std::path::Path, who: &'static str) -> std::thread::JoinHandle<()> {
    let listener = UnixListener::bind(socket).unwrap();
    std::thread::spawn(move || {
        let (stream, _) = listener.accept().unwrap();
        let mut reader = BufReader::new(stream.try_clone().unwrap());
        let mut line = String::new();
        reader.read_line(&mut line).unwrap();
        (&stream)
            .write_all(format!("{who} heard {line}").as_bytes())
            .unwrap();
    })
}

// Inside a network namespace with loopback alone, the installed binary's
// forwarder binds the proxy's port, says it is listening and exits, its server
// going on; a connection to the port then reaches the socket at the gateway's
// place, and nothing else was needed from the host. So it does at an address of
// its own, which a sandbox that shares its loopback gives it.
#[test]
fn the_installed_binarys_forwarder_relays_the_proxy_port_to_the_gateways_socket() {
    for (words, address) in [("start", "127.0.0.1"), ("at 127.9.8.7 start", "127.9.8.7")] {
        let dir = crate::scratch::tempdir().unwrap();
        let socket = dir.path().join("egress.sock");
        let gateway = hearing(&socket, "gateway");
        let lines = inside(
            &socket,
            "/run/oath/egress.sock",
            &format!("/opt/oath/bin/oath __egress-forwarder {words} && /usr/bin/python3 -c \"$1\""),
            &format!(
                "import socket\n\
                 s = socket.create_connection(('{address}', 3128), timeout=10)\n\
                 s.sendall(b'hello\\n')\n\
                 print(s.makefile().readline().strip())\n"
            ),
        );
        assert_eq!(
            lines,
            ["oath-egress-forwarder: listening", "gateway heard hello"]
        );
        gateway.join().unwrap();
    }
}

// What an agent program starts to reach the host's tools is the installed
// binary too: what the program says goes to the socket at its place, and what
// comes back is said to the program and nothing with it.
#[test]
fn the_installed_binary_reaches_the_hosts_tools_for_an_agent_program() {
    let dir = crate::scratch::tempdir().unwrap();
    let socket = dir.path().join("tools.sock");
    let host = hearing(&socket, "host");
    let lines = inside(
        &socket,
        "/run/oath/tools.sock",
        "echo \"$1\" | /opt/oath/bin/oath __program-tools",
        "a call",
    );
    assert_eq!(lines, ["host heard a call"]);
    host.join().unwrap();

    // Run anywhere else, there is nothing to reach, and it says so.
    let alone = crate::scratch::oath_command()
        .arg("__program-tools")
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert_eq!(alone.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&alone.stderr).contains("could not be reached"));
    assert!(alone.stdout.is_empty());
}

// The subcommand is for a sandbox's launch alone: hidden from the help, and
// run by hand it does nothing but say so.
#[test]
fn the_forwarder_is_hidden_and_does_nothing_run_by_hand() {
    let help = crate::scratch::oath_command()
        .arg("--help")
        .output()
        .unwrap();
    let help = String::from_utf8_lossy(&help.stdout);
    assert!(!help.contains("egress") && !help.contains("program-tools"));
    let unknown = crate::scratch::oath_command()
        .args(["__egress-forwarder", "anything"])
        .output()
        .unwrap();
    assert_eq!(unknown.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&unknown.stderr).contains("run only by a sandbox's launch"));
    // Its standard input no socket: nothing is served.
    let serve = crate::scratch::oath_command()
        .args(["__egress-forwarder", "serve"])
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert_eq!(serve.status.code(), Some(1));
}

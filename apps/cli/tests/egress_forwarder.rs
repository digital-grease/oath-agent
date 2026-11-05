//! The egress forwarder as the installed binary's hidden subcommand.
//!
//! The execution crate's tests run the forwarder's body from their own test
//! binary; these run it as a host does, `oath __egress-forwarder`, inside a
//! network namespace of its own with loopback alone, relaying the proxy's
//! port to a socket bound where a sandbox's gateway is. They need
//! bubblewrap and `/usr/bin/python3`, and fail without them.

use std::io::{BufRead as _, BufReader, Write as _};
use std::os::unix::net::UnixListener;
use std::process::{Command, Stdio};

const BWRAP: &str = "/usr/bin/bwrap";

// Inside a network namespace with loopback alone, the installed binary's
// forwarder binds the proxy's port, says it is listening and exits, its server
// going on; a connection to the port then reaches the socket at the gateway's
// place, and nothing else was needed from the host.
#[test]
fn the_installed_binarys_forwarder_relays_the_proxy_port_to_the_gateways_socket() {
    let dir = crate::scratch::tempdir().unwrap();
    let socket = dir.path().join("egress.sock");
    let listener = UnixListener::bind(&socket).unwrap();
    let gateway = std::thread::spawn(move || {
        let (stream, _) = listener.accept().unwrap();
        let mut reader = BufReader::new(stream.try_clone().unwrap());
        let mut line = String::new();
        reader.read_line(&mut line).unwrap();
        (&stream)
            .write_all(format!("gateway heard {line}").as_bytes())
            .unwrap();
    });
    let client = "import socket\n\
        s = socket.create_connection(('127.0.0.1', 3128), timeout=10)\n\
        s.sendall(b'hello\\n')\n\
        print(s.makefile().readline().strip())\n";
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
        .arg(&socket)
        .arg("/run/oath/egress.sock")
        .arg("--ro-bind")
        .arg(env!("CARGO_BIN_EXE_oath"))
        .arg("/opt/oath/bin/oath")
        .args([
            "/bin/sh",
            "-c",
            "/opt/oath/bin/oath __egress-forwarder start && /usr/bin/python3 -c \"$1\"",
            "probe",
            client,
        ])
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
    let lines: Vec<&str> = stdout.lines().collect();
    assert_eq!(
        lines,
        ["oath-egress-forwarder: listening", "gateway heard hello"],
        "{stdout}"
    );
    gateway.join().unwrap();
}

// The subcommand is for a sandbox's launch alone: hidden from the help, and
// run by hand it does nothing but say so.
#[test]
fn the_forwarder_is_hidden_and_does_nothing_run_by_hand() {
    let help = Command::new(env!("CARGO_BIN_EXE_oath"))
        .arg("--help")
        .output()
        .unwrap();
    assert!(!String::from_utf8_lossy(&help.stdout).contains("egress"));
    let unknown = Command::new(env!("CARGO_BIN_EXE_oath"))
        .args(["__egress-forwarder", "anything"])
        .output()
        .unwrap();
    assert_eq!(unknown.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&unknown.stderr).contains("run only by a sandbox's launch"));
    // Its standard input no socket: nothing is served.
    let serve = Command::new(env!("CARGO_BIN_EXE_oath"))
        .args(["__egress-forwarder", "serve"])
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert_eq!(serve.status.code(), Some(1));
}

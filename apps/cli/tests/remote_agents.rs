//! A remote agent through the installed executable: a person configures one,
//! reads its card with `oath extension fetch`, is shown where a delegation
//! would be sent, and enables it at the card's digest; the same through a
//! daemon.

use std::io::{Read as _, Write as _};
use std::path::PathBuf;
use std::process::{Child, Command, Output, Stdio};
use std::time::{Duration, Instant};

const SCRIPT: &str = r#"{ "turns": [] }"#;

/// A loopback server answering every request with a card, on a thread of
/// its own.
fn serve_card() -> u16 {
    let card = serde_json::json!({
        "name": "Reviewer",
        "description": "Reviews a change",
        "version": "2.1.0",
        "supportedInterfaces": [{"url": "https://agent.example/a2a",
                                 "protocolBinding": "JSONRPC", "protocolVersion": "1.0"}],
        "capabilities": {"streaming": true},
        "securitySchemes": {"bearer": {"httpAuthSecurityScheme": {"scheme": "Bearer"}}},
        "defaultInputModes": ["text/plain"],
        "defaultOutputModes": ["text/plain"],
        "skills": [{"id": "review", "name": "Review", "description": "Reviews a diff",
                    "tags": []}]
    })
    .to_string();
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { return };
            let mut buffer = vec![0_u8; 8192];
            let mut read = 0;
            while !String::from_utf8_lossy(&buffer[..read]).contains("\r\n\r\n") {
                match stream.read(&mut buffer[read..]) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => read += n,
                }
            }
            let reply = format!(
                "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\n\
                 connection: close\r\n\r\n{card}",
                card.len()
            );
            let _ = stream.write_all(reply.as_bytes());
        }
    });
    port
}

struct Lab {
    dir: crate::scratch::Scratch,
}

/// A daemon serving the lab, killed when dropped.
struct Daemon(Child);

impl Drop for Daemon {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

impl Lab {
    fn new(port: u16) -> Self {
        let dir = crate::scratch::tempdir().unwrap();
        let integrations = dir.path().join("config/oath/integrations");
        std::fs::create_dir_all(&integrations).unwrap();
        std::fs::write(
            integrations.join("reviewer.toml"),
            format!(
                "schema_version = 1\nprotocol = \"a2a\"\n\
                 card = \"http://127.0.0.1:{port}/.well-known/agent-card.json\"\n"
            ),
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
            .current_dir(self.path("ws"))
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
}

fn field<'a>(output: &'a str, name: &str) -> &'a str {
    output
        .lines()
        .find_map(|line| line.trim_start().strip_prefix(name))
        .map(str::trim)
        .unwrap_or_else(|| panic!("no {name} in:\n{output}"))
}

// The card is read on a person's word and shown, where a delegation would be
// sent among it; the remote agent takes part once enabled at the card's digest,
// and a daemon reads the same records.
#[test]
fn a_person_reads_a_remote_agents_card_and_enables_it() {
    let lab = Lab::new(serve_card());
    let listed = lab.run(&["extension", "list"], false);
    let id = field(&listed, "extension ").to_owned();
    assert!(listed.contains("its card has not been read"), "{listed}");
    assert!(!listed.contains("takes part"), "{listed}");

    let fetched = lab.run(&["extension", "fetch", &id], false);
    assert_eq!(
        field(&fetched, "sends to "),
        "https://agent.example/a2a (A2A 1.0, streams)"
    );
    assert_eq!(field(&fetched, "agent "), "Reviewer 2.1.0");
    assert_eq!(field(&fetched, "skill "), "Review: Reviews a diff");
    assert_eq!(
        field(&fetched, "expects "),
        "bearer (httpAuthSecurityScheme)"
    );
    let digest = format!("blake3:{}", field(&fetched, "card      blake3:"))
        .split(',')
        .next()
        .unwrap()
        .to_owned();
    assert!(
        fetched.contains(&format!("oath extension enable {id} --digest {digest}")),
        "{fetched}"
    );

    let enabled = lab.run(&["extension", "enable", &id, "--digest", &digest], false);
    assert!(enabled.contains(", takes part"), "{enabled}");

    let _daemon = lab.daemon();
    let again = lab.run(&["extension", "fetch", &id], true);
    assert!(again.contains("the card is the one read before"), "{again}");
    assert!(again.contains(", takes part"), "{again}");
}

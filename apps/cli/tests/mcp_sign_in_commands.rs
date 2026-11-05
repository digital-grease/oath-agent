//! A person's sign-in to a remote MCP server through the installed binary:
//! `oath extension login` against a fake server and authorization server on
//! loopback ports, the browser played by the test, the session kept in a
//! temporary state directory and a protected file, never the person's keyring;
//! `oath extension list` showing its state and never a token; `oath extension
//! logout`; and `oath doctor` reporting, and keeping, a session whose
//! integration's configuration is gone.

use std::io::{BufRead as _, BufReader, Read as _, Write as _};
use std::process::{Command, Output, Stdio};
use std::sync::Arc;

use oath_runtime::mcp_sign_in::testing::FakeMcpAuth;

use crate::scratch::Started;

struct Env {
    dir: crate::scratch::Scratch,
    fake: Arc<FakeMcpAuth>,
    _runtime: tokio::runtime::Runtime,
}

impl Env {
    fn new() -> Self {
        let runtime = tokio::runtime::Runtime::new().unwrap();
        let fake = Arc::new(FakeMcpAuth::default());
        runtime.block_on(fake.serve());
        let dir = crate::scratch::tempdir().unwrap();
        for sub in ["config/oath/integrations", "state", "run", "workspace"] {
            std::fs::create_dir_all(dir.path().join(sub)).unwrap();
        }
        std::fs::write(
            dir.path().join("config/oath/integrations/tracker.toml"),
            format!(
                "schema_version = 1\ntransport = \"http\"\nurl = \"{}\"\n\
                 credential = \"tracker-oauth\"\n",
                fake.resource()
            ),
        )
        .unwrap();
        std::fs::write(
            dir.path().join("config/oath/credentials.toml"),
            "schema_version = 1\n[credentials.tracker-oauth]\nintegration = \"tracker\"\n\
             type = \"OAUTH\"\n",
        )
        .unwrap();
        Self {
            dir,
            fake,
            _runtime: runtime,
        }
    }

    fn command(&self) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_oath"));
        command
            .current_dir(self.dir.path().join("workspace"))
            .arg("--data-dir")
            .arg(self.dir.path().join("data"))
            .env("XDG_CONFIG_HOME", self.dir.path().join("config"))
            .env("XDG_STATE_HOME", self.dir.path().join("state"))
            .env("XDG_RUNTIME_DIR", self.dir.path().join("run"));
        command
    }

    fn oath(&self, arguments: &[&str]) -> Output {
        self.command().args(arguments).output().expect("run oath")
    }

    /// Sign the integration in, playing the browser; what was printed.
    fn login(&self) -> String {
        let mut login = Started::new(
            self.command()
                .args([
                    "extension",
                    "login",
                    "tracker",
                    "--no-browser",
                    "--store",
                    "file",
                ])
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
        let port = FakeMcpAuth::callback_port(&url);
        let mut browser = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
        write!(browser, "GET {target} HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n").unwrap();
        let mut page = String::new();
        browser.read_to_string(&mut page).unwrap();
        assert!(page.starts_with("HTTP/1.1 200"), "{page}");
        let mut rest = String::new();
        stdout.read_to_string(&mut rest).unwrap();
        let status = child.wait().unwrap();
        let mut err = String::new();
        child
            .stderr
            .take()
            .unwrap()
            .read_to_string(&mut err)
            .unwrap();
        assert!(status.success(), "{shown}{rest}\n{err}");
        format!("{shown}{rest}")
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

fn no_token(text: &str) {
    assert!(
        !text.contains("access-") && !text.contains("refresh-") && !text.contains("code-"),
        "{text}"
    );
}

// A person signs in at their terminal, shown the integration, its URL, the
// issuer and the scopes before the address; the session is listed with its
// state, scopes and expiry and never a token; signing out revokes it at the
// server; and the tokens never touch the keyring when the person asks for a
// file.
#[test]
fn a_person_signs_in_lists_and_signs_out_at_their_terminal() {
    let env = Env::new();
    let said = env.login();
    let consent = said.find("acts as you").expect(&said);
    let address = said.find("open this address").expect(&said);
    assert!(consent < address, "the consent comes first: {said}");
    assert!(said.contains(&env.fake.issuer()), "{said}");
    // `openid` beside it, which the server lists.
    assert!(said.contains("Asking for: openid issues:read."), "{said}");
    assert!(
        said.contains(&format!(
            "Signed in to integration tracker at {}.",
            env.fake.issuer()
        )),
        "{said}"
    );
    assert!(said.contains("a protected file"), "{said}");
    // The address carries the attempt's state and challenge, never a token.
    no_token(&said);

    let oauth = env.dir.path().join("state/oath/oauth");
    let files: Vec<_> = std::fs::read_dir(&oauth)
        .unwrap()
        .flatten()
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .collect();
    assert!(
        files.iter().any(|f| f.ends_with(".tokens.json")),
        "{files:?}"
    );

    let listed = ok(&env.oath(&["extension", "list"]));
    assert!(
        listed.contains(&format!(
            "sign-in   signed in at {}, scopes openid issues:read, access until",
            env.fake.issuer()
        )),
        "{listed}"
    );
    no_token(&listed);

    let out = ok(&env.oath(&["extension", "logout", "tracker"]));
    assert!(out.contains("the server ended the session"), "{out}");
    assert!(env.fake.seen().iter().any(|s| s.target == "/revoke"));
    let listed = ok(&env.oath(&["extension", "list"]));
    assert!(
        listed.contains("sign-in   not signed in: sign in with `oath extension login tracker`"),
        "{listed}"
    );
    let again = ok(&env.oath(&["extension", "logout", "tracker"]));
    assert!(again.contains("already signed out"), "{again}");
}

// A local server is given no credential and never signs in; an integration with
// no OAUTH binding is told how to declare one.
#[test]
fn only_a_remote_integration_with_an_oauth_binding_signs_in() {
    let env = Env::new();
    std::fs::write(
        env.dir.path().join("config/oath/integrations/local.toml"),
        "schema_version = 1\ntransport = \"stdio\"\ncommand = [\"/bin/true\"]\n",
    )
    .unwrap();
    let local = env.oath(&["extension", "login", "local", "--no-browser"]);
    assert!(!local.status.success());
    assert!(
        String::from_utf8_lossy(&local.stderr).contains("local server"),
        "{}",
        String::from_utf8_lossy(&local.stderr)
    );
    std::fs::write(
        env.dir.path().join("config/oath/credentials.toml"),
        "schema_version = 1\n",
    )
    .unwrap();
    let unbound = env.oath(&["extension", "login", "tracker", "--no-browser"]);
    assert!(!unbound.status.success());
    assert!(
        String::from_utf8_lossy(&unbound.stderr).contains("type = \"OAUTH\""),
        "{}",
        String::from_utf8_lossy(&unbound.stderr)
    );
    assert!(
        env.fake.seen().is_empty(),
        "nothing was asked of the server"
    );
}

// A session whose integration's configuration is gone is reported as
// information, and doctor removes nothing.
#[test]
fn doctor_reports_a_session_whose_configuration_is_gone_and_keeps_it() {
    let env = Env::new();
    env.login();
    let clean = env.oath(&["doctor", "--json"]);
    assert!(
        !String::from_utf8_lossy(&clean.stdout).contains("mcp_session_orphaned"),
        "{}",
        String::from_utf8_lossy(&clean.stdout)
    );
    std::fs::remove_file(env.dir.path().join("config/oath/integrations/tracker.toml")).unwrap();
    let report = env.oath(&["doctor", "--json"]);
    let text = String::from_utf8_lossy(&report.stdout).into_owned();
    assert_eq!(report.status.code(), Some(0), "information only: {text}");
    assert!(text.contains("mcp_session_orphaned"), "{text}");
    assert!(text.contains("still signed in"), "{text}");
    no_token(&text);
    let oauth = env.dir.path().join("state/oath/oauth");
    assert_eq!(
        std::fs::read_dir(&oauth).unwrap().count(),
        3,
        "the record, its tokens and its lock are all kept"
    );
}

// `--decline` signs in to nothing, and with no call waiting for the integration
// it is refused, saying so; `--session` is a decline's alone; a sign-in with
// nothing waiting names no session to resume.
#[test]
fn a_decline_with_nothing_waiting_is_refused_and_signs_in_nothing() {
    let env = Env::new();
    let declined = env.oath(&["extension", "login", "tracker", "--decline"]);
    assert!(!declined.status.success());
    let said = String::from_utf8_lossy(&declined.stderr);
    assert!(
        said.contains("no call waits for a sign-in to integration tracker"),
        "{said}"
    );
    assert!(env.fake.issued().is_empty(), "nothing signed in");
    let session = oath_core::ids::SessionId::generate().to_string();
    let lone = env.oath(&["extension", "login", "tracker", "--session", &session]);
    assert!(!lone.status.success(), "--session is a decline's alone");
    let shown = env.login();
    assert!(!shown.contains("Session "), "{shown}");
}

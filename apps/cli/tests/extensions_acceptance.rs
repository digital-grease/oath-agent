//! The extensions and MCP acceptance through the installed executable and the
//! clients a person uses (2.4 C).
//!
//! - A person signs in at their terminal to a remote MCP server whose
//!   authorization server it names; the host discovers it, registers itself,
//!   asks with PKCE and the resource indicator, and keeps the session where
//!   only the person can read it; a call renews access without the person;
//!   signing out revokes it at the issuer and clears what the host kept, and
//!   the next call waits for a sign-in, the command line saying so.
//! - From an editor: a call held for a sign-in is put to the editor as `Sign
//!   in` or `Decline`; choosing to sign in gives the editor the address, and
//!   once the browser comes back the call is sent once and the editor's prompt
//!   ends.
//!
//! The runtime's acceptance (`crates/runtime/tests/extensions_acceptance.rs`)
//! holds the map from every criterion to the tests that hold it. The server
//! and its authorization server are the fake on loopback ports; the
//! sessions are kept in temporary state directories, in a protected file or
//! a keyring held in memory, never the person's keyring.

use std::io::{BufRead as _, BufReader, Read as _, Write as _};
use std::os::unix::fs::PermissionsExt as _;
use std::process::{Command, Output, Stdio};
use std::sync::Arc;

use oath_protocol::command::{ExtensionListParams, IntegrationSignInParams, Request, Response};
use oath_runtime::mcp_sign_in::testing::{FakeMcpAuth, Role};
use serde_json::{Value, json};

use crate::acp::{Editor, Host};
use crate::scratch::Started;

/// What a turn's command grants: the tools' and the catalog.
const ALLOW: &str = "filesystem.read,filesystem.create,filesystem.write,filesystem.delete,\
                     filesystem.rename,process.exec,artifact.read,memory.read,history.read,\
                     integration.catalog.read";

/// A person's directories and the tracker's fake, served by a runtime of
/// the test's own.
struct Terminal {
    dir: crate::scratch::Scratch,
    fake: Arc<FakeMcpAuth>,
    _runtime: tokio::runtime::Runtime,
}

impl Terminal {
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
                 credential = \"tracker-oauth\"\nread = [\"get_issue\"]\n",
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
            .env("XDG_RUNTIME_DIR", self.dir.path().join("run"))
            .stdin(Stdio::null());
        command
    }

    fn oath(&self, arguments: &[&str]) -> Output {
        self.command().args(arguments).output().expect("run oath")
    }

    fn succeed(&self, arguments: &[&str]) -> String {
        let output = self.oath(arguments);
        assert!(
            output.status.success(),
            "{arguments:?}\nstdout:\n{}\nstderr:\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        String::from_utf8_lossy(&output.stdout).into_owned()
    }

    /// The person signs in, in a protected file, playing their browser;
    /// what was printed, and the address they were given.
    fn login(&self) -> (String, String) {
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
        (format!("{shown}{rest}"), url)
    }

    fn script(&self, name: &str, turns: &[Value]) -> String {
        let path = self.dir.path().join(format!("{name}.json"));
        std::fs::write(&path, json!({ "turns": turns }).to_string()).unwrap();
        path.display().to_string()
    }

    /// A turn of `session` over `turns`, `verb` its command.
    fn turn(&self, verb: &str, session: &str, name: &str, turns: &[Value]) -> Output {
        let workspace = self.dir.path().join("workspace").display().to_string();
        let script = self.script(name, turns);
        let mut arguments = vec!["session", verb, session];
        if verb == "prompt" {
            arguments.push("go on");
        }
        arguments.extend([
            "--workspace",
            &workspace,
            "--model-script",
            &script,
            "--allow",
            ALLOW,
        ]);
        self.oath(&arguments)
    }

    /// The session's kept record and the directory it is in, found by name:
    /// its tokens file also ends in `.json`, and a directory lists in no fixed
    /// order.
    fn record(&self) -> (std::path::PathBuf, Value) {
        let dir = self.dir.path().join("state/oath/oauth");
        let path = std::fs::read_dir(&dir)
            .unwrap()
            .flatten()
            .map(|e| e.path())
            .find(|p| {
                let name = p.file_name().unwrap().to_string_lossy();
                name.ends_with(".json") && !name.ends_with(".tokens.json")
            })
            .expect("a session record");
        let record = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        (path, record)
    }
}

pub(crate) fn call(name: &str, arguments: Value) -> Value {
    json!({
        "kind": "RESPOND", "finish_reason": "TOOL_CALL",
        "items": [{ "kind": "TOOL_CALL", "call_id": "1", "name": name,
                    "arguments": arguments.to_string() }]
    })
}

pub(crate) fn text(message: &str) -> Value {
    json!({
        "kind": "RESPOND", "finish_reason": "STOP",
        "items": [{ "kind": "ASSISTANT_TEXT", "text": message }]
    })
}

fn mode(path: &std::path::Path) -> u32 {
    std::fs::metadata(path).unwrap().permissions().mode() & 0o777
}

// A person signs in at their terminal, shown the integration, its URL, the
// issuer, the scopes and what signing in lets the host do before the address;
// the host read the server's protected resource metadata and its authorization
// server's, registered itself, and asked with an `S256` challenge and the
// resource indicator, in the request and the exchange. The session is kept for
// the person alone: a record holding no token, `0600` in a `0700` directory,
// and its tokens beside it, `0600`. A call later renews access without the
// person, with the resource. Signing out revokes it at the issuer and clears
// what the host kept; the next call waits for a sign-in, and the command line
// says which and how, never an approval that does not exist.
#[test]
fn a_person_signs_in_at_their_terminal_access_renews_without_them_and_signing_out_revokes()
 {
    let terminal = Terminal::new();
    terminal.fake.set(|k| k.expires_in = Some(60));
    let (shown, url) = terminal.login();
    let address_at = shown.find(&url).unwrap();
    for part in [
        "tracker",
        terminal.fake.resource().as_str(),
        terminal.fake.issuer().as_str(),
        "issues:read",
        "acts as you",
    ] {
        let at = shown
            .find(part)
            .unwrap_or_else(|| panic!("{part}: {shown}"));
        assert!(
            at <= address_at || part == "tracker",
            "{part} shown before the address"
        );
    }
    assert!(url.contains("code_challenge_method=S256"), "{url}");
    assert!(
        url.contains(&format!(
            "resource={}",
            oath_inference_percent(&terminal.fake.resource())
        )),
        "{url}"
    );
    let seen = terminal.fake.seen();
    let asked = |role: Role, method: &str, target: &str| {
        seen.iter()
            .any(|s| s.role == role && s.method == method && s.target == target)
    };
    assert!(asked(
        Role::Resource,
        "GET",
        "/.well-known/oauth-protected-resource/mcp"
    ));
    assert!(asked(
        Role::Issuer,
        "GET",
        "/.well-known/oauth-authorization-server"
    ));
    assert!(
        asked(Role::Issuer, "POST", "/register"),
        "registered itself"
    );
    let exchange = seen
        .iter()
        .find(|s| s.target == "/token" && s.body.contains("grant_type=authorization_code"))
        .unwrap();
    assert!(
        exchange.body.contains("code_verifier=") && exchange.body.contains("resource="),
        "{}",
        exchange.body
    );

    // Kept where only the person can read it.
    let (record_path, record) = terminal.record();
    assert_eq!(mode(&record_path), 0o600);
    assert_eq!(mode(record_path.parent().unwrap()), 0o700);
    let kept = record.to_string();
    for token in terminal.fake.issued() {
        assert!(!kept.contains(&token), "the record holds no token");
    }
    let tokens = std::fs::read_dir(record_path.parent().unwrap())
        .unwrap()
        .flatten()
        .map(|e| e.path())
        .find(|p| p.to_string_lossy().ends_with(".tokens.json"))
        .expect("the tokens beside it");
    assert_eq!(mode(&tokens), 0o600);
    assert!(
        terminal
            .succeed(&["extension", "list"])
            .contains("sign-in   signed in at"),
        "listed as signed in"
    );

    // A call renews access without the person.
    terminal.fake.set(|k| k.expires_in = Some(3600));
    let workspace = terminal.dir.path().join("workspace").display().to_string();
    let session = terminal
        .succeed(&[
            "session",
            "new",
            "--objective",
            "issues",
            "--workspace",
            &workspace,
        ])
        .trim()
        .to_owned();
    let tool = "mcp.tracker.get_issue";
    let first = terminal.turn(
        "prompt",
        &session,
        "first",
        &[
            call("integrations.search_tools", json!({"query": "issue"})),
            call("integrations.use", json!({"tool": tool})),
            call(tool, json!({"id": 7})),
        ],
    );
    let printed = String::from_utf8_lossy(&first.stdout).into_owned();
    let approval = printed
        .lines()
        .find_map(|l| l.strip_prefix("waiting   approval "))
        .unwrap_or_else(|| panic!("{printed}"))
        .trim()
        .to_owned();
    terminal.succeed(&["approval", "resolve", &approval, "session"]);
    let resumed = terminal.turn("resume", &session, "resumed", &[text("read it")]);
    assert!(resumed.status.success(), "{resumed:?}");
    assert_eq!(terminal.fake.renewals(), 1, "renewed without the person");
    let renewal = terminal
        .fake
        .seen()
        .into_iter()
        .find(|s| s.target == "/token" && s.body.contains("grant_type=refresh_token"))
        .unwrap();
    assert!(renewal.body.contains("resource="), "{}", renewal.body);
    assert!(
        terminal.fake.seen().iter().any(|s| s.target == "/mcp"
            && s.body.contains("\"tools/call\"")
            && s.header("authorization") == Some("Bearer access-2")),
        "the call carried the renewed token"
    );

    // Signing out revokes at the issuer and clears what the host kept.
    terminal.succeed(&["extension", "logout", "tracker"]);
    assert!(
        terminal
            .fake
            .seen()
            .iter()
            .any(|s| s.role == Role::Issuer && s.target == "/revoke"),
        "revoked at the issuer"
    );
    assert!(!tokens.exists(), "its tokens are gone");
    let (_, record) = terminal.record();
    for token in terminal.fake.issued() {
        assert!(!record.to_string().contains(&token));
    }
    assert!(
        terminal
            .succeed(&["extension", "list"])
            .contains("not signed in")
    );
    let after = terminal.turn("prompt", &session, "after", &[call(tool, json!({"id": 8}))]);
    let printed = String::from_utf8_lossy(&after.stdout).into_owned();
    assert!(after.status.success(), "{printed}");
    assert!(
        printed.contains("waiting   sign-in to integration tracker")
            && printed.contains("oath extension login tracker")
            && !printed.contains("waiting   approval"),
        "{printed}"
    );
}

/// `value` percent-encoded as a query's value is.
fn oath_inference_percent(value: &str) -> String {
    value
        .bytes()
        .map(|b| match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => {
                char::from(b).to_string()
            }
            _ => format!("%{b:02X}"),
        })
        .collect()
}

/// The person's browser: the authorization server sends it back to the
/// host's loopback listener, which it then asks.
pub(crate) fn browse(fake: &FakeMcpAuth, url: &str) {
    let target = fake.authorize(url);
    let port = FakeMcpAuth::callback_port(url);
    let mut browser = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
    write!(browser, "GET {target} HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n").unwrap();
    let mut page = String::new();
    let _ = browser.read_to_string(&mut page);
}

/// The person revokes the host's access at the authorization server: the
/// current refresh token and the access issued with it.
pub(crate) fn revoked_at_the_server(fake: &FakeMcpAuth) {
    let refresh = fake
        .issued()
        .into_iter()
        .rfind(|t| t.starts_with("refresh-"))
        .unwrap();
    let issuer = fake.issuer();
    let address = issuer.strip_prefix("http://").unwrap();
    let body = format!("token={refresh}");
    let mut stream = std::net::TcpStream::connect(address).unwrap();
    write!(
        stream,
        "POST /revoke HTTP/1.1\r\nHost: {address}\r\ncontent-type: \
         application/x-www-form-urlencoded\r\ncontent-length: {}\r\n\r\n{body}",
        body.len()
    )
    .unwrap();
    let mut answer = String::new();
    let _ = stream.read_to_string(&mut answer);
}

// (the editor's sign-in): the person revoked the host's access at the server,
// so an editor's next call is held for a sign-in. The adapter behind `oath acp`
// puts it to the editor against a tool call of its own, `Sign in` or `Decline`
// and nothing else; choosing to sign in starts the sign-in in the daemon, which
// listens on the loopback address, and the editor is given the address as a
// link. Once the browser comes back, the call is sent once, with the new
// session's token, and the editor's prompt ends.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_editor_signs_in_for_a_held_call_and_it_is_sent_once() {
    let fake = Arc::new(FakeMcpAuth::default());
    fake.serve().await;
    let dir = crate::scratch::tempdir().unwrap();
    let config = dir.path().join("config");
    std::fs::create_dir_all(config.join("integrations")).unwrap();
    std::fs::write(
        config.join("integrations/tracker.toml"),
        format!(
            "schema_version = 1\ntransport = \"http\"\nurl = \"{}\"\n\
             credential = \"tracker-oauth\"\nread = [\"get_issue\"]\n",
            fake.resource()
        ),
    )
    .unwrap();
    std::fs::write(
        config.join("credentials.toml"),
        "schema_version = 1\n[credentials.tracker-oauth]\nintegration = \"tracker\"\n\
         type = \"OAUTH\"\n",
    )
    .unwrap();
    let sessions =
        oath_runtime::mcp_sign_in::McpSessions::in_memory(dir.path().join("state/oath")).unwrap();
    let tool = "mcp.tracker.get_issue";
    let script = json!({ "turns": [
        call("integrations.search_tools", json!({"query": "issue"})),
        call("integrations.use", json!({"tool": tool})),
        call(tool, json!({"id": 7})),
        text("first"),
        call(tool, json!({"id": 7})),
        text("second"),
    ]})
    .to_string();
    let host = Host::start_signing(&script, config, sessions).await;

    // The person signs in first, through a client.
    let (person, _) = host.person().await;
    let Response::ExtensionList(listed) = person
        .call(Request::ExtensionList(ExtensionListParams {}))
        .await
        .unwrap()
    else {
        panic!("not a listing");
    };
    let tracker = listed
        .extensions
        .iter()
        .find(|e| e.name == "tracker")
        .unwrap()
        .extension_id;
    let Response::IntegrationSignIn(started) = person
        .call(Request::IntegrationSignIn(IntegrationSignInParams {
            integration_id: tracker,
        }))
        .await
        .unwrap()
    else {
        panic!("not a sign-in");
    };
    let browser = Arc::clone(&fake);
    tokio::task::spawn_blocking(move || browse(&browser, &started.address))
        .await
        .unwrap();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
    while fake.issued().is_empty() {
        assert!(std::time::Instant::now() < deadline, "never signed in");
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }

    let folder = host.folder("issues", false).await;
    let mut editor = Editor::start(&host.endpoint);
    editor.initialize().await;
    let session = editor.open(&folder).await;
    // The first call: asked as an approval, allowed once.
    let prompt = editor
        .ask(
            "session/prompt",
            json!({ "sessionId": session, "prompt": [{ "type": "text", "text": "check issue 7" }] }),
        )
        .await;
    let asked = editor
        .until(|m| m["method"] == "session/request_permission")
        .await;
    editor
        .send(json!({ "jsonrpc": "2.0", "id": asked["id"],
                      "result": { "outcome": { "outcome": "selected", "optionId": "allow-once" } } }))
        .await;
    editor.answer(prompt, &mut Vec::new()).await.expect("ended");

    // Revoked at the server: the next call is held for a sign-in.
    revoked_at_the_server(&fake);
    let issued_before = fake.issued();
    let from = fake.seen().len();
    let prompt = editor
        .ask(
            "session/prompt",
            json!({ "sessionId": session, "prompt": [{ "type": "text", "text": "again" }] }),
        )
        .await;
    // Asked again as an approval, allowed once; then held for the sign-in.
    let asked = loop {
        let asked = editor
            .until(|m| m["method"] == "session/request_permission")
            .await;
        let title = asked["params"]["toolCall"]["title"]
            .as_str()
            .unwrap_or_default();
        if title.starts_with("Sign in to") {
            // Named as the person configured it, never by an identity.
            assert_eq!(title, "Sign in to tracker?");
            break asked;
        }
        editor
            .send(json!({ "jsonrpc": "2.0", "id": asked["id"],
                          "result": { "outcome": { "outcome": "selected", "optionId": "allow-once" } } }))
            .await;
    };
    let options: Vec<&str> = asked["params"]["options"]
        .as_array()
        .unwrap()
        .iter()
        .map(|o| o["optionId"].as_str().unwrap())
        .collect();
    assert_eq!(options, ["sign_in", "decline"]);
    let call_id = asked["params"]["toolCall"]["toolCallId"].clone();
    editor
        .send(json!({ "jsonrpc": "2.0", "id": asked["id"],
                      "result": { "outcome": { "outcome": "selected", "optionId": "sign_in" } } }))
        .await;
    let given = editor
        .until(|m| {
            m["method"] == "session/update"
                && m["params"]["update"]["sessionUpdate"] == "tool_call_update"
                && m["params"]["update"]["toolCallId"] == call_id
                && m["params"]["update"]["content"]
                    .to_string()
                    .contains("resource_link")
        })
        .await;
    let address = given["params"]["update"]["content"]
        .as_array()
        .unwrap()
        .iter()
        .find_map(|c| c["content"]["uri"].as_str())
        .expect("the address, as a link")
        .to_owned();
    assert!(address.starts_with(&format!("{}/authorize?", fake.issuer())));
    let browser = Arc::clone(&fake);
    tokio::task::spawn_blocking(move || browse(&browser, &address))
        .await
        .unwrap();
    // The call the server refused ended, and the one that replaces it,
    // held unsent, is asked of the person as any new call is; then sent.
    let ended = loop {
        let next = editor
            .until(|m| {
                m["method"] == "session/request_permission"
                    || (m["id"] == json!(prompt) && m.get("method").is_none())
            })
            .await;
        if next["method"] == "session/request_permission" {
            editor
                .send(json!({ "jsonrpc": "2.0", "id": next["id"],
                              "result": { "outcome": { "outcome": "selected", "optionId": "allow-once" } } }))
                .await;
            continue;
        }
        break next["result"].clone();
    };
    assert_eq!(ended["stopReason"], "end_turn", "{ended}");
    let sent: Vec<_> = fake.seen()[from..]
        .iter()
        .filter(|s| s.target == "/mcp" && s.body.contains("\"tools/call\""))
        .map(|s| s.header("authorization").unwrap_or_default().to_owned())
        .collect();
    let fresh: Vec<_> = sent
        .iter()
        .filter(|b| !issued_before.iter().any(|t| *b == &format!("Bearer {t}")))
        .collect();
    assert_eq!(fresh.len(), 1, "sent once, signed in again: {sent:?}");
    editor.close().await;
    host.stop().await;
}

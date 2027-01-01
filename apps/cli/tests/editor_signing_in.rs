//! Signing in from an editor to what answers its person's agents: on a provider's page, by a key typed on a page of this
//! computer's, or in a terminal; who is signed in, told as it changes; and what nobody can answer, refused as that.

use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use oath_acp::{By, WayIn};
use oath_protocol::client::{Client, EventStream};
use oath_protocol::transport::Endpoint;
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

use crate::acp::{Editor, Host};

/// What the command line gives the adapter, without a provider, a keyring or a browser.
#[derive(Debug)]
struct Person {
    endpoint: Endpoint,
    /// The key that was kept.
    kept: Mutex<Option<String>>,
    /// The addresses opened in their own browser.
    opened: Mutex<Vec<String>>,
    /// Told once they have signed in on the provider's page.
    signs: tokio::sync::Notify,
}

impl Person {
    fn new(endpoint: &Endpoint) -> Arc<Self> {
        Arc::new(Self {
            endpoint: endpoint.clone(),
            kept: Mutex::default(),
            opened: Mutex::default(),
            signs: tokio::sync::Notify::new(),
        })
    }
}

#[async_trait::async_trait]
impl oath_acp::Connector for Person {
    async fn connect(
        &self,
        client_name: &str,
        _near: Option<&Path>,
    ) -> Result<(Client, EventStream), String> {
        Client::connect(&self.endpoint, client_name, Vec::new())
            .await
            .map_err(|error| error.to_string())
    }

    fn ways_in(&self) -> Vec<WayIn> {
        let way = |id: &str, name: &str, by| WayIn {
            id: id.to_owned(),
            name: name.to_owned(),
            description: "a way in".to_owned(),
            otherwise: format!("oath {id}"),
            by,
        };
        vec![
            way("account:plan", "Sign in to a plan", By::Page),
            way(
                "key:cloud",
                "Give the API key cloud",
                By::Key {
                    called: "cloud".to_owned(),
                    uses: "sonnet".to_owned(),
                },
            ),
            way(
                "setup",
                "Set up oath in a terminal",
                By::Terminal {
                    arguments: vec!["--setup".to_owned()],
                },
            ),
        ]
    }

    async fn sign_in(
        &self,
        way: &str,
        opens: &(dyn for<'a> Fn(&'a str) + Send + Sync),
    ) -> Result<(), String> {
        assert_eq!(way, "account:plan");
        opens("https://vendor.test/sign-in");
        self.signs.notified().await;
        Ok(())
    }

    async fn keep_key(&self, way: &str, key: &str) -> Result<bool, String> {
        assert_eq!(way, "key:cloud");
        if key.contains(' ') {
            return Ok(false);
        }
        if key == "sk-full" {
            return Err("there is no room for <it>".to_owned());
        }
        *self.kept.lock().unwrap() = Some(key.to_owned());
        Ok(true)
    }

    async fn open_page(&self, address: &str) -> bool {
        self.opened.lock().unwrap().push(address.to_owned());
        true
    }
}

/// One that opens pages and runs commands in a terminal, or neither.
async fn editor_that(person: &Arc<Person>, can: bool) -> (Editor, Value) {
    let mut editor = Editor::through(Arc::clone(person) as Arc<dyn oath_acp::Connector>);
    let capabilities = if can {
        json!({ "elicitation": { "url": {} }, "auth": { "terminal": true } })
    } else {
        json!({})
    };
    let said = editor
        .call(
            "initialize",
            json!({ "protocolVersion": 1, "clientCapabilities": capabilities }),
            &mut Vec::new(),
        )
        .await
        .unwrap();
    (editor, said)
}

/// What a browser with `word` is answered at `address`, sending `body` where it has one.
async fn asked(address: &str, word: &str, body: Option<&str>) -> String {
    let rest = address.strip_prefix("http://").unwrap();
    let (host, path) = rest.split_at(rest.find('/').unwrap());
    let mut stream = tokio::net::TcpStream::connect(host).await.unwrap();
    let (method, body) = body.map_or(("GET", ""), |body| ("POST", body));
    let request = format!(
        "{method} {path} HTTP/1.1\r\nhost: {host}\r\ncookie: oath-page={word}\r\ncontent-length: {}\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(request.as_bytes()).await.unwrap();
    let mut said = String::new();
    stream.read_to_string(&mut said).await.unwrap();
    said
}

fn says(text: &str) -> Value {
    json!({ "kind": "RESPOND", "finish_reason": "STOP",
            "items": [{ "kind": "ASSISTANT_TEXT", "text": text }] })
}

// An editor offers each way in by what it can do. A provider's page is opened by it beside the request, which ends once its
// person has signed in; one they decline, or a request that is cancelled, signs in nobody.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_person_signs_in_on_a_providers_page_from_their_editor() {
    let host = Host::start(&json!({ "turns": [says("hello")] }).to_string()).await;
    let person = Person::new(&host.endpoint);
    let (mut editor, said) = editor_that(&person, true).await;
    assert!(said["agentCapabilities"]["auth"]["status"].is_object());
    assert!(said["agentCapabilities"]["auth"].get("logout").is_none());
    let ways = said["authMethods"].as_array().unwrap();
    assert_eq!(ways.len(), 3);
    assert!(ways[0].get("type").is_none() && ways[1].get("type").is_none());
    assert_eq!(ways[2]["type"], "terminal");
    assert_eq!(ways[2]["args"], json!(["--setup"]));
    let status = editor
        .call("auth/status", json!({}), &mut Vec::new())
        .await
        .unwrap();
    assert_eq!(
        status,
        json!({ "state": "not_required", "accounts": [] }),
        "its host's one model asks for nobody"
    );

    for ends in ["decline", "cancel"] {
        let signing = editor
            .ask("authenticate", json!({ "methodId": "account:plan" }))
            .await;
        let page = editor.until(|m| m["method"] == "elicitation/create").await;
        assert_eq!(page["params"]["requestId"], json!(signing));
        assert_eq!(page["params"]["mode"], "url");
        assert_eq!(page["params"]["url"], "https://vendor.test/sign-in");
        if ends == "decline" {
            editor
                .send(json!({ "jsonrpc": "2.0", "id": page["id"],
                              "result": { "action": "decline" } }))
                .await;
        } else {
            editor
                .send(json!({ "jsonrpc": "2.0", "id": page["id"],
                              "result": { "action": "accept" } }))
                .await;
            editor
                .send(json!({ "jsonrpc": "2.0", "method": "$/cancel_request",
                              "params": { "requestId": signing } }))
                .await;
        }
        let ended = editor.answer(signing, &mut Vec::new()).await.unwrap_err();
        assert_eq!(ended["code"], -32800, "{ends}: {ended}");
    }

    let signing = editor
        .ask("authenticate", json!({ "methodId": "account:plan" }))
        .await;
    let page = editor.until(|m| m["method"] == "elicitation/create").await;
    editor
        .send(json!({ "jsonrpc": "2.0", "id": page["id"], "result": { "action": "accept" } }))
        .await;
    person.signs.notify_one();
    let mut seen = Vec::new();
    assert_eq!(editor.answer(signing, &mut seen).await.unwrap(), json!({}));
    assert!(
        seen.iter().any(|m| {
            m["method"] == "elicitation/complete"
                && m["params"]["elicitationId"] == page["params"]["elicitationId"]
        }),
        "{seen:?}"
    );
    editor.close().await;
    host.stop().await;
}

// A key is typed on a page of this computer's, asked for again where it is none, and reaches neither the editor nor its
// answer, whoever opens the page: the editor, or where that opens none the person's browser. One that could not be kept is
// said not to be, there and in the answer. An editor that runs no terminal is told what to type in one.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_key_is_typed_on_a_page_and_never_given_to_the_editor() {
    let host = Host::start(&json!({ "turns": [says("hello")] }).to_string()).await;
    for opens_pages in [false, true] {
        let person = Person::new(&host.endpoint);
        let (mut editor, said) = editor_that(&person, opens_pages).await;
        if !opens_pages {
            let ways = said["authMethods"].as_array().unwrap();
            assert!(
                ways.iter().all(|way| way.get("type").is_none()),
                "a terminal method only where it says it has one: {ways:?}"
            );
            let words = editor
                .call(
                    "authenticate",
                    json!({ "methodId": "setup" }),
                    &mut Vec::new(),
                )
                .await
                .unwrap_err();
            assert!(words["message"].as_str().unwrap().contains("`oath setup`"));
            let unknown = editor
                .call(
                    "authenticate",
                    json!({ "methodId": "another" }),
                    &mut Vec::new(),
                )
                .await
                .unwrap_err();
            assert_eq!(unknown["code"], -32602);
        }
        for key in ["sk-full", "sk-1234"] {
            let giving = editor
                .ask("authenticate", json!({ "methodId": "key:cloud" }))
                .await;
            let address = if opens_pages {
                let page = editor.until(|m| m["method"] == "elicitation/create").await;
                editor
                    .send(json!({ "jsonrpc": "2.0", "id": page["id"],
                                  "result": { "action": "accept" } }))
                    .await;
                page["params"]["url"].as_str().unwrap().to_owned()
            } else {
                loop {
                    if let Some(address) = person.opened.lock().unwrap().pop() {
                        break address;
                    }
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            };
            let form = asked(&address, "", None).await;
            assert!(form.contains("The API key cloud, for sonnet"), "{form}");
            let word = form.split("oath-page=").nth(1).unwrap();
            let word = word.split(';').next().unwrap();
            let wrong = asked(&address, word, Some("password=not+a+key")).await;
            assert!(wrong.contains("could not be kept as a key"), "{wrong}");
            let typed = asked(&address, word, Some(&format!("password={key}"))).await;
            let mut seen = Vec::new();
            let answered = editor.answer(giving, &mut seen).await;
            assert!(!format!("{seen:?}{answered:?}").contains(key));
            if key == "sk-full" {
                assert!(typed.contains("there is no room for &lt;it&gt;"), "{typed}");
                assert!(answered.is_err());
            } else {
                assert!(typed.contains("It is kept"), "{typed}");
                assert_eq!(answered.unwrap(), json!({}));
                assert_eq!(person.kept.lock().unwrap().as_deref(), Some(key));
            }
            let over = asked(&address, word, Some("password=late")).await;
            assert!(over.starts_with("HTTP/1.1 410"), "{over}");
        }
        editor.close().await;
    }
    host.stop().await;
}

// A prompt whose provider turns away who is calling is refused as needing somebody to sign in, and so is the next, which goes to
// nobody; who is signed in is told then, and again once one is answered.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_credential_a_provider_refuses_is_told_as_signed_out() {
    let fails = json!({ "kind": "FAIL", "class": "AUTHENTICATION", "message": "no such key" });
    let host = Host::start(&json!({ "turns": [fails, says("hello")] }).to_string()).await;
    let person = Person::new(&host.endpoint);
    let (mut editor, _) = editor_that(&person, true).await;
    let status = editor
        .call("auth/status", json!({}), &mut Vec::new())
        .await
        .unwrap();
    assert_eq!(status["state"], "not_required");
    let folder = host.folder("refused", false).await;
    let session = editor.open(&folder).await;
    let prompt = json!({ "sessionId": session, "prompt": [{ "type": "text", "text": "hello" }] });
    let mut seen = Vec::new();
    for _ in 0..2 {
        let refused = editor
            .call("session/prompt", prompt.clone(), &mut seen)
            .await
            .unwrap_err();
        assert_eq!(refused["code"], -32000, "{refused}");
    }
    let told = match seen.iter().find(|m| m["method"] == "auth/status_update") {
        Some(told) => told.clone(),
        None => editor.until(|m| m["method"] == "auth/status_update").await,
    };
    assert_eq!(told["params"]["state"], "unauthenticated");
    let host = host
        .restart(&json!({ "turns": [says("hello"), says("more")] }).to_string())
        .await;
    let mut seen = Vec::new();
    for _ in 0..2 {
        // The first finds the host gone, or the next one there.
        let _ = editor
            .call("session/prompt", prompt.clone(), &mut seen)
            .await;
    }
    let told = match seen.iter().find(|m| m["method"] == "auth/status_update") {
        Some(told) => told.clone(),
        None => editor.until(|m| m["method"] == "auth/status_update").await,
    };
    assert_eq!(told["params"]["state"], "not_required");
    editor.close().await;
    host.stop().await;
}

/// An Anthropic deployment whose key is kept in a keyring entry or a file, at an address nothing serves.
const MODELS: &str = "schema_version = 1\n[models.sonnet]\nfamily = \"claude\"\nversion = \"5\"\n\
                      context_limit = 100000\noutput_limit = 1000\n\
                      [deployments.cloud]\nmodel = \"sonnet\"\nprovider = \"anthropic\"\n\
                      provider_model = \"claude-sonnet-5-5\"\n\
                      endpoint = \"http://127.0.0.1:9/v1/messages\"\ncredential = \"cloud\"\n";

/// Its binding.
const CREDENTIALS: &str = "schema_version = 1\n[credentials.cloud]\ndeployment = \"cloud\"\n\
                           keyring = { service = \"oath\", account = \"cloud\" }\n";

// By the installed command, its configuration and its daemon: nobody has given the one key there is, so that the host says
// that nobody is signed in and a session is refused; the key is typed on the page the person's browser opens, and is kept;
// and the session is opened then, with nothing started again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_first_key_is_given_from_the_editor_and_used_with_nothing_started_again() {
    use std::os::unix::fs::PermissionsExt as _;
    let dir = crate::scratch::tempdir().unwrap();
    let at = |path: &str| dir.path().join(path);
    for sub in ["config/oath", "run", "state", "bin", "work"] {
        std::fs::create_dir_all(at(sub)).unwrap();
    }
    std::fs::write(at("config/oath/models.toml"), MODELS).unwrap();
    std::fs::write(at("config/oath/credentials.toml"), CREDENTIALS).unwrap();
    // The person's browser, which notes what it is asked to open.
    let browser = format!("#!/bin/sh\nprintf %s \"$1\" > {}\n", at("opened").display());
    std::fs::write(at("bin/xdg-open"), browser).unwrap();
    std::fs::set_permissions(at("bin/xdg-open"), std::fs::Permissions::from_mode(0o755)).unwrap();
    let on_path = format!("{}:/usr/bin:/bin", at("bin").display());
    let command = |arguments: &[&str]| {
        let mut command = crate::scratch::oath_command();
        command
            .arg("--data-dir")
            .arg(at("data"))
            .arg("--socket")
            .arg(at("run/s"))
            .env("XDG_CONFIG_HOME", at("config"))
            .env("XDG_RUNTIME_DIR", at("run"))
            .env("XDG_STATE_HOME", at("state"))
            .env("PATH", &on_path)
            .env_remove("DBUS_SESSION_BUS_ADDRESS")
            .args(arguments);
        command
    };
    let _daemon = crate::scratch::Started::new(
        command(&["daemon", "run", "--workspace", at("work").to_str().unwrap()])
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .unwrap(),
    );
    let deadline = std::time::Instant::now() + Duration::from_secs(30);
    while std::os::unix::net::UnixStream::connect(at("run/s")).is_err() {
        assert!(std::time::Instant::now() < deadline, "it never served");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let mut editor = Editor::of_program(command(&["acp"]));
    let said = editor.initialize().await;
    let ways: Vec<&str> = (said["authMethods"].as_array().unwrap().iter())
        .map(|way| way["id"].as_str().unwrap())
        .collect();
    assert_eq!(ways, ["key:cloud", "setup"]);
    let status = editor
        .call("auth/status", json!({}), &mut Vec::new())
        .await
        .unwrap();
    assert_eq!(status["state"], "unauthenticated", "{status}");
    let opens = json!({ "cwd": at("work"), "mcpServers": [] });
    let refused = editor
        .call("session/new", opens.clone(), &mut Vec::new())
        .await
        .unwrap_err();
    assert_eq!(refused["code"], -32000, "{refused}");

    let giving = editor
        .ask("authenticate", json!({ "methodId": "key:cloud" }))
        .await;
    let deadline = std::time::Instant::now() + Duration::from_secs(20);
    let address = loop {
        match std::fs::read_to_string(at("opened")) {
            Ok(address) if !address.is_empty() => break address,
            _ => assert!(
                std::time::Instant::now() < deadline,
                "no browser was opened"
            ),
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    };
    let form = asked(&address, "", None).await;
    let word = form.split("oath-page=").nth(1).unwrap();
    let word = word.split(';').next().unwrap();
    let kept = asked(&address, word, Some("password=sk-ant-not-a-real-key")).await;
    assert!(kept.contains("It is kept"), "{kept}");
    let mut seen = Vec::new();
    editor.answer(giving, &mut seen).await.unwrap();
    let told = (seen.iter())
        .find(|m| m["method"] == "auth/status_update")
        .expect("who is signed in now");
    assert_eq!(
        told["params"],
        json!({ "state": "authenticated",
                "accounts": [{ "label": "cloud", "description": "API key, for cloud",
                               "active": true }] })
    );
    editor
        .call("session/new", opens, &mut Vec::new())
        .await
        .expect("somebody can answer now");
    editor.close().await;
}

//! A person's ChatGPT accounts through the installed binary: signed in at a
//! fake issuer the binary is pointed at only in a build with the `test-issuer`
//! feature, the browser played by the test; listed, its models named, a turn
//! answered on its plan, signed out; and a moved record imported.

use std::io::{BufRead as _, BufReader, Read as _, Write as _};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::Arc;

use oath_runtime::accounts::testing::{Answer, FakeIssuer};

#[path = "scratch.rs"]
mod scratch;

use scratch::Started;

struct Env {
    dir: crate::scratch::Scratch,
    base: String,
    fake: Arc<FakeIssuer>,
    _runtime: tokio::runtime::Runtime,
}

impl Env {
    fn new() -> Self {
        let runtime = tokio::runtime::Runtime::new().unwrap();
        let fake = Arc::new(FakeIssuer::default());
        let base = runtime.block_on(fake.serve());
        let dir = crate::scratch::tempdir().unwrap();
        for sub in ["config/oath", "state", "run", "workspace"] {
            std::fs::create_dir_all(dir.path().join(sub)).unwrap();
        }
        Self {
            dir,
            base,
            fake,
            _runtime: runtime,
        }
    }

    fn command(&self) -> Command {
        let mut command = crate::scratch::oath_command();
        command
            .arg("--data-dir")
            .arg(self.dir.path().join("data"))
            // What is installed for the person is offered once a setup is done.
            .env("HOME", self.dir.path())
            .env("XDG_CONFIG_HOME", self.dir.path().join("config"))
            .env("XDG_STATE_HOME", self.dir.path().join("state"))
            .env("XDG_RUNTIME_DIR", self.dir.path().join("run"))
            .env("OATH_TEST_ISSUER", &self.base);
        command
    }

    fn oath(&self, arguments: &[&str]) -> Output {
        self.command().args(arguments).output().expect("run oath")
    }

    fn workspace(&self) -> PathBuf {
        self.dir.path().join("workspace")
    }

    fn accounts_dir(&self) -> PathBuf {
        self.dir.path().join("state/oath/accounts")
    }

    /// Declare the one deployment there is, on the plan of the account `chatgpt`.
    fn is_answered_on_the_plan(&self) {
        let config = self.dir.path().join("config/oath");
        std::fs::write(
            config.join("models.toml"),
            format!(
                "schema_version = 1\n[models.gpt]\nfamily = \"gpt\"\nversion = \"1\"\n\
                 context_limit = 128000\noutput_limit = 4096\ntools = true\n\
                 [deployments.gpt-plan]\nmodel = \"gpt\"\nprovider = \"openai\"\n\
                 provider_model = \"model-plan\"\nendpoint = \"{}/v1/responses\"\n\
                 credential = \"gpt-plan\"\n",
                self.base
            ),
        )
        .unwrap();
        std::fs::write(
            config.join("credentials.toml"),
            "schema_version = 1\n[credentials.gpt-plan]\ndeployment = \"gpt-plan\"\n\
             type = \"SUBSCRIPTION\"\naccount = \"chatgpt\"\n",
        )
        .unwrap();
    }

    /// Sign `account` in, playing the browser.
    fn login(&self, account: &str) -> String {
        self.signing_in(self.command().args([
            "model",
            "login",
            "--account",
            account,
            "--no-browser",
            "--store",
            "file",
        ]))
    }

    /// Run `command`, which signs in, playing the browser; what it said.
    fn signing_in(&self, command: &mut Command) -> String {
        let mut login = Started::new(
            command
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
        assert!(!url.contains("id_token_hint") && !url.contains("login_hint"));
        let target = self.fake.authorize(&url);
        let port: u16 = url
            .split("redirect_uri=http%3A%2F%2F127.0.0.1%3A")
            .nth(1)
            .and_then(|r| r.split("%2F").next())
            .and_then(|p| p.parse().ok())
            .expect("the redirect names a loopback port");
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

fn mode(path: &Path) -> u32 {
    use std::os::unix::fs::MetadataExt as _;
    std::fs::metadata(path).unwrap().mode() & 0o777
}

// A person signs in, is told their plan is in use, and the account is kept
// where only they can read it, its record holding no token; listed, its models
// named, and shown by `oath status`.
#[test]
fn a_person_signs_in_and_the_account_is_kept_for_them_alone() {
    let env = Env::new();
    let said = env.login("chatgpt");
    assert!(
        said.contains("Signed in to ChatGPT as person@example.com"),
        "{said}"
    );
    assert!(said.contains("chatgpt.com/settings/usage"), "{said}");
    assert!(
        !said.contains("access-") && !said.contains("refresh-"),
        "{said}"
    );

    let record = env.accounts_dir().join("chatgpt.json");
    let tokens = env.accounts_dir().join("chatgpt.tokens.json");
    assert_eq!(mode(&record), 0o600);
    assert_eq!(mode(&tokens), 0o600);
    assert_eq!(mode(&env.accounts_dir()), 0o700);
    assert!(
        !std::fs::read_to_string(&record)
            .unwrap()
            .contains("access-")
    );

    let listed = ok(&env.oath(&["model", "accounts"]));
    assert!(
        listed.contains("chatgpt  person@example.com  plan allowed  signed in"),
        "{listed}"
    );
    let models = ok(&env.oath(&["model", "catalog", "chatgpt"]));
    assert!(models.contains("model-plan  Model on a plan"), "{models}");
    let status = ok(&env.oath(&["status"]));
    assert!(
        status.contains("accounts  chatgpt (person@example.com), using its ChatGPT plan"),
        "{status}"
    );
}

// A deployment bound to the account answers a session's turn on its plan; a
// plan's limit then stops the next with where to manage usage.
#[test]
fn a_turn_through_the_binary_is_answered_on_the_plan() {
    let env = Env::new();
    env.login("chatgpt");
    env.is_answered_on_the_plan();
    let workspace = env.workspace();
    let workspace = workspace.to_str().unwrap();
    let session = ok(&env.oath(&[
        "session",
        "new",
        "--objective",
        "say hello",
        "--workspace",
        workspace,
    ]))
    .trim()
    .to_owned();
    *env.fake.answer.lock().unwrap() = Answer::Text("hello from the plan".into());
    let ran = ok(&env.oath(&[
        "session",
        "prompt",
        &session,
        "say hello",
        "--workspace",
        workspace,
    ]));
    assert!(ran.contains("hello from the plan"), "{ran}");
    assert!(
        env.fake
            .sent()
            .iter()
            .any(|s| s.url.ends_with("/v1/responses")
                && s.authorization
                    .as_deref()
                    .is_some_and(|a| a.starts_with("Bearer access-"))),
        "the plan route was asked with the account's access"
    );

    *env.fake.answer.lock().unwrap() = Answer::UsageLimit;
    let limited = env.oath(&[
        "session",
        "prompt",
        &session,
        "again",
        "--workspace",
        workspace,
    ]);
    let said = format!(
        "{}{}",
        String::from_utf8_lossy(&limited.stdout),
        String::from_utf8_lossy(&limited.stderr)
    );
    assert!(said.contains("chatgpt.com/settings/usage"), "{said}");
}

// A daemon whose account was signed out says that it is, and holds its deployment; once the person has signed in again it
// is answered on the plan, with nothing restarted and without waiting out what it was held for.
#[test]
fn a_person_who_signs_in_again_is_answered_with_no_restart() {
    let env = Env::new();
    env.login("chatgpt");
    env.is_answered_on_the_plan();
    *env.fake.answer.lock().unwrap() = Answer::Text("hello from the plan".into());
    let socket = env.dir.path().join("run/s");
    let socket = socket.to_str().unwrap();
    let workspace = env.workspace();
    let _daemon = Started::new(
        env.command()
            .args(["--socket", socket, "daemon", "run", "--workspace"])
            .arg(&workspace)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap(),
    );
    let waits = |seconds| std::time::Instant::now() + std::time::Duration::from_secs(seconds);
    let pause = || std::thread::sleep(std::time::Duration::from_millis(200));
    let deadline = waits(30);
    while std::os::unix::net::UnixStream::connect(socket).is_err() {
        assert!(std::time::Instant::now() < deadline, "it never served");
        pause();
    }
    let session = ok(&env.oath(&["--socket", socket, "session", "new", "--objective", "hello"]))
        .trim()
        .to_owned();
    let asks = || {
        let ran = env.oath(&[
            "--socket",
            socket,
            "session",
            "prompt",
            &session,
            "say hello",
        ]);
        let said = [ran.stdout, ran.stderr].concat();
        String::from_utf8_lossy(&said).into_owned()
    };
    assert!(asks().contains("hello from the plan"));
    ok(&env.oath(&["model", "logout", "chatgpt"]));
    for _ in 0..2 {
        let said = asks();
        assert!(!said.contains("hello from the plan"), "{said}");
    }
    env.login("chatgpt");
    // Far sooner than the ten minutes it would be held.
    let deadline = waits(20);
    loop {
        let said = asks();
        if said.contains("hello from the plan") {
            break;
        }
        assert!(std::time::Instant::now() < deadline, "{said}");
        pause();
    }
}

// Signing out ends the session at the issuer and forgets it here; the account
// stays listed, signed out.
#[test]
fn signing_out_ends_the_session_and_keeps_the_registration() {
    let env = Env::new();
    env.login("chatgpt");
    let out = ok(&env.oath(&["model", "logout", "chatgpt"]));
    assert!(out.contains("the session was ended"), "{out}");
    assert_eq!(env.fake.state.lock().unwrap().revoked.len(), 1);
    assert!(!env.accounts_dir().join("chatgpt.tokens.json").exists());
    let listed = ok(&env.oath(&["model", "accounts"]));
    assert!(listed.contains("signed out"), "{listed}");
    let again = ok(&env.oath(&["model", "logout", "chatgpt"]));
    assert!(again.contains("already signed out"), "{again}");
}

// OpenAI's self-hosted VM procedure: a moved credential record is kept with
// this host's identity, and the person is told to delete the copy.
#[test]
fn a_moved_record_is_imported_with_this_hosts_identity() {
    let env = Env::new();
    let moved = env.dir.path().join("moved.json");
    std::fs::write(
        &moved,
        serde_json::json!({
            "email": "person@example.com", "issuer": env.base, "subject": "user-test",
            "client_id": "oaiapp_test", "ext_agent_host_id": "urn:uuid:the-laptops",
            "id_token": "id", "access_token": "access-moved", "refresh_token": "refresh-moved",
            "token_type": "Bearer", "expires_in": 3600,
            "scopes": ["chatgpt.tokens.use.direct", "offline_access", "openid"],
            "saved_at": "2027-01-15T08:00:00Z"
        })
        .to_string(),
    )
    .unwrap();
    let said = ok(&env.oath(&[
        "model",
        "import",
        moved.to_str().unwrap(),
        "--account",
        "moved",
        "--store",
        "file",
    ]));
    assert!(said.contains("Delete"), "{said}");
    let record = std::fs::read_to_string(env.accounts_dir().join("moved.json")).unwrap();
    assert!(!record.contains("the-laptops"), "{record}");
    assert!(!record.contains("access-moved"), "{record}");
    let host = std::fs::read_to_string(env.dir.path().join("state/oath/host-id")).unwrap();
    assert!(record.contains(host.trim()), "{record}");
}

// A ChatGPT plan's setup by flags, as equal as the other kinds': the sign-in
// played in the browser, its tokens kept in a protected file with no session
// bus, the model from the plan's own list, the binding naming the account and
// no key, the model drafted from the catalog, the deployment probed through the
// plan and its answer shown.
#[test]
fn setup_on_a_chatgpt_plan_signs_in_and_ends_in_a_verified_answer() {
    let env = Env::new();
    let said = env.signing_in(
        env.command()
            .args([
                "setup",
                "--provider",
                "chatgpt",
                "--model",
                "gpt-6.1-terra",
                "--no-browser",
                "--yes",
            ])
            .env_remove("DBUS_SESSION_BUS_ADDRESS"),
    );
    assert!(said.contains("Signed in to ChatGPT"), "{said}");
    assert!(said.contains("chatgpt answered:"), "{said}");
    assert!(env.accounts_dir().join("chatgpt.tokens.json").exists());
    let config = env.dir.path().join("config/oath");
    let credentials = std::fs::read_to_string(config.join("credentials.toml")).unwrap();
    assert!(
        credentials.contains("type = \"SUBSCRIPTION\""),
        "{credentials}"
    );
    assert!(
        credentials.contains("account = \"chatgpt\""),
        "{credentials}"
    );
    let models = std::fs::read_to_string(config.join("models.toml")).unwrap();
    assert!(
        models.contains(&format!("endpoint = \"{}/v1/responses\"", env.base)),
        "{models}"
    );
    assert!(
        !env.dir.path().join("state/oath/keys").exists(),
        "a plan keeps no key"
    );

    // The fake plan answers in words alone, so its probe found it calls no
    // tool and no agent turn routes to it; a turn on a plan whose model calls
    // them is `a_turn_through_the_binary_is_answered_on_the_plan`'s.
    assert!(said.contains("recorded   tools DISCOVERED false"), "{said}");
}

// (the usage readiness acceptance): a ChatGPT plan's setup by answers asks what
// every kind asks, in the one order, its own step the sign-in where another
// kind's is its key or its endpoint: the kind, the name, the sign-in, the
// model, the write; and ends in a verified answer. The other three kinds' order
// is `usage_readiness_acceptance`'s.
#[test]
fn setup_on_a_chatgpt_plan_by_answers_asks_what_every_kind_asks_in_order() {
    let env = Env::new();
    let answers = env.dir.path().join("answers");
    std::fs::write(&answers, "2\n\n\ngpt-6.1-terra\n\ny\n").unwrap();
    let said = env.signing_in(
        env.command()
            .args(["setup", "--no-browser"])
            .stdin(std::fs::File::open(&answers).unwrap())
            .env_remove("DBUS_SESSION_BUS_ADDRESS"),
    );
    let mut at = 0;
    for step in [
        "Which provider?",
        "2) ChatGPT plan",
        "Provider (1 to 5): ",
        "Deployment name [chatgpt]: ",
        "ChatGPT account, a name of your own for it [chatgpt]: ",
        "Signed in to ChatGPT",
        "Which model?",
        "Model (a number, or its name): ",
        "Settings (a number, or Enter to go on): ",
        "Write these changes? [y/N]: ",
        "chatgpt answered:",
    ] {
        let found = said[at..]
            .find(step)
            .unwrap_or_else(|| panic!("{step:?} in order: {said}"));
        at += found + step.len();
    }
    for other in [
        "(not shown)",
        "Endpoint (for example",
        "Does it need a key?",
        "in tokens: ",
    ] {
        assert!(!said.contains(other), "{other:?} is not a plan's: {said}");
    }
    assert!(env.accounts_dir().join("chatgpt.tokens.json").exists());
}

// `oath model add` on a ChatGPT plan after setup uses the account signed
// in, with no second sign-in, and offers the plan's own list with no model
// named; the deployment it adds is named after the model, since setup's
// has the kind's name, and its binding names the same account, a plan's
// binding being for the one deployment it names. The host probes it on
// the plan.
#[test]
fn model_add_on_a_chatgpt_plan_uses_the_account_signed_in_and_names_itself_after_the_model() {
    let env = Env::new();
    env.signing_in(
        env.command()
            .args([
                "setup",
                "--provider",
                "chatgpt",
                "--model",
                "gpt-6.1-terra",
                "--no-browser",
                "--yes",
            ])
            .env_remove("DBUS_SESSION_BUS_ADDRESS"),
    );
    let answers = env.dir.path().join("answers");
    // The account kept here, the plan's one model, its window and output limit,
    // which neither the plan nor the catalog gives, the name offered, the
    // other settings passed over, and a yes.
    std::fs::write(&answers, "\n1\n128000\n4096\n\n\n\ny\n").unwrap();
    let added = env
        .command()
        .args(["model", "add", "chatgpt", "--no-browser"])
        .stdin(std::fs::File::open(&answers).unwrap())
        .env_remove("DBUS_SESSION_BUS_ADDRESS")
        .output()
        .unwrap();
    let said = ok(&added);
    let mut at = 0;
    for step in [
        "ChatGPT accounts kept here: chatgpt.",
        "ChatGPT account, a name of your own for it [chatgpt]: ",
        "ChatGPT account chatgpt is signed in here; its plan is used.",
        "Which model?",
        "  1) model-plan  (served; window asked next, output asked next)",
        "Model (a number, or its name): ",
        "Deployment name [chatgpt-model-plan]: ",
        "Write these changes? [y/N]: ",
    ] {
        let found = said[at..]
            .find(step)
            .unwrap_or_else(|| panic!("{step:?} in order: {said}"));
        at += found + step.len();
    }
    assert!(!said.contains("Signed in to ChatGPT"), "{said}");
    assert!(
        !said.lines().any(|line| line.starts_with("http")),
        "no sign-in's address, which is a line of its own: {said}"
    );
    let config = env.dir.path().join("config/oath");
    let credentials: toml::Table = std::fs::read_to_string(config.join("credentials.toml"))
        .unwrap()
        .parse()
        .unwrap();
    for (binding, deployment) in [
        ("chatgpt", "chatgpt"),
        ("chatgpt-model-plan", "chatgpt-model-plan"),
    ] {
        let entry = &credentials["credentials"][binding];
        assert_eq!(
            entry["deployment"].as_str(),
            Some(deployment),
            "{credentials}"
        );
        assert_eq!(
            entry["type"].as_str(),
            Some("SUBSCRIPTION"),
            "{credentials}"
        );
        assert_eq!(entry["account"].as_str(), Some("chatgpt"), "{credentials}");
    }
    let models: toml::Table = std::fs::read_to_string(config.join("models.toml"))
        .unwrap()
        .parse()
        .unwrap();
    assert_eq!(
        models["deployments"]["chatgpt-model-plan"]["credential"].as_str(),
        Some("chatgpt-model-plan"),
        "{models}"
    );
    assert!(
        !env.dir.path().join("state/oath/keys").exists(),
        "a plan keeps no key"
    );
    ok(&env
        .command()
        .args(["--in-process", "model", "probe", "chatgpt-model-plan"])
        .env_remove("DBUS_SESSION_BUS_ADDRESS")
        .output()
        .unwrap());
}

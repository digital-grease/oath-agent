//! A person's first run through the installed binary: `oath setup` for each
//! kind with a key and for a compatible server, by flags and by answers, from
//! empty directories to a verified answer and a session's first prompt
//! answered; what it refuses and what it never writes; `oath model key`;
//! discovery's drafts; and the refusal when nothing is configured. Every run
//! has no session bus, so no real keyring is ever reached and a key lands in
//! its protected file; the ChatGPT plan's setup is in `plan_accounts`, beside
//! its test issuer.

use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

use serde_json::json;

use crate::stub_providers::{Stub, Wire};

/// A key no real provider issued, long enough to be found wherever it went.
const KEY: &str = "sk-firstrun-0123456789-abcdefghij-KEY";

struct Person {
    dir: crate::scratch::Scratch,
}

impl Person {
    fn new() -> Self {
        let dir = crate::scratch::tempdir().unwrap();
        for sub in ["home", "config", "state", "run", "work"] {
            std::fs::create_dir_all(dir.path().join(sub)).unwrap();
        }
        Self { dir }
    }

    fn path(&self, sub: &str) -> PathBuf {
        self.dir.path().join(sub)
    }

    fn config(&self) -> PathBuf {
        self.path("config/oath")
    }

    fn command(&self) -> Command {
        let mut command = crate::scratch::oath_command();
        command
            .arg("--data-dir")
            .arg(self.path("data"))
            .current_dir(self.path("work"))
            .env("HOME", self.path("home"))
            .env("XDG_CONFIG_HOME", self.path("config"))
            .env("XDG_STATE_HOME", self.path("state"))
            .env("XDG_RUNTIME_DIR", self.path("run"))
            .env_remove("DBUS_SESSION_BUS_ADDRESS")
            .env_remove("ANTHROPIC_API_KEY")
            .env_remove("OPENAI_API_KEY")
            .env_remove("STUB_KEY")
            .env_remove(oath_runtime::first_run::UNCONFIGURED_FOR_TESTS_VARIABLE)
            .stdin(Stdio::null());
        command
    }

    fn run(&self, args: &[&str], stdin: Option<&str>) -> Output {
        let mut command = self.command();
        command.args(args);
        let Some(input) = stdin else {
            return command.output().expect("run oath");
        };
        let mut child = crate::scratch::Started::new(
            command
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .unwrap(),
        );
        child
            .child()
            .stdin
            .take()
            .unwrap()
            .write_all(input.as_bytes())
            .unwrap();
        child.wait_with_output()
    }

    fn file(&self, name: &str) -> String {
        std::fs::read_to_string(self.config().join(name)).unwrap_or_default()
    }

    fn key_file(&self, binding: &str) -> PathBuf {
        self.path("state/oath/keys").join(format!("{binding}.key"))
    }
}

fn said(output: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    )
}

fn ok(output: &Output) -> String {
    let text = said(output);
    assert!(output.status.success(), "{text}");
    text
}

/// What a command that succeeded printed on its standard output alone: a
/// value read back, such as a session's id, is never taken from its standard
/// error, where a host logs what it says of the machine (a kernel without
/// Landlock's socket restriction among them).
fn printed(output: &Output) -> String {
    assert!(output.status.success(), "{}", said(output));
    String::from_utf8_lossy(&output.stdout).into_owned()
}

fn mode(path: &Path) -> u32 {
    use std::os::unix::fs::MetadataExt as _;
    std::fs::metadata(path).unwrap().mode() & 0o777
}

/// Every file under `root` holding `needle`, the link targets not followed.
fn holding(root: &Path, needle: &[u8]) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let Ok(meta) = std::fs::symlink_metadata(&path) else {
                continue;
            };
            if meta.is_dir() {
                stack.push(path);
            } else if meta.is_file()
                && std::fs::read(&path)
                    .is_ok_and(|bytes| bytes.windows(needle.len()).any(|w| w == needle))
            {
                out.push(path);
            }
        }
    }
    out
}

fn anthropic_stub() -> Stub {
    Stub::start(
        Wire::Messages,
        json!([{ "id": "claude-opus-5-5", "display_name": "Claude Opus 5.5" },
               { "id": "claude-unlisted-1", "max_input_tokens": 200000, "max_tokens": 32000 }]),
        Some(KEY),
        None,
    )
}

/// The prompt's answer through a session the person starts in the folder.
fn a_session_is_answered(person: &Person) {
    let work = person.path("work");
    let work = work.to_str().unwrap();
    let session = printed(&person.run(
        &[
            "--in-process",
            "session",
            "new",
            "--objective",
            "say hello",
            "--workspace",
            work,
        ],
        None,
    ))
    .trim()
    .to_owned();
    let answered = ok(&person.run(
        &[
            "--in-process",
            "session",
            "prompt",
            &session,
            "say hello",
            "--workspace",
            work,
            "--allow",
            "filesystem.read",
        ],
        None,
    ));
    assert!(answered.contains("READY"), "{answered}");
}

// From empty directories an Anthropic key's setup, every answer a flag and the
// key on standard input, writes the person's two files, keeps the key in its
// protected file with no session bus, probes and shows the answer; a session's
// first prompt is answered; and the key is in no file but the protected one, in
// no output, and in neither file setup wrote.
#[test]
fn setup_by_flags_ends_in_a_verified_answer_and_keeps_the_key_in_one_file() {
    let person = Person::new();
    let stub = anthropic_stub();
    let endpoint = stub.endpoint(Wire::Messages);
    let args = [
        "setup",
        "--provider",
        "anthropic",
        "--model",
        "claude-opus-5-5",
        "--endpoint",
        &endpoint,
        "--key-stdin",
        "--yes",
    ];
    assert!(!args.contains(&KEY));
    let output = person.run(&args, Some(&format!("{KEY}\n")));
    let text = ok(&output);
    assert!(text.contains("anthropic answered: \"READY\""), "{text}");
    assert!(text.contains("check      pass basic"), "{text}");
    assert!(
        text.contains("could not be reached"),
        "the keyring's absence is said: {text}"
    );
    assert!(
        text.contains("drafted from the model catalog, checked"),
        "{text}"
    );
    let key_file = person.key_file("anthropic");
    assert_eq!(std::fs::read_to_string(&key_file).unwrap(), KEY);
    assert_eq!(mode(&key_file), 0o600);
    assert_eq!(mode(key_file.parent().unwrap()), 0o700);
    let models = person.file("models.toml");
    assert_eq!(mode(&person.config().join("models.toml")), 0o600);
    assert!(models.contains("[models.claude-opus-5-5]"), "{models}");
    assert!(models.contains("context_limit = 1000000"), "{models}");
    // The catalog's native edge is written as the model's own.
    assert!(models.contains("image_long_edge = 2576"), "{models}");
    assert!(models.contains("credential = \"anthropic\""), "{models}");
    let credentials = person.file("credentials.toml");
    assert!(
        credentials.contains("keyring = { service = \"oath\", account = \"anthropic\" }"),
        "{credentials}"
    );
    assert!(
        stub.seen()
            .iter()
            .any(|s| s.line.starts_with("GET /v1/models")),
        "the endpoint's own list was asked"
    );

    a_session_is_answered(&person);

    // Nowhere else: not the configuration, the store, its log or any
    // record, and nothing either command printed.
    assert_eq!(holding(person.dir.path(), KEY.as_bytes()), [key_file]);
    assert!(!text.contains(KEY));
    assert!(
        !person.path("work/.oath").exists(),
        "a project's directory is never written"
    );
}

// The same flow by answers, in its order: the kind from the alphabetical list,
// the name, the key, the model from the listing and the catalog, the list of
// every other setting, passed over with Enter, the difference, and a yes.
#[test]
fn setup_by_answers_asks_in_order_and_ends_in_a_verified_answer() {
    let person = Person::new();
    let stub = Stub::start(
        Wire::Responses,
        json!([{ "id": "gpt-6.1-terra" }, { "id": "text-embedding-9" }]),
        Some(KEY),
        None,
    );
    let endpoint = stub.endpoint(Wire::Responses);
    let output = person.run(
        &["setup", "--endpoint", &endpoint],
        Some(&format!("4\nwork-gpt\n{KEY}\n1\n\ny\n")),
    );
    let text = ok(&output);
    let order = [
        "1) Anthropic: an API key, a browser sign-in, or this machine's own identity",
        "2) ChatGPT plan: ",
        "4) OpenAI API key",
        "5) OpenAI-compatible server: ",
        "Deployment name [openai]",
        "OpenAI API key (not shown)",
        "1) gpt-6.1-terra",
        "Everything else has a default that works.",
        "This deployment: ",
        "The sandbox: ",
        "Set up elsewhere: ",
        "Settings (a number, or Enter to go on)",
        "Write these changes?",
        "work-gpt answered: \"READY\"",
    ];
    let mut at = 0;
    for step in order {
        let found = text[at..]
            .find(step)
            .unwrap_or_else(|| panic!("{step:?} in order: {text}"));
        at += found + step.len();
    }
    assert!(
        person
            .file("models.toml")
            .contains("[deployments.work-gpt]")
    );
    assert!(person.key_file("work-gpt").exists());
    a_session_is_answered(&person);
    assert!(!text.contains(KEY));
}

// A compatible server with no key; its window as vLLM's listing reports it, its
// output limit asked for since nothing reports it.
#[test]
fn setup_for_a_compatible_server_takes_its_reported_window_and_asks_the_rest() {
    let person = Person::new();
    let stub = Stub::start(
        Wire::ChatCompletions,
        json!([{ "id": "Qwen/Qwen3-8B", "owned_by": "vllm", "max_model_len": 32768 }]),
        None,
        None,
    );
    let output = person.run(
        &["setup"],
        Some(&format!("5\nlocal\n{}\nn\n1\n4096\n\ny\n", stub.base)),
    );
    let text = ok(&output);
    assert!(
        text.contains("context_limit as the endpoint reported it"),
        "{text}"
    );
    assert!(
        text.contains("The model's output_limit, in tokens"),
        "{text}"
    );
    assert!(text.contains("local answered: \"READY\""), "{text}");
    let models = person.file("models.toml");
    assert!(models.contains("context_limit = 32768"), "{models}");
    assert!(models.contains("output_limit = 4096"), "{models}");
    assert!(
        models.contains("provider = \"openai_compatible\""),
        "{models}"
    );
    assert!(!models.contains("credential"), "{models}");
    assert!(person.file("credentials.toml").is_empty());
    a_session_is_answered(&person);

    // By flags, a limit nothing gives is refused until it is given.
    let person = Person::new();
    let refused = person.run(
        &[
            "setup",
            "--provider",
            "compatible",
            "--endpoint",
            &stub.base,
            "--no-key",
            "--model",
            "Qwen/Qwen3-8B",
            "--yes",
        ],
        None,
    );
    assert!(!refused.status.success());
    assert!(
        said(&refused).contains("--output-limit"),
        "{}",
        said(&refused)
    );
    assert!(!person.config().join("models.toml").exists());
}

// Ollama reads as much of a model as the machine's memory lets it, which is far below what
// an agent needs, and cuts the rest unsaid: setup finds what it serves, has it serve more by
// a model made from the one chosen, at its person's word, and drafts what it says of itself.
#[test]
fn setup_has_ollama_read_enough_of_a_model_to_work_with() {
    let show = json!({
        "capabilities": ["completion", "tools", "vision", "thinking"],
        "thinking": { "values": [false, true] },
        "model_info": { "qwen.context_length": 262_144 }
    });
    let served = |serving: u64| {
        json!({
            "/api/show": show,
            "/api/generate": { "done": true },
            "/api/create": { "status": "success" },
            "/api/ps": { "models": [
                { "name": "qwen3.6:latest", "context_length": 4096 },
                { "name": "qwen3.6:oath-64000", "context_length": serving }
            ]}
        })
    };
    let listed = json!([{ "id": "qwen3.6", "owned_by": "library" }]);
    let person = Person::new();
    let stub = Stub::start(
        Wire::ChatCompletions,
        listed.clone(),
        None,
        Some(served(64_000)),
    );
    let output = person.run(
        &["setup"],
        Some(&format!("5\nlocal\n{}\nn\n1\n\n\n\ny\n", stub.base)),
    );
    let text = ok(&output);
    in_order(
        &text,
        &[
            "reads 4096 tokens of qwen3.6 at once, of the 262144 it could",
            "How many it should read, in tokens, or n to leave it as it is [64000]: ",
            "qwen3.6:oath-64000 reads 64000 tokens at once.",
            "The model's output_limit, in tokens [16000]: ",
            "local answered: \"READY\"",
        ],
    );
    let models = person.file("models.toml");
    for line in [
        "provider_model = \"qwen3.6:oath-64000\"",
        "context_limit = 64000",
        "output_limit = 16000",
        "tools = true",
        "reasoning = [\"OFF\", \"MEDIUM\"]",
    ] {
        assert!(models.contains(line), "{line}: {models}");
    }
    let made = stub
        .seen()
        .into_iter()
        .find(|seen| seen.line.contains("/api/create"));
    let made: serde_json::Value = serde_json::from_str(&made.unwrap().body).unwrap();
    assert_eq!(made["from"], "qwen3.6");
    assert_eq!(made["parameters"]["num_ctx"], 64_000);

    // One that does not is said, and what it serves is what is written; doctor says so of
    // an entry that declares more.
    let person = Person::new();
    let stub = Stub::start(Wire::ChatCompletions, listed, None, Some(served(8192)));
    let output = person.run(
        &["setup"],
        Some(&format!("5\nlocal\n{}\nn\n1\n\n\n\ny\n", stub.base)),
    );
    let text = ok(&output);
    assert!(text.contains("it stays at 4096"), "{text}");
    assert!(text.contains("OLLAMA_CONTEXT_LENGTH"), "{text}");
    let path = person.config().join("models.toml");
    let models = std::fs::read_to_string(&path).unwrap();
    assert!(models.contains("context_limit = 4096"), "{models}");
    let more = models.replace("context_limit = 4096", "context_limit = 100000");
    std::fs::write(&path, more).unwrap();
    let checked = said(&person.run(&["doctor", "--deployments"], None));
    assert!(checked.contains("window_served_shorter"), "{checked}");
    assert!(checked.contains("reads 4096 tokens"), "{checked}");
}

// A server spoken to by the Responses API is one whose endpoint names it: no key is asked
// of a person who has none, and a session is answered through it.
#[test]
fn a_server_is_spoken_to_by_the_api_its_endpoint_names() {
    let person = Person::new();
    let stub = Stub::start(
        Wire::Responses,
        json!([{ "id": "Qwen/Qwen3-8B", "owned_by": "vllm", "max_model_len": 32768 }]),
        None,
        None,
    );
    ok(&person.run(
        &[
            "setup",
            "--provider",
            "compatible",
            "--endpoint",
            &stub.endpoint(Wire::Responses),
            "--no-key",
            "--model",
            "Qwen/Qwen3-8B",
            "--output-limit",
            "4096",
            "--yes",
        ],
        None,
    ));
    let calls: Vec<_> = stub
        .seen()
        .into_iter()
        .filter(|seen| seen.line.starts_with("POST /v1/responses "))
        .collect();
    assert!(!calls.is_empty());
    for call in calls {
        assert!(call.headers.iter().all(|(name, _)| name != "authorization"));
        let body: serde_json::Value = serde_json::from_str(&call.body).unwrap();
        assert!(body["instructions"].is_string(), "{body}");
        assert!(body["prompt_cache_key"].is_null(), "{body}");
        assert_eq!(body["store"], false);
    }
}

// Setup refuses a configuration directory inside the current folder or a
// repository it is in, and a file it cannot parse, writing nothing; and changes
// a file that exists only after showing the difference and a yes, an entry of
// the same name only when told to.
#[test]
fn setup_harms_nothing_it_was_not_told_to_change() {
    let stub = anthropic_stub();
    let endpoint = stub.endpoint(Wire::Messages);
    let flags = |extra: &[&'static str]| {
        let mut args = vec![
            "setup".to_owned(),
            "--provider".into(),
            "anthropic".into(),
            "--model".into(),
            "claude-opus-5-5".into(),
            "--endpoint".into(),
            endpoint.clone(),
            "--key-stdin".into(),
        ];
        args.extend(extra.iter().map(|s| (*s).to_owned()));
        args
    };
    let run = |person: &Person, extra: &[&'static str], env: Option<(&str, PathBuf)>| {
        let mut command = person.command();
        command.args(flags(extra));
        if let Some((name, value)) = env {
            command.env(name, value);
        }
        let mut child = crate::scratch::Started::new(
            command
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .unwrap(),
        );
        // One refused before its key is read may be gone already.
        let _ = child
            .child()
            .stdin
            .take()
            .unwrap()
            .write_all(format!("{KEY}\n").as_bytes());
        child.wait_with_output()
    };

    // Inside the current folder, and inside a repository it is in.
    let person = Person::new();
    let inside = person.path("work/conf");
    let refused = run(
        &person,
        &["--yes"],
        Some(("XDG_CONFIG_HOME", inside.clone())),
    );
    assert!(!refused.status.success());
    assert!(
        said(&refused).contains("inside the current folder"),
        "{}",
        said(&refused)
    );
    std::fs::create_dir_all(person.path("work/.git")).unwrap();
    std::fs::create_dir_all(person.path("work/sub")).unwrap();
    let mut command = person.command();
    command.current_dir(person.path("work/sub"));
    let repo_config = person.path("work/elsewhere");
    let refused = command
        .args(flags(&["--yes"]))
        .env("XDG_CONFIG_HOME", &repo_config)
        .output()
        .unwrap();
    assert!(!refused.status.success());
    assert!(
        said(&refused).contains("inside the repository"),
        "{}",
        said(&refused)
    );
    assert!(!inside.exists() && !repo_config.exists());
    assert!(
        !person.key_file("anthropic").exists(),
        "no key is kept for a refused setup"
    );

    // A file that does not parse is never written over.
    let person = Person::new();
    std::fs::create_dir_all(person.config()).unwrap();
    for broken in [
        "schema_version = 1\n[models.x\n",
        // TOML, and still refused by the host's own reader.
        "schema_version = 1\n[models.x]\nfamily = 3\n",
    ] {
        std::fs::write(person.config().join("models.toml"), broken).unwrap();
        let refused = run(&person, &["--yes"], None);
        assert!(!refused.status.success());
        assert!(
            said(&refused).contains("models.toml does not parse, so it is not written over"),
            "{}",
            said(&refused)
        );
        assert_eq!(person.file("models.toml"), broken);
    }

    // An existing file: the difference shown and asked; no answer, nothing.
    let person = Person::new();
    std::fs::create_dir_all(person.config()).unwrap();
    let mine = "schema_version = 1\n# my own note\n[models.mine]\nfamily = \"m\"\nversion = \"1\"\n\
                context_limit = 1000\noutput_limit = 100\n";
    std::fs::write(person.config().join("models.toml"), mine).unwrap();
    let mut command = person.command();
    let mut child = crate::scratch::Started::new(
        command
            .args([
                "setup",
                "--provider",
                "anthropic",
                "--model",
                "claude-opus-5-5",
                "--endpoint",
                &endpoint,
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap(),
    );
    child
        .child()
        .stdin
        .take()
        .unwrap()
        .write_all(format!("\n{KEY}\n\nn\n").as_bytes())
        .unwrap();
    let declined = child.wait_with_output();
    let text = ok(&declined);
    assert!(text.contains("+ [models.claude-opus-5-5]"), "{text}");
    assert!(text.contains("Nothing was written."), "{text}");
    assert_eq!(person.file("models.toml"), mine);
    assert!(!person.key_file("anthropic").exists());

    // With a yes it is changed, the person's own lines kept.
    let written = run(&person, &["--yes"], None);
    ok(&written);
    let models = person.file("models.toml");
    assert!(models.contains("# my own note\n[models.mine]"), "{models}");
    assert!(models.contains("[deployments.anthropic]"), "{models}");

    // An entry of the same name, different, is replaced only when told to.
    let before = person.file("models.toml");
    let other = Stub::start(Wire::Messages, json!([]), Some(KEY), None);
    let mut args = flags(&["--yes"]);
    let at = args.iter().position(|a| a == &endpoint).unwrap();
    args[at] = other.endpoint(Wire::Messages);
    let mut command = person.command();
    let mut child = crate::scratch::Started::new(
        command
            .args(&args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap(),
    );
    child
        .child()
        .stdin
        .take()
        .unwrap()
        .write_all(format!("{KEY}\n").as_bytes())
        .unwrap();
    let refused = child.wait_with_output();
    assert!(!refused.status.success());
    assert!(
        said(&refused).contains("[deployments.anthropic] already exists"),
        "{}",
        said(&refused)
    );
    assert_eq!(person.file("models.toml"), before);
    args.push("--replace".to_owned());
    let mut command = person.command();
    let mut child = crate::scratch::Started::new(
        command
            .args(&args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap(),
    );
    child
        .child()
        .stdin
        .take()
        .unwrap()
        .write_all(format!("{KEY}\n").as_bytes())
        .unwrap();
    ok(&child.wait_with_output());
    assert!(
        person
            .file("models.toml")
            .contains(&other.endpoint(Wire::Messages))
    );
    assert!(!person.path("work/.oath").exists());
}

// With no session bus a key is kept in its protected file, and a call whose
// binding has no material says the keyring could not be reached, that there is
// no protected file, and that its variable is not set; status names each
// binding's source and no byte of any key.
#[test]
fn keys_are_kept_found_and_said_where_without_a_keyring() {
    let person = Person::new();
    let stub = anthropic_stub();
    std::fs::create_dir_all(person.config()).unwrap();
    std::fs::write(
        person.config().join("models.toml"),
        format!(
            "schema_version = 1\n[models.opus]\nfamily = \"claude\"\nversion = \"5\"\n\
             context_limit = 100000\noutput_limit = 1000\n\
             [deployments.stored]\nmodel = \"opus\"\nprovider = \"anthropic\"\n\
             provider_model = \"claude-opus-5-5\"\nendpoint = \"{e}\"\ncredential = \"stored\"\n\
             [deployments.missing]\nmodel = \"opus\"\nprovider = \"anthropic\"\n\
             provider_model = \"claude-opus-5-5\"\nendpoint = \"{e}\"\ncredential = \"missing\"\n\
             [deployments.variable]\nmodel = \"opus\"\nprovider = \"anthropic\"\n\
             provider_model = \"claude-opus-5-5\"\nendpoint = \"{e}\"\ncredential = \"variable\"\n",
            e = stub.endpoint(Wire::Messages)
        ),
    )
    .unwrap();
    let binding = |name: &str| {
        format!(
            "[credentials.{name}]\ndeployment = \"{name}\"\n\
             keyring = {{ service = \"oath\", account = \"{name}\" }}\nenvironment = \"STUB_KEY\"\n"
        )
    };
    std::fs::write(
        person.config().join("credentials.toml"),
        format!(
            "schema_version = 1\n{}{}{}",
            binding("stored"),
            binding("missing"),
            binding("variable")
        ),
    )
    .unwrap();

    let set = ok(&person.run(&["model", "key", "set", "stored", "--stdin"], Some(KEY)));
    assert!(set.contains("protected file"), "{set}");
    assert!(set.contains("DBUS_SESSION_BUS_ADDRESS"), "{set}");
    assert_eq!(
        std::fs::read_to_string(person.key_file("stored")).unwrap(),
        KEY
    );
    let refused = person.run(&["model", "key", "set", "stored"], Some(""));
    assert!(!refused.status.success(), "an empty key is refused");
    assert!(
        set.contains("DBUS_SESSION_BUS_ADDRESS is not set"),
        "the keyring was judged before the write: {set}"
    );
    let path = person.config().join("credentials.toml");
    let mut text = std::fs::read_to_string(&path).unwrap();
    text.push_str(
        "[credentials.only-variable]\ndeployment = \"stored\"\nenvironment = \"STUB_KEY\"\n",
    );
    std::fs::write(&path, &text).unwrap();
    let refused = person.run(
        &["model", "key", "set", "only-variable", "--stdin"],
        Some(KEY),
    );
    assert!(!refused.status.success());
    assert!(
        said(&refused).contains("names no keyring entry"),
        "{}",
        said(&refused)
    );
    assert!(!person.key_file("only-variable").exists());
    std::fs::write(
        &path,
        text.replace(
            "[credentials.only-variable]\ndeployment = \"stored\"\nenvironment = \"STUB_KEY\"\n",
            "",
        ),
    )
    .unwrap();

    let mut status = person.command();
    let status = status
        .args(["model", "key", "status"])
        .env("STUB_KEY", "from-the-environment-0123456789")
        .output()
        .unwrap();
    let shown = ok(&status);
    assert!(shown.contains("stored  deployment stored  file"), "{shown}");
    assert!(
        shown.contains("variable  deployment variable  environment"),
        "{shown}"
    );
    assert!(
        !shown.contains(KEY) && !shown.contains("from-the-environment"),
        "{shown}"
    );
    let shown = ok(&person.run(&["model", "key", "status"], None));
    assert!(
        shown.contains("missing  deployment missing  none: the keyring could not be reached"),
        "{shown}"
    );
    assert!(shown.contains("`STUB_KEY` is not set"), "{shown}");

    // A call through the binding with no material says why each source gave
    // nothing.
    let probed = person.run(&["--in-process", "model", "probe", "missing"], None);
    assert!(!probed.status.success());
    let text = said(&probed);
    assert!(text.contains("the keyring could not be reached"), "{text}");
    assert!(text.contains("DBUS_SESSION_BUS_ADDRESS"), "{text}");
    assert!(text.contains("no protected file"), "{text}");
    assert!(text.contains("`STUB_KEY` is not set"), "{text}");
    // The stored key reaches its provider from its file.
    ok(&person.run(&["--in-process", "model", "probe", "stored"], None));

    let removed = ok(&person.run(&["model", "key", "remove", "stored"], None));
    assert!(removed.contains("Removed its protected file"), "{removed}");
    assert!(!person.key_file("stored").exists());
    assert!(holding(person.dir.path(), KEY.as_bytes()).is_empty());
}

// An Anthropic deployment with no key is added by flags alone: no key is asked
// for or kept, nothing is sent and no program run, everything after a
// program's flag is the program's, and the two files read back as what was
// asked. Flags that say half of it, or two ways, or another provider, write
// nothing.
#[test]
fn a_deployment_with_no_key_is_added_by_flags_and_asks_for_none() {
    let person = Person::new();
    let base = [
        "model",
        "add",
        "anthropic",
        "claude-sonnet-5-5",
        "--yes",
        "--deployment",
    ];
    let add = |name: &str, rest: &[&str]| {
        let args: Vec<&str> = base
            .iter()
            .copied()
            .chain([name])
            .chain(rest.iter().copied())
            .collect();
        person.run(&args, None)
    };
    let rule = [
        "--organization",
        "01234567-89ab-cdef-0123-456789abcdef",
        "--rule",
        "fdrl_01",
    ];
    let with = |rest: &[&'static str]| [&rule[..], rest].concat();

    let federated = ok(&add(
        "ci",
        &with(&[
            "--workspace",
            "wrkspc_01",
            "--identity-token-file",
            "/var/run/secrets/anthropic.com/token",
        ]),
    ));
    assert!(
        !federated.contains("not shown"),
        "no key is asked: {federated}"
    );
    ok(&add(
        "aws",
        &with(&[
            "--keep-variable",
            "AWS_PROFILE",
            "--identity-token-command",
            "aws",
            "sts",
            "get-web-identity-token",
            "--yes",
        ]),
    ));
    ok(&add(
        "console",
        &[
            "--access-token-command",
            "ant",
            "auth",
            "print-credentials",
            "--access-token",
        ],
    ));
    let credentials = person.file("credentials.toml");
    for line in [
        "type = \"CLOUD_IDENTITY\"",
        "workspace = \"wrkspc_01\"",
        "identity_token_file = \"/var/run/secrets/anthropic.com/token\"",
        "identity_token_command = [\"aws\", \"sts\", \"get-web-identity-token\", \"--yes\"]",
        "environment_kept = [\"AWS_PROFILE\"]",
        "access_token_command = [\"ant\", \"auth\", \"print-credentials\", \"--access-token\"]",
    ] {
        assert!(credentials.contains(line), "{line}: {credentials}");
    }
    assert!(!credentials.contains("keyring"), "{credentials}");
    let models = person.file("models.toml");
    for name in ["ci", "aws", "console"] {
        assert!(
            models.contains(&format!("credential = \"{name}\"")),
            "{models}"
        );
    }
    let status = ok(&person.run(&["model", "key", "status"], None));
    assert_eq!(status.matches("workload identity").count(), 2, "{status}");
    assert!(
        !person.path("state/oath/workload").exists(),
        "nothing asked"
    );

    for refused in [
        &["--rule", "fdrl_01"][..],
        &with(&[]),
        &with(&["--access-token-command", "ant"]),
        &with(&[
            "--identity-token-file",
            "/t",
            "--identity-token-command",
            "aws",
        ]),
        &with(&["--identity-token-file", "/t", "--key-stdin"]),
        &with(&["--identity-token-file", "relative"]),
        &with(&[
            "--identity-token-file",
            "/t",
            "--endpoint",
            "https://proxy.example/v1/messages",
        ]),
        &[
            "--organization",
            "acme",
            "--rule",
            "fdrl_01",
            "--identity-token-file",
            "/t",
        ],
    ] {
        let output = add("refused", refused);
        assert!(!output.status.success(), "{refused:?}");
    }
    // Each way in is refused where what it gives would not be taken, saying why.
    let openais = [
        "--identity-provider",
        "idp_1",
        "--service-account",
        "sa_1",
        "--identity-token-file",
        "/t",
    ];
    let signs = ["--aws-credentials-command", "aws", "configure"];
    for (kind, model, given, why) in [
        (
            "openai",
            "gpt-5.5",
            &with(&["--identity-token-file", "/t"])[..],
            "Anthropic's federation",
        ),
        (
            "anthropic",
            "claude-sonnet-5-5",
            &openais[..],
            "OpenAI's federation",
        ),
        (
            "google",
            "gemini-4-neon",
            &["--google-credentials", "default"][..],
            "Google Cloud",
        ),
        ("anthropic", "claude-sonnet-5-5", &signs[..], "Amazon's"),
        (
            "openai",
            "gpt-5.5",
            &[
                &["--endpoint", "https://gateway.example/v1/responses"][..],
                &openais[..],
            ]
            .concat(),
            "https://eu.api.openai.com/v1/responses",
        ),
        (
            "compatible",
            "m",
            &[
                "--endpoint",
                "http://192.168.1.20:8000/v1",
                "--local-network",
                "--access-token-command",
                "echo",
            ],
            "plain HTTP",
        ),
        (
            "anthropic",
            "claude-sonnet-5-5",
            &["--workspace", "wrkspc_1"],
            "Claude Platform on AWS",
        ),
    ] {
        let args: Vec<&str> = ["model", "add", kind, model, "--yes", "--deployment", "no"]
            .into_iter()
            .chain(given.iter().copied())
            .collect();
        let output = person.run(&args, None);
        assert!(!output.status.success(), "{args:?}");
        assert!(said(&output).contains(why), "{why}: {}", said(&output));
    }
    assert_eq!(person.file("credentials.toml"), credentials);
    assert_eq!(person.file("models.toml"), models);
}

// A model at a cloud is known by the name the cloud has for it: its limits are drafted, its
// price a tenth more where it is kept to a region, and who calls is what the cloud takes. A
// setting that says nothing there is refused.
#[test]
fn a_model_at_a_cloud_is_drafted_by_the_clouds_name_for_it() {
    let person = Person::new();
    let add = |kind: &str, model: &str, name: &str, endpoint: &str, rest: &[&str]| {
        let args: Vec<&str> = [
            "model",
            "add",
            kind,
            model,
            "--yes",
            "--deployment",
            name,
            "--endpoint",
            endpoint,
        ]
        .into_iter()
        .chain(rest.iter().copied())
        .collect();
        person.run(&args, None)
    };
    let amazon = "https://bedrock-runtime.us-west-2.amazonaws.com";
    let session = [
        "--keep-variable",
        "AWS_PROFILE",
        "--aws-credentials-command",
        "aws",
        "configure",
        "export-credentials",
        "--format",
        "process",
    ];
    ok(&add(
        "anthropic",
        "us.anthropic.claude-opus-5-5",
        "bedrock",
        &format!("{amazon}/model"),
        &session,
    ));
    ok(&add(
        "openai",
        "global.openai.gpt-6.1-terra",
        "gpt-at-amazon",
        &format!("{amazon}/openai/v1/responses"),
        &session,
    ));
    ok(&add(
        "google",
        "gemini-4-neon",
        "vertex",
        "https://aiplatform.googleapis.com/v1/projects/p/locations/global/interactions",
        &[
            "--google-credentials",
            "machine",
            "--impersonate",
            "bot@p.iam.gserviceaccount.com",
        ],
    ));
    let doc: toml::Table = person.file("models.toml").parse().unwrap();
    let bedrock = &doc["deployments"]["bedrock"];
    assert_eq!(bedrock["model"].as_str(), Some("claude-opus-5-5"));
    assert_eq!(
        bedrock["provider_model"].as_str(),
        Some("us.anthropic.claude-opus-5-5")
    );
    assert!(doc["models"]["claude-opus-5-5"]["context_limit"].is_integer());
    let known = oath_runtime::first_run::known_models::find(
        oath_runtime::first_run::ProviderKind::Anthropic,
        "claude-opus-5-5",
    )
    .unwrap();
    let listed = known.pricing.as_ref().unwrap().input_micros_per_mtok;
    let priced = &bedrock["pricing"]["input"];
    let priced = priced
        .as_float()
        .unwrap_or_else(|| f64::from(u32::try_from(priced.as_integer().unwrap()).unwrap()));
    let expected = f64::from(u32::try_from(listed).unwrap()) * 1.1 / 1e6;
    assert!((priced - expected).abs() < 1e-6, "{priced}, not {expected}");
    let credentials = person.file("credentials.toml");
    for line in [
        "aws_credentials_command = [\"aws\", \"configure\", \"export-credentials\", ",
        "environment_kept = [\"AWS_PROFILE\"]",
        "google_credentials = \"machine\"",
        "impersonate = \"bot@p.iam.gserviceaccount.com\"",
    ] {
        assert!(credentials.contains(line), "{line}: {credentials}");
    }
    let status = ok(&person.run(&["model", "key", "status"], None));
    for held in [
        "requests signed for Amazon",
        "this machine's own identity in Google's cloud, standing in for bot@p",
    ] {
        assert!(status.contains(held), "{held}: {status}");
    }
    // Anthropic's own service there is asked in a workspace, given as it is set up; and set up
    // again at another address, what its requests carried stays behind.
    let platform = "https://aws-external-anthropic.us-east-1.api.aws/v1/messages";
    let aws = ["--aws-credentials-command", "aws"];
    let asked = add("anthropic", "claude-opus-5-5", "platform", platform, &aws);
    assert!(!asked.status.success());
    assert!(said(&asked).contains("--workspace"), "{}", said(&asked));
    let headers = ["--set", "deployment.headers={ x-team = \"one\" }"];
    let whole = [&["--workspace", "wrkspc_1"][..], &headers[..], &aws[..]].concat();
    ok(&add(
        "anthropic",
        "claude-opus-5-5",
        "platform",
        platform,
        &whole,
    ));
    let deployment = |name: &str| {
        let doc: toml::Table = person.file("models.toml").parse().unwrap();
        doc["deployments"][name].clone()
    };
    let written = deployment("platform");
    assert_eq!(written["workspace"].as_str(), Some("wrkspc_1"));
    assert_eq!(written["headers"]["x-team"].as_str(), Some("one"));
    let again = |endpoint: &str, rest: &[&str]| {
        ok(&add(
            "anthropic",
            "claude-opus-5-5",
            "platform",
            endpoint,
            &[&["--replace"][..], rest, &aws[..]].concat(),
        ));
        deployment("platform")
    };
    let same = again(platform, &["--workspace", "wrkspc_1"]);
    assert_eq!(same["headers"]["x-team"].as_str(), Some("one"));
    let moved = again(&format!("{amazon}/model"), &[]);
    assert!(moved.get("headers").is_none(), "{moved}");
    assert!(moved.get("workspace").is_none(), "{moved}");
    // One the newer endpoint does not serve is not set up at it.
    let newer = "https://bedrock-mantle.us-west-2.api.aws/anthropic/v1/messages";
    let elsewhere = add("anthropic", "claude-opus-5-6", "newer", newer, &aws);
    assert!(!elsewhere.status.success());
    assert!(
        said(&elsewhere).contains("bedrock-runtime"),
        "{}",
        said(&elsewhere)
    );
    // OpenAI's open models are at a path of their own there.
    ok(&add(
        "openai",
        "openai.gpt-oss-120b",
        "open",
        "https://bedrock-mantle.us-west-2.api.aws/openai/v1/responses",
        &[
            &["--context-limit", "131072", "--output-limit", "32768"][..],
            &aws[..],
        ]
        .concat(),
    ));
    assert_eq!(
        deployment("open")["endpoint"].as_str(),
        Some("https://bedrock-mantle.us-west-2.api.aws/v1/responses")
    );
    let geo = add(
        "anthropic",
        "global.anthropic.claude-opus-5-5",
        "elsewhere",
        &format!("{amazon}/model"),
        &[
            "--set",
            "deployment.inference_geo=us",
            "--aws-credentials-command",
            "aws",
        ],
    );
    assert!(!geo.status.success());
    assert!(
        said(&geo).contains("says nothing to Amazon"),
        "{}",
        said(&geo)
    );
}

// A deployment with no key: `oath model key status` says how its access is got
// and what is not there, `oath doctor --environment` finds the same, neither
// reading a token nor running a program; `oath model key set` and `oath model
// discover` say why they do not apply; and a program that is there and fails is
// told with the last thing it said.
#[test]
fn a_deployment_with_no_key_is_told_by_what_its_access_comes_from() {
    let person = Person::new();
    let mark = person.path("ran");
    let program = person.path("print-access");
    std::fs::write(
        &program,
        format!(
            "#!/bin/sh\ntouch '{}'\necho 'not signed in' >&2\nexit 1\n",
            mark.display()
        ),
    )
    .unwrap();
    std::fs::set_permissions(
        &program,
        std::os::unix::fs::PermissionsExt::from_mode(0o755),
    )
    .unwrap();
    std::fs::create_dir_all(person.config()).unwrap();
    let deployment = |name: &str| {
        format!(
            "[deployments.{name}]\nmodel = \"claude\"\nprovider = \"anthropic\"\n\
             provider_model = \"m\"\ncredential = \"{name}\"\n"
        )
    };
    std::fs::write(
        person.config().join("models.toml"),
        format!(
            "schema_version = 1\n[models.claude]\nfamily = \"claude\"\nversion = \"1\"\n\
             context_limit = 200000\noutput_limit = 4096\n{}{}",
            deployment("ci"),
            deployment("console")
        ),
    )
    .unwrap();
    std::fs::write(
        person.config().join("credentials.toml"),
        format!(
            "schema_version = 1\n[credentials.ci]\ndeployment = \"ci\"\n\
             type = \"CLOUD_IDENTITY\"\norganization = \"01234567-89ab-cdef-0123-456789abcdef\"\n\
             rule = \"fdrl_01\"\nidentity_token_file = \"/nowhere/token\"\n\
             [credentials.console]\ndeployment = \"console\"\ntype = \"CLOUD_IDENTITY\"\n\
             access_token_command = [\"{}\"]\nenvironment_kept = [\"ANTHROPIC_PROFILE\"]\n",
            program.display()
        ),
    )
    .unwrap();

    let status = ok(&person.run(&["model", "key", "status"], None));
    assert!(
        status.contains(
            "ci  deployment ci  workload identity, rule fdrl_01, no access held, exchanged at \
             the next call; /nowhere/token cannot be read"
        ),
        "{status}"
    );
    assert!(
        status.contains(&format!(
            "console  deployment console  access printed by `{}`\n",
            program.display()
        )),
        "{status}"
    );
    let doctor = person.run(&["doctor", "--environment", "--json"], None);
    let report = String::from_utf8_lossy(&doctor.stdout).into_owned();
    assert_eq!(
        report.matches("credential_source_missing").count(),
        1,
        "{report}"
    );
    assert!(report.contains("credential ci"), "{report}");
    for refused in [
        &["model", "key", "set", "ci", "--stdin"][..],
        &["model", "discover", "ci"],
    ] {
        let output = person.run(refused, Some(KEY));
        assert!(!output.status.success());
        assert!(said(&output).contains("no key"), "{}", said(&output));
    }
    assert!(!mark.exists(), "no program was run to say any of it");

    let probed = person.run(&["--in-process", "model", "probe", "console"], None);
    assert!(!probed.status.success());
    let text = said(&probed);
    assert!(mark.exists());
    assert!(text.contains("credential binding console"), "{text}");
    assert!(text.contains("not signed in"), "{text}");
    assert!(text.contains("`ANTHROPIC_PROFILE` is not set"), "{text}");
}

// A discovery draft from a server's listing leaves a limit it did not report
// absent and marked required, and the host refuses the draft until it is
// filled.
#[test]
fn a_discovery_draft_leaves_an_unreported_limit_absent_until_filled() {
    let person = Person::new();
    let stub = Stub::start(
        Wire::ChatCompletions,
        json!([{ "id": "model.gguf", "owned_by": "llamacpp" }]),
        None,
        Some(json!({ "default_generation_settings": { "n_ctx": 8192 } })),
    );
    let printed = ok(&person.run(&["model", "discover", &stub.base], None));
    assert!(printed.contains("[models.\"model.gguf\"]"), "{printed}");
    assert!(printed.contains("context_limit = 8192"), "{printed}");
    assert!(printed.contains("# output_limit = <required>"), "{printed}");
    assert!(
        !person.config().join("models.toml").exists(),
        "printed, not written"
    );

    ok(&person.run(&["model", "discover", &stub.base, "--write", "--yes"], None));
    let validated = person.run(&["config", "validate"], None);
    assert!(!validated.status.success());
    assert!(
        said(&validated).contains("output_limit"),
        "{}",
        said(&validated)
    );
    let path = person.config().join("models.toml");
    let filled = std::fs::read_to_string(&path)
        .unwrap()
        .replace("# output_limit = <required>", "output_limit = 2048");
    std::fs::write(&path, filled).unwrap();
    ok(&person.run(&["config", "validate"], None));
}

// With no deployment declared, `session new` records nothing and names the
// files the host looked in and `oath setup`.
#[test]
fn nothing_is_recorded_that_nothing_can_serve() {
    let person = Person::new();
    let work = person.path("work");
    let refused = person.run(
        &[
            "--in-process",
            "session",
            "new",
            "--objective",
            "x",
            "--workspace",
            work.to_str().unwrap(),
        ],
        None,
    );
    assert!(!refused.status.success());
    let text = said(&refused);
    assert!(
        text.contains("no model is configured: oath looked in /etc/oath/models.toml and"),
        "{text}"
    );
    assert!(
        text.contains(&format!(
            "{}; run `oath setup`",
            person.config().join("models.toml").display()
        )),
        "{text}"
    );
    assert!(
        !person.path("data").exists(),
        "nothing was recorded: {:?}",
        person.path("data")
    );

    // A turn in this process names the same files, and its two flags.
    let refused = person.run(
        &[
            "--in-process",
            "session",
            "prompt",
            "session_01a1c4c4-080a-7af0-844c-7f2a25127fd1",
            "hello",
            "--workspace",
            work.to_str().unwrap(),
        ],
        None,
    );
    assert!(!refused.status.success());
    let text = said(&refused);
    assert!(
        text.contains("no model is configured: oath looked in"),
        "{text}"
    );
    assert!(text.contains("--model-script"), "{text}");
    assert!(!person.path("data").exists());
}

// A probe whose credential is refused leaves the files written and says the
// failure in a provider failure's terms, its class and the next step, exiting
// non-zero.
#[test]
fn a_refused_key_leaves_the_files_and_says_the_next_step() {
    let person = Person::new();
    let stub = anthropic_stub();
    let endpoint = stub.endpoint(Wire::Messages);
    let output = person.run(
        &[
            "setup",
            "--provider",
            "anthropic",
            "--model",
            "claude-opus-5-5",
            "--endpoint",
            &endpoint,
            "--key-stdin",
            "--yes",
        ],
        Some("sk-not-the-stubs-key-0123456789\n"),
    );
    assert!(!output.status.success());
    let text = said(&output);
    assert!(
        text.contains("the probe of anthropic (127.0.0.1)"),
        "{text}"
    );
    assert!(text.contains("AUTHENTICATION"), "{text}");
    assert!(
        text.contains("check the credential: `oath model key status`"),
        "{text}"
    );
    assert!(
        person
            .file("models.toml")
            .contains("[deployments.anthropic]")
    );
    assert!(person.key_file("anthropic").exists());
}

// A setup run again for a deployment its files already declare, with a new key,
// keeps the new key and probes with it. The files name where the key is kept,
// not the key, so their saying the same is no reason to drop a rotated or lost
// key just read; the key is replaced only with the person's yes, as a file is
// written.
#[test]
fn setup_run_again_with_a_new_key_keeps_it_though_the_files_say_the_same() {
    let person = Person::new();
    let stub = anthropic_stub();
    let endpoint = stub.endpoint(Wire::Messages);
    let args = |yes: bool| {
        let mut args = vec![
            "setup",
            "--provider",
            "anthropic",
            "--model",
            "claude-opus-5-5",
            "--endpoint",
            endpoint.as_str(),
            "--key-stdin",
        ];
        if yes {
            args.push("--yes");
        }
        args
    };
    // A key since revoked: the files written and the key kept, the probe
    // refused.
    let stale = "sk-revoked-0123456789-abcdefghij-OLD";
    let first = person.run(&args(true), Some(&format!("{stale}\n")));
    assert!(!first.status.success(), "{}", said(&first));
    let key_file = person.key_file("anthropic");
    assert_eq!(std::fs::read_to_string(&key_file).unwrap(), stale);
    let (models, credentials) = (person.file("models.toml"), person.file("credentials.toml"));

    // The new key, no yes and no terminal to ask at: nothing replaced.
    let unasked = person.run(&args(false), Some(&format!("{KEY}\n")));
    assert!(!unasked.status.success(), "{}", said(&unasked));
    assert!(said(&unasked).contains("--yes"), "{}", said(&unasked));
    assert_eq!(std::fs::read_to_string(&key_file).unwrap(), stale);

    // With a yes: the key replaced, the files as they were, the probe
    // answered with the new key.
    let replaced = person.run(&args(true), Some(&format!("{KEY}\n")));
    let text = ok(&replaced);
    assert!(
        text.contains("The files already say this; the key given replaces"),
        "{text}"
    );
    assert!(text.contains("anthropic answered: \"READY\""), "{text}");
    assert_eq!(std::fs::read_to_string(&key_file).unwrap(), KEY);
    assert_eq!(person.file("models.toml"), models);
    assert_eq!(person.file("credentials.toml"), credentials);
    assert!(!text.contains(KEY) && !text.contains(stale), "{text}");
}

// Beside a serving daemon setup writes its files but cannot probe, since the
// probe is a host of its own on the daemon's store and that daemon reads the
// new deployment only when it next starts. It says so plainly at its end, how
// to verify the deployment and that the daemon reads it at its next start,
// exits non-zero, and never sends the probe.
#[test]
fn setup_beside_a_serving_daemon_writes_the_files_and_says_how_to_verify_them() {
    let person = Person::new();
    let stub = anthropic_stub();
    let endpoint = stub.endpoint(Wire::Messages);
    // Something answers at the daemon's socket, which is what setup, as
    // every command that would be a host of its own, takes for a serving
    // daemon.
    let socket = oath_store::paths::socket_path(&person.path("run/oath"));
    std::fs::create_dir_all(socket.parent().unwrap()).unwrap();
    let _daemon = std::os::unix::net::UnixListener::bind(&socket).unwrap();
    let output = person.run(
        &[
            "setup",
            "--provider",
            "anthropic",
            "--model",
            "claude-opus-5-5",
            "--endpoint",
            &endpoint,
            "--key-stdin",
            "--yes",
        ],
        Some(&format!("{KEY}\n")),
    );
    let text = said(&output);
    assert_eq!(output.status.code(), Some(1), "{text}");
    assert!(
        person
            .file("models.toml")
            .contains("[deployments.anthropic]"),
        "the files are written: {text}"
    );
    assert!(person.key_file("anthropic").exists());
    for step in [
        "the files are written",
        "anthropic is not yet verified",
        "`oath daemon stop`",
        "`oath model probe anthropic`",
        "reads the new deployment when it next starts",
    ] {
        assert!(text.contains(step), "{step:?} not said: {text}");
    }
    // Not the advice for a command that could go through the daemon, which
    // setup's probe cannot.
    assert!(!text.contains("--in-process"), "{text}");
    assert!(
        !stub
            .seen()
            .iter()
            .any(|s| s.line.starts_with("POST /v1/messages")),
        "no probe was sent"
    );
}

/// `oath setup` for an Anthropic key by flags at `endpoint`, the key kept
/// in its protected file with no session bus: the deployment, `anthropic`,
/// and its binding of the same name, that `oath model add` adds beside.
fn set_up_anthropic(person: &Person, endpoint: &str) {
    ok(&person.run(
        &[
            "setup",
            "--provider",
            "anthropic",
            "--model",
            "claude-opus-5-5",
            "--endpoint",
            endpoint,
            "--key-stdin",
            "--yes",
        ],
        Some(&format!("{KEY}\n")),
    ));
}

/// What the binding `name` in the person's `credentials.toml` is for and
/// the keyring entry it reads: its deployment, service and account.
fn binding_of(person: &Person, name: &str) -> (String, String, String) {
    let doc: toml::Table = person.file("credentials.toml").parse().unwrap();
    let binding = &doc["credentials"][name];
    let text = |v: &toml::Value| v.as_str().unwrap().to_owned();
    (
        text(&binding["deployment"]),
        text(&binding["keyring"]["service"]),
        text(&binding["keyring"]["account"]),
    )
}

/// The binding `oath model add` declares for `deployment`, reading the
/// keyring entry named for `account`.
fn reads(deployment: &str, account: &str) -> (String, String, String) {
    (deployment.to_owned(), "oath".to_owned(), account.to_owned())
}

/// Each of `steps` in `text`, in order.
fn in_order(text: &str, steps: &[&str]) {
    let mut at = 0;
    for step in steps {
        let found = text[at..]
            .find(step)
            .unwrap_or_else(|| panic!("{step:?} in order: {text}"));
        at += found + step.len();
    }
}

// `oath model add` with no model offers the list `oath setup` offers, the
// endpoint's listing and the catalog, each with the limits its entry
// would be written with, and a number picks one; the person need not know
// the provider's exact name for it. The deployment it writes is one the
// host reads and probes.
#[test]
fn model_add_with_no_model_offers_setups_list_and_a_number_picks_one() {
    let person = Person::new();
    let stub = anthropic_stub();
    let endpoint = stub.endpoint(Wire::Messages);
    set_up_anthropic(&person, &endpoint);
    // The list: what is served and known, the catalog's others, then the
    // rest served, so the unlisted model is last.
    let known =
        oath_runtime::first_run::known_models::of(oath_runtime::first_run::ProviderKind::Anthropic);
    assert!(known.iter().any(|k| k.model == "claude-opus-5-5"));
    let last = known.len() + 1;
    let added = person.run(
        &["model", "add", "anthropic", "--endpoint", &endpoint],
        Some(&format!("\n{last}\n\n\n\ny\n")),
    );
    let text = ok(&added);
    in_order(
        &text,
        &[
            "Use the key kept for `anthropic`? [Y/n]: ",
            "Which model?",
            "  1) claude-opus-5-5  (served; window 1,000,000 tokens",
            &format!(
                "  {last}) claude-unlisted-1  (served; window 200,000 tokens, output 32,000; as \
                 reported)"
            ),
            "Model (a number, or its name): ",
            "Deployment name [anthropic-claude-unlisted-1]: ",
            "Write these changes? [y/N]: ",
        ],
    );
    assert!(!text.contains("(not shown)"), "no key is asked: {text}");
    let models = person.file("models.toml");
    assert!(
        models.contains("[deployments.anthropic-claude-unlisted-1]"),
        "{models}"
    );
    assert!(
        models.contains("provider_model = \"claude-unlisted-1\""),
        "{models}"
    );
    let probed = ok(&person.run(
        &[
            "--in-process",
            "model",
            "probe",
            "anthropic-claude-unlisted-1",
        ],
        None,
    ));
    assert!(probed.contains("check      pass basic"), "{probed}");
}

// A second deployment's name does not clash with the first by default:
// with the kind's own taken by setup's deployment, the name offered, after
// the model is chosen, is the kind's and the model's; with that taken too,
// it is numbered; setup's deployment is left as it was.
#[test]
fn model_add_names_a_second_deployment_after_its_model_where_the_kinds_name_is_taken() {
    let person = Person::new();
    let stub = anthropic_stub();
    let endpoint = stub.endpoint(Wire::Messages);
    set_up_anthropic(&person, &endpoint);
    let first = person.file("models.toml");
    let deployment = |models: &str, name: &str| {
        let doc: toml::Table = models.parse().unwrap();
        doc["deployments"][name].clone()
    };
    let setups = deployment(&first, "anthropic");

    let args = [
        "model",
        "add",
        "anthropic",
        "claude-unlisted-1",
        "--endpoint",
        endpoint.as_str(),
    ];
    // What it is for is asked in words, and is its `workloads`.
    let text = ok(&person.run(&args, Some("\n\n2\n\ny\n")));
    in_order(
        &text,
        &[
            "Use the key kept for `anthropic`? [Y/n]: ",
            "Deployment name [anthropic-claude-unlisted-1]: ",
            "What is anthropic-claude-unlisted-1 for?",
            "Write these changes? [y/N]: ",
        ],
    );
    assert!(!text.contains("already exists"), "{text}");
    let models = person.file("models.toml");
    assert!(
        models.contains("[deployments.anthropic-claude-unlisted-1]"),
        "{models}"
    );
    assert!(
        models.contains("workloads = [\"AGENT_SUBTASK\"]"),
        "{models}"
    );
    assert_eq!(deployment(&models, "anthropic"), setups);

    // The same again, asking nothing: the derived name is taken now too.
    let mut again = args.to_vec();
    again.push("--yes");
    ok(&person.run(&again, None));
    let models = person.file("models.toml");
    assert!(
        models.contains("[deployments.anthropic-claude-unlisted-1-2]"),
        "{models}"
    );
    assert_eq!(models.matches("[models.claude-unlisted-1]").count(), 1);
    assert_eq!(deployment(&models, "anthropic"), setups);
    ok(&person.run(&["config", "validate"], None));
}

// An API key given once is not asked for again: `oath model add` for the
// same provider at the same address, with the key setup kept, reads it.
// The new deployment's binding is its own, as every binding is for the one
// deployment it names, and reads the same keyring entry, so a keyring
// holds the key once; with no keyring, as here, a binding's protected file
// is its own, so a copy is kept in the new one's and nowhere else. The key
// is never printed, and the host probes the new deployment with it.
#[test]
fn model_add_reuses_a_kept_key_without_asking_and_reads_the_same_keyring_entry() {
    let person = Person::new();
    let stub = anthropic_stub();
    let endpoint = stub.endpoint(Wire::Messages);
    set_up_anthropic(&person, &endpoint);
    let listed_before = stub
        .seen()
        .iter()
        .filter(|s| s.line.starts_with("GET /v1/models"))
        .count();
    let text = ok(&person.run(
        &[
            "model",
            "add",
            "anthropic",
            "claude-unlisted-1",
            "--endpoint",
            &endpoint,
            "--yes",
        ],
        None,
    ));
    assert!(!text.contains("(not shown)"), "{text}");
    assert!(!text.contains("could not be read"), "{text}");
    assert!(
        text.contains("anthropic-claude-unlisted-1 reads the key kept for anthropic"),
        "{text}"
    );
    // The listing was asked with the kept key, which the stub requires.
    assert!(
        stub.seen()
            .iter()
            .filter(|s| s.line.starts_with("GET /v1/models"))
            .count()
            > listed_before
    );
    assert_eq!(
        binding_of(&person, "anthropic-claude-unlisted-1"),
        reads("anthropic-claude-unlisted-1", "anthropic")
    );
    assert_eq!(
        binding_of(&person, "anthropic"),
        reads("anthropic", "anthropic"),
        "setup's binding is as it was"
    );
    let models = person.file("models.toml");
    let doc: toml::Table = models.parse().unwrap();
    assert_eq!(
        doc["deployments"]["anthropic-claude-unlisted-1"]["credential"].as_str(),
        Some("anthropic-claude-unlisted-1"),
        "{models}"
    );
    let mut kept = holding(person.dir.path(), KEY.as_bytes());
    kept.sort();
    let mut expected = vec![
        person.key_file("anthropic"),
        person.key_file("anthropic-claude-unlisted-1"),
    ];
    expected.sort();
    assert_eq!(
        kept, expected,
        "the key setup kept, and the copy no keyring could hold"
    );
    assert!(
        text.contains("no keyring holds, so a copy of it is kept"),
        "{text}"
    );
    assert!(!text.contains(KEY));
    let probed = ok(&person.run(
        &[
            "--in-process",
            "model",
            "probe",
            "anthropic-claude-unlisted-1",
        ],
        None,
    ));
    assert!(probed.contains("check      pass basic"), "{probed}");
}

/// Two keys kept for Anthropic deployments at `endpoint`: setup's,
/// `anthropic`, and `work`'s, given on standard input, which `oath model
/// add` keeps for its own binding rather than reading one kept already.
fn two_kept_keys(person: &Person, endpoint: &str) {
    set_up_anthropic(person, endpoint);
    ok(&person.run(
        &[
            "model",
            "add",
            "anthropic",
            "claude-opus-5-5",
            "--deployment",
            "work",
            "--endpoint",
            endpoint,
            "--key-stdin",
            "--yes",
        ],
        Some(&format!("{KEY}\n")),
    ));
    assert_eq!(
        binding_of(person, "work"),
        reads("work", "work"),
        "a key given is kept for its own binding"
    );
    assert!(person.key_file("work").exists());
}

// `--credential` names which kept key a new deployment reads: its binding
// reads that binding's keyring entry. One that keeps no key, or keeps the
// key of a deployment at another address, is refused, so a key is never
// sent to a server it was not given for.
#[test]
fn model_add_with_credential_reads_the_key_that_binding_keeps() {
    let person = Person::new();
    let stub = anthropic_stub();
    let endpoint = stub.endpoint(Wire::Messages);
    two_kept_keys(&person, &endpoint);
    let add = |extra: &[&str], at: &str| {
        let mut args = vec![
            "model",
            "add",
            "anthropic",
            "claude-unlisted-1",
            "--endpoint",
            at,
            "--yes",
        ];
        args.extend_from_slice(extra);
        person.run(&args, None)
    };
    let before = (person.file("models.toml"), person.file("credentials.toml"));
    let elsewhere = anthropic_stub();
    let other = elsewhere.endpoint(Wire::Messages);
    for (extra, at, why) in [
        (
            &["--credential", "nobody"][..],
            endpoint.as_str(),
            "no key is kept",
        ),
        (
            &["--credential", "work"][..],
            other.as_str(),
            "only by a deployment of the same provider at the same address",
        ),
    ] {
        let refused = add(extra, at);
        assert!(!refused.status.success(), "{}", said(&refused));
        assert!(said(&refused).contains(why), "{}", said(&refused));
        assert_eq!(
            (person.file("models.toml"), person.file("credentials.toml")),
            before
        );
    }

    let text = ok(&add(&["--credential", "work"], &endpoint));
    assert!(
        text.contains("anthropic-claude-unlisted-1 reads the key kept for work"),
        "{text}"
    );
    assert_eq!(
        binding_of(&person, "anthropic-claude-unlisted-1"),
        reads("anthropic-claude-unlisted-1", "work")
    );
    ok(&person.run(
        &[
            "--in-process",
            "model",
            "probe",
            "anthropic-claude-unlisted-1",
        ],
        None,
    ));
}

// `--yes` never chooses between two kept keys: it refuses, naming both and
// `--credential`, writing nothing; asked instead, the person is shown the
// keys kept at the address and picks one by number.
#[test]
fn model_add_with_yes_and_two_kept_keys_refuses_naming_them() {
    let person = Person::new();
    let stub = anthropic_stub();
    let endpoint = stub.endpoint(Wire::Messages);
    two_kept_keys(&person, &endpoint);
    let before = (person.file("models.toml"), person.file("credentials.toml"));
    let args = [
        "model",
        "add",
        "anthropic",
        "claude-unlisted-1",
        "--endpoint",
        endpoint.as_str(),
    ];
    let mut yes = args.to_vec();
    yes.push("--yes");
    let refused = person.run(&yes, None);
    assert!(!refused.status.success(), "{}", said(&refused));
    let text = said(&refused);
    for named in ["`anthropic`", "`work`", "--credential"] {
        assert!(text.contains(named), "{named} not named: {text}");
    }
    assert_eq!(
        (person.file("models.toml"), person.file("credentials.toml")),
        before
    );

    let text = ok(&person.run(&args, Some("2\n\n\n\ny\n")));
    in_order(
        &text,
        &[
            &format!("Keys already kept for deployments at {}:", stub.base),
            "  1) anthropic, in its protected file",
            "  2) work, in its protected file",
            "Use which (a number, or n for none of them) [1]: ",
            "Deployment name [anthropic-claude-unlisted-1]: ",
        ],
    );
    assert_eq!(
        binding_of(&person, "anthropic-claude-unlisted-1"),
        reads("anthropic-claude-unlisted-1", "work")
    );
}

// On a compatible server `oath model add` offers the server set up before
// as the address, and the key kept for it in place of asking whether it
// needs one; the new deployment reads that key and is probed with it.
#[test]
fn model_add_on_a_compatible_server_offers_its_address_and_the_key_kept_for_it() {
    let person = Person::new();
    let stub = Stub::start(
        Wire::ChatCompletions,
        json!([{ "id": "Qwen/Qwen3-8B", "owned_by": "vllm", "max_model_len": 32768 },
               { "id": "Qwen/Qwen3-32B", "owned_by": "vllm", "max_model_len": 65536 }]),
        Some(KEY),
        None,
    );
    ok(&person.run(
        &[
            "setup",
            "--provider",
            "compatible",
            "--endpoint",
            &stub.base,
            "--key-stdin",
            "--model",
            "Qwen/Qwen3-8B",
            "--output-limit",
            "4096",
            "--yes",
        ],
        Some(&format!("{KEY}\n")),
    ));
    let address = format!("{}/v1/chat/completions", stub.base);
    let text = ok(&person.run(
        &["model", "add", "compatible"],
        Some("\n\nQwen/Qwen3-32B\n4096\n\n\n\ny\n"),
    ));
    in_order(
        &text,
        &[
            &format!("Endpoint [{address}]: "),
            "Use the key kept for `compatible`? [Y/n]: ",
            "Which model?",
            "Qwen/Qwen3-32B  (served; window 65,536 tokens, output asked next; as reported)",
            "Model (a number, or its name): ",
            "The model's output_limit, in tokens [16384]: ",
            "Deployment name [compatible-qwen3-32b]: ",
            "Write these changes? [y/N]: ",
        ],
    );
    for other in ["Does it need a key?", "(not shown)", "could not be read"] {
        assert!(!text.contains(other), "{other:?}: {text}");
    }
    assert_eq!(
        binding_of(&person, "compatible-qwen3-32b"),
        reads("compatible-qwen3-32b", "compatible")
    );
    let doc: toml::Table = person.file("models.toml").parse().unwrap();
    assert_eq!(
        doc["deployments"]["compatible-qwen3-32b"]["endpoint"].as_str(),
        Some(address.as_str())
    );
    let probed = ok(&person.run(
        &["--in-process", "model", "probe", "compatible-qwen3-32b"],
        None,
    ));
    assert!(probed.contains("check      pass basic"), "{probed}");
}

/// A program at `path` that prints one line and does nothing else.
fn a_program(path: &Path) {
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, "#!/bin/sh\necho access\n").unwrap();
    std::fs::set_permissions(path, std::os::unix::fs::PermissionsExt::from_mode(0o755)).unwrap();
}

// A person who does not know Claude can be reached without an API key is told
// so: every way is a line of one question, and each asks for what it needs, an
// answer that is not one asked again with why. Anthropic's `ant` is found on
// their `PATH`, Apache's of the same name passed over; a program the host's own
// `PATH` lacks is named by its full path; and a key is still what Enter takes.
#[test]
fn every_way_to_reach_claude_is_offered_and_each_asks_what_it_needs() {
    let person = Person::new();
    let bin = person.path("home/bin");
    let apache = person.path("home/apache");
    a_program(&bin.join("ant"));
    a_program(&bin.join("mint"));
    std::fs::create_dir_all(&apache).unwrap();
    std::fs::write(
        apache.join("ant"),
        "#! /bin/sh\n# Licensed to the Apache Software Foundation (ASF)\n",
    )
    .unwrap();
    std::fs::set_permissions(
        apache.join("ant"),
        std::os::unix::fs::PermissionsExt::from_mode(0o755),
    )
    .unwrap();
    let token = person.path("home/token");
    std::fs::write(&token, "identity").unwrap();
    let path = format!("{}:{}:/usr/bin:/bin", apache.display(), bin.display());
    let answers = person.path("answers");
    let add = |lines: &[&str]| {
        std::fs::write(&answers, format!("{}\n", lines.join("\n"))).unwrap();
        ok(&person
            .command()
            .args(["model", "add", "anthropic", "claude-sonnet-5-5"])
            .env("PATH", &path)
            .stdin(std::fs::File::open(&answers).unwrap())
            .output()
            .unwrap())
    };
    let ant = bin.join("ant").display().to_string();
    let mint = bin.join("mint").display().to_string();

    // The sign-in: found where it is, the name, no setting, a yes.
    let text = add(&["2", "", "console", "", "y"]);
    in_order(
        &text,
        &[
            "How does oath get access to Claude?",
            "  1) An API key",
            "  2) Anthropic's `ant`, signed in with your browser",
            "  3) Another program that prints an access token",
            "  4) The identity your cloud, cluster or CI gives this machine",
            "  5) Through a cloud you pay: Amazon, Google or Microsoft",
            "Access (1 to 5) [1]: ",
            &format!("Where `ant` is [{ant}]: "),
            &format!("run `{ant} auth login`"),
        ],
    );
    assert!(!text.contains("(not shown)"), "no key is asked: {text}");
    assert!(
        person.file("credentials.toml").contains(&format!(
            "access_token_command = [\"{ant}\", \"auth\", \"print-credentials\", \
             \"--access-token\"]"
        )),
        "{}",
        person.file("credentials.toml")
    );

    // A federation, each identifier judged as it is typed; its token printed
    // by a program found on the person's `PATH`, with a variable it needs.
    let organization = "01234567-89ab-cdef-0123-456789abcdef";
    let text = add(&[
        "9",
        "4",
        "acme",
        organization,
        "rule",
        "fdrl_01",
        "",
        "wrkspc_01",
        "2",
        "mint --audience 'https://api.anthropic.com'",
        "PATH",
        "CI_TOKEN",
        "ci",
        "",
        "",
        "y",
    ]);
    for asked_again in [
        "\"9\" is not one of 1 to 5",
        "an Anthropic organization's id is a UUID",
        "a federation rule's id begins `fdrl_`",
        "a token command's PATH is the system's",
    ] {
        assert_eq!(
            text.matches(asked_again).count(),
            1,
            "{asked_again}: {text}"
        );
    }
    let doc: toml::Table = person.file("credentials.toml").parse().unwrap();
    let words = |key: &str| doc["credentials"]["ci"][key].clone();
    assert_eq!(words("organization").as_str(), Some(organization));
    assert_eq!(words("workspace").as_str(), Some("wrkspc_01"));
    assert_eq!(
        words("identity_token_command"),
        toml::Value::from(vec![
            mint.clone(),
            "--audience".to_owned(),
            "https://api.anthropic.com".to_owned()
        ])
    );
    assert_eq!(
        words("environment_kept"),
        toml::Value::from(vec!["CI_TOKEN"])
    );
    assert!(doc["credentials"]["ci"].get("service_account").is_none());

    // The same, its token in a file that must be there.
    let token = token.display().to_string();
    let text = add(&[
        "4",
        organization,
        "fdrl_01",
        "svac_01",
        "",
        "1",
        "token",
        "/nowhere/token",
        &token,
        "pod",
        "",
        "",
        "y",
    ]);
    assert!(text.contains("a full path is needed"), "{text}");
    assert!(text.contains("/nowhere/token cannot be read"), "{text}");
    let doc: toml::Table = person.file("credentials.toml").parse().unwrap();
    assert_eq!(
        doc["credentials"]["pod"]["identity_token_file"].as_str(),
        Some(token.as_str())
    );

    // A cloud: whose, where in it, the region, who calls and as which profile; the model goes
    // by Amazon's name for it, and nothing is asked that says no more.
    a_program(&bin.join("aws"));
    let text = add(&[
        "5",
        "1",
        "",
        "us-west-2",
        "",
        "",
        "work",
        "amazon",
        "",
        "",
        "y",
    ]);
    in_order(
        &text,
        &[
            "Whose cloud?",
            "Cloud (1 to 3): ",
            "  1) Amazon Bedrock: every model it has",
            "Where (1 to 3) [1]: ",
            "lets what is sent",
            "Its region",
            "Who calls?",
            "Who (1 to 3) [1]: ",
            &format!("Where `aws` is [{}]: ", bin.join("aws").display()),
            "Which profile",
            "Deployment name [",
            "Write these changes?",
        ],
    );
    let doc: toml::Table = person.file("models.toml").parse().unwrap();
    let amazon = &doc["deployments"]["amazon"];
    assert_eq!(
        amazon["provider_model"].as_str(),
        Some("global.anthropic.claude-sonnet-5-5")
    );
    assert_eq!(
        amazon["endpoint"].as_str(),
        Some("https://bedrock-runtime.us-west-2.amazonaws.com/model")
    );
    let doc: toml::Table = person.file("credentials.toml").parse().unwrap();
    let words = doc["credentials"]["amazon"]["aws_credentials_command"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(toml::Value::as_str)
        .skip(1)
        .collect::<Vec<_>>()
        .join(" ");
    assert_eq!(
        words,
        "configure export-credentials --profile work --format process"
    );

    // Enter takes a key, and a provider with an address of its own is offered
    // at it: a gateway's in its place takes the provider's path.
    let gateway = Stub::start(Wire::Messages, json!([]), Some(KEY), None);
    let text = add(&["", &gateway.base, "", KEY, "keyed", "", "", "y"]);
    in_order(
        &text,
        &[
            "Endpoint, or a gateway's in its place [https://api.anthropic.com/v1/messages]: ",
            "Anthropic API key (not shown): ",
            "no key was given",
            "Anthropic API key (not shown): ",
        ],
    );
    let doc: toml::Table = person.file("models.toml").parse().unwrap();
    assert_eq!(
        doc["deployments"]["keyed"]["endpoint"].as_str(),
        Some(gateway.endpoint(Wire::Messages).as_str())
    );
    ok(&person.run(&["config", "validate"], None));
}

// A setting a person never heard of is found and changed in setup: listed by
// what it is about with what it holds, an answer the host would refuse asked
// again, the deployment's own and the machine's together in one difference and
// one yes, and in effect afterwards.
#[test]
fn setup_shows_every_setting_and_writes_those_changed_with_the_rest() {
    let person = Person::new();
    let stub = anthropic_stub();
    let endpoint = stub.endpoint(Wire::Messages);
    let args = ["setup", "--provider", "anthropic", "--endpoint", &endpoint];
    let lines = [
        "",
        KEY,
        "claude-opus-5-5",
        // This deployment, its fourth setting: a timeout, first past its bound.
        "1",
        "4",
        "90000",
        "900",
        "",
        // Turns: how hard a model thinks.
        "5",
        "1",
        "hard",
        "high",
        "",
        // Required checks, asked at once since there is one setting: a folder
        // and two commands.
        "8",
        "project",
        "/home/me/project",
        "cargo test",
        "cargo clippy -- -D warnings",
        "",
        // Memory: an embedding server, which asks its own questions.
        "9",
        "1",
        "http://127.0.0.1:8081/v1/embeddings",
        "nomic-embed-text",
        "768",
        "",
        "",
        // Elsewhere, and on.
        "17",
        "",
        "y",
    ];
    let text = ok(&person.run(&args, Some(&format!("{}\n", lines.join("\n")))));
    in_order(
        &text,
        &[
            "deployment.timeout_seconds: 600",
            "takes: a whole number from 1 to 86,400; for example, 900",
            "a whole number from 1 to 86,400 is needed",
            "deployment.timeout_seconds is now: 900",
            "This deployment: its price, timeouts and what it is used for  (1 changed)",
            "turn.reasoning: medium",
            "one of off, minimal, low, medium, high, xhigh, max is needed",
            "turn.reasoning is now: high, set by you",
            "a folder's full path is needed",
            "verify.required is now: in /home/me/project, 'cargo test'; 'cargo clippy -- -D warnings'",
            "memory.embedding is now: ",
            "a file in integrations/, then `oath extension list`",
            "+ timeout_seconds = 900",
            "+ reasoning = \"high\"",
            "Write these changes? [y/N]: ",
            "config.toml.",
            "anthropic answered: \"READY\"",
        ],
    );
    assert_eq!(text.matches("Write these changes?").count(), 1);
    let shown: serde_json::Value =
        serde_json::from_str(&printed(&person.run(&["config", "show", "--json"], None))).unwrap();
    let effective = |key: &str| {
        shown["values"]
            .as_array()
            .unwrap()
            .iter()
            .find(|v| v["key"] == key)
            .unwrap_or_else(|| panic!("{key}: {shown}"))["effective"]
            .clone()
    };
    assert_eq!(effective("turn.reasoning"), json!("high"));
    assert_eq!(effective("memory.embedding")["dimensions"], json!(768));
    assert_eq!(
        effective("verify.required"),
        json!([{ "folder": "/home/me/project",
                 "checks": ["cargo test", "cargo clippy -- -D warnings"] }])
    );

    // Once a deployment is there the first question offers the settings
    // alone, which ask nothing of a provider and probe nothing; `-` takes one
    // back to its default, out of the file.
    let models = person.file("models.toml");
    let asked = stub.seen().len();
    let text = ok(&person.run(&["setup"], Some("6\n3\n1\n-\n\n\ny\n")));
    in_order(
        &text,
        &[
            "  6) None: only change settings",
            "Provider (1 to 6): ",
            "Every setting has a default that works.",
            "turn.reasoning: high, set by you",
            "turn.reasoning is now: medium",
            "- reasoning = \"high\"",
            "in effect from the next `oath`",
        ],
    );
    assert!(!person.file("config.toml").contains("reasoning"));
    assert!(person.file("config.toml").contains("nomic-embed-text"));
    assert_eq!(person.file("models.toml"), models);
    assert_eq!(stub.seen().len(), asked, "nothing was sent");
}

// The same by flags, asking nothing: `--set` beside a deployment's answers, and
// with `--settings` alone. One the host would refuse, or no setting's name,
// writes nothing.
#[test]
fn any_setting_is_set_by_flag() {
    let person = Person::new();
    let endpoint = "http://127.0.0.1:9/v1/chat/completions";
    let add = [
        "model",
        "add",
        "compatible",
        "local",
        "--endpoint",
        endpoint,
        "--no-key",
        "--context-limit",
        "32768",
        "--output-limit",
        "4096",
        "--yes",
    ];
    let with = |more: &[&'static str]| [&add[..], more].concat();
    for (refused, said_why) in [
        ("deployment.slots=0", "a whole number from 1 to 64"),
        ("deployment.slot=1", "names no setting"),
        ("memory.curator=compatible", "declares no memory workload"),
    ] {
        let output = person.run(&with(&["--set", refused]), None);
        assert!(!output.status.success(), "{refused}");
        assert!(said(&output).contains(said_why), "{}", said(&output));
        assert!(!person.config().join("models.toml").exists());
    }
    // A curator is right with its deployment's workloads, in either order.
    ok(&person.run(
        &with(&[
            "--set",
            "memory.curator=compatible",
            "--set",
            "deployment.workloads=AGENT_FOREGROUND MEMORY_EXTRACTION",
            "--set",
            "deployment.pricing=input=0.5 output=1",
        ]),
        None,
    ));
    let doc: toml::Table = person.file("models.toml").parse().unwrap();
    let deployment = &doc["deployments"]["compatible"];
    assert_eq!(
        deployment["workloads"],
        toml::Value::from(vec!["AGENT_FOREGROUND", "MEMORY_EXTRACTION"])
    );
    assert_eq!(deployment["pricing"]["input"].as_float(), Some(0.5));
    assert!(
        person
            .file("config.toml")
            .contains("curator = \"compatible\"")
    );

    let text = ok(&person.run(
        &[
            "setup",
            "--settings",
            "--set",
            "shell.theme=nord",
            "--set",
            "notify.bell=yes",
            "--yes",
        ],
        None,
    ));
    assert!(!text.contains("Which provider?"), "{text}");
    let config = person.file("config.toml");
    for line in [
        "theme = \"nord\"",
        "bell = true",
        "curator = \"compatible\"",
    ] {
        assert!(config.contains(line), "{line}: {config}");
    }
    let refused = person.run(
        &[
            "setup",
            "--settings",
            "--set",
            "deployment.slots=2",
            "--yes",
        ],
        None,
    );
    assert!(!refused.status.success());
    ok(&person.run(&["config", "validate"], None));
}

// What a person set of a deployment by hand outlives its setup run again: all
// of it where it serves the same model at the same address, and where it serves
// another or is reached at another, what is the deployment's own, never the old
// one's price.
#[test]
fn setup_run_again_keeps_what_was_set_of_the_deployment() {
    let person = Person::new();
    let stub = anthropic_stub();
    let endpoint = stub.endpoint(Wire::Messages);
    set_up_anthropic(&person, &endpoint);
    let mine = person.file("models.toml")
        + "timeout_seconds = 900\npricing = { input = 5, output = 25 }\n";
    std::fs::write(person.config().join("models.toml"), &mine).unwrap();
    ok(&person.run(&["config", "validate"], None));
    let again = |model: &str, endpoint: &str, extra: &[&str]| {
        let args = [
            &[
                "setup",
                "--provider",
                "anthropic",
                "--model",
                model,
                "--endpoint",
                endpoint,
                "--key-stdin",
                "--yes",
            ],
            extra,
        ]
        .concat();
        ok(&person.run(&args, Some(&format!("{KEY}\n"))))
    };
    let first = {
        let doc: toml::Table = mine.parse().unwrap();
        doc["deployments"]["anthropic"]["provider_model"]
            .as_str()
            .unwrap()
            .to_owned()
    };
    let text = again(&first, &endpoint, &[]);
    assert!(text.contains("The files already say this"), "{text}");
    assert_eq!(person.file("models.toml"), mine);

    let moved = anthropic_stub();
    for (model, endpoint) in [
        ("claude-unlisted-1", &endpoint),
        (first.as_str(), &moved.endpoint(Wire::Messages)),
    ] {
        std::fs::write(person.config().join("models.toml"), &mine).unwrap();
        again(model, endpoint, &["--replace"]);
        let doc: toml::Table = person.file("models.toml").parse().unwrap();
        let deployment = &doc["deployments"]["anthropic"];
        assert_eq!(deployment["timeout_seconds"].as_integer(), Some(900));
        assert!(deployment.get("pricing").is_none(), "{deployment}");
    }
}

// A `config.toml` the host sets aside stops no provider's setup: its settings
// are not offered, with why, and it is left as it is. And a file another
// program wrote while the questions stood is never written over.
#[test]
fn setup_never_writes_over_what_it_did_not_read() {
    let person = Person::new();
    let stub = anthropic_stub();
    let endpoint = stub.endpoint(Wire::Messages);
    std::fs::create_dir_all(person.config()).unwrap();
    let broken = "schema_version = 1\n[shell]\nhistory = \"many\"\n";
    std::fs::write(person.config().join("config.toml"), broken).unwrap();
    let args = [
        "setup",
        "--provider",
        "anthropic",
        "--model",
        "claude-opus-5-5",
        "--endpoint",
        &endpoint,
    ];
    let text = ok(&person.run(&args, Some(&format!("\n{KEY}\n\ny\n"))));
    in_order(
        &text,
        &[
            "Your config.toml's settings are not offered: ",
            "config.toml does not parse, so it is not written over",
            "This deployment: ",
            "Settings (a number, or Enter to go on): ",
            "anthropic answered: \"READY\"",
        ],
    );
    assert!(!text.contains("The sandbox: "), "{text}");
    assert_eq!(person.file("config.toml"), broken);

    std::fs::write(person.config().join("config.toml"), "schema_version = 1\n").unwrap();
    let mut command = person.command();
    let mut child = crate::scratch::Started::new(
        command
            .args(["setup", "--settings", "--set", "shell.history=5"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap(),
    );
    let mut stdin = child.child().stdin.take().unwrap();
    let mut stdout = child.child().stdout.take().unwrap();
    stdin.write_all(b"\n").unwrap();
    let mut seen = Vec::new();
    let mut byte = [0_u8; 1];
    while !seen.ends_with(b"Write these changes? [y/N]: ") {
        assert_eq!(
            std::io::Read::read(&mut stdout, &mut byte).unwrap(),
            1,
            "{}",
            String::from_utf8_lossy(&seen)
        );
        seen.push(byte[0]);
    }
    let theirs = "schema_version = 1\n[shell]\nhistory = 7\n";
    std::fs::write(person.config().join("config.toml"), theirs).unwrap();
    stdin.write_all(b"y\n").unwrap();
    drop(stdin);
    let output = child.wait_with_output();
    assert!(!output.status.success());
    assert!(
        said(&output).contains("changed while you answered"),
        "{}",
        said(&output)
    );
    assert_eq!(person.file("config.toml"), theirs);
}

// Who searches the web is chosen by its number: a service's key is kept under its name, in a
// binding for it alone, and the choice in the person's file; a server of one's own by its
// address, said to be read by others where it is another machine; and naming another drops what
// was said of the one before. By flags it asks nothing.
#[test]
fn setup_chooses_who_searches_the_web() {
    let person = Person::new();
    let search = |answers: &str| ok(&person.run(&["setup", "--search"], Some(answers)));
    let text = search(&format!("2\n{KEY}\ny\n"));
    for part in ["only they are sent", "train on them", "Nobody"] {
        assert!(text.contains(part), "{part}: {text}");
    }
    assert!(!text.contains(KEY), "{text}");
    let config = person.file("config.toml");
    assert!(config.contains("by = \"tavily\""), "{config}");
    let credentials = person.file("credentials.toml");
    assert!(credentials.contains("search = \"tavily\""), "{credentials}");
    assert_eq!(
        std::fs::read_to_string(person.key_file("tavily"))
            .unwrap()
            .trim(),
        KEY
    );
    ok(&person.run(&["config", "validate"], None));
    let doctor = said(&person.run(&["doctor"], None));
    assert!(!doctor.contains("search_unanswered"), "{doctor}");

    let text = search("4\nnot an address\nhttp://192.168.1.20:8080\nn\ny\n");
    assert!(text.contains("whoever shares the network"), "{text}");
    let config: toml::Table = person.file("config.toml").parse().unwrap();
    let search_table = &config["search"];
    assert_eq!(search_table["by"].as_str(), Some("searxng"));
    assert_eq!(
        search_table["address"].as_str(),
        Some("http://192.168.1.20:8080")
    );
    assert_eq!(search_table["local_network"].as_bool(), Some(true));

    search("5\ny\n");
    let config: toml::Table = person.file("config.toml").parse().unwrap();
    assert_eq!(config["search"]["by"].as_str(), Some("off"));
    assert!(config["search"].get("address").is_none(), "{config:?}");

    let by_flags = person.run(
        &[
            "setup",
            "--search",
            "--set",
            "search.by=exa",
            "--key-stdin",
            "--yes",
        ],
        Some(KEY),
    );
    ok(&by_flags);
    assert!(person.file("credentials.toml").contains("search = \"exa\""));
    assert!(person.key_file("exa").exists());

    // A server of one's own that asks who calls is told, and what tells it is kept as a key is.
    search("4\nhttps://search.example\ny\nme:sesame\ny\n");
    assert!(
        person
            .file("credentials.toml")
            .contains("search = \"searxng\"")
    );
    let kept = std::fs::read_to_string(person.key_file("searxng")).unwrap();
    assert_eq!(kept.trim(), "me:sesame");
}

// With a provider whose own servers search set up, a smaller model of its is offered for that
// alone, on the same key; and doctor says where nobody would answer.
#[test]
fn a_smaller_model_of_the_same_key_may_search() {
    let person = Person::new();
    std::fs::create_dir_all(person.config()).unwrap();
    std::fs::write(
        person.config().join("models.toml"),
        "schema_version = 1\n[models.big]\nfamily = \"claude\"\nversion = \"5\"\n\
         context_limit = 1000000\noutput_limit = 128000\n\
         [deployments.work]\nmodel = \"big\"\nprovider = \"anthropic\"\n\
         provider_model = \"claude-opus-5-5\"\ncredential = \"work\"\n",
    )
    .unwrap();
    std::fs::write(
        person.config().join("credentials.toml"),
        "schema_version = 1\n[credentials.work]\ndeployment = \"work\"\n\
         keyring = { service = \"oath\", account = \"work\" }\n",
    )
    .unwrap();
    // Without a key kept for it, none is offered on it.
    let text = said(&person.run(&["setup", "--search"], Some("5\nn\n")));
    assert!(!text.contains("A smaller model"), "{text}");
    ok(&person.run(&["model", "key", "set", "work", "--stdin"], Some(KEY)));
    let text = said(&person.run(&["setup", "--search"], Some("2\n")));
    assert!(
        text.contains("claude-haiku-5-5 on your anthropic key"),
        "{text}"
    );
    let doc: toml::Table = person.file("models.toml").parse().unwrap();
    let added = doc["deployments"]
        .as_table()
        .unwrap()
        .values()
        .find(|one| one["provider_model"].as_str() == Some("claude-haiku-5-5"))
        .unwrap_or_else(|| panic!("{text}\n{doc:?}"));
    assert_eq!(added["workloads"], toml::Value::from(vec!["WEB_SEARCH"]));

    let own = Person::new();
    std::fs::create_dir_all(own.config()).unwrap();
    std::fs::write(
        own.config().join("models.toml"),
        "schema_version = 1\n[models.m]\nfamily = \"m\"\nversion = \"5\"\n\
         context_limit = 100000\noutput_limit = 8000\n\
         [deployments.mine]\nmodel = \"m\"\nprovider = \"openai_compatible\"\n\
         provider_model = \"m\"\nendpoint = \"http://127.0.0.1:1/v1/chat/completions\"\n",
    )
    .unwrap();
    let doctor = said(&own.run(&["doctor"], None));
    assert!(doctor.contains("search_unanswered"), "{doctor}");
    assert!(doctor.contains("oath setup --search"), "{doctor}");
}

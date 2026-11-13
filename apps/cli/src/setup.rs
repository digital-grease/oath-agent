//! A person's first run, equal for every provider: `oath setup`, and `oath
//! model add` and `oath model discover`, which draft the same way.
//!
//! One flow and one table of the four kinds ([`Kind`]), driven by the same
//! code: the kind, from a list in alphabetical order of the name shown, so
//! no provider is ranked; the deployment's name; the credential, by the kind
//! (a key typed with the echo off or read from standard input, the ChatGPT
//! sign-in `oath model login` runs, or a server's endpoint and whether it
//! needs a key); the model, from the endpoint's own listing and the catalog
//! of well-known models, as a draft; then what will be written, shown as a
//! difference and asked about. With every answer given as a flag it asks
//! nothing.
//!
//! It writes the person's `models.toml` and `credentials.toml` in
//! `$XDG_CONFIG_HOME/oath`, never `/etc/oath` and never a project's,
//! refusing when that directory lies inside the current folder or a
//! repository it is in. A file that exists is read first, and one that does
//! not parse is refused, never written over; an entry of the same name is
//! replaced only when the person says so. The key is stored first, so a
//! file never names a binding with no material, then `credentials.toml`,
//! then `models.toml`, each parsed with the host's own reader, written whole
//! beside itself and renamed. `oath setup` then probes the deployment and
//! shows what it answered; a probe that fails leaves the files and says why
//! with the next step, exiting non-zero. Nothing here records an event.

use std::io::{BufRead as _, Write as _};
use std::path::{Path, PathBuf};

use clap::ValueEnum;

use oath_runtime::first_run::{
    self, CREDENTIALS_FILE, Draft, Listed, MODELS_FILE, ProviderKind, Secret, discovery,
};

use crate::CliError;

/// What a person sets up: the four kinds, equal.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub(crate) enum Kind {
    /// An Anthropic API key.
    Anthropic,
    /// A ChatGPT plan, signed in with `oath model login`.
    Chatgpt,
    /// An OpenAI API key.
    Openai,
    /// Any server speaking OpenAI's Chat Completions: Ollama, llama.cpp,
    /// vLLM, OpenRouter and the like.
    Compatible,
}

impl Kind {
    /// Every kind, in alphabetical order of the name shown.
    pub(crate) const ALL: [Self; 4] = [
        Self::Anthropic,
        Self::Chatgpt,
        Self::Openai,
        Self::Compatible,
    ];

    /// The name a person is shown.
    pub(crate) const fn shown(self) -> &'static str {
        match self {
            Self::Anthropic => "Anthropic API key",
            Self::Chatgpt => "ChatGPT plan",
            Self::Openai => "OpenAI API key",
            Self::Compatible => "OpenAI-compatible server",
        }
    }

    /// The deployment's name when the person gives none.
    pub(crate) const fn default_name(self) -> &'static str {
        match self {
            Self::Anthropic => "anthropic",
            Self::Chatgpt => "chatgpt",
            Self::Openai => "openai",
            Self::Compatible => "compatible",
        }
    }

    /// The provider whose wire it speaks; a plan's is OpenAI's.
    pub(crate) const fn provider(self) -> ProviderKind {
        match self {
            Self::Anthropic => ProviderKind::Anthropic,
            Self::Chatgpt | Self::Openai => ProviderKind::Openai,
            Self::Compatible => ProviderKind::OpenaiCompatible,
        }
    }
}

/// The answers setup asks for, each a flag.
#[derive(Debug, Default, clap::Args)]
pub(crate) struct Answers {
    /// The deployment's name; the kind's own by default.
    #[arg(long, value_name = "NAME")]
    pub(crate) deployment: Option<String>,

    /// The endpoint: a compatible server's (its base, or its
    /// `/v1/chat/completions`), or another API's in place of its own.
    #[arg(long, value_name = "URL")]
    pub(crate) endpoint: Option<String>,

    /// Read the API key from standard input; it is never an argument.
    #[arg(long)]
    pub(crate) key_stdin: bool,

    /// A compatible server that needs no key.
    #[arg(long, conflicts_with = "key_stdin")]
    pub(crate) no_key: bool,

    /// A compatible server on this host's network, reached by plain HTTP
    /// or HTTPS and confined to it.
    #[arg(long)]
    pub(crate) local_network: bool,

    /// The ChatGPT account the plan is used through.
    #[arg(long, value_name = "NAME")]
    pub(crate) account: Option<String>,

    /// Print the sign-in's address, and open no browser.
    #[arg(long)]
    pub(crate) no_browser: bool,

    /// The model's context window, in tokens, where the draft has none.
    #[arg(long, value_name = "TOKENS")]
    pub(crate) context_limit: Option<u64>,

    /// The model's output limit, in tokens, where the draft has none.
    #[arg(long, value_name = "TOKENS")]
    pub(crate) output_limit: Option<u64>,

    /// Write the changes shown without asking.
    #[arg(long)]
    pub(crate) yes: bool,

    /// Replace an entry of the same name.
    #[arg(long)]
    pub(crate) replace: bool,
}

/// `oath setup`'s arguments.
#[derive(Debug, clap::Args)]
pub(crate) struct SetupArgs {
    /// The kind of provider.
    #[arg(long, value_enum)]
    pub(crate) provider: Option<Kind>,

    /// The model, by the name its provider serves it by.
    #[arg(long, value_name = "MODEL")]
    pub(crate) model: Option<String>,

    #[command(flatten)]
    pub(crate) answers: Answers,
}

/// `oath model add`'s arguments.
#[derive(Debug, clap::Args)]
pub(crate) struct AddArgs {
    /// The kind of provider.
    #[arg(value_enum)]
    pub(crate) provider: Kind,

    /// The model, by the name its provider serves it by.
    pub(crate) model: String,

    #[command(flatten)]
    pub(crate) answers: Answers,
}

/// `oath model discover`'s arguments.
#[derive(Debug, clap::Args)]
pub(crate) struct DiscoverArgs {
    /// A deployment `models.toml` declares, or a compatible server's URL.
    pub(crate) target: String,

    /// Offer the drafts to your models.toml, showing the difference first.
    #[arg(long)]
    pub(crate) write: bool,

    /// With --write, write without asking.
    #[arg(long, requires = "write")]
    pub(crate) yes: bool,
}

/// What a question is answered from: standard input, a line each, or
/// nothing when its answers are all flags.
struct Asker {
    /// Standard input is the key's, or the person said `--yes`: nothing is
    /// read from it but the key.
    closed: Option<&'static str>,
}

impl Asker {
    fn line(&self, prompt: &str, flag: &str) -> Result<String, CliError> {
        if let Some(why) = self.closed {
            return Err(CliError::Usage(format!(
                "{prompt} is not known: give it with {flag} ({why})"
            )));
        }
        print!("{prompt}: ");
        let _ = std::io::stdout().flush();
        let mut line = String::new();
        let read = std::io::stdin()
            .lock()
            .read_line(&mut line)
            .map_err(|e| CliError::Usage(format!("no answer could be read: {e}")))?;
        if read == 0 {
            return Err(CliError::Usage(format!(
                "{prompt} was not answered: give it with {flag}"
            )));
        }
        Ok(line.trim().to_owned())
    }

    fn confirm(&self, prompt: &str, yes: bool, flag: &str) -> Result<bool, CliError> {
        if yes {
            return Ok(true);
        }
        let answer = self.line(&format!("{prompt} [y/N]"), flag)?;
        Ok(matches!(answer.to_ascii_lowercase().as_str(), "y" | "yes"))
    }
}

/// Where the person's configuration is, refused when it lies inside the
/// current folder or a repository the folder is.
///
/// **Judgment**: the current folder counts unless it is the home or holds it, a
/// folder no session works, so `oath setup` run at the home writes
/// `~/.config/oath`; a repository the folder is in counts wherever it is, the
/// home among them.
fn person_directory() -> Result<PathBuf, CliError> {
    let directories = oath_runtime::extensions::ExtensionDirectories::host();
    let dir = directories.user.ok_or_else(|| {
        CliError::Usage(
            "no configuration directory: neither XDG_CONFIG_HOME nor HOME is set".to_owned(),
        )
    })?;
    let cwd = std::env::current_dir()
        .and_then(std::fs::canonicalize)
        .map_err(|e| CliError::Usage(format!("the current folder cannot be read: {e}")))?;
    let resolved = resolved(&dir);
    let home = std::env::var_os("HOME").map(|h| resolved_path(Path::new(&h)));
    let holds_home = home.as_ref().is_some_and(|home| home.starts_with(&cwd));
    if resolved.starts_with(&cwd) && !holds_home {
        return Err(CliError::Usage(format!(
            "{} lies inside the current folder, {}: oath setup writes your own configuration \
             and never a project's. Run it from another folder, or set XDG_CONFIG_HOME outside \
             this one",
            dir.display(),
            cwd.display()
        )));
    }
    if let Some(repository) = cwd
        .ancestors()
        .find(|a| std::fs::symlink_metadata(a.join(".git")).is_ok() && resolved.starts_with(a))
    {
        return Err(CliError::Usage(format!(
            "{} lies inside the repository at {}: oath setup writes your own configuration \
             and never a project's. Set XDG_CONFIG_HOME outside it",
            dir.display(),
            repository.display()
        )));
    }
    Ok(dir)
}

/// `path` with its links resolved, as far as it exists.
fn resolved(path: &Path) -> PathBuf {
    resolved_path(path)
}

fn resolved_path(path: &Path) -> PathBuf {
    let mut rest = Vec::new();
    let mut at = path.to_path_buf();
    loop {
        if let Ok(found) = std::fs::canonicalize(&at) {
            let mut out = found;
            for part in rest.iter().rev() {
                out.push(part);
            }
            return out;
        }
        match (at.parent(), at.file_name()) {
            (Some(parent), Some(name)) => {
                rest.push(name.to_owned());
                at = parent.to_path_buf();
            }
            _ => return path.to_path_buf(),
        }
    }
}

/// A file's text, `None` when absent; one that cannot be read is refused.
fn existing(path: &Path) -> Result<Option<String>, CliError> {
    match std::fs::read_to_string(path) {
        Ok(text) => Ok(Some(text)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(CliError::Usage(format!(
            "{} cannot be read, and is not written over: {e}",
            path.display()
        ))),
    }
}

/// Everything one run of the flow decided.
struct Plan {
    kind: Kind,
    deployment: String,
    endpoint: Option<String>,
    key: Option<Secret>,
    account: Option<String>,
    local_network: bool,
    draft: Draft,
}

/// `oath setup`.
pub(crate) fn setup(cli: &crate::Cli, args: &SetupArgs) -> Result<(), CliError> {
    // Where it would write is judged before anything is asked.
    person_directory()?;
    let plan = decide(args.provider, args.model.as_deref(), &args.answers)?;
    let written = write(&plan, &args.answers)?;
    if !written {
        return Ok(());
    }
    verify(cli, &plan)
}

/// `oath model add`.
pub(crate) fn add(args: &AddArgs) -> Result<(), CliError> {
    person_directory()?;
    let plan = decide(Some(args.provider), Some(&args.model), &args.answers)?;
    if write(&plan, &args.answers)? {
        println!(
            "Probe it with `oath model probe {}`; a running daemon reads it when it next starts.",
            plan.deployment
        );
    }
    Ok(())
}

fn decide(kind: Option<Kind>, model: Option<&str>, answers: &Answers) -> Result<Plan, CliError> {
    let asker = Asker {
        closed: if answers.key_stdin {
            Some("standard input holds the key")
        } else if answers.yes {
            Some("--yes asks nothing")
        } else {
            None
        },
    };
    let kind = match kind {
        Some(kind) => kind,
        None => {
            if asker.closed.is_none() {
                println!("Which provider?");
                for (n, kind) in Kind::ALL.iter().enumerate() {
                    println!("  {}) {}", n + 1, kind.shown());
                }
            }
            let answer = asker.line("Provider (1 to 4)", "--provider")?;
            answer
                .parse::<usize>()
                .ok()
                .and_then(|n| n.checked_sub(1))
                .and_then(|n| Kind::ALL.get(n).copied())
                .ok_or_else(|| CliError::Usage(format!("{answer:?} is not one of 1 to 4")))?
        }
    };
    let deployment = match &answers.deployment {
        Some(name) => name.clone(),
        None if asker.closed.is_some() => kind.default_name().to_owned(),
        None => {
            let answer = asker.line(
                &format!("Deployment name [{}]", kind.default_name()),
                "--deployment",
            )?;
            if answer.is_empty() {
                kind.default_name().to_owned()
            } else {
                answer
            }
        }
    };
    // Its binding is named after it, so it takes a binding's name.
    if !oath_runtime::first_run::valid_binding_name(&deployment) {
        return Err(CliError::Usage(format!(
            "{deployment:?} is not a deployment's name here: lowercase letters, digits and \
             single hyphens"
        )));
    }

    let mut endpoint = answers.endpoint.clone();
    let mut key = None;
    let mut account = None;
    let mut local_network = answers.local_network;
    match kind {
        Kind::Anthropic | Kind::Openai => {
            key = Some(Secret::new(if answers.key_stdin {
                crate::keys::key_from_stdin()?
            } else if answers.yes {
                return Err(CliError::Usage(
                    "the API key is not known: give it on standard input with --key-stdin"
                        .to_owned(),
                ));
            } else {
                crate::keys::read_secret(&format!("{} (not shown): ", kind.shown()))?
            }));
        }
        Kind::Compatible => {
            let given = match endpoint.take() {
                Some(given) => given,
                None => asker.line(
                    "Endpoint (for example http://127.0.0.1:11434)",
                    "--endpoint",
                )?,
            };
            let url = chat_completions(&given)?;
            if plain_http_off_loopback(&url) && !local_network {
                local_network = asker.confirm(
                    "Is it on this host's network (plain HTTP is confined to it)?",
                    false,
                    "--local-network",
                )?;
            }
            endpoint = Some(url);
            let needs_key = if answers.key_stdin {
                true
            } else if answers.no_key || answers.yes {
                false
            } else {
                asker.confirm("Does it need a key?", false, "--key-stdin or --no-key")?
            };
            if needs_key {
                key = Some(Secret::new(if answers.key_stdin {
                    crate::keys::key_from_stdin()?
                } else {
                    crate::keys::read_secret("Its key (not shown): ")?
                }));
            }
        }
        Kind::Chatgpt => {
            let name = answers
                .account
                .clone()
                .unwrap_or_else(|| crate::accounts::DEFAULT_ACCOUNT.to_owned());
            if crate::accounts::signed_in(&name) {
                println!("ChatGPT account {name} is signed in here; its plan is used.");
            } else {
                crate::accounts::login(&name, answers.no_browser, crate::accounts::Store::Keyring)?;
            }
            endpoint = Some(crate::accounts::plan_issuer().responses_endpoint());
            account = Some(name);
        }
    }

    // The model: the endpoint's own listing, and the catalog's entries for
    // the provider.
    let listed = listing(
        kind,
        endpoint.as_deref(),
        key.as_ref(),
        account.as_deref(),
        local_network,
    );
    let now = oath_core::time::Clock::now(&oath_core::time::SystemClock);
    let candidates = candidates(kind, &listed, now);
    let model = match model {
        Some(model) => model.to_owned(),
        None => {
            if asker.closed.is_none() && !candidates.is_empty() {
                println!("Which model?");
                for (n, (id, note)) in candidates.iter().enumerate() {
                    println!("  {}) {id}{note}", n + 1);
                }
            }
            let answer = asker.line("Model (a number, or its name)", "--model")?;
            match answer.parse::<usize>().ok().and_then(|n| n.checked_sub(1)) {
                Some(n) => candidates
                    .get(n)
                    .map(|(id, _)| id.clone())
                    .ok_or_else(|| CliError::Usage(format!("{answer:?} is not on the list")))?,
                None if answer.is_empty() => {
                    return Err(CliError::Usage("no model was named".to_owned()));
                }
                None => answer,
            }
        }
    };
    let found = listed
        .as_ref()
        .ok()
        .and_then(|l| l.iter().find(|m| m.id == model));
    let mut draft = discovery::draft(kind.provider(), &model, found, now);
    for note in draft.notes() {
        println!("  {note}");
    }
    if let Some(limit) = answers.context_limit {
        draft.context_limit = Some(limit);
    }
    if let Some(limit) = answers.output_limit {
        draft.output_limit = Some(limit);
    }
    for (key_name, flag) in [
        ("context_limit", "--context-limit"),
        ("output_limit", "--output-limit"),
    ] {
        let slot = if key_name == "context_limit" {
            &mut draft.context_limit
        } else {
            &mut draft.output_limit
        };
        if slot.is_none() {
            let answer = asker.line(&format!("The model's {key_name}, in tokens"), flag)?;
            *slot = Some(
                answer
                    .parse::<u64>()
                    .ok()
                    .filter(|n| *n > 0)
                    .ok_or_else(|| {
                        CliError::Usage(format!("{answer:?} is not a number of tokens"))
                    })?,
            );
        }
    }
    Ok(Plan {
        kind,
        deployment,
        endpoint,
        key,
        account,
        local_network,
        draft,
    })
}

/// A compatible server's Chat Completions URL from what the person gave: a
/// base gains `/v1/chat/completions`, a `/v1` its `/chat/completions`.
fn chat_completions(given: &str) -> Result<String, CliError> {
    let given = given.trim().trim_end_matches('/');
    let base = discovery::origin(given)
        .ok_or_else(|| CliError::Usage(format!("{given:?} is not an http:// or https:// URL")))?;
    let path = &given[base.len()..];
    Ok(if path.ends_with("/chat/completions") {
        given.to_owned()
    } else if path.ends_with("/v1") {
        format!("{given}/chat/completions")
    } else if path.is_empty() {
        format!("{given}/v1/chat/completions")
    } else {
        format!("{given}/chat/completions")
    })
}

/// Whether `url` is plain HTTP to a host that is not loopback.
fn plain_http_off_loopback(url: &str) -> bool {
    let Ok(uri) = url.parse::<http_uri::Uri>() else {
        return false;
    };
    if uri.scheme_str() != Some("http") {
        return false;
    }
    let host = uri
        .host()
        .unwrap_or("")
        .trim_start_matches('[')
        .trim_end_matches(']');
    !(host.eq_ignore_ascii_case("localhost")
        || host
            .parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.is_loopback()))
}

/// A tiny URI reader, since the command line names no HTTP crate.
mod http_uri {
    pub(super) struct Uri {
        scheme: String,
        host: String,
    }

    impl std::str::FromStr for Uri {
        type Err = ();
        fn from_str(s: &str) -> Result<Self, ()> {
            let (scheme, rest) = s.split_once("://").ok_or(())?;
            let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
            let authority = authority.rsplit('@').next().unwrap_or("");
            let host = if authority.starts_with('[') {
                authority
                    .split(']')
                    .next()
                    .map(|h| format!("{h}]"))
                    .unwrap_or_default()
            } else {
                authority.split(':').next().unwrap_or("").to_owned()
            };
            Ok(Self {
                scheme: scheme.to_ascii_lowercase(),
                host,
            })
        }
    }

    impl Uri {
        pub(super) fn scheme_str(&self) -> Option<&str> {
            Some(&self.scheme)
        }

        pub(super) fn host(&self) -> Option<&str> {
            Some(&self.host)
        }
    }
}

/// What the endpoint lists: a plan's models for a plan, else its listing.
/// Why not, where it could not be asked.
fn listing(
    kind: Kind,
    endpoint: Option<&str>,
    key: Option<&Secret>,
    account: Option<&str>,
    local_network: bool,
) -> Result<Vec<Listed>, String> {
    let listed = if kind == Kind::Chatgpt {
        let account = account.unwrap_or(crate::accounts::DEFAULT_ACCOUNT);
        crate::accounts::plan_models(account)
            .map(|models| {
                models
                    .into_iter()
                    .map(|m| Listed {
                        id: m.slug,
                        display_name: Some(m.display_name),
                        context_limit: None,
                        output_limit: None,
                    })
                    .collect()
            })
            .map_err(|e| e.to_string())
    } else {
        let endpoint = endpoint.map_or_else(|| default_endpoint(kind).to_owned(), str::to_owned);
        crate::block_on_multi(async {
            first_run::list_models(kind.provider(), &endpoint, key, local_network)
                .await
                .map_err(|e| CliError::Usage(e.to_string()))
        })
        .map(|listing| listing.models)
        .map_err(|e| e.to_string())
    };
    if let Err(why) = &listed {
        println!("The endpoint's list of models could not be read: {why}");
    }
    listed
}

/// The endpoint a kind's deployment uses when none is named.
const fn default_endpoint(kind: Kind) -> &'static str {
    match kind {
        Kind::Anthropic => oath_runtime::live::DEFAULT_ENDPOINT,
        _ => first_run::OPENAI_ENDPOINT,
    }
}

/// The models offered: those listed that the catalog knows, then the
/// catalog's others, then the rest listed, each with the limits its entry
/// would be written with ([`limits_note`]).
fn candidates(
    kind: Kind,
    listed: &Result<Vec<Listed>, String>,
    now: oath_core::time::Timestamp,
) -> Vec<(String, String)> {
    let listed: &[Listed] = listed.as_deref().unwrap_or(&[]);
    let known = first_run::known_models::of(kind.provider());
    let knows = |id: &str| known.iter().any(|k| k.model == id);
    let mut out: Vec<(String, String)> = Vec::new();
    let mut push = |id: &str, note: String| {
        if !out.iter().any(|(seen, _)| seen == id) {
            out.push((id.to_owned(), note));
        }
    };
    let note = |id: &str| limits_note(kind, id, listed.iter().find(|m| m.id == id), now);
    for model in listed.iter().filter(|m| knows(&m.id)) {
        push(&model.id, note(&model.id));
    }
    // A plan serves what it lists; the catalog's others are offered only
    // where the endpoint could not be asked.
    if kind != Kind::Chatgpt || listed.is_empty() {
        for model in &known {
            push(&model.model, note(&model.model));
        }
    }
    for model in listed {
        push(&model.id, note(&model.id));
    }
    out
}

/// What `id`'s entry would be written with, drafted as the model chosen is
/// ([`discovery::draft`]): its window and its output limit in tokens, each as
/// the endpoint reported it or else as the catalog gives it, and where
/// neither does, that setup asks for it next. Whether the endpoint serves it, and
/// where the numbers came from, close the note.
fn limits_note(
    kind: Kind,
    id: &str,
    found: Option<&Listed>,
    now: oath_core::time::Timestamp,
) -> String {
    let draft = discovery::draft(kind.provider(), id, found, now);
    let from_catalog = |key: &str, n: Option<u64>| n.is_some() && !draft.reported.contains(&key);
    let catalog = from_catalog("context_limit", draft.context_limit)
        || from_catalog("output_limit", draft.output_limit);
    let source = match (draft.reported.is_empty(), catalog, &draft.catalog) {
        (true, true, Some(note)) => format!("; from the catalog, checked {}", note.checked),
        (false, true, Some(note)) => {
            format!(
                "; as reported, the rest from the catalog, checked {}",
                note.checked
            )
        }
        (false, _, _) => "; as reported".to_owned(),
        _ => String::new(),
    };
    let window = draft.context_limit.map_or_else(
        || "window asked next".to_owned(),
        |n| format!("window {} tokens", grouped(n)),
    );
    let output = draft.output_limit.map_or_else(
        || "output asked next".to_owned(),
        |n| format!("output {}", grouped(n)),
    );
    format!(
        "  ({}{window}, {output}{source})",
        if found.is_some() { "served; " } else { "" },
    )
}

/// `n` with its thousands grouped by commas: `400,000`.
fn grouped(n: u64) -> String {
    let digits = n.to_string();
    let mut out = String::with_capacity(digits.len() + digits.len() / 3);
    for (i, c) in digits.chars().enumerate() {
        if i > 0 && (digits.len() - i).is_multiple_of(3) {
            out.push(',');
        }
        out.push(c);
    }
    out
}

/// The changes to one file: its path, its text before and after, and the
/// entries of the same name it replaces.
struct Change {
    path: PathBuf,
    before: Option<String>,
    after: String,
    replaces: Vec<String>,
}

/// Show and, once the person says so, make the plan's changes: the key,
/// then `credentials.toml`, then `models.toml`, the key kept even where
/// neither file changes. Whether to go on to the probe: `false` only when
/// the person said no.
fn write(plan: &Plan, answers: &Answers) -> Result<bool, CliError> {
    let dir = person_directory()?;
    let models_path = dir.join(MODELS_FILE);
    let credentials_path = dir.join(CREDENTIALS_FILE);
    let models_before = existing(&models_path)?;
    let credentials_before = existing(&credentials_path)?;
    // A file that does not parse is never written over.
    let system = oath_runtime::extensions::ExtensionDirectories::host().system;
    if let Some(text) = &models_before {
        first_run::check_models(system.as_deref(), &models_path, text).map_err(|why| {
            CliError::Usage(format!(
                "{} does not parse, so it is not written over: {why}",
                models_path.display()
            ))
        })?;
    }
    if let Some(text) = &credentials_before {
        first_run::check_credentials(&credentials_path, text).map_err(|why| {
            CliError::Usage(format!(
                "{} does not parse, so it is not written over: {why}",
                credentials_path.display()
            ))
        })?;
    }
    let binding = plan.key.is_some() || plan.account.is_some();
    let mut changes = Vec::new();
    if binding {
        changes.push(credentials_change(
            plan,
            &credentials_path,
            credentials_before,
        )?);
    }
    changes.push(models_change(plan, &models_path, models_before)?);
    changes.retain(|c| c.before.as_deref() != Some(c.after.as_str()));
    let asker = Asker {
        closed: if answers.key_stdin {
            Some("standard input holds the key")
        } else if answers.yes {
            Some("--yes asks nothing")
        } else {
            None
        },
    };
    if changes.is_empty() {
        // The files name where the key is kept, never the key, so their
        // saying the same is no reason to drop the key just read: a key
        // rotated or lost is replaced, with the yes a file's change takes.
        let Some(key) = &plan.key else {
            println!("Nothing to change: the files already say this.");
            return Ok(true);
        };
        println!(
            "The files already say this; the key given replaces any kept for {}.",
            plan.deployment
        );
        if !asker.confirm(
            &format!("Keep this key for {}?", plan.deployment),
            answers.yes,
            "--yes",
        )? {
            println!("Nothing was written.");
            return Ok(false);
        }
        crate::keys::keep(
            &plan.deployment,
            first_run::KEYRING_SERVICE,
            &plan.deployment,
            key,
        )?;
        return Ok(true);
    }
    // What the files would say is read by the host's own reader first.
    for change in &changes {
        let checked = if change.path == models_path {
            first_run::check_models(system.as_deref(), &change.path, &change.after)
        } else {
            first_run::check_credentials(&change.path, &change.after)
        };
        checked.map_err(|why| {
            CliError::Usage(format!(
                "the drafted {} would not be read: {why}",
                change.path.display()
            ))
        })?;
    }
    for change in &changes {
        println!("{}", change.path.display());
        for line in difference(change.before.as_deref().unwrap_or(""), &change.after) {
            println!("{line}");
        }
    }
    let replaces: Vec<&String> = changes.iter().flat_map(|c| &c.replaces).collect();
    if !replaces.is_empty() && !answers.replace {
        let named = replaces
            .iter()
            .map(|s| s.as_str())
            .collect::<Vec<_>>()
            .join(", ");
        let replace = asker.closed.is_none()
            && asker.confirm(&format!("Replace {named}?"), false, "--replace")?;
        if !replace {
            return Err(CliError::Usage(format!(
                "{named} already exists and is not replaced: say --replace, or choose another \
                 --deployment"
            )));
        }
    }
    if !asker.confirm("Write these changes?", answers.yes, "--yes")? {
        println!("Nothing was written.");
        return Ok(false);
    }
    if let Some(key) = &plan.key {
        crate::keys::keep(
            &plan.deployment,
            first_run::KEYRING_SERVICE,
            &plan.deployment,
            key,
        )?;
    }
    for change in &changes {
        write_whole(&change.path, &change.after)?;
        println!("Wrote {}.", change.path.display());
    }
    Ok(true)
}

/// A person's file, opened for editing, a new one starting at schema 1.
fn document(before: Option<&str>, path: &Path) -> Result<toml_edit::DocumentMut, CliError> {
    let text = before.unwrap_or("schema_version = 1\n");
    text.parse::<toml_edit::DocumentMut>().map_err(|e| {
        CliError::Usage(format!(
            "{} does not parse, so it is not written over: {e}",
            path.display()
        ))
    })
}

/// The table `section.name` of `doc`, set to `entry`; `section.name` named
/// in `replaces` when it held something else.
fn set_entry(
    doc: &mut toml_edit::DocumentMut,
    section: &str,
    name: &str,
    mut entry: toml_edit::Table,
    replaces: &mut Vec<String>,
) {
    let top = doc.entry(section).or_insert_with(|| {
        let mut table = toml_edit::Table::new();
        table.set_implicit(true);
        toml_edit::Item::Table(table)
    });
    let Some(top) = top.as_table_mut() else {
        return;
    };
    if let Some(old) = top.get(name) {
        let same = old.as_table().is_some_and(|old| {
            old.iter()
                .map(|(k, v)| (k.to_owned(), v.to_string().trim().to_owned()))
                .collect::<Vec<_>>()
                == entry
                    .iter()
                    .map(|(k, v)| (k.to_owned(), v.to_string().trim().to_owned()))
                    .collect::<Vec<_>>()
        });
        if same {
            return;
        }
        replaces.push(format!("[{section}.{}]", discovery::key(name)));
        if let Some(decor) = old.as_table().map(|t| t.decor().clone()) {
            *entry.decor_mut() = decor;
        }
    }
    top.insert(name, toml_edit::Item::Table(entry));
}

fn models_change(plan: &Plan, path: &Path, before: Option<String>) -> Result<Change, CliError> {
    let mut doc = document(before.as_deref(), path)?;
    let mut replaces = Vec::new();
    let draft = &plan.draft;
    let mut model = toml_edit::Table::new();
    let notes: String = draft.notes().iter().map(|n| format!("# {n}\n")).collect();
    model.decor_mut().set_prefix(format!("\n{notes}"));
    model["family"] = toml_edit::value(draft.family.as_str());
    model["version"] = toml_edit::value(draft.version.as_str());
    for (name, value) in [
        ("context_limit", draft.context_limit),
        ("output_limit", draft.output_limit),
    ] {
        if let Some(value) = value.and_then(|n| i64::try_from(n).ok()) {
            model[name] = toml_edit::value(value);
        }
    }
    if let Some(modalities) = &draft.modalities {
        let mut list = toml_edit::Array::new();
        for modality in modalities {
            if let Some(name) = serde_json::to_value(modality)
                .ok()
                .and_then(|v| v.as_str().map(str::to_owned))
            {
                list.push(name);
            }
        }
        model["modalities"] = toml_edit::value(list);
    }
    if let Some(tools) = draft.tools {
        model["tools"] = toml_edit::value(tools);
    }
    if let Some(structured) = draft.structured_output {
        model["structured_output"] = toml_edit::value(structured);
    }
    if let Some(edge) = draft.image_long_edge {
        model["image_long_edge"] = toml_edit::value(i64::from(edge));
    }
    set_entry(&mut doc, "models", &draft.name, model, &mut replaces);

    let mut deployment = toml_edit::Table::new();
    deployment.decor_mut().set_prefix("\n");
    deployment["model"] = toml_edit::value(draft.name.as_str());
    deployment["provider"] = toml_edit::value(plan.kind.provider().config_name());
    deployment["provider_model"] = toml_edit::value(draft.provider_model.as_str());
    if let Some(endpoint) = &plan.endpoint {
        deployment["endpoint"] = toml_edit::value(endpoint.as_str());
    }
    if plan.key.is_some() || plan.account.is_some() {
        deployment["credential"] = toml_edit::value(plan.deployment.as_str());
    }
    if plan.local_network {
        deployment["local_network"] = toml_edit::value(true);
    }
    set_entry(
        &mut doc,
        "deployments",
        &plan.deployment,
        deployment,
        &mut replaces,
    );
    Ok(Change {
        path: path.to_owned(),
        before,
        after: doc.to_string(),
        replaces,
    })
}

fn credentials_change(
    plan: &Plan,
    path: &Path,
    before: Option<String>,
) -> Result<Change, CliError> {
    let mut doc = document(before.as_deref(), path)?;
    let mut replaces = Vec::new();
    let mut binding = toml_edit::Table::new();
    binding.decor_mut().set_prefix("\n");
    binding["deployment"] = toml_edit::value(plan.deployment.as_str());
    if let Some(account) = &plan.account {
        binding["type"] = toml_edit::value("SUBSCRIPTION");
        binding["account"] = toml_edit::value(account.as_str());
    } else {
        let mut keyring = toml_edit::InlineTable::new();
        keyring.insert("service", first_run::KEYRING_SERVICE.into());
        keyring.insert("account", plan.deployment.as_str().into());
        binding["keyring"] = toml_edit::value(keyring);
    }
    set_entry(
        &mut doc,
        "credentials",
        &plan.deployment,
        binding,
        &mut replaces,
    );
    Ok(Change {
        path: path.to_owned(),
        before,
        after: doc.to_string(),
        replaces,
    })
}

/// The lines that differ between `before` and `after`, `-` and `+` each,
/// around what they share at their start and end.
fn difference(before: &str, after: &str) -> Vec<String> {
    let old: Vec<&str> = before.lines().collect();
    let new: Vec<&str> = after.lines().collect();
    let start = old.iter().zip(&new).take_while(|(a, b)| a == b).count();
    let end = old[start..]
        .iter()
        .rev()
        .zip(new[start..].iter().rev())
        .take_while(|(a, b)| a == b)
        .count();
    let mut out = Vec::new();
    for line in &old[start..old.len() - end] {
        out.push(format!("- {line}"));
    }
    for line in &new[start..new.len() - end] {
        out.push(format!("+ {line}"));
    }
    out
}

/// Write `text` to `path` whole: a `0600` temporary beside it, synced and
/// renamed, in a directory made `0700` where it is absent.
fn write_whole(path: &Path, text: &str) -> Result<(), CliError> {
    use std::os::unix::fs::{DirBuilderExt as _, OpenOptionsExt as _};
    let failed = |e: std::io::Error| CliError::Io {
        what: format!("writing {}", path.display()),
        source: e,
    };
    let dir = path
        .parent()
        .ok_or_else(|| CliError::Usage(format!("{} has no folder", path.display())))?;
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dir)
        .map_err(failed)?;
    let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("file");
    let temporary = dir.join(format!(".{name}.{}.partial", std::process::id()));
    let _ = std::fs::remove_file(&temporary);
    let written = std::fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(&temporary)
        .and_then(|mut file| {
            file.write_all(text.as_bytes())?;
            file.sync_all()
        })
        .and_then(|()| std::fs::rename(&temporary, path))
        .and_then(|()| std::fs::File::open(dir)?.sync_all());
    if let Err(e) = written {
        let _ = std::fs::remove_file(&temporary);
        return Err(failed(e));
    }
    Ok(())
}

/// Probe the new deployment, show what it found and the text it answered.
fn verify(cli: &crate::Cli, plan: &Plan) -> Result<(), CliError> {
    let endpoint = plan
        .endpoint
        .clone()
        .unwrap_or_else(|| default_endpoint(plan.kind).to_owned());
    // The probe is a host of its own on the store a serving daemon writes,
    // and that daemon read its deployments at its start, so it cannot
    // probe this one for setup either: nothing is sent, and the person is
    // told what was not done and how to do it. A probe through the daemon
    // needs a request the protocol does not have.
    if let Err(CliError::DaemonIsServing { endpoint: serving }) =
        crate::refuse_if_a_daemon_is_serving(cli)
    {
        return Err(CliError::Usage(format!(
            "the files are written, and {deployment} is not yet verified: a daemon serves \
             this data directory at {serving}, and setup cannot probe beside it. Stop it with \
             `oath daemon stop`, then run `oath model probe {deployment}`; the daemon reads \
             the new deployment when it next starts, as `oath` starts it",
            deployment = plan.deployment
        )));
    }
    println!("Probing {}...", plan.deployment);
    let probed = crate::probe_configured(cli, &plan.deployment).map_err(|error| match error {
        CliError::Runtime(error) => CliError::Usage(first_run::probe_failure(
            &error,
            &plan.deployment,
            &plan.draft.provider_model,
            &endpoint,
        )),
        other => other,
    })?;
    crate::print_probe(&probed);
    if let Some(answer) = probed
        .report
        .checks
        .iter()
        .find(|check| check.name == "basic")
    {
        println!(
            "{} answered: {}",
            plan.deployment,
            answer.detail.trim_start_matches("answered ")
        );
    }
    println!(
        "Set up. Run `oath` in a folder to start a session there, routed to {}.",
        plan.deployment
    );
    Ok(())
}

/// `oath model discover`: drafts for what a deployment's endpoint, or a
/// compatible server, serves; printed, or offered to models.toml.
pub(crate) fn discover(args: &DiscoverArgs) -> Result<(), CliError> {
    let directories = oath_runtime::extensions::ExtensionDirectories::host();
    let target =
        first_run::discovery_target(&directories, &args.target).map_err(CliError::Usage)?;
    let key = match &target.binding {
        Some((name, sources)) => Some(first_run::resolve_key(name, sources).map_err(|e| {
            CliError::Usage(format!("the listing needs the deployment's key: {e}"))
        })?),
        None => None,
    };
    let listing = crate::block_on_multi(async {
        first_run::list_models(
            target.provider,
            &target.endpoint,
            key.as_ref(),
            target.local_network,
        )
        .await
        .map_err(|e| CliError::Usage(e.to_string()))
    })?;
    drop(key);
    let now = oath_core::time::Clock::now(&oath_core::time::SystemClock);
    let drafts: Vec<Draft> = listing
        .models
        .iter()
        .map(|listed| discovery::draft(target.provider, &listed.id, Some(listed), now))
        .collect();
    if drafts.is_empty() {
        println!("{} lists no models.", target.endpoint);
        return Ok(());
    }
    let text: String = drafts
        .iter()
        .map(|d| format!("{}\n", d.to_toml()))
        .collect();
    if !args.write {
        print!("{text}");
        return Ok(());
    }
    let dir = person_directory()?;
    let path = dir.join(MODELS_FILE);
    let before = existing(&path)?;
    let system = directories.system;
    if let Some(text) = &before {
        first_run::check_models(system.as_deref(), &path, text).map_err(|why| {
            CliError::Usage(format!(
                "{} does not parse, so it is not written over: {why}",
                path.display()
            ))
        })?;
    }
    let mut after = before
        .clone()
        .unwrap_or_else(|| "schema_version = 1\n".to_owned());
    let mut added = 0;
    for draft in &drafts {
        let present = after
            .parse::<toml_edit::DocumentMut>()
            .ok()
            .is_some_and(|doc| doc.get("models").and_then(|m| m.get(&draft.name)).is_some());
        if present {
            println!(
                "[models.{}] is already declared; its draft is left out.",
                discovery::key(&draft.name)
            );
            continue;
        }
        after.push('\n');
        after.push_str(&draft.to_toml());
        added += 1;
    }
    if added == 0 {
        println!("Nothing to add.");
        return Ok(());
    }
    println!("{}", path.display());
    for line in difference(before.as_deref().unwrap_or(""), &after) {
        println!("{line}");
    }
    if drafts.iter().any(|d| !d.complete()) {
        println!(
            "A draft without a limit is refused by the host until the limit is filled in: \
             each is marked `<required>`."
        );
    }
    let asker = Asker {
        closed: args.yes.then_some("--yes asks nothing"),
    };
    if !asker.confirm("Write these changes?", args.yes, "--yes")? {
        println!("Nothing was written.");
        return Ok(());
    }
    write_whole(&path, &after)?;
    println!("Wrote {}.", path.display());
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    // Every model setup offers says the limits its entry would be written
    // with, never only where they come from: the catalog's numbers for a
    // model it knows, the endpoint's for one it served, and "asked next"
    // for a limit neither gives.
    #[test]
    fn every_model_offered_says_the_limits_it_would_be_written_with() {
        let now = oath_core::time::Clock::now(&oath_core::time::SystemClock);
        let known = first_run::known_models::of(Kind::Openai.provider());
        let offered = candidates(Kind::Openai, &Err("not asked".to_owned()), now);
        assert_eq!(offered.len(), known.len(), "{offered:?}");
        for (model, (id, note)) in known.iter().zip(&offered) {
            assert_eq!(&model.model, id);
            assert!(
                note.contains(&format!("window {} tokens", grouped(model.context_limit))),
                "{note}"
            );
            assert!(
                note.contains(&format!("output {}", grouped(model.output_limit))),
                "{note}"
            );
            assert!(
                note.contains(&format!("from the catalog, checked {}", model.checked)),
                "{note}"
            );
            assert!(!note.contains("served"), "{note}");
        }
        let served = |id: &str, context_limit, output_limit| Listed {
            id: id.to_owned(),
            display_name: None,
            context_limit,
            output_limit,
        };
        let listed = Ok(vec![
            served("unlisted-reported", Some(131_072), None),
            served("unlisted-silent", None, None),
        ]);
        let offered = candidates(Kind::Compatible, &listed, now);
        let note = |id: &str| {
            offered
                .iter()
                .find(|(m, _)| m == id)
                .map(|(_, n)| n.clone())
                .unwrap()
        };
        assert_eq!(
            note("unlisted-reported"),
            "  (served; window 131,072 tokens, output asked next; as reported)"
        );
        assert_eq!(
            note("unlisted-silent"),
            "  (served; window asked next, output asked next)"
        );
    }

    #[test]
    fn thousands_are_grouped_by_commas() {
        assert_eq!(grouped(0), "0");
        assert_eq!(grouped(999), "999");
        assert_eq!(grouped(1_000), "1,000");
        assert_eq!(grouped(131_072), "131,072");
        assert_eq!(grouped(1_000_000), "1,000,000");
    }

    // The four kinds are listed in alphabetical order of the name shown, so no
    // provider is ranked.
    #[test]
    fn the_kinds_are_listed_in_alphabetical_order_of_their_names() {
        let shown: Vec<&str> = Kind::ALL.iter().map(|k| k.shown()).collect();
        let mut sorted = shown.clone();
        sorted.sort_unstable();
        assert_eq!(shown, sorted);
        assert_eq!(Kind::ALL.len(), Kind::value_variants().len());
    }

    #[test]
    fn a_servers_base_names_its_chat_completions() {
        assert_eq!(
            chat_completions("http://127.0.0.1:11434").unwrap(),
            "http://127.0.0.1:11434/v1/chat/completions"
        );
        assert_eq!(
            chat_completions("http://127.0.0.1:8080/v1/").unwrap(),
            "http://127.0.0.1:8080/v1/chat/completions"
        );
        assert_eq!(
            chat_completions("https://openrouter.ai/api/v1/chat/completions").unwrap(),
            "https://openrouter.ai/api/v1/chat/completions"
        );
        assert!(chat_completions("file:///x").is_err());
        assert!(plain_http_off_loopback(
            "http://192.168.1.5:8080/v1/chat/completions"
        ));
        assert!(!plain_http_off_loopback(
            "http://127.0.0.1:8080/v1/chat/completions"
        ));
        assert!(!plain_http_off_loopback("https://example.com/v1"));
    }

    #[test]
    fn a_difference_shows_what_changed_around_what_stayed() {
        assert_eq!(difference("a\nb\nc\n", "a\nx\nc\n"), ["- b", "+ x"]);
        assert_eq!(difference("", "a\n"), ["+ a"]);
    }
}

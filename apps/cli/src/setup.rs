//! A person's first run, equal for every provider: `oath setup`, and `oath
//! model add` and `oath model discover`, which draft the same way.
//!
//! One flow and one table of the four kinds ([`Kind`]), driven by the same
//! code: the kind, from a list in alphabetical order of the name shown, so
//! no provider is ranked; the deployment's name; the credential, by the kind
//! (for Anthropic, a key or one of the ways with none, [`access`]; where the
//! provider has an address of its own, whether it is reached at another; a key
//! typed with the echo off or read from standard input; the ChatGPT sign-in
//! `oath model login` runs, under the name the person gives it; or a server's
//! endpoint and whether it needs a key); the model, from the endpoint's own
//! listing and the catalog of well-known models, as a draft; every other
//! setting, as a list to look through or pass ([`options`]); then what will be
//! written, shown as a difference and asked about. With every answer given as
//! a flag it asks nothing.
//!
//! **Nothing is left for a person to have heard of.** What setup writes from a
//! flag it asks for too, and what no question asks is on the list, which a test
//! holds to the readers' own keys ([`oath_runtime::options`]). An answer that
//! is not one is asked again with why, never the end of the run.
//!
//! `oath model add` runs the same flow for a second deployment ([`Flow`]):
//! its kind and model may be left out to be asked, as setup asks them; its
//! name is asked after the model, the kind's own while no file has it and
//! else derived from the model ([`offered_name`]), so a second deployment
//! never clashes with the first by default; a key already kept for a
//! deployment of the same provider at the same address is offered rather
//! than asked for again ([`kept`]); and its list is the deployment's and
//! routing's settings, not the machine's.
//!
//! `oath setup --settings`, which the first question offers once there is a
//! deployment, is the list alone.
//!
//! Last, where an agent program oath knows is installed and not set up, it is
//! offered as a worker ([`programs`]), as `oath agents add` sets one up.
//!
//! For an Anthropic deployment with no key ([`Workload`]) the binding written
//! is a `CLOUD_IDENTITY`, and the models offered are the catalog's, since
//! asking the endpoint would spend an identity token that is exchanged once,
//! before the binding that keeps what it buys is written.
//!
//! It writes the person's `models.toml`, `credentials.toml` and `config.toml` in
//! `$XDG_CONFIG_HOME/oath`, never `/etc/oath` and never a project's,
//! refusing when that directory lies inside the current folder or a
//! repository it is in. A file that exists is read first, and one that does
//! not parse is refused, never written over; an entry of the same name is
//! replaced only when the person says so, keeping what they set of it that
//! still holds. The key is stored first, so a file never names a binding with
//! no material, then `credentials.toml`, `models.toml` and `config.toml`,
//! each parsed with the host's own reader, written whole beside itself and
//! renamed, none if one changed since it was read. `oath setup` then probes the deployment and
//! shows what it answered; a probe that fails leaves the files and says why
//! with the next step, exiting non-zero. Nothing here records an event.

use std::io::{BufRead as _, Write as _};
use std::path::{Path, PathBuf};

use clap::ValueEnum;

use oath_runtime::first_run::{
    self, CONFIG_FILE, CREDENTIALS_FILE, Draft, FoundIn, KeptKey, Listed, MODELS_FILE,
    ProviderKind, Secret, discovery,
};

use oath_runtime::options::grouped;

use crate::CliError;

mod access;
mod browsing;
mod clouds;
mod options;
pub(crate) mod programs;
mod searching;

/// What a person sets up: the five kinds, equal.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub(crate) enum Kind {
    /// Anthropic, by an API key or, with the flags below, with none.
    Anthropic,
    /// A ChatGPT plan, signed in with `oath model login`.
    Chatgpt,
    /// Google's Gemini models, by an API key.
    Google,
    /// An OpenAI API key.
    Openai,
    /// Any server speaking OpenAI's Chat Completions: Ollama, llama.cpp,
    /// vLLM, OpenRouter and the like.
    Compatible,
}

impl Kind {
    /// Every kind, in alphabetical order of the name shown.
    pub(crate) const ALL: [Self; 5] = [
        Self::Anthropic,
        Self::Chatgpt,
        Self::Google,
        Self::Openai,
        Self::Compatible,
    ];

    /// Its line in the list: its name, and what it covers where the name
    /// does not say.
    pub(crate) const fn listed(self) -> &'static str {
        match self {
            Self::Anthropic => {
                "Anthropic: an API key, a browser sign-in, or this machine's own identity"
            }
            Self::Chatgpt => "ChatGPT plan: your account, signed in with your browser",
            Self::Google => {
                "Google Gemini API key (a Google AI plan works through Antigravity, set up after)"
            }
            Self::Openai => "OpenAI API key",
            Self::Compatible => {
                "OpenAI-compatible server: Ollama, llama.cpp, vLLM, OpenRouter and the like"
            }
        }
    }

    /// The name a person is shown.
    pub(crate) const fn shown(self) -> &'static str {
        match self {
            Self::Anthropic => "Anthropic API key",
            Self::Chatgpt => "ChatGPT plan",
            Self::Google => "Google Gemini API key",
            Self::Openai => "OpenAI API key",
            Self::Compatible => "OpenAI-compatible server",
        }
    }

    /// The deployment's name when the person gives none.
    pub(crate) const fn default_name(self) -> &'static str {
        match self {
            Self::Anthropic => "anthropic",
            Self::Chatgpt => "chatgpt",
            Self::Google => "google",
            Self::Openai => "openai",
            Self::Compatible => "compatible",
        }
    }

    /// The provider whose wire it speaks; a plan's is OpenAI's.
    pub(crate) const fn provider(self) -> ProviderKind {
        match self {
            Self::Anthropic => ProviderKind::Anthropic,
            Self::Chatgpt | Self::Openai => ProviderKind::Openai,
            Self::Google => ProviderKind::Google,
            Self::Compatible => ProviderKind::OpenaiCompatible,
        }
    }
}

/// The answers setup asks for, each a flag.
#[derive(Debug, Default, clap::Args)]
pub(crate) struct Answers {
    /// The deployment's name; the kind's own by default, and for `oath
    /// model add` where a deployment already has that one, the kind's and
    /// the model's joined by a hyphen.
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

    /// Any other setting, as the list setup shows names it and as you would
    /// type it there, `-` for its default: `--set turn.reasoning=high`,
    /// `--set deployment.timeout_seconds=900`. Repeat for each.
    #[arg(long, value_name = "SETTING=VALUE")]
    pub(crate) set: Vec<String>,

    #[command(flatten)]
    pub(crate) workload: Workload,
}

/// A deployment's access with no key: workload identity federation, a program that prints an
/// access token, or a cloud's own credentials.
#[derive(Debug, Clone, Default, clap::Args)]
#[command(next_help_heading = "With no API key")]
pub(crate) struct Workload {
    /// Workload identity federation: your Anthropic organization's id.
    #[arg(long, value_name = "UUID", requires = "rule")]
    pub(crate) organization: Option<String>,

    /// The federation rule, `fdrl_...`.
    #[arg(long, value_name = "ID", requires = "organization")]
    pub(crate) rule: Option<String>,

    /// The rule's service account, `svac_...`, the rule deciding without it; or OpenAI's.
    #[arg(long, value_name = "ID")]
    pub(crate) service_account: Option<String>,

    /// The workspace, `wrkspc_...`: where the rule covers more than one, or for Claude
    /// Platform on AWS.
    #[arg(long, value_name = "ID")]
    pub(crate) workspace: Option<String>,

    /// Workload identity federation at OpenAI: the identity provider set up there.
    #[arg(long, value_name = "ID", requires = "service_account",
          conflicts_with_all = ["organization", "rule", "workspace"])]
    pub(crate) identity_provider: Option<String>,

    /// Google's own credentials, for a model on Google Cloud: `default`, what `gcloud auth
    /// application-default login` keeps; `machine`, this machine's own there; or a file's path.
    #[arg(long, value_name = "WHICH", conflicts_with_all = ["organization", "rule",
          "workspace", "service_account", "identity_provider", "identity_token_file"])]
    pub(crate) google_credentials: Option<String>,

    /// The service account Google's credentials stand in for, by its address.
    #[arg(long, value_name = "ADDRESS", requires = "google_credentials")]
    pub(crate) impersonate: Option<String>,

    /// The file your platform keeps the identity token in.
    #[arg(long, value_name = "PATH")]
    pub(crate) identity_token_file: Option<String>,

    /// A variable the program below needs, by name; repeat for each.
    #[arg(long, value_name = "NAME")]
    pub(crate) keep_variable: Vec<String>,

    /// The program that prints the identity token, and its arguments: the
    /// last flag, since everything after it is the program's.
    #[arg(long, value_name = "PROGRAM", num_args = 1.., allow_hyphen_values = true,
          conflicts_with = "identity_token_file")]
    pub(crate) identity_token_command: Vec<String>,

    /// A program that prints a session of Amazon's, as `aws configure export-credentials
    /// --format process` does, each request signed with it; and its arguments: the last flag,
    /// as the one above.
    #[arg(long, value_name = "PROGRAM", num_args = 1.., allow_hyphen_values = true,
          conflicts_with_all = ["organization", "rule", "service_account",
                                "identity_provider", "google_credentials", "identity_token_file",
                                "identity_token_command"])]
    pub(crate) aws_credentials_command: Vec<String>,

    /// Instead of federation, a program that prints an access token, and its
    /// arguments: the last flag, as the one above.
    #[arg(long, value_name = "PROGRAM", num_args = 1.., allow_hyphen_values = true,
          conflicts_with_all = ["organization", "rule", "service_account",
                                "identity_provider", "google_credentials", "identity_token_file",
                                "identity_token_command", "aws_credentials_command"])]
    pub(crate) access_token_command: Vec<String>,
}

/// Why access a program prints is not sent to a server on the network by plain HTTP.
const OVER_PLAIN_HTTP: &str = "access a program prints is sent by HTTPS, or to this machine: over \
                               plain HTTP whoever shares the network reads it";

impl Workload {
    /// Whether any of it was given.
    fn given(&self) -> bool {
        self.rule.is_some()
            || self.identity_provider.is_some()
            || self.google_credentials.is_some()
            || !self.aws_credentials_command.is_empty()
            || !self.access_token_command.is_empty()
            || !self.keep_variable.is_empty()
    }

    /// The workspace, where it is one a rule covers.
    const fn of_the_rule(&self) -> &Option<String> {
        if self.rule.is_some() {
            &self.workspace
        } else {
            &None
        }
    }

    /// The binding's keys beside its deployment and its type, in the order
    /// they are written.
    fn entries(&self) -> Vec<(&'static str, toml_edit::Item)> {
        let mut out = Vec::new();
        for (key, value) in [
            ("organization", &self.organization),
            ("rule", &self.rule),
            ("identity_provider", &self.identity_provider),
            ("google_credentials", &self.google_credentials),
            ("impersonate", &self.impersonate),
            ("service_account", &self.service_account),
            // Another's is the deployment's own to say.
            ("workspace", self.of_the_rule()),
            ("identity_token_file", &self.identity_token_file),
        ] {
            if let Some(value) = value {
                out.push((key, toml_edit::value(value.as_str())));
            }
        }
        for (key, words) in [
            ("identity_token_command", &self.identity_token_command),
            ("aws_credentials_command", &self.aws_credentials_command),
            ("access_token_command", &self.access_token_command),
            ("environment_kept", &self.keep_variable),
        ] {
            if !words.is_empty() {
                let words: toml_edit::Array = words.iter().map(String::as_str).collect();
                out.push((key, toml_edit::value(words)));
            }
        }
        out
    }

    /// Why it does not serve `kind`, or the address `endpoint` where one is named.
    fn misplaced(&self, kind: Kind, endpoint: Option<&str>) -> Option<String> {
        use first_run::places::{Cloud, cloud};
        let own = default_endpoint(kind);
        let elsewhere = endpoint.filter(|given| *given != own);
        let theirs = if self.rule.is_some() {
            (
                kind != Kind::Anthropic,
                "Anthropic's federation is for Anthropic's models",
            )
        } else if self.identity_provider.is_some() {
            (
                kind != Kind::Openai,
                "OpenAI's federation is for OpenAI's API",
            )
        } else {
            (false, "")
        };
        if theirs.0 {
            return Some(theirs.1.to_owned());
        }
        if self.rule.is_some() && elsewhere.is_some() {
            return Some(format!(
                "a deployment by a federation is served at {own} alone, so --endpoint names no \
                 other"
            ));
        }
        let regions = oath_runtime::cloud_identity::Endpoints::anthropic().openai;
        if self.identity_provider.is_some()
            && elsewhere.is_some_and(|given| !regions.iter().any(|region| region == given))
        {
            return Some(format!(
                "a deployment by OpenAI's federation is served at {} alone",
                regions.join(", ")
            ));
        }
        if !self.access_token_command.is_empty() && endpoint.is_some_and(plain_http_off_loopback) {
            return Some(OVER_PLAIN_HTTP.to_owned());
        }
        if self.google_credentials.is_some() && endpoint.and_then(cloud) != Some(Cloud::Google) {
            return Some(
                "Google's credentials are for a model on Google Cloud, by its --endpoint"
                    .to_owned(),
            );
        }
        if !self.aws_credentials_command.is_empty()
            && !matches!(endpoint.and_then(cloud), Some(Cloud::Amazon(_)))
        {
            return Some(
                "a session of Amazon's is for a model at one of its addresses, by its --endpoint"
                    .to_owned(),
            );
        }
        if kind == Kind::Chatgpt {
            return Some("a ChatGPT plan is signed in to with your browser".to_owned());
        }
        None
    }

    /// The source a binding of it is read from, for asking a cloud what it serves; none for a
    /// federation, whose identity token may be good once.
    fn asked_with(&self) -> Option<oath_core::inference::CredentialSource> {
        use oath_core::inference::{CredentialSource, GoogleCredentialsFrom, TokenCommand};
        let command = |command: &Vec<String>| TokenCommand {
            command: command.clone(),
            environment_kept: self.keep_variable.clone(),
        };
        if !self.aws_credentials_command.is_empty() {
            return Some(CredentialSource::AwsCommand(command(
                &self.aws_credentials_command,
            )));
        }
        if !self.access_token_command.is_empty() {
            return Some(CredentialSource::AccessCommand(command(
                &self.access_token_command,
            )));
        }
        let from = match self.google_credentials.as_deref()? {
            "default" => GoogleCredentialsFrom::Default,
            "machine" => GoogleCredentialsFrom::Machine,
            path => GoogleCredentialsFrom::File {
                path: path.to_owned(),
            },
        };
        Some(CredentialSource::GoogleCredentials {
            from,
            impersonate: self.impersonate.clone(),
            identity: (!self.identity_token_command.is_empty())
                .then(|| command(&self.identity_token_command)),
        })
    }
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

    /// Set up no provider: only look through and change your settings.
    #[arg(long, conflicts_with_all = ["provider", "model", "deployment", "endpoint",
                                      "key_stdin", "no_key", "account", "organization",
                                      "access_token_command"])]
    pub(crate) settings: bool,

    /// Set up no provider: only choose who searches the web for your agents,
    /// a model, a service with a key of yours, a server of your own or
    /// nobody. With no question: `--set search.by=tavily --key-stdin`.
    #[arg(long, conflicts_with_all = ["provider", "model", "deployment", "endpoint",
                                      "no_key", "account", "organization", "settings",
                                      "access_token_command"])]
    pub(crate) search: bool,

    #[command(flatten)]
    pub(crate) answers: Answers,
}

/// `oath model add`'s arguments.
#[derive(Debug, clap::Args)]
pub(crate) struct AddArgs {
    /// The kind of provider; asked for when left out.
    #[arg(value_enum)]
    pub(crate) provider: Option<Kind>,

    /// The model, by the name its provider serves it by; when left out,
    /// chosen by number or name from what the endpoint serves and the
    /// catalog, each shown with its window and output limit.
    pub(crate) model: Option<String>,

    /// Use the key this binding keeps, as `oath model key status` names
    /// it, rather than asking for one: a key kept for a deployment of the
    /// same provider at the same address.
    #[arg(long, value_name = "BINDING", conflicts_with_all = ["key_stdin", "no_key"])]
    pub(crate) credential: Option<String>,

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
    /// The asker `answers` leave: closed when standard input holds the key
    /// or the person said `--yes`.
    const fn for_answers(answers: &Answers) -> Self {
        Self {
            closed: if answers.key_stdin {
                Some("standard input holds the key")
            } else if answers.yes {
                Some("--yes asks nothing")
            } else {
                None
            },
        }
    }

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

    /// A question asked again, with why, until `read` takes its answer.
    fn until<T>(
        &self,
        prompt: &str,
        flag: &str,
        read: impl Fn(&str) -> Result<T, String>,
    ) -> Result<T, CliError> {
        loop {
            match read(&self.line(prompt, flag)?) {
                Ok(read) => return Ok(read),
                Err(why) => println!("  {why}"),
            }
        }
    }

    /// One of a list of `count` just shown, by its number, from 0; `default`
    /// what Enter takes, where it takes one.
    fn choose(
        &self,
        prompt: &str,
        flag: &str,
        count: usize,
        default: Option<usize>,
    ) -> Result<usize, CliError> {
        let offered = default.map_or_else(String::new, |n| format!(" [{}]", n + 1));
        self.until(
            &format!("{prompt} (1 to {count}){offered}"),
            flag,
            |answer| match default {
                Some(default) if answer.is_empty() => Ok(default),
                _ => numbered(answer, count),
            },
        )
    }

    /// As [`Self::choose`], Enter choosing none.
    fn pick(&self, prompt: &str, flag: &str, count: usize) -> Result<Option<usize>, CliError> {
        self.until(prompt, flag, |answer| {
            if answer.is_empty() {
                return Ok(None);
            }
            numbered(answer, count).map(Some)
        })
    }

    /// A question whose answer is yes unless the person says no.
    fn agree(&self, prompt: &str, flag: &str) -> Result<bool, CliError> {
        let answer = self.line(&format!("{prompt} [Y/n]"), flag)?;
        Ok(matches!(
            answer.to_ascii_lowercase().as_str(),
            "" | "y" | "yes"
        ))
    }
}

/// `answer` as the number of one of `count` listed, from 0.
fn numbered(answer: &str, count: usize) -> Result<usize, String> {
    answer
        .parse::<usize>()
        .ok()
        .and_then(|n| n.checked_sub(1))
        .filter(|n| *n < count)
        .ok_or_else(|| format!("{answer:?} is not one of 1 to {count}"))
}

/// A limit in tokens, its thousands grouped or not.
fn tokens(answer: &str) -> Result<u64, String> {
    answer
        .replace([',', '_'], "")
        .parse::<u64>()
        .ok()
        .filter(|n| *n > 0)
        .ok_or_else(|| format!("{answer:?} is not a number of tokens"))
}

/// Where the person's configuration is, refused when it lies inside the
/// current folder or a repository the folder is.
///
/// The current folder counts unless it is the home or holds it, a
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
    /// A key the person gave, kept for this deployment's own binding.
    key: Option<Secret>,
    /// How it is reached with no key, where it is.
    by: Workload,
    /// The keys of a binding with no key, where the person gave one's flags.
    workload: Vec<(&'static str, toml_edit::Item)>,
    /// The workspace its calls are made in, where its place asks one.
    workspace: Option<String>,
    /// A key already kept for another deployment, which this one's binding
    /// reads (`oath model add`).
    shared: Option<Shared>,
    account: Option<String>,
    local_network: bool,
    draft: Draft,
}

impl Plan {
    /// Whether its deployment has a credential, and so a binding.
    fn has_binding(&self) -> bool {
        self.key.is_some()
            || self.shared.is_some()
            || self.account.is_some()
            || !self.workload.is_empty()
    }
}

/// A key another binding keeps, which the new deployment's own binding
/// reads (`oath model add`): its keyring entry, and its material, read for
/// the endpoint's listing and, where it was found in the other binding's
/// protected file, copied into the new binding's own
/// ([`first_run::KeptKey`]'s judgment).
struct Shared {
    kept: KeptKey,
    material: Secret,
}

/// Which command a run of the flow is for.
#[derive(Debug, Clone, Copy)]
enum Flow<'a> {
    /// `oath setup`: the deployment's name asked second, after the kind,
    /// as the guide lists setup's steps.
    Setup,
    /// `oath model add`: the name asked after the model, where the model
    /// can name it ([`offered_name`]), and a key already kept offered
    /// ([`kept`]); `credential` the binding `--credential` names.
    Add { credential: Option<&'a str> },
}

impl Flow<'_> {
    const fn adding(self) -> bool {
        matches!(self, Self::Add { .. })
    }

    /// How the person gives the kind, where it cannot be asked.
    const fn provider_flag(self) -> &'static str {
        match self {
            Self::Setup => "--provider",
            Self::Add { .. } => "its argument, `oath model add <provider>`",
        }
    }

    /// How the person gives the model, where it cannot be asked.
    const fn model_flag(self) -> &'static str {
        match self {
            Self::Setup => "--model",
            Self::Add { .. } => "its argument, `oath model add <provider> <model>`",
        }
    }
}

/// `oath setup`.
pub(crate) fn setup(cli: &crate::Cli, args: &SetupArgs) -> Result<(), CliError> {
    if args.search {
        return searching::run(cli, args);
    }
    // Where it would write, and what is there, are judged before anything is
    // asked.
    let mut files = Files::read(person_directory()?)?;
    let asker = Asker::for_answers(&args.answers);
    let kind = if args.settings {
        None
    } else {
        which(args.provider, &asker, Flow::Setup)?
    };
    let Some(kind) = kind else {
        options::set_by_flags(&mut files, None, &args.answers.set)?;
        if asker.closed.is_none() {
            options::offer(&mut files, None, true, &asker)?;
        }
        if write(&mut files, None, &args.answers)? && files.any_changed() {
            println!("{}", taking_effect(cli));
        }
        return Ok(());
    };
    let plan = decide(kind, args.model.as_deref(), &args.answers, Flow::Setup)?;
    settle(&mut files, &plan, &args.answers, true)?;
    if !write(&mut files, Some(&plan), &args.answers)? {
        return Ok(());
    }
    let verified = verify(cli, &plan);
    if asker.closed.is_none() && verified.is_ok() {
        offer_transcriber(&plan, &asker)?;
        searching::offer_after_setup(cli, &plan, &asker)?;
        programs::offer_after_setup(cli, &asker)?;
        browsing::offer_after_setup(&asker)?;
    }
    verified
}

/// Offer the provider's model that writes down what is said in a recording, where the one
/// just set up hears nothing and nothing does yet: a session cannot tell its person that it
/// was never asked for until a recording comes.
fn offer_transcriber(plan: &Plan, asker: &Asker) -> Result<(), CliError> {
    use oath_core::inference::{Modality, WorkloadClass};
    let (model, price) = match plan.kind {
        Kind::Openai => ("gpt-transcribe", "about a quarter of a dollar an hour"),
        Kind::Google => ("gemini-transcribe-1", "by the token, some cents an hour"),
        _ => return Ok(()),
    };
    let hears = plan
        .draft
        .modalities
        .as_ref()
        .is_some_and(|takes| takes.contains(&Modality::Audio));
    let written_down = declared()
        .iter()
        .any(|deployment| deployment.workloads.contains(&WorkloadClass::Transcription));
    // At the provider's own address, a region's among them: a cloud serves none.
    let own = plan
        .endpoint
        .as_deref()
        .is_none_or(|at| at == default_endpoint(plan.kind) || plan.by.identity_provider.is_some());
    if hears || written_down || !plan.has_binding() || !own {
        return Ok(());
    }
    let with_a_key = plan.workload.is_empty();
    println!();
    println!(
        "{} hears nothing. {model} writes down what is said in a recording or a video you give \
         it, {price}, and only when there is one.",
        plan.draft.provider_model
    );
    // Setup is done by now: nobody there to answer is no failure of it.
    let now = asker
        .confirm(
            if with_a_key {
                "Add it too, on the same key?"
            } else {
                "Add it too, reached the same way?"
            },
            false,
            "`oath model add`",
        )
        .unwrap_or(false);
    if !now {
        println!(
            "`oath model add {} {model}` does it whenever you like.",
            plan.kind.provider().config_name()
        );
        return Ok(());
    }
    add(&AddArgs {
        provider: Some(plan.kind),
        model: Some(model.to_owned()),
        credential: with_a_key.then(|| plan.deployment.clone()),
        answers: Answers {
            yes: true,
            endpoint: plan.endpoint.clone(),
            workload: plan.by.clone(),
            ..Answers::default()
        },
    })
}

/// Ask what a model added beside others is for, where it answers in words: every agent, the
/// workers the conversation hands tasks to, or turning sessions into memory.
fn ask_what_for(files: &mut Files, plan: &Plan, answers: &Answers) -> Result<(), CliError> {
    let said = answers
        .set
        .iter()
        .any(|set| set.starts_with("deployment.workloads"));
    let asker = Asker::for_answers(answers);
    if said || asker.closed.is_some() || plan.draft.only_hears() || declared().is_empty() {
        return Ok(());
    }
    println!("What is {} for?", plan.deployment);
    println!("  1) Your agents, beside the models you have: routing chooses for each call");
    println!("  2) The workers your agent hands tasks to, and nothing else");
    println!("  3) Turning your sessions into memory, and nothing else");
    let named = match asker.choose("For", "--set deployment.workloads=", 3, Some(0))? {
        1 => "deployment.workloads=AGENT_SUBTASK",
        2 => "deployment.workloads=MEMORY_EXTRACTION MEMORY_CONSOLIDATION",
        _ => return Ok(()),
    };
    options::set_by_flags(files, Some(subject(plan)), &[named.to_owned()])
}

/// The deployment `plan` sets up, for its settings.
fn subject(plan: &Plan) -> options::Subject<'_> {
    options::Subject {
        deployment: &plan.deployment,
        model: &plan.draft.name,
        key: plan.key.is_some() || plan.shared.is_some(),
        plan: plan.account.is_some(),
        provider: plan.kind.provider(),
    }
}

/// `oath model add`.
pub(crate) fn add(args: &AddArgs) -> Result<(), CliError> {
    let mut files = Files::read(person_directory()?)?;
    let flow = Flow::Add {
        credential: args.credential.as_deref(),
    };
    let asker = Asker::for_answers(&args.answers);
    let Some(kind) = which(args.provider, &asker, flow)? else {
        return Ok(());
    };
    let plan = decide(kind, args.model.as_deref(), &args.answers, flow)?;
    settle(&mut files, &plan, &args.answers, false)?;
    if write(&mut files, Some(&plan), &args.answers)? {
        println!(
            "Probe it with `oath model probe {}`; a running daemon reads it when it next starts.",
            plan.deployment
        );
    }
    Ok(())
}

/// When settings just written take effect.
fn taking_effect(cli: &crate::Cli) -> &'static str {
    if crate::refuse_if_a_daemon_is_serving(cli).is_err() {
        "The running daemon has the settings it started with: `oath daemon restart` applies these."
    } else {
        "They are in effect from the next `oath`."
    }
}

/// Put the plan's entries in the files, then what the person sets beside
/// them: by flag, and, where they are asked, from the list, the machine's
/// settings among it with `everything`.
fn settle(
    files: &mut Files,
    plan: &Plan,
    answers: &Answers,
    everything: bool,
) -> Result<(), CliError> {
    files.draft(plan);
    if !everything {
        ask_what_for(files, plan, answers)?;
    }
    let subject = subject(plan);
    options::set_by_flags(files, Some(subject), &answers.set)?;
    let asker = Asker::for_answers(answers);
    if asker.closed.is_none() {
        options::offer(files, Some(subject), everything, &asker)?;
    }
    Ok(())
}

/// The kind, as given or asked; none where the person sets up no provider,
/// which `oath setup` offers once a deployment is declared.
fn which(given: Option<Kind>, asker: &Asker, flow: Flow<'_>) -> Result<Option<Kind>, CliError> {
    if given.is_some() {
        return Ok(given);
    }
    let settings_alone = !flow.adding() && !declared().is_empty();
    if asker.closed.is_none() {
        println!("Which provider?");
        for (n, kind) in Kind::ALL.iter().enumerate() {
            println!("  {}) {}", n + 1, kind.listed());
        }
        if settings_alone {
            println!("  {}) None: only change settings", Kind::ALL.len() + 1);
        }
    }
    let count = Kind::ALL.len() + usize::from(settings_alone);
    asker
        .choose("Provider", flow.provider_flag(), count, None)
        .map(|n| Kind::ALL.get(n).copied())
}

/// Every deployment the system's and the person's files declare; none where a
/// file does not read, which the host's own check says.
fn declared() -> Vec<oath_runtime::first_run::Deployment> {
    let directories = oath_runtime::extensions::ExtensionDirectories::host();
    oath_runtime::models::read_declarations(&directories)
        .map(|declared| declared.deployments)
        .unwrap_or_default()
}

/// What the deployment `name`, set up before at `endpoint`, has its requests there carry.
fn said_beside(name: &str, endpoint: &str) -> std::collections::BTreeMap<String, String> {
    declared()
        .into_iter()
        .find(|known| known.name == name && known.endpoint == endpoint)
        .map(|known| known.headers)
        .unwrap_or_default()
}

/// Refuse a name a deployment cannot take: its binding is named after it,
/// so it takes a binding's name.
fn checked_name(deployment: &str) -> Result<(), String> {
    if oath_runtime::first_run::valid_binding_name(deployment) {
        return Ok(());
    }
    Err(format!(
        "{deployment:?} is not a deployment's name here: lowercase letters, digits and single \
         hyphens"
    ))
}

/// The deployment's name, `offered` where the person says nothing.
fn asked_name(asker: &Asker, offered: &str) -> Result<String, CliError> {
    asker.until(
        &format!("Deployment name [{offered}]"),
        "--deployment",
        |answer| {
            let name = if answer.is_empty() { offered } else { answer };
            checked_name(name).map(|()| name.to_owned())
        },
    )
}

/// Where a provider with an address of its own is reached: none for its own,
/// or a gateway's or a proxy's in its place, the provider's path taken where
/// the person gives an address alone.
fn own_or_another(kind: Kind, asker: &Asker) -> Result<Option<String>, CliError> {
    let own = default_endpoint(kind);
    asker.until(
        &format!("Endpoint, or a gateway's in its place [{own}]"),
        "--endpoint",
        |answer| {
            if answer.is_empty() || answer == own {
                return Ok(None);
            }
            let given = answer.trim_end_matches('/');
            let base = discovery::origin(given)
                .ok_or_else(|| format!("{given:?} is not an http:// or https:// URL"))?;
            if given.len() > base.len() {
                return Ok(Some(given.to_owned()));
            }
            let own_base = discovery::origin(own).unwrap_or_default();
            Ok(Some(format!("{given}{}", &own[own_base.len()..])))
        },
    )
}

/// The name the ChatGPT sign-in is kept under, one kept already offered.
fn account_name(asker: &Asker) -> Result<String, CliError> {
    let kept = crate::accounts::kept();
    let usual = crate::accounts::DEFAULT_ACCOUNT;
    let offered = match kept.first() {
        Some(first) if !kept.iter().any(|name| name == usual) => first.clone(),
        _ => usual.to_owned(),
    };
    if !kept.is_empty() {
        println!("ChatGPT accounts kept here: {}.", kept.join(", "));
    }
    asker.until(
        &format!("ChatGPT account, a name of your own for it [{offered}]"),
        "--account",
        |answer| {
            let name = if answer.is_empty() { &offered } else { answer };
            if first_run::valid_account_name(name) {
                Ok(name.to_owned())
            } else {
                Err(format!(
                    "{name:?} is not an account's name: lowercase letters, digits and single \
                     hyphens"
                ))
            }
        },
    )
}

fn decide(
    kind: Kind,
    model: Option<&str>,
    answers: &Answers,
    flow: Flow<'_>,
) -> Result<Plan, CliError> {
    let asker = Asker::for_answers(answers);
    // Setup asks the name second; add asks it once the model is chosen.
    let mut deployment = answers.deployment.clone();
    if !flow.adding() && deployment.is_none() {
        deployment = Some(if asker.closed.is_some() {
            kind.default_name().to_owned()
        } else {
            asked_name(&asker, kind.default_name())?
        });
    }
    if let Some(name) = &deployment {
        checked_name(name).map_err(CliError::Usage)?;
    }

    let named = match flow {
        Flow::Add { credential } => credential,
        Flow::Setup => None,
    };
    let mut endpoint = answers.endpoint.clone();
    let mut key = None;
    let mut shared = None;
    let mut account = None;
    let mut local_network = answers.local_network;
    if answers.workload.given() {
        if let Some(why) = answers.workload.misplaced(kind, endpoint.as_deref()) {
            return Err(CliError::Usage(why));
        }
        if named.is_some() || answers.key_stdin {
            return Err(CliError::Usage(
                "a deployment has a key or a program or identity token its access comes from, \
                 not both"
                    .to_owned(),
            ));
        }
    }
    // How a provider is reached is asked unless an answer given says it: a key's
    // flags, or an address that is not its own, which takes a key.
    let mut reached = clouds::Reached::default();
    if matches!(kind, Kind::Anthropic | Kind::Google | Kind::Openai)
        && asker.closed.is_none()
        && !answers.workload.given()
        && named.is_none()
        && endpoint
            .as_deref()
            .is_none_or(|given| given == default_endpoint(kind))
    {
        reached = access::ask(kind, &asker)?;
        endpoint = reached.endpoint.take().or(endpoint);
    }
    let by = if reached.workload.given() {
        &reached.workload
    } else {
        &answers.workload
    };
    let workload = by.entries();
    let workspace = clouds::workspace(kind, endpoint.as_deref(), answers, &asker)?;
    match kind {
        Kind::Anthropic | Kind::Google | Kind::Openai if !workload.is_empty() => {}
        Kind::Anthropic | Kind::Google | Kind::Openai => {
            if kind == Kind::Google && endpoint.is_none() && asker.closed.is_none() {
                println!("{ABOUT_GOOGLE}");
            }
            if asker.closed.is_none() && endpoint.is_none() {
                endpoint = own_or_another(kind, &asker)?;
            }
            if flow.adding() {
                let at = endpoint
                    .clone()
                    .unwrap_or_else(|| default_endpoint(kind).to_owned());
                shared = kept(kind, &at, named, answers, &asker)?;
            }
            if shared.is_none() {
                key = Some(Secret::new(if answers.key_stdin {
                    crate::keys::key_from_stdin()?
                } else if answers.yes {
                    return Err(CliError::Usage(
                        "the API key is not known: give it on standard input with --key-stdin"
                            .to_owned(),
                    ));
                } else {
                    crate::keys::read_secret(&format!(
                        "{} (not shown): ",
                        reached.key.unwrap_or_else(|| kind.shown())
                    ))?
                }));
            }
        }
        Kind::Compatible => {
            if endpoint.is_none() && asker.closed.is_none() {
                println!(
                    "oath speaks Chat Completions to a server, or the Responses API where its \
                     address ends in /v1/responses."
                );
            }
            let given = match endpoint.take() {
                Some(given) => given,
                None => match flow.adding().then(compatible_endpoint).flatten() {
                    // A second deployment is most often on the same server.
                    Some((offered, on_network)) if asker.closed.is_none() => {
                        let answer = asker.until(
                            &format!("Endpoint [{offered}]"),
                            "--endpoint",
                            |answer| match answer {
                                "" => Ok(None),
                                given => chat_completions(given).map(Some),
                            },
                        )?;
                        answer.unwrap_or_else(|| {
                            local_network |= on_network;
                            offered
                        })
                    }
                    _ => asker.until(
                        "Endpoint (for example http://127.0.0.1:11434)",
                        "--endpoint",
                        chat_completions,
                    )?,
                },
            };
            let url = chat_completions(&given).map_err(CliError::Usage)?;
            if plain_http_off_loopback(&url) && !local_network {
                local_network = asker.confirm(
                    "Is it on this host's network (plain HTTP is confined to it)?",
                    false,
                    "--local-network",
                )?;
            }
            if !by.access_token_command.is_empty() && plain_http_off_loopback(&url) {
                return Err(CliError::Usage(OVER_PLAIN_HTTP.to_owned()));
            }
            let by_key = workload.is_empty();
            if by_key && flow.adding() && !answers.no_key {
                shared = kept(kind, &url, named, answers, &asker)?;
            }
            endpoint = Some(url);
            let needs_key = if shared.is_some() || !by_key {
                false
            } else if answers.key_stdin {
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
            if named.is_some() {
                return Err(CliError::Usage(
                    "a ChatGPT plan is used through the account signed in, not a key: --account \
                     names the account"
                        .to_owned(),
                ));
            }
            let name = match &answers.account {
                Some(name) => name.clone(),
                None if asker.closed.is_some() => crate::accounts::DEFAULT_ACCOUNT.to_owned(),
                None => account_name(&asker)?,
            };
            if crate::accounts::signed_in(&name) {
                println!("ChatGPT account {name} is signed in here; its plan is used.");
            } else {
                let no_browser = answers.no_browser
                    || (asker.closed.is_none()
                        && !asker.agree("Open your browser to sign in?", "--no-browser")?);
                crate::accounts::login(&name, no_browser, crate::accounts::Store::Keyring)?;
            }
            endpoint = Some(crate::accounts::plan_issuer().responses_endpoint());
            account = Some(name);
        }
    }

    // The model: the endpoint's own listing, and the catalog's entries for
    // the provider.
    let cloud = endpoint.as_deref().filter(|given| {
        matches!(kind, Kind::Anthropic | Kind::Google | Kind::Openai)
            && first_run::places::cloud(given).is_some()
    });
    let at = first_run::DiscoveryTarget {
        local_network,
        workspace: workspace.clone(),
        headers: deployment
            .as_deref()
            .map(|name| said_beside(name, endpoint.as_deref().unwrap_or(default_endpoint(kind))))
            .unwrap_or_default(),
        ..first_run::DiscoveryTarget::at(
            kind.provider(),
            endpoint.as_deref().unwrap_or(default_endpoint(kind)),
        )
    };
    let listed = match (cloud, by.asked_with()) {
        // Asked only where a person chooses: a cloud's list is names and nothing more.
        (Some(_), _) if model.is_some() => Err("it is not asked for its listing".to_owned()),
        (Some(_), Some(source)) => {
            crate::block_on_multi(async { Ok(first_run::list_by(&at, &source).await) })?
                .map(|listing| listing.models)
                .map_err(|e| e.to_string())
        }
        (_, None) if workload.is_empty() => listing(
            kind,
            &asker,
            &at,
            key.as_ref().or(shared.as_ref().map(|s| &s.material)),
            account.as_deref(),
        ),
        (Some(_), None) => Err("its access is not spent on a listing".to_owned()),
        (None, _) => Err("a deployment with no key is not asked for its listing".to_owned()),
    };
    let now = oath_core::time::Clock::now(&oath_core::time::SystemClock);
    let candidates = candidates(kind, cloud, &listed, now, flow.adding());
    let model = match model {
        // One given by its maker's name goes by the cloud's at a cloud.
        Some(model)
            if cloud.is_some()
                && first_run::known_models::find(kind.provider(), model)
                    .is_some_and(|known| known.model == model) =>
        {
            if cloud
                .is_some_and(|at| first_run::places::known_elsewhere(kind.provider(), at, model))
            {
                return Err(CliError::Usage(format!(
                    "{model} is not at {}: Amazon serves it at \
                     https://bedrock-runtime.<region>.amazonaws.com/model",
                    cloud.unwrap_or_default()
                )));
            }
            clouds::named_there(kind, cloud, model)
        }
        Some(model) => model.to_owned(),
        None => {
            if asker.closed.is_none() && !candidates.is_empty() {
                println!("Which model?");
                for (n, (id, note)) in candidates.iter().enumerate() {
                    println!("  {}) {id}{note}", n + 1);
                }
            }
            asker.until(
                "Model (a number, or its name)",
                flow.model_flag(),
                |answer| match answer.parse::<usize>() {
                    Ok(_) => numbered(answer, candidates.len()).map(|n| candidates[n].0.clone()),
                    Err(_) if answer.is_empty() => Err("a model is needed".to_owned()),
                    Err(_) => Ok(answer.to_owned()),
                },
            )?
        }
    };
    let mut found = listed
        .as_ref()
        .ok()
        .and_then(|l| l.iter().find(|m| m.id == model))
        .cloned();
    let mut model = model;
    if let (Some(found), Some(endpoint)) = (&mut found, &endpoint) {
        let key = key.as_ref().or(shared.as_ref().map(|s| &s.material));
        with_room(&asker, endpoint, key, local_network, answers, found)?;
        model.clone_from(&found.id);
    }
    // One served at a path of its own there is asked at it.
    let asked_at = cloud.map(|at| first_run::places::asked_at(kind.provider(), at, &model));
    let mut draft = discovery::draft(kind.provider(), &model, found.as_ref(), now);
    if cloud.is_some() && asker.closed.is_none() {
        which_model(kind, &asker, &mut draft, now)?;
    }
    if let (Some(cloud), Some(pricing)) = (cloud, &draft.pricing)
        && first_run::places::costs_a_tenth_more(cloud, &model)
    {
        draft.pricing = Some(pricing.a_tenth_more());
    }
    if draft.only_hears() && !flow.adding() {
        return Err(CliError::Usage(format!(
            "{model} writes down what is said in a recording, and answers nothing else: set up \
             the model you will talk to, then add it with `oath model add`"
        )));
    }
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
            // A server of a person's own writes as long as its window lets it, and says so
            // nowhere: a quarter of it leaves room to read.
            let offered = (key_name == "output_limit" && kind == Kind::Compatible)
                .then(|| {
                    draft
                        .context_limit
                        .map(|window| (window / 4).min(MOST_WRITTEN))
                })
                .flatten();
            let slot = if key_name == "context_limit" {
                &mut draft.context_limit
            } else {
                &mut draft.output_limit
            };
            let asked = match offered {
                Some(offered) => format!("The model's {key_name}, in tokens [{offered}]"),
                None => format!("The model's {key_name}, in tokens"),
            };
            *slot = Some(asker.until(&asked, flag, |answer| match offered {
                Some(offered) if answer.is_empty() => Ok(offered),
                _ => tokens(answer),
            })?);
        }
    }
    // Add's name, after the model, which names it where the kind's own is
    // taken.
    let deployment = match deployment {
        Some(name) => name,
        None => {
            let offered = offered_name(kind, &draft.name, &taken_names());
            if asker.closed.is_some() {
                offered
            } else {
                asked_name(&asker, &offered)?
            }
        }
    };
    Ok(Plan {
        kind,
        deployment,
        endpoint: asked_at.or(endpoint),
        key,
        by: by.clone(),
        workload,
        workspace,
        shared,
        account,
        local_network,
        draft,
    })
}

/// `draft`, a cloud's name for a model that says nothing of which it is, drafted as the model
/// its person says it is.
fn which_model(
    kind: Kind,
    asker: &Asker,
    draft: &mut Draft,
    now: oath_core::time::Timestamp,
) -> Result<(), CliError> {
    if draft.catalog.is_some() {
        return Ok(());
    }
    let known: Vec<_> = first_run::known_models::of(kind.provider())
        .into_iter()
        .filter(|model| !model.only_hears())
        .collect();
    println!("Which model is {}?", draft.provider_model);
    for (n, model) in known.iter().enumerate() {
        println!("  {}) {}", n + 1, model.model);
    }
    let Some(chosen) = asker.pick(
        "Model (a number, or Enter for none of them)",
        "--context-limit and --output-limit",
        known.len(),
    )?
    else {
        return Ok(());
    };
    let there = std::mem::take(&mut draft.provider_model);
    *draft = discovery::draft(kind.provider(), &known[chosen].model, None, now);
    draft.provider_model = there;
    Ok(())
}

/// The most of an answer offered for a server that says nothing of it.
///
/// **Provisional**: a long file, whole.
const MOST_WRITTEN: u64 = 32_000;

/// `found` as its server serves it, asked for a window an agent's work fits in where it reads
/// less of the model than it could and can be told to read more.
fn with_room(
    asker: &Asker,
    endpoint: &str,
    key: Option<&Secret>,
    local_network: bool,
    answers: &Answers,
    found: &mut Listed,
) -> Result<(), CliError> {
    use discovery::CompatibleServer as Server;
    let Some(server) = found.server else {
        return Ok(());
    };
    if server == Server::Ollama {
        println!("Loading {} to see how much it reads at once...", found.id);
        crate::block_on_multi(async {
            first_run::served_window(endpoint, key, local_network, true, found).await;
            Ok(())
        })?;
    }
    let (Some(served), Some(whole)) = (found.context_limit, found.whole_window) else {
        return Ok(());
    };
    if served >= discovery::ROOM
        || answers.context_limit.is_some()
        || !matches!(server, Server::Ollama | Server::LmStudio)
        || asker.closed.is_some()
    {
        return Ok(());
    }
    let most = whole.min(discovery::ROOM);
    println!(
        "Its server reads {served} tokens of {} at once, of the {whole} it could. An agent's work \
         wants {} or more, which takes more of your graphics card's memory.",
        found.id,
        discovery::ROOM
    );
    println!(
        "{}",
        if server == Server::Ollama {
            "oath can make a model there from this one that reads more; `ollama rm` takes it away."
        } else {
            "oath can load it there with more, which holds until it is unloaded: set the same in \
             LM Studio to keep it."
        }
    );
    let asked = asker.until(
        &format!("How many it should read, in tokens, or n to leave it as it is [{most}]"),
        "--context-limit",
        |answer| match answer.to_ascii_lowercase().as_str() {
            "" => Ok(Some(most)),
            "n" | "no" => Ok(None),
            _ => tokens(answer).and_then(|asked| {
                if asked <= whole {
                    Ok(Some(asked))
                } else {
                    Err(format!("it reads at most {whole}"))
                }
            }),
        },
    )?;
    let Some(asked) = asked else {
        return Ok(());
    };
    println!("Asking for {asked}...");
    let made = crate::block_on_multi(async {
        Ok(first_run::make_room(endpoint, key, local_network, asked, found).await)
    })?;
    match made {
        Ok(()) => println!("{} reads {asked} tokens at once.", found.id),
        Err(why) => println!("  {}: it stays at {served}. {}", why, server.to_read_more()),
    }
    Ok(())
}

/// The longest name a deployment takes: a binding's.
const MAX_NAME: usize = 64;

/// The name `oath model add` offers a deployment of `kind` serving the
/// model configured as `model`, `taken` the names the files already
/// declare ([`taken_names`]): the kind's own while it is free; else the
/// kind's and the model's joined by a hyphen, `chatgpt-gpt-6-luna`, in a
/// binding name's form ([`binding_form`]); and where that is taken too, it
/// with `-2`, `-3` and on, each within the bound.
fn offered_name(kind: Kind, model: &str, taken: &[String]) -> String {
    let free = |name: &str| !taken.iter().any(|t| t == name);
    let own = kind.default_name();
    if free(own) {
        return own.to_owned();
    }
    let derived = binding_form(&format!("{own}-{model}"), MAX_NAME);
    if free(&derived) {
        return derived;
    }
    let mut n: u32 = 1;
    loop {
        n += 1;
        let suffix = format!("-{n}");
        let name = format!(
            "{}{suffix}",
            binding_form(&derived, MAX_NAME - suffix.len())
        );
        if free(&name) {
            return name;
        }
    }
}

/// `text` in a binding name's form, at most `room` bytes: its ASCII
/// letters lowercase and its digits, every run of anything else one
/// hyphen, and none at either end.
fn binding_form(text: &str, room: usize) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        let c = c.to_ascii_lowercase();
        if c.is_ascii_lowercase() || c.is_ascii_digit() {
            out.push(c);
        } else if !out.is_empty() && !out.ends_with('-') {
            out.push('-');
        }
    }
    out.truncate(room);
    while out.ends_with('-') {
        out.pop();
    }
    out
}

/// Every deployment and binding the system's and the person's files
/// declare, by name: what a deployment `oath model add` names, and its
/// binding named after it, does not take unasked. A file that does not
/// parse names none here; the write that follows refuses it.
fn taken_names() -> Vec<String> {
    let directories = oath_runtime::extensions::ExtensionDirectories::host();
    let mut out = Vec::new();
    for dir in [&directories.system, &directories.user]
        .into_iter()
        .flatten()
    {
        for (file, section) in [
            (MODELS_FILE, "deployments"),
            (CREDENTIALS_FILE, "credentials"),
        ] {
            let Ok(text) = std::fs::read_to_string(dir.join(file)) else {
                continue;
            };
            let Ok(doc) = text.parse::<toml_edit::DocumentMut>() else {
                continue;
            };
            if let Some(table) = doc.get(section).and_then(toml_edit::Item::as_table_like) {
                out.extend(table.iter().map(|(name, _)| name.to_owned()));
            }
        }
    }
    out
}

/// The endpoint of the first compatible server the files declare, and
/// whether it is on this host's network: `oath model add`'s default when it
/// asks for a server.
fn compatible_endpoint() -> Option<(String, bool)> {
    declared()
        .into_iter()
        .find(|d| d.provider == ProviderKind::OpenaiCompatible)
        .map(|d| (d.endpoint, d.local_network))
}

/// The key already kept that a new deployment of `kind` at `endpoint`
/// reads (`oath model add`), from the keys kept for deployments of the same
/// provider at the same address ([`first_run::kept_keys`]): the binding
/// `named` (`--credential`); else, unless the person gives a key on
/// standard input, the one kept, taken when the person agrees or says
/// `--yes`, or one of several, chosen by the person; `--yes` with several
/// refuses, naming them and the flag. None where none is kept or the person
/// declines, and the flow asks for a key as setup does.
///
/// A key is offered only to a deployment of its own
/// deployment's provider at the same address (scheme, host and port), so
/// accepting the default never sends a key to a server it was not given
/// for; `--credential` naming one elsewhere is refused for the same reason.
/// Bindings reading one keyring entry keep one key, so they are offered as
/// one, by the binding the entry is named after where there is one: a
/// deployment added by reusing a key does not make the next `--yes` see
/// two.
fn kept(
    kind: Kind,
    endpoint: &str,
    named: Option<&str>,
    answers: &Answers,
    asker: &Asker,
) -> Result<Option<Shared>, CliError> {
    let directories = oath_runtime::extensions::ExtensionDirectories::host();
    let all = first_run::kept_keys(&directories);
    let origin = discovery::origin(endpoint);
    let here = |k: &KeptKey| {
        k.provider == kind.provider()
            && origin.is_some()
            && discovery::origin(&k.endpoint) == origin
    };
    let address = |url: &str| discovery::origin(url).unwrap_or_else(|| url.to_owned());
    if let Some(name) = named {
        let Some(found) = all.iter().find(|k| k.binding == name) else {
            return Err(CliError::Usage(format!(
                "no key is kept for a deployment's binding `{name}`: `oath model key status` \
                 says where each binding's key is"
            )));
        };
        if !here(found) {
            return Err(CliError::Usage(format!(
                "binding `{name}` keeps the key of deployment `{}`, {} at {}, and this one is {} \
                 at {}: a kept key is used only by a deployment of the same provider at the \
                 same address",
                found.deployment,
                found.provider.config_name(),
                address(&found.endpoint),
                kind.provider().config_name(),
                address(endpoint)
            )));
        }
        return read_kept(found.clone()).map(Some);
    }
    if answers.key_stdin {
        return Ok(None);
    }
    let offered = one_per_entry(all.into_iter().filter(|k| here(k)).collect());
    let flags = if kind == Kind::Compatible {
        "--credential, --key-stdin or --no-key"
    } else {
        "--credential or --key-stdin"
    };
    match offered.as_slice() {
        [] => Ok(None),
        [only] if answers.yes => read_kept(only.clone()).map(Some),
        [only] => {
            if asker.agree(&format!("Use the key kept for `{}`?", only.binding), flags)? {
                read_kept(only.clone()).map(Some)
            } else {
                Ok(None)
            }
        }
        several if answers.yes => Err(CliError::Usage(format!(
            "keys are kept for {}, and --yes does not choose between them: name one with \
             --credential <binding>, or give another with --key-stdin",
            several
                .iter()
                .map(|k| format!("`{}`", k.binding))
                .collect::<Vec<_>>()
                .join(", ")
        ))),
        several => {
            println!(
                "Keys already kept for deployments at {}:",
                address(endpoint)
            );
            for (n, k) in several.iter().enumerate() {
                let place = match k.found {
                    FoundIn::Keyring => "in your keyring",
                    _ => "in its protected file",
                };
                println!("  {}) {}, {place}", n + 1, k.binding);
            }
            let chosen = asker.until(
                "Use which (a number, or n for none of them) [1]",
                flags,
                |answer| match answer.to_ascii_lowercase().as_str() {
                    "" => Ok(Some(0)),
                    "n" | "no" => Ok(None),
                    _ => numbered(answer, several.len()).map(Some),
                },
            )?;
            chosen.map(|n| read_kept(several[n].clone())).transpose()
        }
    }
}

/// One kept key per keyring entry, by the binding the entry is named after
/// where one reads it, else the first.
fn one_per_entry(kept: Vec<KeptKey>) -> Vec<KeptKey> {
    let mut out: Vec<KeptKey> = Vec::new();
    for key in kept {
        match out
            .iter_mut()
            .find(|k| k.service == key.service && k.account == key.account)
        {
            Some(seen) => {
                if key.binding == key.account && seen.binding != seen.account {
                    *seen = key;
                }
            }
            None => out.push(key),
        }
    }
    out
}

/// `kept`'s key, read by the host's resolver for the endpoint's listing
/// and for a copy where one is kept.
fn read_kept(kept: KeptKey) -> Result<Shared, CliError> {
    let material = first_run::resolve_key(&kept.binding, &kept.sources).map_err(|e| {
        CliError::Usage(format!(
            "the key kept for `{}` could not be read: {e}",
            kept.binding
        ))
    })?;
    Ok(Shared { kept, material })
}

/// A compatible server's Chat Completions URL from what the person gave: a
/// base gains `/v1/chat/completions`, a `/v1` its `/chat/completions`. One that names its
/// Responses API is spoken to by that.
fn chat_completions(given: &str) -> Result<String, String> {
    let given = given.trim().trim_end_matches('/');
    let base = discovery::origin(given)
        .ok_or_else(|| format!("{given:?} is not an http:// or https:// URL"))?;
    let path = &given[base.len()..];
    Ok(
        if ["/chat/completions", "/responses"]
            .iter()
            .any(|api| path.ends_with(api))
        {
            given.to_owned()
        } else if path.ends_with("/v1") {
            format!("{given}/chat/completions")
        } else if path.is_empty() {
            format!("{given}/v1/chat/completions")
        } else {
            format!("{given}/chat/completions")
        },
    )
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

/// What a person is told of a Gemini key before they give one: who can have the
/// models that cost, what is done with what is sent, and what stays there.
const ABOUT_GOOGLE: &str = "\
A key is made at https://aistudio.google.com/apikey. Gemini Neon and Carbon need a project with
billing. On the free tier Google may use what you send to improve its products; on a paid project
it does not. oath asks it to store no conversation, and its prompt cache still holds what was sent
for up to a day. A Google AI plan's monthly credits pay for a key; the plan itself works through
Antigravity, as a worker: `oath agents add`.";

/// How long a key just made is asked with again, in all, before it is taken for
/// refused: Google says up to a minute.
const KNOWN_AFTER_TRIES: u32 = 7;
const BETWEEN_TRIES: std::time::Duration = std::time::Duration::from_secs(10);

/// What the endpoint lists: a plan's models for a plan, else its listing.
/// Why not, where it could not be asked.
fn listing(
    kind: Kind,
    asker: &Asker,
    at: &first_run::DiscoveryTarget,
    key: Option<&Secret>,
    account: Option<&str>,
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
                        ..Listed::default()
                    })
                    .collect()
            })
            .map_err(|e| e.to_string())
    } else {
        let ask = || crate::block_on_multi(async { Ok(first_run::list_models(at, key).await) });
        let mut answered = ask();
        // Google refuses a key it was made a moment ago as it would a wrong one.
        let refused = |answered: &Result<Result<_, discovery::DiscoveryError>, CliError>| {
            matches!(
                answered,
                Ok(Err(discovery::DiscoveryError::Refused {
                    status: 401 | 403,
                    ..
                }))
            )
        };
        if kind == Kind::Google
            && refused(&answered)
            && asker.closed.is_none()
            && asker
                .confirm(
                    "Google refused the key. It takes up to a minute to know one just made: was \
                     this one, and is it to be asked again until then?",
                    false,
                    "a key it knows",
                )
                .unwrap_or(false)
        {
            for _ in 0..KNOWN_AFTER_TRIES {
                std::thread::sleep(BETWEEN_TRIES);
                answered = ask();
                if !refused(&answered) {
                    break;
                }
            }
        }
        match answered {
            Ok(listing) => listing
                .map(|listing| listing.models)
                .map_err(|e| e.to_string()),
            Err(e) => Err(e.to_string()),
        }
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
        Kind::Google => first_run::GOOGLE_ENDPOINT,
        _ => first_run::OPENAI_ENDPOINT,
    }
}

/// The models offered: those listed that the catalog knows, then the
/// catalog's others, then the rest listed, each with the limits its entry
/// would be written with ([`limits_note`]).
fn candidates(
    kind: Kind,
    cloud: Option<&str>,
    listed: &Result<Vec<Listed>, String>,
    now: oath_core::time::Timestamp,
    adding: bool,
) -> Vec<(String, String)> {
    let listed: &[Listed] = listed.as_deref().unwrap_or(&[]);
    let known = first_run::known_models::of(kind.provider());
    // One that only writes down what is said is no model to begin with, and no plan
    // serves one.
    let offered = |id: &str| {
        adding && kind != Kind::Chatgpt
            || !known
                .iter()
                .any(|known| known.model == id && known.only_hears())
    };
    let knows = |id: &str| first_run::known_models::find(kind.provider(), id).is_some();
    let mut out: Vec<(String, String)> = Vec::new();
    let mut push = |id: &str, note: String| {
        if offered(id) && !out.iter().any(|(seen, _)| seen == id) {
            out.push((id.to_owned(), note));
        }
    };
    let note = |id: &str| limits_note(kind, id, listed.iter().find(|m| m.id == id), now);
    for model in listed.iter().filter(|m| knows(&m.id)) {
        push(&model.id, note(&model.id));
    }
    // A plan and a cloud that says what it has serve what they list; the catalog's others, by
    // the name the place has for them, are offered only where neither could be asked.
    if !(kind == Kind::Chatgpt || cloud.is_some()) || listed.is_empty() {
        let served = |own: &str| {
            !cloud.is_some_and(|at| first_run::places::known_elsewhere(kind.provider(), at, own))
        };
        for model in known.iter().filter(|model| served(&model.model)) {
            let there = clouds::named_there(kind, cloud, &model.model);
            push(&there, note(&there));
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
    if draft.only_hears() {
        return "  (writes down what is said in a recording, and nothing else)".to_owned();
    }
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

/// Which of the person's files.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Which {
    Models,
    Credentials,
    Config,
}

/// What a file that is not there yet begins as.
const EMPTY: &str = "schema_version = 1\n";

/// One of the person's files as this run would leave it.
#[derive(Debug, Clone)]
struct File {
    path: PathBuf,
    /// Its text as it was read; none where it is not there.
    before: Option<String>,
    doc: toml_edit::DocumentMut,
    /// The entries of the same name the plan's replace.
    replaces: Vec<String>,
}

impl File {
    fn of(path: PathBuf, before: Option<String>) -> Result<Self, CliError> {
        let doc = document(before.as_deref(), &path)?;
        Ok(Self {
            path,
            before,
            doc,
            replaces: Vec::new(),
        })
    }

    /// The file at `path`, refused where `check`, the host's own reader, does
    /// not take what is there: one that does not parse is never written over.
    fn read(
        path: PathBuf,
        check: impl Fn(&Path, &str) -> Result<(), String>,
    ) -> Result<Self, CliError> {
        let before = existing(&path)?;
        if let Some(text) = &before {
            check(&path, text).map_err(|why| {
                CliError::Usage(format!(
                    "{} does not parse, so it is not written over: {why}",
                    path.display()
                ))
            })?;
        }
        Self::of(path, before)
    }

    fn text(&self) -> String {
        self.doc.to_string()
    }

    fn changed(&self) -> bool {
        self.before.as_deref().unwrap_or(EMPTY) != self.text()
    }
}

/// The person's three files, read before anything is asked.
#[derive(Debug, Clone)]
struct Files {
    dir: PathBuf,
    /// The system's configuration directory.
    system: Option<PathBuf>,
    models: File,
    credentials: File,
    /// Why not, where the host sets it aside: a provider is set up all the
    /// same, and none of its settings are offered.
    config: Result<File, String>,
}

impl Files {
    fn read(dir: PathBuf) -> Result<Self, CliError> {
        let system = oath_runtime::extensions::ExtensionDirectories::host().system;
        let models = File::read(dir.join(MODELS_FILE), |path, text| {
            first_run::check_models(system.as_deref(), path, text)
        })?;
        let credentials = File::read(dir.join(CREDENTIALS_FILE), first_run::check_credentials)?;
        let config = File::read(dir.join(CONFIG_FILE), first_run::check_config)
            .map_err(|why| why.to_string());
        Ok(Self {
            dir,
            system,
            models,
            credentials,
            config,
        })
    }

    /// Files of these texts in `dir`, with no system beneath them.
    #[cfg(test)]
    fn of(
        dir: &Path,
        models: Option<&str>,
        credentials: Option<&str>,
        config: Option<&str>,
    ) -> Self {
        let file = |name: &str, text: Option<&str>| {
            File::of(dir.join(name), text.map(str::to_owned)).unwrap()
        };
        Self {
            dir: dir.to_owned(),
            system: None,
            models: file(MODELS_FILE, models),
            credentials: file(CREDENTIALS_FILE, credentials),
            config: Ok(file(CONFIG_FILE, config)),
        }
    }

    fn directory(&self) -> &Path {
        &self.dir
    }

    fn file(&self, which: Which) -> Result<&File, String> {
        match which {
            Which::Models => Ok(&self.models),
            Which::Credentials => Ok(&self.credentials),
            Which::Config => self.config.as_ref().map_err(Clone::clone),
        }
    }

    fn file_mut(&mut self, which: Which) -> Result<&mut File, String> {
        match which {
            Which::Models => Ok(&mut self.models),
            Which::Credentials => Ok(&mut self.credentials),
            Which::Config => self.config.as_mut().map_err(|why| why.clone()),
        }
    }

    /// The files that changed, in the order they are written: a binding before
    /// the deployment that names it.
    fn changes(&self) -> Vec<(Which, &File)> {
        [Which::Credentials, Which::Models, Which::Config]
            .into_iter()
            .filter_map(|which| Some((which, self.file(which).ok()?)))
            .filter(|(_, file)| file.changed())
            .collect()
    }

    fn any_changed(&self) -> bool {
        !self.changes().is_empty()
    }

    /// Why the host would not read `which` as it stands, in its words.
    fn refusal(&self, which: Which) -> Option<String> {
        let file = self.file(which).ok()?;
        match which {
            Which::Models => first_run::models_refusal(self.system.as_deref(), &file.text()),
            Which::Credentials => first_run::check_credentials(&file.path, &file.text()).err(),
            Which::Config => first_run::config_refusal(&file.text()),
        }
    }

    /// Why the deployment that curates memory, if the files name one, could
    /// not.
    fn curator_refusal(&self) -> Option<String> {
        first_run::curator_refusal(
            self.system.as_deref(),
            &self.models.text(),
            &self.config.as_ref().ok()?.text(),
        )
    }

    /// Put `plan`'s model, deployment and binding in them.
    fn draft(&mut self, plan: &Plan) {
        if plan.has_binding() {
            draft_binding(plan, &mut self.credentials);
        }
        draft_deployment(plan, &mut self.models);
    }
}

/// Show and, once the person says so, make the changes: `plan`'s key, then
/// `credentials.toml`, `models.toml` and `config.toml`, the key kept even
/// where no file changes. Whether to go on: `false` only when the person said
/// no.
fn write(files: &mut Files, plan: Option<&Plan>, answers: &Answers) -> Result<bool, CliError> {
    let asker = Asker::for_answers(answers);
    let changes = files.changes();
    if changes.is_empty() {
        // The files name where the key is kept, never the key, so their
        // saying the same is no reason to drop the key just read: a key
        // rotated or lost is replaced, with the yes a file's change takes.
        let Some((plan, key)) = plan.and_then(|plan| Some((plan, plan.key.as_ref()?))) else {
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
    for (which, file) in &changes {
        if let Some(why) = files.refusal(*which) {
            return Err(CliError::Usage(format!(
                "the drafted {} would not be read: {why}",
                file.path.display()
            )));
        }
    }
    println!();
    for (_, file) in &changes {
        println!("{}", file.path.display());
        for line in difference(file.before.as_deref().unwrap_or(""), &file.text()) {
            println!("{line}");
        }
    }
    let replaces: Vec<&str> = changes
        .iter()
        .flat_map(|(_, file)| &file.replaces)
        .map(String::as_str)
        .collect();
    if !replaces.is_empty() && !answers.replace {
        let named = replaces.join(", ");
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
    // The questions may have stood a while; what another program wrote since
    // is never written over.
    for (_, file) in &changes {
        if existing(&file.path)? != file.before {
            return Err(CliError::Usage(format!(
                "{} changed while you answered, so nothing was written: run this again",
                file.path.display()
            )));
        }
    }
    if let Some(plan) = plan {
        if let Some(key) = &plan.key {
            crate::keys::keep(
                &plan.deployment,
                first_run::KEYRING_SERVICE,
                &plan.deployment,
                key,
            )?;
        }
        if let Some(shared) = &plan.shared {
            keep_shared(&plan.deployment, shared)?;
        }
    }
    for (_, file) in &changes {
        write_whole(&file.path, &file.text())?;
        println!("Wrote {}.", file.path.display());
    }
    Ok(true)
}

/// Say which kept key `deployment`'s binding reads, and where no keyring
/// held it, keep the copy its own protected file needs, since a binding's
/// protected file is its own ([`first_run::KeptKey`]'s judgment).
fn keep_shared(deployment: &str, shared: &Shared) -> Result<(), CliError> {
    let kept = &shared.kept;
    if kept.found == FoundIn::File && kept.binding != deployment {
        println!(
            "{deployment} reads the key kept for {}, which no keyring holds, so a copy of it is \
             kept for {deployment} too; none was asked for.",
            kept.binding
        );
        crate::keys::keep(deployment, &kept.service, &kept.account, &shared.material)?;
    } else {
        println!(
            "{deployment} reads the key kept for {} in your keyring (service {}, account {}); \
             none was asked for, and it is kept once.",
            kept.binding, kept.service, kept.account
        );
    }
    Ok(())
}

/// A person's file, opened for editing, a new one starting at schema 1.
fn document(before: Option<&str>, path: &Path) -> Result<toml_edit::DocumentMut, CliError> {
    let text = before.unwrap_or(EMPTY);
    text.parse::<toml_edit::DocumentMut>().map_err(|e| {
        CliError::Usage(format!(
            "{} does not parse, so it is not written over: {e}",
            path.display()
        ))
    })
}

/// The table `section.name` of `file`, set to `entry` with what the one there
/// has of `kept`, the settings a person may have added to it, that `entry`
/// does not say; the entry named among those replaced when it held anything
/// else.
fn set_entry(
    file: &mut File,
    section: &str,
    name: &str,
    mut entry: toml_edit::Table,
    kept: &[&str],
) {
    let top = file.doc.entry(section).or_insert_with(|| {
        let mut table = toml_edit::Table::new();
        table.set_implicit(true);
        toml_edit::Item::Table(table)
    });
    let Some(top) = top.as_table_mut() else {
        return;
    };
    if let Some(old) = top.get(name).and_then(toml_edit::Item::as_table_like) {
        for key in kept {
            if let Some(value) = old.get(key)
                && !entry.contains_key(key)
            {
                entry.insert(key, value.clone());
            }
        }
        let values = |table: &dyn toml_edit::TableLike| {
            table
                .iter()
                .map(|(k, v)| (k.to_owned(), v.to_string().trim().to_owned()))
                .collect::<std::collections::BTreeMap<_, _>>()
        };
        if values(old) == values(&entry) {
            return;
        }
        file.replaces
            .push(format!("[{section}.{}]", discovery::key(name)));
    }
    if let Some(decor) = top
        .get(name)
        .and_then(toml_edit::Item::as_table)
        .map(|t| t.decor().clone())
    {
        *entry.decor_mut() = decor;
    }
    top.insert(name, toml_edit::Item::Table(entry));
}

/// The settings of a `[deployments.<name>]` that are the deployment's own,
/// whatever model it serves, and those said of the model it serves. Whether it
/// is on this host's network goes with its address, which each setup asks.
const OF_THE_DEPLOYMENT: &[&str] = &[
    "identify",
    "workloads",
    "policy_tags",
    "timeout_seconds",
    "first_event_seconds",
    "stall_seconds",
    "prompt_cache",
    "connection",
    "thinking_shown",
    "speed",
    "inference_geo",
    "verbosity",
    "slots",
    "region",
    "service_tier",
];
/// Those said of its address, which go with it to no other.
const OF_ITS_ADDRESS: &[&str] = &["workspace", "headers"];
const OF_WHAT_IT_SERVES: &[&str] = &[
    "pricing",
    "context_limit",
    "tools",
    "structured_output",
    "reasoning",
    "reasoning_mode",
    "request",
];

/// `plan`'s model and deployment, in `models.toml`.
fn draft_deployment(plan: &Plan, file: &mut File) {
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
    if let Some(levels) = &draft.reasoning {
        let list: toml_edit::Array = levels
            .iter()
            .map(|level| level.word().to_uppercase())
            .collect();
        model["reasoning"] = toml_edit::value(list);
    }
    if let Some(edge) = draft.image_long_edge {
        model["image_long_edge"] = toml_edit::value(i64::from(edge));
    }
    set_entry(
        file,
        "models",
        &draft.name,
        model,
        oath_runtime::options::MODEL_KEYS,
    );

    let mut deployment = toml_edit::Table::new();
    deployment.decor_mut().set_prefix("\n");
    deployment["model"] = toml_edit::value(draft.name.as_str());
    deployment["provider"] = toml_edit::value(plan.kind.provider().config_name());
    deployment["provider_model"] = toml_edit::value(draft.provider_model.as_str());
    if let Some(endpoint) = &plan.endpoint {
        deployment["endpoint"] = toml_edit::value(endpoint.as_str());
    }
    if let Some(workspace) = &plan.workspace {
        deployment["workspace"] = toml_edit::value(workspace.as_str());
    }
    if plan.has_binding() {
        deployment["credential"] = toml_edit::value(plan.deployment.as_str());
    }
    if plan.local_network {
        deployment["local_network"] = toml_edit::value(true);
    }
    // One that takes sound alone writes down what is said, and serves nothing else.
    if draft.only_hears() {
        let mut named = toml_edit::Array::new();
        named.push("TRANSCRIPTION");
        deployment["workloads"] = toml_edit::value(named);
    }
    // What a person set of a deployment outlives its setup run again, but a
    // price or an ability said of another provider's, another model's or
    // another address's does not carry to this one: a plan has no price, and a
    // gateway may ask its own.
    let said = |key: &str| {
        file.doc
            .get("deployments")
            .and_then(|d| d.get(&plan.deployment))
            .and_then(|d| d.get(key))
            .and_then(toml_edit::Item::as_str)
            .map(str::to_owned)
    };
    let mut kept: Vec<&str> = Vec::new();
    if said("provider").as_deref() == Some(plan.kind.provider().config_name()) {
        kept.extend(OF_THE_DEPLOYMENT);
        if said("endpoint") == plan.endpoint {
            // Asked with its address, and kept with it; what its requests carry was written
            // for the server there, and goes to no other.
            kept.extend(OF_ITS_ADDRESS);
        }
        if said("provider_model").as_deref() == Some(draft.provider_model.as_str())
            && said("endpoint") == plan.endpoint
        {
            kept.extend(OF_WHAT_IT_SERVES);
        }
    }
    // What its provider lists it at, on a key at the provider's own address: a
    // plan is not paid by the token, and another address may ask its own price.
    // A price its person gave stays.
    let priced = kept.contains(&"pricing")
        && file
            .doc
            .get("deployments")
            .and_then(|d| d.get(&plan.deployment))
            .and_then(|d| d.get("pricing"))
            .is_some();
    let cloud = plan
        .endpoint
        .as_deref()
        .is_some_and(|endpoint| first_run::places::cloud(endpoint).is_some());
    if !priced
        && plan.account.is_none()
        && (plan.endpoint.is_none() || cloud)
        && let (Some(pricing), Some(note)) = (&draft.pricing, &draft.catalog)
        && let Ok(value) = discovery::pricing_toml(pricing).parse::<toml_edit::Value>()
    {
        deployment["pricing"] = toml_edit::value(value);
        if let Some(mut key) = deployment.key_mut("pricing") {
            key.leaf_decor_mut().set_prefix(format!(
                "# as its {} listed it on {}; change it where you pay another price\n",
                if cloud { "maker" } else { "provider" },
                note.checked
            ));
        }
    }
    set_entry(file, "deployments", &plan.deployment, deployment, &kept);
}

/// `plan`'s binding, in `credentials.toml`.
fn draft_binding(plan: &Plan, file: &mut File) {
    // The variable a key is read from last is kept with a key's binding.
    let mut kept: &[&str] = &[];
    let mut binding = toml_edit::Table::new();
    binding.decor_mut().set_prefix("\n");
    binding["deployment"] = toml_edit::value(plan.deployment.as_str());
    if let Some(account) = &plan.account {
        binding["type"] = toml_edit::value("SUBSCRIPTION");
        binding["account"] = toml_edit::value(account.as_str());
    } else if !plan.workload.is_empty() {
        binding["type"] = toml_edit::value("CLOUD_IDENTITY");
        for (key, value) in &plan.workload {
            binding[*key] = value.clone();
        }
    } else {
        kept = &["environment"];
        // A kept key's binding reads the keyring entry, and the variable,
        // the binding it was kept for reads.
        let (service, account) = plan.shared.as_ref().map_or(
            (first_run::KEYRING_SERVICE, plan.deployment.as_str()),
            |s| (s.kept.service.as_str(), s.kept.account.as_str()),
        );
        let mut keyring = toml_edit::InlineTable::new();
        keyring.insert("service", service.into());
        keyring.insert("account", account.into());
        binding["keyring"] = toml_edit::value(keyring);
        if let Some(variable) = plan
            .shared
            .as_ref()
            .and_then(|s| s.kept.environment.as_deref())
        {
            binding["environment"] = toml_edit::value(variable);
        }
    }
    set_entry(file, "credentials", &plan.deployment, binding, kept);
}

/// The most cells [`difference`]'s line-by-line comparison fills; past it,
/// the lines between what the two texts share at their start and end are
/// shown removed and added whole. **Provisional**: a person's two files are
/// a few hundred lines, and four million cells are a few megabytes, held
/// for a moment.
const MAX_COMPARED: usize = 4_000_000;

/// The lines that differ between `before` and `after`, `-` and `+` each,
/// in order: a line both keep is never shown, so an entry added between
/// two the file has is shown added, and the entry after it unchanged.
/// `oath model add` writes every second deployment into a file setup
/// wrote, and with only the shared start and end left out, setup's own
/// deployment was shown removed and added again.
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
    let (old, new) = (&old[start..old.len() - end], &new[start..new.len() - end]);
    let mut out = Vec::new();
    if old.len().saturating_mul(new.len()) > MAX_COMPARED {
        out.extend(old.iter().map(|line| format!("- {line}")));
        out.extend(new.iter().map(|line| format!("+ {line}")));
        return out;
    }
    // `longest[i * width + j]`: how many lines `old[i..]` and `new[j..]`
    // keep in common, in order.
    let width = new.len() + 1;
    let mut longest = vec![0_usize; (old.len() + 1) * width];
    for i in (0..old.len()).rev() {
        for j in (0..new.len()).rev() {
            longest[i * width + j] = if old[i] == new[j] {
                longest[(i + 1) * width + j + 1] + 1
            } else {
                longest[(i + 1) * width + j].max(longest[i * width + j + 1])
            };
        }
    }
    let (mut i, mut j) = (0, 0);
    while i < old.len() || j < new.len() {
        if i < old.len() && j < new.len() && old[i] == new[j] {
            i += 1;
            j += 1;
        } else if i < old.len()
            && (j == new.len() || longest[(i + 1) * width + j] >= longest[i * width + j + 1])
        {
            out.push(format!("- {}", old[i]));
            i += 1;
        } else {
            out.push(format!("+ {}", new[j]));
            j += 1;
        }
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
    if plan.draft.only_hears() {
        println!(
            "Set up. {} writes down what is said in a recording, for a model that hears none.",
            plan.deployment
        );
        return Ok(());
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
        first_run::list_models(&target, key.as_ref())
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
        let offered = candidates(Kind::Openai, None, &Err("not asked".to_owned()), now, true);
        assert_eq!(offered.len(), known.len(), "{offered:?}");
        for (model, (id, note)) in known.iter().zip(&offered) {
            assert_eq!(&model.model, id);
            if model.only_hears() {
                assert!(note.contains("writes down what is said"), "{note}");
                continue;
            }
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
        // One that writes down what is said is no model to begin with.
        let first = candidates(Kind::Openai, None, &Err("not asked".to_owned()), now, false);
        assert_eq!(first.len(), known.len() - 1);
        assert!(first.iter().all(|(id, _)| id != "gpt-transcribe"));
        let served = |id: &str, context_limit, output_limit| Listed {
            id: id.to_owned(),
            display_name: None,
            context_limit,
            output_limit,
            ..Listed::default()
        };
        let listed = Ok(vec![
            served("unlisted-reported", Some(131_072), None),
            served("unlisted-silent", None, None),
        ]);
        let offered = candidates(Kind::Compatible, None, &listed, now, false);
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

    // `oath model add`'s second deployment never clashes by default with
    // the one setup made: the kind's own name while no file declares it,
    // else the kind's and the model's in a binding name's form, then
    // numbered, every one a name a deployment and its binding can take.
    #[test]
    fn a_second_deployments_name_is_the_kinds_while_free_and_else_the_models() {
        let taken = |names: &[&str]| names.iter().map(|n| (*n).to_owned()).collect::<Vec<_>>();
        let cases = [
            (Kind::Openai, "gpt-6-luna", taken(&[]), "openai"),
            (Kind::Openai, "gpt-6-luna", taken(&["anthropic"]), "openai"),
            (
                Kind::Chatgpt,
                "gpt-6-luna",
                taken(&["chatgpt"]),
                "chatgpt-gpt-6-luna",
            ),
            (
                Kind::Openai,
                "gpt-6.1-sol",
                taken(&["openai"]),
                "openai-gpt-6-1-sol",
            ),
            (
                Kind::Compatible,
                "qwen3_coder..30b-",
                taken(&["compatible"]),
                "compatible-qwen3-coder-30b",
            ),
            (
                Kind::Openai,
                "gpt-6-luna",
                taken(&["openai", "openai-gpt-6-luna"]),
                "openai-gpt-6-luna-2",
            ),
            (
                Kind::Openai,
                "gpt-6-luna",
                taken(&["openai", "openai-gpt-6-luna", "openai-gpt-6-luna-2"]),
                "openai-gpt-6-luna-3",
            ),
        ];
        for (kind, model, taken, expected) in cases {
            let name = offered_name(kind, model, &taken);
            assert_eq!(name, expected, "{kind:?} {model} {taken:?}");
            assert!(first_run::valid_binding_name(&name), "{name}");
        }
        // A long model's name is cut to the bound, its number kept.
        let long = format!("{}-x", "m".repeat(80));
        let first = offered_name(Kind::Anthropic, &long, &taken(&["anthropic"]));
        let second = offered_name(Kind::Anthropic, &long, &taken(&["anthropic", &first]));
        for name in [&first, &second] {
            assert!(name.len() <= MAX_NAME, "{name}");
            assert!(first_run::valid_binding_name(name), "{name}");
        }
        assert!(second.ends_with("-2") && second != first, "{second}");
    }

    // Every setting of a deployment is one a person set of it whatever it
    // serves or of the model it serves, so setup run again keeps or drops each
    // knowingly.
    #[test]
    fn every_setting_of_a_deployment_is_its_own_or_its_models() {
        use oath_runtime::options::{GROUPS, Place};
        let offered: std::collections::BTreeSet<&str> = GROUPS
            .iter()
            .flat_map(|group| group.settings)
            .map(oath_runtime::options::Offered::place)
            .filter(|(place, _)| *place == Place::Deployment)
            .map(|(_, key)| key)
            .collect();
        let with_its_address = ["local_network"];
        // The workspace is asked as the address is, and not in the list of settings.
        let judged: Vec<&str> = [OF_THE_DEPLOYMENT, OF_WHAT_IT_SERVES, OF_ITS_ADDRESS]
            .concat()
            .into_iter()
            .filter(|key| *key != "workspace")
            .collect();
        let judged: Vec<&str> = [&judged[..], &with_its_address].concat();
        assert_eq!(judged.len(), offered.len());
        assert_eq!(
            judged
                .into_iter()
                .collect::<std::collections::BTreeSet<_>>(),
            offered
        );
    }

    // A deployment on a key at its provider's own address is drafted with the
    // price that provider lists, dated; one elsewhere, or on a plan, is not,
    // and a price its person gave is never written over.
    #[test]
    fn a_draft_is_priced_as_its_provider_lists_it_and_never_over_a_persons_own() {
        let now = oath_core::time::Timestamp::parse_rfc3339("2026-12-29T00:00:00Z").unwrap();
        let known = discovery::draft(ProviderKind::Anthropic, "claude-haiku-5-5", None, now);
        let plan = |endpoint: Option<&str>, account: Option<&str>| Plan {
            kind: Kind::Anthropic,
            deployment: "main".to_owned(),
            endpoint: endpoint.map(str::to_owned),
            key: None,
            by: Workload::default(),
            workload: Vec::new(),
            workspace: None,
            shared: None,
            account: account.map(str::to_owned),
            local_network: false,
            draft: known.clone(),
        };
        let drafted = |plan: &Plan, before: Option<&str>| {
            let folder = std::path::Path::new("/home/someone/.config/oath");
            let mut files = Files::of(folder, before, None, None);
            files.draft(plan);
            files.models.text()
        };
        let text = drafted(&plan(None, None), None);
        assert!(
            text.contains("# as its provider listed it on ")
                && text.contains("input = 0.1, output = 0.5")
                && text.contains("long_over = 100000"),
            "{text}"
        );
        // As the host reads it, once its key's binding is named.
        let bound = text.replace(
            "[deployments.main]\n",
            "[deployments.main]\ncredential = \"main\"\n",
        );
        assert_eq!(first_run::models_refusal(None, &bound), None, "{bound}");
        for elsewhere in [
            plan(Some("https://gateway.example/v1/messages"), None),
            plan(None, Some("me")),
        ] {
            let text = drafted(&elsewhere, None);
            assert!(!text.contains("\npricing"), "{text}");
        }
        let theirs = text.replace("input = 0.1,", "input = 0.09,");
        assert_ne!(theirs, text);
        assert!(drafted(&plan(None, None), Some(&theirs)).contains("input = 0.09,"));
    }

    fn kept_key(binding: &str, account: &str) -> KeptKey {
        KeptKey {
            binding: binding.to_owned(),
            deployment: binding.to_owned(),
            provider: ProviderKind::Anthropic,
            endpoint: "https://api.example/v1/messages".to_owned(),
            service: first_run::KEYRING_SERVICE.to_owned(),
            account: account.to_owned(),
            environment: None,
            sources: Vec::new(),
            found: FoundIn::File,
        }
    }

    // Bindings reading one keyring entry keep one key, so a deployment
    // added by reusing it does not make `--yes` see two: they are offered
    // as one, by the binding the entry is named after.
    #[test]
    fn bindings_reading_one_keyring_entry_are_offered_as_one_key() {
        let offered = one_per_entry(vec![
            kept_key("anthropic-claude-x", "anthropic"),
            kept_key("work", "work"),
            kept_key("anthropic", "anthropic"),
            kept_key("anthropic-claude-y", "anthropic"),
        ]);
        let names: Vec<&str> = offered.iter().map(|k| k.binding.as_str()).collect();
        assert_eq!(names, ["anthropic", "work"]);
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
        for name in [Kind::shown, Kind::listed] {
            let shown: Vec<&str> = Kind::ALL.iter().map(|k| name(*k)).collect();
            let mut sorted = shown.clone();
            sorted.sort_unstable();
            assert_eq!(shown, sorted);
        }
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
        assert_eq!(
            chat_completions("http://127.0.0.1:1234/v1/responses").unwrap(),
            "http://127.0.0.1:1234/v1/responses"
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
        assert_eq!(difference("a\n", ""), ["- a"]);
        assert!(difference("a\nb\n", "a\nb\n").is_empty());
        // A second deployment's model added among the models, and the
        // deployment after the first: the first is shown as kept, not
        // removed and added again.
        assert_eq!(
            difference(
                "[models.a]\n\n[deployments.a]\nmodel = \"a\"\n",
                "[models.a]\n\n[models.b]\n\n[deployments.a]\nmodel = \"a\"\n\n\
                 [deployments.b]\nmodel = \"b\"\n",
            ),
            [
                "+ [models.b]",
                "+ ",
                "+ ",
                "+ [deployments.b]",
                "+ model = \"b\""
            ]
        );
    }
}

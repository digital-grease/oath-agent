//! A model reached through a cloud its person pays, asked: whose, where in it, and who calls.
//!
//! Each cloud has more than one address for the same models, and what tells them apart is
//! nothing a person should have to know before they are asked: every line says what is at it.
//! What is found is the address, written as the deployment's `endpoint`, and who calls, its
//! binding; the model is asked next, of what the place lists or by the names it goes by there.

use oath_core::inference::ProviderKind;

use super::access::{at_home, on_path, program, runs, variables};
use super::{Asker, Kind, Workload};
use crate::CliError;

/// How a provider is reached, as its person answered.
#[derive(Debug, Default)]
pub(super) struct Reached {
    /// Who calls, with no key; nothing given where a key is asked next.
    pub(super) workload: Workload,
    /// Where its calls go; none for the provider's own address.
    pub(super) endpoint: Option<String>,
    /// What the key asked next is called, where it is no key of the provider's own.
    pub(super) key: Option<&'static str>,
}

impl Reached {
    /// By `workload`, at the provider's own address.
    pub(super) fn by(workload: Workload) -> Self {
        Self {
            workload,
            ..Self::default()
        }
    }
}

/// Whose cloud `kind`'s models are reached through, and how.
pub(super) fn ask(kind: Kind, asker: &Asker) -> Result<Reached, CliError> {
    if kind == Kind::Google {
        return google(kind, asker);
    }
    println!("Whose cloud?");
    println!("  1) Amazon's");
    let clouds: usize = if kind == Kind::Anthropic {
        println!("  2) Microsoft's: Foundry");
        println!("  3) Google's");
        3
    } else {
        println!("  2) Microsoft's: Foundry, or Azure OpenAI");
        2
    };
    match asker.choose("Cloud", "--endpoint", clouds, None)? {
        0 => amazon(kind, asker),
        1 => microsoft(kind, asker),
        _ => google(kind, asker),
    }
}

/// A word of an address: a region, a project, a resource.
fn word(asker: &Asker, prompt: &str, offered: Option<&str>) -> Result<String, CliError> {
    let prompt = offered.map_or_else(
        || prompt.to_owned(),
        |offered| format!("{prompt} [{offered}]"),
    );
    asker.until(&prompt, "--endpoint", |answer| {
        let word = if answer.is_empty() {
            offered.unwrap_or("")
        } else {
            answer
        };
        let fits = !word.is_empty()
            && word
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
        fits.then(|| word.to_owned())
            .ok_or_else(|| "lowercase letters, digits and hyphens".to_owned())
    })
}

/// The region Amazon's own tools would use, as the person's environment or their profile says.
fn amazons_region() -> Option<String> {
    let set = |name: &str| std::env::var(name).ok().filter(|v| !v.is_empty());
    set("AWS_REGION")
        .or_else(|| set("AWS_DEFAULT_REGION"))
        .or_else(|| {
            let text = std::fs::read_to_string(at_home("~/.aws/config")).ok()?;
            region_of(&text)
        })
}

/// The default profile's region in `text`, Amazon's configuration file.
fn region_of(text: &str) -> Option<String> {
    text.lines()
        .map(str::trim)
        .skip_while(|line| *line != "[default]")
        .skip(1)
        .take_while(|line| !line.starts_with('['))
        .find_map(|line| {
            let (key, value) = line.split_once('=')?;
            (key.trim() == "region").then(|| value.trim().to_owned())
        })
}

fn amazon(kind: Kind, asker: &Asker) -> Result<Reached, CliError> {
    println!("Where in Amazon's?");
    println!(
        "  1) Amazon Bedrock: {}",
        if kind == Kind::Anthropic {
            "every model it has"
        } else {
            "all of them but its open ones"
        }
    );
    println!(
        "  2) Amazon Bedrock's newer endpoint (bedrock-mantle): {}",
        if kind == Kind::Anthropic {
            "most of them, and none newer than Claude Opus 5.5"
        } else {
            "all of them, OpenAI's open models among them"
        }
    );
    let mut places = 2;
    if kind == Kind::Anthropic {
        println!("  3) Claude Platform on AWS: Anthropic runs it, and Amazon bills it");
        places = 3;
    }
    let place = asker.choose("Where", "--endpoint", places, Some(0))?;
    if place < 2 {
        println!(
            "Some models, the newest among them, run only in an account that lets what is sent \
             be kept for 30 days: Amazon's page on each says so, and its console turns it on."
        );
    }
    let region = word(asker, "Its region", amazons_region().as_deref())?;
    let endpoint = match (place, kind) {
        (0, Kind::Anthropic) => format!("https://bedrock-runtime.{region}.amazonaws.com/model"),
        (0, _) => format!("https://bedrock-runtime.{region}.amazonaws.com/openai/v1/responses"),
        (1, Kind::Anthropic) => {
            format!("https://bedrock-mantle.{region}.api.aws/anthropic/v1/messages")
        }
        (1, _) => format!("https://bedrock-mantle.{region}.api.aws/openai/v1/responses"),
        _ => format!("https://aws-external-anthropic.{region}.api.aws/v1/messages"),
    };
    println!("Who calls?");
    println!("  1) You, as Amazon's own `aws` knows you: a sign-in, a profile, a role");
    println!("  2) A key made in its console");
    println!("  3) Another program that prints a session, in `credential_process` form");
    let who = asker.choose(
        "Who",
        "--aws-credentials-command or --key-stdin",
        3,
        Some(0),
    )?;
    let flag = "--aws-credentials-command";
    let workload = match who {
        1 => {
            return Ok(Reached {
                endpoint: Some(endpoint),
                key: Some("Amazon's key"),
                ..Reached::default()
            });
        }
        0 => {
            let aws = one_of_theirs(
                asker,
                "aws",
                "https://docs.aws.amazon.com/cli/latest/userguide/getting-started-install.html",
                flag,
            )?;
            let profile = asker.line("Which profile (Enter for its default)", flag)?;
            let mut command = vec![aws, "configure".into(), "export-credentials".into()];
            if !profile.is_empty() {
                command.extend(["--profile".to_owned(), profile]);
            }
            command.extend(["--format".to_owned(), "process".to_owned()]);
            println!(
                "It is run as `{}` whenever a session is needed.",
                command.join(" ")
            );
            Workload {
                aws_credentials_command: command,
                ..Workload::default()
            }
        }
        _ => {
            let command = program(asker, flag)?;
            Workload {
                keep_variable: variables(asker, &command)?,
                aws_credentials_command: command,
                ..Workload::default()
            }
        }
    };
    Ok(Reached {
        workload,
        endpoint: Some(endpoint),
        key: None,
    })
}

/// The workspace a deployment of `kind`'s at `endpoint` is asked in, where its place asks one:
/// the one given, or asked for.
pub(super) fn workspace(
    kind: Kind,
    endpoint: Option<&str>,
    answers: &super::Answers,
    asker: &Asker,
) -> Result<Option<String>, CliError> {
    use oath_runtime::first_run::places::ClaudeAt;
    let given = &answers.workload.workspace;
    let asks = kind == Kind::Anthropic
        && endpoint.is_some_and(|at| ClaudeAt::of(at) == ClaudeAt::AmazonByAnthropic);
    let read = |answer: &str| {
        answer
            .strip_prefix("wrkspc_")
            .filter(|rest| !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_alphanumeric()))
            .map(|_| answer.to_owned())
            .ok_or_else(|| "a workspace's id begins `wrkspc_`".to_owned())
    };
    match given {
        Some(id) if asks => read(id).map(Some).map_err(CliError::Usage),
        Some(_) if answers.workload.rule.is_none() => Err(CliError::Usage(
            "--workspace is for a federation's rule that covers more than one, or for Claude \
             Platform on AWS, by its --endpoint"
                .to_owned(),
        )),
        None if asks => asker
            .until(
                "The workspace's id, wrkspc_..., as Amazon's console shows it",
                "--workspace",
                read,
            )
            .map(Some),
        _ => Ok(None),
    }
}

fn microsoft(kind: Kind, asker: &Asker) -> Result<Reached, CliError> {
    let resource = word(asker, "Your resource's name", None)?;
    let endpoint = if kind == Kind::Anthropic {
        format!("https://{resource}.services.ai.azure.com/anthropic/v1/messages")
    } else {
        format!("https://{resource}.openai.azure.com/openai/v1/responses")
    };
    println!("A model there goes by the name its deployment was given: that is asked next.");
    println!("Who calls?");
    println!("  1) A key of the resource's");
    println!("  2) You, as Microsoft's own `az` knows you");
    println!("  3) Another program that prints an access token");
    let flag = "--access-token-command";
    let workload = match asker.choose("Who", "--key-stdin or --access-token-command", 3, Some(0))? {
        0 => {
            return Ok(Reached {
                endpoint: Some(endpoint),
                key: Some("The resource's key"),
                ..Reached::default()
            });
        }
        1 => {
            let az = one_of_theirs(
                asker,
                "az",
                "https://learn.microsoft.com/cli/azure/install-azure-cli",
                flag,
            )?;
            Workload {
                access_token_command: [
                    az.as_str(),
                    "account",
                    "get-access-token",
                    "--resource",
                    "https://ai.azure.com",
                    "--output",
                    "json",
                ]
                .map(str::to_owned)
                .to_vec(),
                ..Workload::default()
            }
        }
        _ => {
            let command = program(asker, flag)?;
            Workload {
                keep_variable: variables(asker, &command)?,
                access_token_command: command,
                ..Workload::default()
            }
        }
    };
    Ok(Reached {
        workload,
        endpoint: Some(endpoint),
        ..Reached::default()
    })
}

fn google(kind: Kind, asker: &Asker) -> Result<Reached, CliError> {
    let mut by_anthropic = false;
    if kind == Kind::Anthropic {
        println!("Where in Google's?");
        println!("  1) Run by Google, on its Agent Platform");
        println!("  2) Run by Anthropic, and billed by Google");
        by_anthropic = asker.choose("Where", "--endpoint", 2, Some(0))? == 1;
        if !by_anthropic {
            println!(
                "Some models, Claude Opus 5.6 among them, answer there only once you turn on data \
                 sharing for the project, which gives Anthropic access to what you send them."
            );
        }
    } else {
        println!(
            "Google serves Gemini Neon there to customers it has verified, in some regions; the \
             other models to any project with billing."
        );
    }
    let set = |name: &str| std::env::var(name).ok().filter(|v| !v.is_empty());
    let project = set("GOOGLE_CLOUD_PROJECT").or_else(|| set("CLOUDSDK_CORE_PROJECT"));
    let project = word(asker, "Your project's id", project.as_deref())?;
    let endpoint = if by_anthropic {
        let workspace = asker.until("The workspace's id, wrkspc_...", "--endpoint", |answer| {
            answer
                .strip_prefix("wrkspc_")
                .filter(|rest| !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_alphanumeric()))
                .map(|_| answer.to_owned())
                .ok_or_else(|| "it begins `wrkspc_`".to_owned())
        })?;
        format!(
            "https://claude.googleapis.com/v1/projects/{project}/locations/global/workspaces/\
             {workspace}/invoke/v1/messages"
        )
    } else {
        println!("Where may calls run?");
        println!("  1) Wherever there is room");
        println!("  2) In the United States, at a tenth more");
        println!("  3) In the European Union, at a tenth more");
        let (host, location) = match asker.choose("Where", "--endpoint", 3, Some(0))? {
            0 => ("aiplatform.googleapis.com", "global"),
            1 => ("aiplatform.us.rep.googleapis.com", "us"),
            _ => ("aiplatform.eu.rep.googleapis.com", "eu"),
        };
        let what = if kind == Kind::Anthropic {
            "publishers/anthropic/models"
        } else {
            "interactions"
        };
        format!("https://{host}/v1/projects/{project}/locations/{location}/{what}")
    };
    println!("Who calls?");
    println!("  1) You, signed in with `gcloud auth application-default login`");
    println!("  2) This machine, one in Google's cloud");
    println!("  3) A credential file: a service account's key, or a federation");
    println!("  4) Another program that prints an access token");
    let who = asker.choose(
        "Who",
        "--google-credentials or --access-token-command",
        4,
        Some(0),
    )?;
    let credentials = match who {
        0 => "default".to_owned(),
        1 => "machine".to_owned(),
        2 => credential_file(asker)?,
        _ => {
            let command = program(asker, "--access-token-command")?;
            return Ok(Reached {
                workload: Workload {
                    keep_variable: variables(asker, &command)?,
                    access_token_command: command,
                    ..Workload::default()
                },
                endpoint: Some(endpoint),
                ..Reached::default()
            });
        }
    };
    if who == 0 {
        let from = oath_core::inference::GoogleCredentialsFrom::Default;
        let who = oath_runtime::cloud_identity::google_file(&from)
            .unwrap_or_else(|| Err(String::new()))
            .and_then(|path| oath_runtime::cloud_identity::read_google(&path));
        match who {
            Ok((who, _)) => println!("Found: {}.", who.said()),
            Err(why) => println!(
                "  {why}\n  Run `gcloud auth application-default login` in another terminal before \
                 going on."
            ),
        }
    }
    let impersonate = asker.until(
        "A service account to stand in for, by its address (Enter for none)",
        "--impersonate",
        |answer| match answer {
            "" => Ok(None),
            account if oath_core::inference::is_google_service_account(account) => {
                Ok(Some(account.to_owned()))
            }
            _ => Err("it is name@project.iam.gserviceaccount.com".to_owned()),
        },
    )?;
    Ok(Reached {
        workload: Workload {
            google_credentials: Some(credentials),
            impersonate,
            ..Workload::default()
        },
        endpoint: Some(endpoint),
        ..Reached::default()
    })
}

/// Why the file at `path`, which an environment names, may be another's choice and not its
/// person's: a folder's own environment can name a file of the folder's, and whoever can write
/// one decides where what proves its person is sent.
fn not_theirs_alone(path: &std::path::Path) -> Option<&'static str> {
    use std::os::unix::fs::MetadataExt as _;
    let Ok(real) = path.canonicalize() else {
        return Some("it is not there");
    };
    let mine = rustix::process::geteuid().as_raw();
    for (depth, at) in real.ancestors().enumerate() {
        let Ok(about) = at.metadata() else {
            return Some("what it is in cannot be read");
        };
        // In a folder anyone may add to and only owners may remove from, a file is its owner's.
        let shared = depth > 0 && about.mode() & 0o1000 != 0;
        if about.uid() != mine && about.uid() != 0 {
            return Some("another account owns it, or a folder it is in");
        }
        if about.mode() & 0o022 != 0 && !shared {
            return Some("others can write it, or a folder it is in");
        }
        if depth > 0 && (at.join(".git").exists() || at.join(".oath").exists()) {
            return Some("it is in a project's folder");
        }
    }
    None
}

/// A credential file of Google's, shown for what it is before it is taken: what it says is
/// followed, so its person sees where what proves them would go. The one their environment
/// names is offered, never read unasked.
fn credential_file(asker: &Asker) -> Result<String, CliError> {
    let named = std::env::var("GOOGLE_APPLICATION_CREDENTIALS")
        .ok()
        .filter(|path| path.starts_with('/'))
        .filter(|path| match not_theirs_alone(std::path::Path::new(path)) {
            None => true,
            Some(why) => {
                println!(
                    "GOOGLE_APPLICATION_CREDENTIALS names {path}, which is not offered: {why}."
                );
                false
            }
        });
    let prompt = named.as_ref().map_or_else(
        || "Its full path".to_owned(),
        |path| format!("Its full path [{path}]"),
    );
    loop {
        let path = asker.until(&prompt, "--google-credentials", |answer| {
            let path = match (&named, answer) {
                (Some(path), "") => path.clone(),
                (_, given) => at_home(given),
            };
            if path.starts_with('/') {
                Ok(path)
            } else {
                Err("a full path is needed, from /".to_owned())
            }
        })?;
        match oath_runtime::cloud_identity::read_google(std::path::Path::new(&path)) {
            Ok((who, _)) => {
                println!("It is {}.", who.said());
                if asker.agree("Use it?", "--google-credentials")? {
                    return Ok(path);
                }
            }
            Err(why) => println!("  {why}"),
        }
    }
}

/// A cloud's own program `name`, where the person's `PATH` finds it or where they say.
fn one_of_theirs(asker: &Asker, name: &str, page: &str, flag: &str) -> Result<String, CliError> {
    let found = on_path(name).into_iter().next();
    let prompt = match &found {
        Some(path) => format!("Where `{name}` is [{}]", path.display()),
        None => {
            println!("No `{name}` is on your PATH. Install it as {page} says.");
            format!("Where `{name}` is, its full path")
        }
    };
    asker.until(&prompt, flag, |answer| {
        let path = match (&found, answer) {
            (Some(path), "") => path.display().to_string(),
            (None, "") => return Err("a path is needed".to_owned()),
            (_, given) => at_home(given),
        };
        if !path.starts_with('/') {
            return Err("its full path is needed, from /".to_owned());
        }
        runs(vec![path]).map(|command| command[0].clone())
    })
}

/// What a person may have to do at a cloud for the model `own` before it answers there, as its
/// provider says; nothing where nothing is known.
pub(super) fn named_there(kind: Kind, endpoint: Option<&str>, own: &str) -> String {
    let provider = match kind {
        Kind::Anthropic => ProviderKind::Anthropic,
        Kind::Openai | Kind::Chatgpt => ProviderKind::Openai,
        _ => return own.to_owned(),
    };
    endpoint.map_or_else(
        || own.to_owned(),
        |endpoint| oath_runtime::first_run::places::named_there(provider, endpoint, own),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    // What an environment names is offered only where nobody else can have put it there.
    #[test]
    fn a_credential_file_others_could_write_or_a_project_holds_is_not_offered() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("creds.json");
        std::fs::write(&file, "{}").unwrap();
        let mode = |at: &std::path::Path, bits| {
            std::fs::set_permissions(at, std::fs::Permissions::from_mode(bits)).unwrap();
        };
        mode(dir.path(), 0o700);
        mode(&file, 0o600);
        assert_eq!(not_theirs_alone(&file), None);
        mode(&file, 0o666);
        assert!(
            not_theirs_alone(&file)
                .unwrap()
                .contains("others can write")
        );
        mode(&file, 0o600);
        mode(dir.path(), 0o777);
        assert!(
            not_theirs_alone(&file)
                .unwrap()
                .contains("others can write")
        );
        mode(dir.path(), 0o700);
        std::fs::create_dir(dir.path().join(".git")).unwrap();
        assert!(not_theirs_alone(&file).unwrap().contains("a project's"));
        assert!(not_theirs_alone(&dir.path().join("none")).is_some());
    }

    #[test]
    fn the_default_profiles_region_is_offered_and_no_others() {
        let file = "[profile work]\nregion = eu-west-1\n\n[default]\noutput=json\n\
                    region = us-west-2\n[profile x]\nregion = ap-south-1\n";
        assert_eq!(region_of(file).as_deref(), Some("us-west-2"));
        assert_eq!(region_of("[profile work]\nregion = eu-west-1\n"), None);
        assert_eq!(region_of("[default]\n[profile x]\nregion = a-b-1\n"), None);
    }
}

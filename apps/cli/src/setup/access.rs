//! How a deployment gets its access, asked: a key, or one of the ways with none, each with
//! what it needs asked in turn; or a cloud its person pays ([`super::clouds`]).
//!
//! Every way is a line of one question, so a person who has no key, or is not
//! allowed one, need not know already that oath can do without. What each
//! answer must be is the binding's own rule ([`CredentialSource::validate`]),
//! asked of each answer as it is given; the binding written is then read whole
//! by the host's reader, as one given by flags is.

use std::path::{Path, PathBuf};

use oath_core::error::DomainError;
use oath_core::inference::{CredentialSource, IdentityTokenSource, TokenCommand};
use oath_core::process::shell_words;

use super::clouds::Reached;
use super::{Asker, Kind, Workload};
use crate::CliError;

/// Where Anthropic says how `ant` is installed.
const ANT_PAGE: &str = "https://platform.claude.com/docs/en/cli-sdks-libraries/cli/quickstart";

/// What an identifier is judged beside: each of a federation's others, in the
/// form it takes.
const ORGANIZATION: &str = "00000000-0000-0000-0000-000000000000";
const RULE: &str = "fdrl_0";

/// A way a provider is reached.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Way {
    Key,
    Ant,
    Program,
    Identity,
    Cloud,
}

/// The ways `kind` is reached, as they are listed; the first, a key, is what Enter takes.
const fn ways(kind: Kind) -> &'static [(Way, &'static str)] {
    match kind {
        Kind::Anthropic => &[
            (Way::Key, "An API key"),
            (
                Way::Ant,
                "Anthropic's `ant`, signed in with your browser on this machine",
            ),
            (Way::Program, "Another program that prints an access token"),
            (
                Way::Identity,
                "The identity your cloud, cluster or CI gives this machine (workload identity \
                 federation)",
            ),
            (
                Way::Cloud,
                "Through a cloud you pay: Amazon, Google or Microsoft",
            ),
        ],
        Kind::Google => &[
            (Way::Key, "A Gemini API key, from Google AI Studio"),
            (Way::Cloud, "Google Cloud, by a project of yours there"),
        ],
        _ => &[
            (Way::Key, "An API key"),
            (
                Way::Identity,
                "The identity your cloud, cluster or CI gives this machine (workload identity \
                 federation)",
            ),
            (Way::Program, "A program that prints an access token"),
            (Way::Cloud, "Through a cloud you pay: Amazon or Microsoft"),
        ],
    }
}

/// Ask how `kind` is reached: the binding's answers, an address where it is not the
/// provider's own, and a key asked next where it is by one.
pub(super) fn ask(kind: Kind, asker: &Asker) -> Result<Reached, CliError> {
    println!(
        "How does oath get access to {}?",
        match kind {
            Kind::Anthropic => "Claude",
            Kind::Google => "Gemini",
            _ => "OpenAI's models",
        }
    );
    let ways = ways(kind);
    for (n, (_, said)) in ways.iter().enumerate() {
        println!("  {}) {said}", n + 1);
    }
    let way = asker.choose(
        "Access",
        "--key-stdin, --access-token-command or --endpoint",
        ways.len(),
        Some(0),
    )?;
    Ok(match ways[way].0 {
        Way::Key => Reached::default(),
        Way::Ant => Reached::by(Workload {
            access_token_command: ant(asker)?,
            ..Workload::default()
        }),
        Way::Program => {
            let flag = "--access-token-command";
            let access_token_command = program(asker, flag)?;
            Reached::by(Workload {
                keep_variable: variables(asker, &access_token_command)?,
                access_token_command,
                ..Workload::default()
            })
        }
        Way::Identity if kind == Kind::Openai => at_openai(asker)?,
        Way::Identity => Reached::by(federation(asker)?),
        Way::Cloud => super::clouds::ask(kind, asker)?,
    })
}

/// A federation at OpenAI: what names it, and where its identity token comes from.
fn at_openai(asker: &Asker) -> Result<Reached, CliError> {
    println!(
        "An owner of your organization sets this up in OpenAI's settings, under workload \
         identity, which gives the two ids asked for here."
    );
    let id = |prompt: &str, flag: &str| {
        asker.until(prompt, flag, |answer| {
            let fits = !answer.is_empty()
                && answer.len() <= 128
                && answer
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'));
            fits.then(|| answer.to_owned())
                .ok_or_else(|| "an id, as OpenAI's settings show it".to_owned())
        })
    };
    let named = Workload {
        identity_provider: Some(id("The identity provider's id", "--identity-provider")?),
        service_account: Some(id("The service account's id", "--service-account")?),
        ..Workload::default()
    };
    println!("Is its project kept to a region?");
    println!("  1) To none");
    println!("  2) To the United States");
    println!("  3) To Europe");
    let region = asker.choose("Region", "--endpoint", 3, Some(0))?;
    let endpoint = oath_runtime::cloud_identity::Endpoints::anthropic()
        .openai
        .into_iter()
        .nth(region)
        .filter(|_| region > 0);
    Ok(Reached {
        endpoint,
        ..Reached::by(identity_token(asker, named)?)
    })
}

/// Anthropic's `ant`, where the person's `PATH` finds it or where they say.
fn ant(asker: &Asker) -> Result<Vec<String>, CliError> {
    let found = on_path("ant").into_iter().find(|path| !is_apache(path));
    let prompt = match &found {
        Some(path) => format!("Where `ant` is [{}]", path.display()),
        None => {
            println!("No `ant` of Anthropic's is on your PATH. Install it as {ANT_PAGE} says.");
            "Where `ant` is, its full path".to_owned()
        }
    };
    let command = asker.until(&prompt, "--access-token-command", |answer| {
        let path = match (&found, answer) {
            (Some(path), "") => path.display().to_string(),
            (None, "") => return Err("a path is needed".to_owned()),
            (_, given) => at_home(given),
        };
        if !path.starts_with('/') {
            return Err("its full path is needed, from /".to_owned());
        }
        if is_apache(Path::new(&path)) {
            return Err("that is Apache Ant, another program of the same name".to_owned());
        }
        let command = [path.as_str(), "auth", "print-credentials", "--access-token"]
            .map(str::to_owned)
            .to_vec();
        runs(command)
    })?;
    println!(
        "If you have not signed in with it yet, run `{} auth login` in another terminal before \
         going on.",
        command[0]
    );
    Ok(command)
}

/// Whether the file at `path` is Apache Ant's launcher, a script that names its
/// foundation at its top.
fn is_apache(path: &Path) -> bool {
    use std::io::Read as _;
    let mut top = Vec::new();
    std::fs::File::open(path)
        .and_then(|file| file.take(4096).read_to_end(&mut top))
        .is_ok_and(|_| {
            String::from_utf8_lossy(&top).contains("Apache Software Foundation")
                || String::from_utf8_lossy(&top).contains("org.apache.tools.ant")
        })
}

/// A federation: what names it, and where its identity token comes from.
fn federation(asker: &Asker) -> Result<Workload, CliError> {
    println!(
        "An administrator sets this up at https://platform.claude.com/keys/workload-identity, \
         which gives the ids asked for here."
    );
    let organization = asker.until("Your organization's id", "--organization", |answer| {
        judged(answer, |o| (o, RULE.to_owned(), None, None))
    })?;
    let rule = asker.until("The rule's id, fdrl_...", "--rule", |answer| {
        judged(answer, |r| (ORGANIZATION.to_owned(), r, None, None))
    })?;
    let service_account = asker.until(
        "Its service account's id, svac_... (Enter to let the rule decide)",
        "--service-account",
        |answer| {
            optional(answer, |s| {
                (ORGANIZATION.to_owned(), RULE.to_owned(), Some(s), None)
            })
        },
    )?;
    let workspace = asker.until(
        "The workspace's id, wrkspc_... (Enter where the rule covers one)",
        "--workspace",
        |answer| {
            optional(answer, |w| {
                (ORGANIZATION.to_owned(), RULE.to_owned(), None, Some(w))
            })
        },
    )?;
    let named = Workload {
        organization: Some(organization),
        rule: Some(rule),
        service_account,
        workspace,
        ..Workload::default()
    };
    identity_token(asker, named)
}

/// `named`, with where this machine's identity token comes from.
fn identity_token(asker: &Asker, named: Workload) -> Result<Workload, CliError> {
    println!("Where is this machine's identity token?");
    println!("  1) In a file something keeps fresh");
    println!("  2) Printed by a program");
    let place = asker.choose(
        "Identity token",
        "--identity-token-file or --identity-token-command",
        2,
        None,
    )?;
    if place == 0 {
        let file = asker.until("Its full path", "--identity-token-file", |answer| {
            let path = at_home(answer);
            if !path.starts_with('/') {
                return Err("a full path is needed, from /".to_owned());
            }
            let source = IdentityTokenSource::File { path: path.clone() };
            match oath_runtime::cloud_identity::missing(&source) {
                Some(why) => Err(why),
                None => Ok(path),
            }
        })?;
        return Ok(Workload {
            identity_token_file: Some(file),
            ..named
        });
    }
    let identity_token_command = program(asker, "--identity-token-command")?;
    Ok(Workload {
        keep_variable: variables(asker, &identity_token_command)?,
        identity_token_command,
        ..named
    })
}

/// A federation's identifiers, in their order.
type Ids = (String, String, Option<String>, Option<String>);

/// `answer`, where a federation holding it as `placed` puts it is one.
fn judged(answer: &str, placed: impl Fn(String) -> Ids) -> Result<String, String> {
    let (organization, rule, service_account, workspace) = placed(answer.to_owned());
    CredentialSource::AnthropicFederation {
        organization,
        rule,
        service_account,
        workspace,
        identity: IdentityTokenSource::File {
            path: "/".to_owned(),
        },
    }
    .validate()
    .map(|()| answer.to_owned())
    .map_err(reason)
}

/// As [`judged`], nothing answered being none.
fn optional(answer: &str, placed: impl Fn(String) -> Ids) -> Result<Option<String>, String> {
    if answer.is_empty() {
        return Ok(None);
    }
    judged(answer, placed).map(Some)
}

/// A rule's words, without the field it is about.
fn reason(error: DomainError) -> String {
    match error {
        DomainError::Malformed { reason, .. } => reason.to_owned(),
        other => other.to_string(),
    }
}

/// A program and its arguments, typed as a person types them.
pub(super) fn program(asker: &Asker, flag: &str) -> Result<Vec<String>, CliError> {
    asker.until(
        "The program and its arguments, as you would type them",
        flag,
        |answer| {
            let mut command =
                shell_words(answer).ok_or_else(|| "a quote is left open".to_owned())?;
            let Some(first) = command.first_mut() else {
                return Err("a program is needed".to_owned());
            };
            *first = at_home(first);
            let command = runs(command)?;
            println!("  It is run as {}, with no shell.", command[0]);
            Ok(command)
        },
    )
}

/// `command`, where it is one the host would run: a program its own `PATH`
/// lacks and the person's has is named by its full path, since the host never
/// reads the person's.
pub(super) fn runs(mut command: Vec<String>) -> Result<Vec<String>, String> {
    let source = |command: &[String]| {
        CredentialSource::AccessCommand(TokenCommand {
            command: command.to_vec(),
            environment_kept: Vec::new(),
        })
    };
    source(&command).validate().map_err(reason)?;
    let Some(why) = oath_runtime::cloud_identity::missing_from(&source(&command)) else {
        return Ok(command);
    };
    match on_path(&command[0]).first() {
        Some(path) if !command[0].contains('/') => {
            command[0] = path.display().to_string();
            Ok(command)
        }
        _ => Err(why),
    }
}

/// The variables `command` is given beside the ones every program is.
pub(super) fn variables(asker: &Asker, command: &[String]) -> Result<Vec<String>, CliError> {
    asker.until(
        "Variables it needs from your environment, by name (Enter for none)",
        "--keep-variable",
        |answer| {
            let kept: Vec<String> = answer
                .split([' ', ','])
                .filter(|name| !name.is_empty())
                .map(str::to_owned)
                .collect();
            TokenCommand {
                command: command.to_vec(),
                environment_kept: kept.clone(),
            }
            .validate()
            .map_err(reason)?;
            Ok(kept)
        },
    )
}

/// `given` with a leading `~/` as the home's path, which no shell will do for a
/// program the host runs.
pub(super) fn at_home(given: &str) -> String {
    match (given.strip_prefix("~/"), std::env::var("HOME")) {
        (Some(rest), Ok(home)) => format!("{}/{rest}", home.trim_end_matches('/')),
        _ => given.to_owned(),
    }
}

/// Every executable called `name` on the person's `PATH`, in its order.
pub(super) fn on_path(name: &str) -> Vec<PathBuf> {
    use std::os::unix::fs::PermissionsExt as _;
    std::env::var_os("PATH")
        .map(|path| {
            std::env::split_paths(&path)
                .filter(|dir| dir.is_absolute())
                .map(|dir| dir.join(name))
                .filter(|path| {
                    std::fs::metadata(path)
                        .is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
                })
                .collect()
        })
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    // Each identifier is judged alone as it is typed, by the binding's own
    // rule, so a mistyped one is asked again before the next.
    #[test]
    fn an_identifier_is_judged_by_the_bindings_own_rule() {
        let organization = |answer: &str| judged(answer, |o| (o, RULE.to_owned(), None, None));
        assert!(organization("0b9c1f5e-3a52-4c1b-9a51-0a6a3a0f7c11").is_ok());
        for wrong in ["", "acme", "fdrl_1"] {
            assert!(organization(wrong).is_err(), "{wrong}");
        }
        let workspace = |answer: &str| {
            optional(answer, |w| {
                (ORGANIZATION.to_owned(), RULE.to_owned(), None, Some(w))
            })
        };
        assert_eq!(workspace("").unwrap(), None);
        assert_eq!(workspace("wrkspc_1").unwrap().as_deref(), Some("wrkspc_1"));
        assert!(workspace("svac_1").unwrap_err().contains("wrkspc_"));
    }

    // Apache Ant's launcher is told from Anthropic's program of the same name,
    // so the one a build tool installed is not offered as the sign-in.
    #[test]
    fn apache_ant_is_not_taken_for_anthropics() {
        let dir = tempfile::tempdir().unwrap();
        let apache = dir.path().join("apache");
        std::fs::write(
            &apache,
            "#! /bin/sh\n# Licensed to the Apache Software Foundation (ASF) under one\n",
        )
        .unwrap();
        let anthropic = dir.path().join("anthropic");
        std::fs::write(&anthropic, b"\x7fELF and more").unwrap();
        assert!(is_apache(&apache));
        assert!(!is_apache(&anthropic));
        assert!(!is_apache(&dir.path().join("absent")));
    }
}

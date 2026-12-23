//! What a local MCP server's configuration and an executable skill's
//! manifest declare their launched process may reach and hold:
//!
//! ```toml
//! network = ["api.github.com:443", "*.github.com:443"]
//!
//! [env]
//! GITHUB_TOKEN = "gh-token"     # a `process:` binding, by its name
//! ```
//!
//! `network` is destinations, written as a process's `network.connect` names
//! them; `env` maps each variable to the name of a binding for processes. A binding is declared by the system's or the person's
//! `credentials.toml` alone: a value here is a name and nothing else, so a
//! configuration or a manifest, a project's above all, never defines one, and a
//! table, a keyring entry or a value where a name goes is refused. The bounds
//! and the variables a reference may not name are an `exec`'s
//! ([`oath_execution::capability::process`]), so a launch asks for nothing a
//! process could not.
//!
//! A refusal names what is wrong and never quotes what was written
//! ([`crate::refusal`]), but for one: a wildcard on a public suffix,
//! `*.github.io:443`, refused as it is wherever a destination is parsed, names
//! the suffix, which parsed as a host name first.

use std::collections::BTreeMap;

use oath_core::DomainError;
use oath_core::egress::NetworkDestination;
use oath_core::extension::{LaunchDeclaration, valid_skill_name};
use oath_execution::capability::process::{
    MAX_PROCESS_DESTINATIONS, MAX_SECRET_REFERENCES, check_variable,
};

use crate::refusal::Refusal;

/// Why a declaration is refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Refused {
    /// What is wrong, in a fixed phrase.
    Phrase(&'static str),
    /// A destination is a wildcard on this public suffix.
    PublicSuffix(String),
}

impl Refused {
    /// The refusal a configuration or a manifest gives: a phrase as
    /// `phrase` makes one of it, a public suffix as
    /// [`Refusal::PublicSuffix`] whatever declared it.
    pub fn into_refusal(self, phrase: impl FnOnce(&'static str) -> Refusal) -> Refusal {
        match self {
            Self::Phrase(text) => phrase(text),
            Self::PublicSuffix(suffix) => Refusal::PublicSuffix { suffix },
        }
    }
}

impl From<&'static str> for Refused {
    fn from(text: &'static str) -> Self {
        Self::Phrase(text)
    }
}

/// Read a declaration from its two keys, `network` and `env`, either
/// absent.
///
/// # Errors
///
/// Returns why it is refused: a fixed phrase, or the public suffix a
/// destination is a wildcard on.
pub fn read(
    network: Option<&toml::Value>,
    env: Option<&toml::Value>,
) -> Result<LaunchDeclaration, Refused> {
    let mut declared = LaunchDeclaration::default();
    match network {
        None => {}
        Some(toml::Value::Array(items)) => {
            for item in items {
                let destination: NetworkDestination = item
                    .as_str()
                    .ok_or("`network` is a list of destinations, each a string")?
                    .parse()
                    .map_err(|error| match error {
                        DomainError::WildcardOnPublicSuffix { suffix } => {
                            Refused::PublicSuffix(suffix)
                        }
                        _ => Refused::Phrase(
                            "`network` names destinations as host:port, *.domain:port, \
                             address:port or address/prefix:port",
                        ),
                    })?;
                if !declared.network.contains(&destination) {
                    declared.network.push(destination);
                }
            }
        }
        Some(_) => return Err("`network` is a list of destinations, each a string".into()),
    }
    if declared.network.len() > MAX_PROCESS_DESTINATIONS {
        return Err("`network` names at most 8 destinations".into());
    }
    match env {
        None => {}
        Some(toml::Value::Table(table)) => {
            let mut references = BTreeMap::new();
            for (variable, binding) in table {
                // A name and nothing else: a binding is the system's or the
                // person's to declare, never a configuration's or a
                // manifest's.
                let toml::Value::String(binding) = binding else {
                    return Err(
                        "`env` names a binding for processes by its name; a binding is declared \
                         in the system's or the person's credentials.toml, never here"
                            .into(),
                    );
                };
                if !valid_skill_name(binding) {
                    return Err("`env` names each binding by its name: lowercase letters, \
                                digits and single hyphens"
                        .into());
                }
                check_variable(variable).map_err(|_| {
                    "`env` names a variable [A-Z_][A-Z0-9_]*, none the sandbox sets and \
                     no LD_*"
                })?;
                references.insert(variable.clone(), binding.clone());
            }
            if references.len() > MAX_SECRET_REFERENCES {
                return Err("`env` names at most 8 variables".into());
            }
            declared.env = references;
        }
        Some(_) => {
            return Err(
                "`env` is a table of variables, each naming a binding for processes by its name"
                    .into(),
            );
        }
    }
    Ok(declared)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(text: &str) -> Result<LaunchDeclaration, String> {
        let table: toml::Table = toml::from_str(text).unwrap();
        read(table.get("network"), table.get("env"))
            .map_err(|why| why.into_refusal(Refusal::Manifest).to_string())
    }

    // A declaration is destinations, as a process's `network.connect` names
    // them, and variables each naming a binding for processes; absent, it
    // declares nothing.
    #[test]
    fn a_declaration_is_destinations_and_variables_naming_bindings() {
        assert!(parse("").unwrap().is_empty());
        let declared = parse(
            "network = [\"api.github.com:443\", \"*.example.com:443\", \"api.github.com:443\"]\n\
             [env]\nGITHUB_TOKEN = \"gh-token\"\n",
        )
        .unwrap();
        assert_eq!(declared.network.len(), 2, "a destination is taken once");
        assert_eq!(declared.network[0].to_string(), "api.github.com:443");
        assert_eq!(declared.env["GITHUB_TOKEN"], "gh-token");
    }

    // "bindings stay the system's and the person's alone". A table, a keyring
    // entry, a list or a value where a binding's name goes is refused, so no
    // configuration or manifest defines a binding.
    #[test]
    fn a_declaration_defining_a_binding_is_refused() {
        for env in [
            "[env.TOKEN]\nkeyring = { service = \"oath\", account = \"gh\" }\n",
            "[env.TOKEN]\nenvironment = \"GITHUB_TOKEN\"\n",
            "[env]\nTOKEN = { value = \"ghp_inline\" }\n",
            "[env]\nTOKEN = [\"gh-token\"]\n",
            "[env]\nTOKEN = 7\n",
            "env = \"gh-token\"\n",
        ] {
            let refused = parse(env).unwrap_err();
            assert!(
                refused.contains("never here") || refused.contains("a table"),
                "{env}"
            );
        }
    }

    // A server's or a skill's declared destinations are parsed as every
    // destination is, so a wildcard on a public suffix is refused, naming the
    // suffix and why, as a skill's manifest and as a server's configuration; a
    // host beneath one and a wildcard one label further down are declared.
    #[test]
    fn a_declared_wildcard_on_a_public_suffix_is_refused_naming_it() {
        for (wildcard, suffix) in [
            ("*.co.uk:443", "co.uk"),
            ("*.github.io:443", "github.io"),
            ("*.s3.amazonaws.com:443", "s3.amazonaws.com"),
        ] {
            let table: toml::Table =
                toml::from_str(&format!("network = [\"crates.io:443\", \"{wildcard}\"]\n"))
                    .unwrap();
            let refused = read(table.get("network"), None).unwrap_err();
            assert_eq!(refused, Refused::PublicSuffix(suffix.to_owned()));
            for said in [
                refused.clone().into_refusal(Refusal::Manifest).to_string(),
                refused
                    .into_refusal(|phrase| Refusal::Integration(phrase.to_owned()))
                    .to_string(),
            ] {
                assert!(
                    said.starts_with(&format!(
                        "*.{suffix} would reach any site anyone can register beneath {suffix}"
                    )),
                    "{said}"
                );
            }
        }
        let declared =
            parse("network = [\"example.github.io:443\", \"*.example.co.uk:443\"]\n").unwrap();
        assert_eq!(declared.network.len(), 2);
        // Anything else wrong with a destination is the fixed phrase still.
        assert!(
            parse("network = [\"*.example\"]\n")
                .unwrap_err()
                .starts_with("`network` names destinations as")
        );
    }

    // Takes them: an `exec`'s bounds and variables, so a launch asks for
    // nothing a process could not.
    #[test]
    fn a_declaration_keeps_to_a_processs_bounds_and_variables() {
        let nine: Vec<String> = (0..9).map(|i| format!("\"h{i}.example:443\"")).collect();
        assert!(parse(&format!("network = [{}]\n", nine.join(", "))).is_err());
        let refs: String = (0..9).map(|i| format!("V{i} = \"b\"\n")).collect();
        assert!(parse(&format!("[env]\n{refs}")).is_err());
        for variable in [
            "PATH",
            "HOME",
            "HTTPS_PROXY",
            "SSL_CERT_FILE",
            "LD_PRELOAD",
            "lower",
        ] {
            assert!(
                parse(&format!("[env]\n{variable} = \"b\"\n")).is_err(),
                "{variable}"
            );
        }
        for network in [
            "network = \"api.github.com:443\"",
            "network = [\"api.github.com\"]",
            "network = [443]",
        ] {
            assert!(parse(network).is_err(), "{network}");
        }
        assert!(parse("[env]\nTOKEN = \"Not A Name\"\n").is_err());
    }
}

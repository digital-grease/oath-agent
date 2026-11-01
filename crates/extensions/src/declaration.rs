//! What a local MCP server's configuration and an executable skill's
//! manifest declare their launched process may reach and hold:
//!
//! ```toml
//! network = ["api.github.com:443", "*.githubusercontent.com:443"]
//!
//! [env]
//! GITHUB_TOKEN = "gh-token"     # a `process:` binding, by its name
//! ```
//!
//! `network` is destinations form; `env` maps each variable to the name of a
//! binding for processes. A binding is declared by the system's or the person's
//! `credentials.toml` alone: a value here is a name and nothing else, so a
//! configuration or a manifest, a project's above all, never defines one, and a
//! table, a keyring entry or a value where a name goes is refused. The bounds
//! and the variables a reference may not name are an `exec`'s
//! ([`oath_execution::capability::process`]), so a launch asks for nothing a
//! process could not.
//!
//! A refusal names what is wrong and never quotes what was written
//! ([`crate::refusal`]).

use std::collections::BTreeMap;

use oath_core::egress::NetworkDestination;
use oath_core::extension::{LaunchDeclaration, valid_skill_name};
use oath_execution::capability::process::{
    MAX_PROCESS_DESTINATIONS, MAX_SECRET_REFERENCES, check_variable,
};

/// The keys a declaration takes.
pub const KEYS: [&str; 2] = ["network", "env"];

/// Read a declaration from its two keys, either absent.
///
/// # Errors
///
/// Returns why it is refused, in a fixed phrase.
pub fn read(
    network: Option<&toml::Value>,
    env: Option<&toml::Value>,
) -> Result<LaunchDeclaration, &'static str> {
    let mut declared = LaunchDeclaration::default();
    match network {
        None => {}
        Some(toml::Value::Array(items)) => {
            for item in items {
                let destination: NetworkDestination = item
                    .as_str()
                    .ok_or("`network` is a list of destinations, each a string")?
                    .parse()
                    .map_err(|_| {
                        "`network` names destinations as host:port, *.domain:port, \
                         address:port or address/prefix:port"
                    })?;
                if !declared.network.contains(&destination) {
                    declared.network.push(destination);
                }
            }
        }
        Some(_) => return Err("`network` is a list of destinations, each a string"),
    }
    if declared.network.len() > MAX_PROCESS_DESTINATIONS {
        return Err("`network` names at most 8 destinations");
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
                         in the system's or the person's credentials.toml, never here",
                    );
                };
                if !valid_skill_name(binding) {
                    return Err("`env` names each binding by its name: lowercase letters, \
                                digits and single hyphens");
                }
                check_variable(variable).map_err(|_| {
                    "`env` names a variable [A-Z_][A-Z0-9_]*, none the sandbox sets and \
                     no LD_*"
                })?;
                references.insert(variable.clone(), binding.clone());
            }
            if references.len() > MAX_SECRET_REFERENCES {
                return Err("`env` names at most 8 variables");
            }
            declared.env = references;
        }
        Some(_) => {
            return Err(
                "`env` is a table of variables, each naming a binding for processes by its name",
            );
        }
    }
    Ok(declared)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(text: &str) -> Result<LaunchDeclaration, &'static str> {
        let table: toml::Table = toml::from_str(text).unwrap();
        read(table.get("network"), table.get("env"))
    }

    // A declaration is destinations form and variables each naming a binding
    // for processes; absent, it declares nothing.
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

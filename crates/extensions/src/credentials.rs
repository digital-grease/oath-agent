//! Credential bindings declared in configuration.
//!
//! ```toml
//! schema_version = 1
//!
//! [credentials.github]
//! integration = "github"                              # the integration it is for
//! type = "API_KEY"                                     # the default
//! keyring = { service = "oath", account = "github" }  # read first
//! environment = "GITHUB_TOKEN"                         # read second
//! ```
//!
//! A binding names where its material is read from and never holds it: a key that
//! could carry a secret, `token`, `value`, `secret`, `password` or anything else
//! unknown, refuses the binding rather than warning, so a secret pasted into the
//! file is never read, stored or recorded. Bindings come from the system's and the
//! user's configuration only, never a project's.

use std::collections::BTreeMap;

use oath_core::inference::{CredentialSource, CredentialType};

use crate::refusal::Refusal;

/// The schema version this build reads.
pub const SCHEMA_VERSION: i64 = 1;

/// The largest file read. **Provisional**: a binding is four lines.
pub const MAX_CREDENTIALS_BYTES: u64 = 64 * 1024;

/// A binding as declared.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Declared {
    /// Its name, which an integration's `credential` names.
    pub name: String,
    /// The integration it is for.
    pub integration: String,
    /// The kind of credential.
    pub credential_type: CredentialType,
    /// Where its material is read from, in order.
    pub storage_ref: Vec<CredentialSource>,
}

/// A file's bindings, and those it refused, by name.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Declarations {
    /// The bindings read.
    pub bindings: Vec<Declared>,
    /// The bindings refused, each with why.
    pub refused: Vec<(String, Refusal)>,
}

fn refuse(reason: impl Into<String>) -> Refusal {
    Refusal::Credential(reason.into())
}

/// Read a `credentials.toml`.
///
/// # Errors
///
/// Returns a [`Refusal`] for a file that does not parse or names the wrong
/// schema version; a single wrong binding is refused on its own, in
/// [`Declarations::refused`].
pub fn read(text: &str) -> Result<Declarations, Refusal> {
    let table: toml::Table =
        toml::from_str(text).map_err(|_| refuse("credentials.toml does not parse as TOML"))?;
    if table
        .get("schema_version")
        .and_then(toml::Value::as_integer)
        != Some(SCHEMA_VERSION)
    {
        return Err(refuse("credentials.toml's `schema_version` is 1"));
    }
    if table
        .keys()
        .any(|k| !matches!(k.as_str(), "schema_version" | "credentials"))
    {
        return Err(refuse(
            "credentials.toml holds `schema_version` and `credentials` only",
        ));
    }
    let entries = match table.get("credentials") {
        None => return Ok(Declarations::default()),
        Some(toml::Value::Table(entries)) => entries,
        Some(_) => return Err(refuse("`credentials` is a table of bindings")),
    };
    let mut out = Declarations::default();
    for (name, entry) in entries {
        match binding(name, entry) {
            Ok(declared) => out.bindings.push(declared),
            Err(refusal) => out.refused.push((name.clone(), refusal)),
        }
    }
    Ok(out)
}

fn binding(name: &str, entry: &toml::Value) -> Result<Declared, Refusal> {
    if !oath_core::extension::valid_skill_name(name) {
        return Err(refuse(
            "a binding's name is lowercase letters, digits and single hyphens",
        ));
    }
    let toml::Value::Table(entry) = entry else {
        return Err(refuse("a binding is a table"));
    };
    if entry.keys().any(|k| {
        !matches!(
            k.as_str(),
            "integration" | "type" | "keyring" | "environment"
        )
    }) {
        return Err(refuse(
            "a binding names `integration`, `type`, `keyring` and `environment` only, \
             never the material",
        ));
    }
    let integration = entry
        .get("integration")
        .and_then(toml::Value::as_str)
        .filter(|i| crate::integration::valid_name(i))
        .ok_or_else(|| refuse("a binding names the `integration` it is for"))?
        .to_owned();
    let credential_type = match entry.get("type").map(|v| v.as_str()) {
        None | Some(Some("API_KEY")) => CredentialType::ApiKey,
        _ => {
            return Err(refuse(
                "`type` is \"API_KEY\": OAuth is not built",
            ));
        }
    };
    let mut storage_ref = Vec::new();
    if let Some(keyring) = entry.get("keyring") {
        let keyring = keyring
            .as_table()
            .ok_or_else(|| refuse("`keyring` is `{ service, account }`"))?;
        let field = |key: &str| {
            keyring
                .get(key)
                .and_then(toml::Value::as_str)
                .filter(|v| !v.is_empty())
                .map(str::to_owned)
        };
        if keyring.len() != 2 {
            return Err(refuse("`keyring` is `{ service, account }`"));
        }
        let (Some(service), Some(account)) = (field("service"), field("account")) else {
            return Err(refuse("`keyring` is `{ service, account }`"));
        };
        storage_ref.push(CredentialSource::Keyring { service, account });
    }
    if let Some(variable) = entry.get("environment") {
        let variable = variable
            .as_str()
            .filter(|v| {
                !v.is_empty()
                    && v.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
                    && !v.starts_with(|c: char| c.is_ascii_digit())
            })
            .ok_or_else(|| refuse("`environment` is a variable's name"))?;
        storage_ref.push(CredentialSource::Environment {
            variable: variable.to_owned(),
        });
    }
    if storage_ref.is_empty() {
        return Err(refuse(
            "a binding names a `keyring` entry or an `environment` variable",
        ));
    }
    Ok(Declared {
        name: name.to_owned(),
        integration,
        credential_type,
        storage_ref,
    })
}

/// Bindings from the system's and the user's files together. A name both
/// declare is refused in both, since an override must be explicit.
#[must_use]
pub fn merge(system: Declarations, user: Declarations) -> Declarations {
    let mut counts: BTreeMap<String, usize> = BTreeMap::new();
    for declared in system.bindings.iter().chain(&user.bindings) {
        *counts.entry(declared.name.clone()).or_default() += 1;
    }
    let mut out = Declarations {
        bindings: Vec::new(),
        refused: system.refused.into_iter().chain(user.refused).collect(),
    };
    for declared in system.bindings.into_iter().chain(user.bindings) {
        if counts[&declared.name] > 1 {
            out.refused
                .push((declared.name, Refusal::NameTaken("credential binding")));
        } else {
            out.bindings.push(declared);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    const FILE: &str = "schema_version = 1\n[credentials.github]\nintegration = \"github\"\nkeyring = { service = \"oath\", account = \"github\" }\nenvironment = \"GITHUB_TOKEN\"\n";

    // A binding names its sources in order, a keyring entry and then an
    // environment variable.
    #[test]
    fn a_binding_names_its_sources_in_order() {
        let declared = read(FILE).unwrap();
        assert_eq!(declared.bindings.len(), 1);
        let binding = &declared.bindings[0];
        assert_eq!(binding.credential_type, CredentialType::ApiKey);
        assert_eq!(
            binding.storage_ref,
            [
                CredentialSource::Keyring {
                    service: "oath".into(),
                    account: "github".into()
                },
                CredentialSource::Environment {
                    variable: "GITHUB_TOKEN".into()
                }
            ]
        );
    }

    // Material written into the file refuses the binding and is never echoed;
    // the refusal names no value.
    #[test]
    fn a_binding_that_holds_material_is_refused_without_quoting_it() {
        let secret = format!("{}{}", "ghp_", "x".repeat(20));
        let text = format!("{FILE}token = \"{secret}\"\n");
        let declared = read(&text).unwrap();
        assert!(declared.bindings.is_empty());
        let (name, refusal) = &declared.refused[0];
        assert_eq!(name, "github");
        assert!(!refusal.to_string().contains(&secret));
        let top = format!("schema_version = 1\nsecret = \"{secret}\"\n");
        assert!(!read(&top).unwrap_err().to_string().contains(&secret));
    }

    // No OAuth, and a binding names somewhere to read from.
    #[test]
    fn a_binding_without_a_source_or_of_another_type_is_refused() {
        let none = "schema_version = 1\n[credentials.github]\nintegration = \"github\"\n";
        assert_eq!(read(none).unwrap().refused.len(), 1);
        let oauth = format!("{FILE}type = \"OAUTH\"\n");
        assert_eq!(read(&oauth).unwrap().refused.len(), 1);
    }

    // A name both the system and the user declare is refused in both.
    #[test]
    fn a_name_declared_twice_is_refused_in_both() {
        let merged = merge(read(FILE).unwrap(), read(FILE).unwrap());
        assert!(merged.bindings.is_empty());
        assert_eq!(merged.refused.len(), 2);
    }
}

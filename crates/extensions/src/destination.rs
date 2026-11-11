//! Where a telemetry exporter's output goes: `plugins.toml`.
//!
//! ```toml
//! schema_version = 1
//!
//! [exporters.otel]                                   # the plugin, by name
//! url = "https://collector.example:4318/v1/traces"  # https, or http to loopback
//! credential = "otel"                                # a binding for plugin = "otel"
//! header = "X-Api-Key"                               # where it goes; a bearer token
//!                                                    # in Authorization when absent
//! ```
//!
//! Read from the system's and the person's configuration directories only,
//! never a project's: where telemetry goes and what credential it carries
//! are the operator's. A plugin both files name is refused in both, as a credential
//! binding is, since an override must be explicit. Every key is known or the
//! destination is refused: a key that could carry a secret is never read. The host
//! sends what the plugin renders here; the plugin never sees the URL or the
//! credential.

use std::collections::BTreeSet;

use crate::discovery::ExtensionDirectories;
use crate::refusal::Refusal;

/// The schema version this build reads.
pub const SCHEMA_VERSION: i64 = 1;

/// The largest file read. **Provisional**: a destination is four lines.
pub const MAX_PLUGINS_TOML_BYTES: u64 = 64 * 1024;

/// One exporter's destination.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Destination {
    /// The plugin it is for, by name.
    pub plugin: String,
    /// Where its output is sent.
    pub url: String,
    /// The credential binding it carries, if any; the binding names
    /// `plugin = "<this plugin>"`.
    pub credential: Option<String>,
    /// The header the credential is sent in; a bearer token in
    /// `Authorization` when `None`.
    pub header: Option<String>,
}

/// A file's destinations, and those it refused, by plugin.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Destinations {
    /// The destinations read.
    pub destinations: Vec<Destination>,
    /// The destinations refused, each with why.
    pub refused: Vec<(String, Refusal)>,
}

impl Destinations {
    /// The destination for `plugin`, if one is configured.
    #[must_use]
    pub fn of(&self, plugin: &str) -> Option<&Destination> {
        self.destinations.iter().find(|d| d.plugin == plugin)
    }
}

fn refuse(reason: impl Into<String>) -> Refusal {
    Refusal::Destination(reason.into())
}

/// The keys a destination holds, never a credential's material.
pub const DESTINATION_KEYS: &[&str] = &["url", "credential", "header"];

/// Read the `plugins.toml` at `path`, of `layer`, whose text is `text`, as
/// [`read`] does, each refusal placed in the file: its path, line and
/// column, the key's path and, for an unknown key, the nearest known one,
/// quoting no value.
///
/// # Errors
///
/// As [`read`].
pub fn read_file(
    path: &std::path::Path,
    layer: oath_core::config_error::ConfigLayer,
    text: &str,
) -> Result<Destinations, Refusal> {
    use oath_core::config_error::{
        ConfigError, ConfigErrorKind, ConfigFault, KeyPath, unknown_keys,
    };
    let placed = |fault| refuse(ConfigError::in_file(path, Some(layer), text, fault).to_string());
    let table: toml::Table =
        toml::from_str(text).map_err(|e| placed(ConfigFault::from_toml(text, &e)))?;
    if table
        .get("schema_version")
        .and_then(toml::Value::as_integer)
        != Some(SCHEMA_VERSION)
    {
        return Err(placed(ConfigFault::new(
            ConfigErrorKind::Version,
            KeyPath::of(&["schema_version"]),
            "plugins.toml's `schema_version` is 1",
        )));
    }
    if let Some(fault) = unknown_keys(&table, &KeyPath::top(), &["schema_version", "exporters"])
        .into_iter()
        .next()
    {
        return Err(placed(fault));
    }
    let mut out = read(text)?;
    // Each destination refused is placed at its entry, or at its key.
    for (plugin, refusal) in &mut out.refused {
        let at = KeyPath::of(&["exporters", plugin.as_str()]);
        let entry = table
            .get("exporters")
            .and_then(|e| e.get(plugin.as_str()))
            .and_then(toml::Value::as_table);
        let fault = entry
            .and_then(|entry| {
                unknown_keys(entry, &at, DESTINATION_KEYS)
                    .into_iter()
                    .next()
            })
            .or_else(|| {
                entry.and_then(|entry| {
                    entry
                        .iter()
                        .find(|(key, value)| {
                            DESTINATION_KEYS.contains(&key.as_str()) && !value.is_str()
                        })
                        .map(|(key, _)| {
                            ConfigFault::wrong_type(at.clone().key(key), format!("`{key}` is text"))
                        })
                })
            })
            .unwrap_or_else(|| ConfigFault::invalid(at, refusal.to_string()));
        *refusal = placed(fault);
    }
    Ok(out)
}

/// Read a `plugins.toml`.
///
/// # Errors
///
/// Returns a [`Refusal`] for a file that does not parse or names the wrong
/// schema version; one wrong destination is refused on its own.
pub fn read(text: &str) -> Result<Destinations, Refusal> {
    let table: toml::Table =
        toml::from_str(text).map_err(|_| refuse("plugins.toml does not parse as TOML"))?;
    if table
        .get("schema_version")
        .and_then(toml::Value::as_integer)
        != Some(SCHEMA_VERSION)
    {
        return Err(refuse("plugins.toml's `schema_version` is 1"));
    }
    if table
        .keys()
        .any(|k| !matches!(k.as_str(), "schema_version" | "exporters"))
    {
        return Err(refuse(
            "plugins.toml holds `schema_version` and `exporters` only",
        ));
    }
    let entries = match table.get("exporters") {
        None => return Ok(Destinations::default()),
        Some(toml::Value::Table(entries)) => entries,
        Some(_) => return Err(refuse("`exporters` is a table of destinations")),
    };
    let mut out = Destinations::default();
    for (plugin, entry) in entries {
        match destination(plugin, entry) {
            Ok(destination) => out.destinations.push(destination),
            Err(refusal) => out.refused.push((plugin.clone(), refusal)),
        }
    }
    Ok(out)
}

fn destination(plugin: &str, entry: &toml::Value) -> Result<Destination, Refusal> {
    if !oath_core::extension::valid_skill_name(plugin) {
        return Err(refuse(
            "an exporter is named as its plugin is: lowercase letters, digits and single hyphens",
        ));
    }
    let toml::Value::Table(entry) = entry else {
        return Err(refuse("a destination is a table"));
    };
    if entry
        .keys()
        .any(|k| !matches!(k.as_str(), "url" | "credential" | "header"))
    {
        return Err(refuse(
            "a destination names `url`, `credential` and `header` only, never a credential's \
             material",
        ));
    }
    let text = |key: &str| -> Result<Option<String>, Refusal> {
        match entry.get(key) {
            None => Ok(None),
            Some(toml::Value::String(value)) => Ok(Some(value.clone())),
            Some(_) => Err(refuse(format!("`{key}` is text"))),
        }
    };
    let url = text("url")?.ok_or_else(|| refuse("a destination names its `url`"))?;
    crate::integration::check_url(&url).map_err(|refusal| match refusal {
        Refusal::Integration(reason) => Refusal::Destination(reason),
        other => other,
    })?;
    let credential = text("credential")?;
    if let Some(name) = &credential
        && !oath_core::extension::valid_skill_name(name)
    {
        return Err(refuse("`credential` names a binding"));
    }
    let header = text("header")?;
    if header.is_some() && credential.is_none() {
        return Err(refuse("`header` says where a `credential` goes"));
    }
    if let Some(header) = &header
        && !crate::integration::credential_header(header)
    {
        return Err(refuse("`header` is a header a credential may be sent in"));
    }
    Ok(Destination {
        plugin: plugin.to_owned(),
        url,
        credential,
        header,
    })
}

/// Destinations from the system's and the person's files together. A plugin
/// both name is refused in both, whether or not either file's entry for it
/// was itself refused: a name in one file is never the other's to supply.
#[must_use]
pub fn merge(system: Destinations, user: Destinations) -> Destinations {
    // The plugins a file names, its refused entries included; a refusal of
    // the whole file names none.
    let named = |file: &Destinations| -> BTreeSet<String> {
        file.destinations
            .iter()
            .map(|d| d.plugin.clone())
            .chain(
                file.refused
                    .iter()
                    .filter(|(name, _)| name != "plugins.toml")
                    .map(|(name, _)| name.clone()),
            )
            .collect()
    };
    let (by_system, by_user) = (named(&system), named(&user));
    let mut out = Destinations {
        destinations: Vec::new(),
        refused: system.refused.into_iter().chain(user.refused).collect(),
    };
    for destination in system.destinations.into_iter().chain(user.destinations) {
        if by_system.contains(&destination.plugin) && by_user.contains(&destination.plugin) {
            out.refused.push((
                destination.plugin,
                refuse("the system's and the person's plugins.toml both name this exporter"),
            ));
        } else {
            out.destinations.push(destination);
        }
    }
    out
}

/// The destinations in `directories`' system and person files; a project's
/// is never read.
#[must_use]
pub fn load(directories: &ExtensionDirectories) -> Destinations {
    let one = |dir: Option<&std::path::Path>| -> Destinations {
        let Some(dir) = dir else {
            return Destinations::default();
        };
        let path = dir.join("plugins.toml");
        if !path.exists() {
            return Destinations::default();
        }
        let layer = if Some(dir) == directories.system.as_deref() {
            oath_core::config_error::ConfigLayer::System
        } else {
            oath_core::config_error::ConfigLayer::Person
        };
        let read_one =
            crate::discovery::read_file(&path, MAX_PLUGINS_TOML_BYTES, false).and_then(|bytes| {
                let text =
                    std::str::from_utf8(&bytes).map_err(|_| refuse("plugins.toml is not UTF-8"))?;
                read_file(&path, layer, text)
            });
        read_one.unwrap_or_else(|refusal| Destinations {
            destinations: Vec::new(),
            refused: vec![("plugins.toml".into(), refusal)],
        })
    };
    merge(
        one(directories.system.as_deref()),
        one(directories.user.as_deref()),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    const ONE: &str = "schema_version = 1\n[exporters.otel]\nurl = \"https://collector.example/v1/traces\"\ncredential = \"otel\"\n";

    #[test]
    fn a_destination_is_read() {
        let read = read(ONE).unwrap();
        assert_eq!(
            read.of("otel"),
            Some(&Destination {
                plugin: "otel".into(),
                url: "https://collector.example/v1/traces".into(),
                credential: Some("otel".into()),
                header: None,
            })
        );
        let local = read_one("[exporters.otel]\nurl = \"http://127.0.0.1:4318/v1/traces\"\n");
        assert_eq!(local.destinations.len(), 1);
    }

    fn read_one(body: &str) -> Destinations {
        read(&format!("schema_version = 1\n{body}")).unwrap()
    }

    // A destination is https except to loopback, carries no credential in its
    // URL or as a key, and sends one only in a header the transport does not
    // set itself.
    #[test]
    fn a_destination_that_could_leak_or_rewrite_is_refused() {
        for body in [
            "[exporters.otel]\nurl = \"http://collector.example/v1/traces\"\n",
            "[exporters.otel]\nurl = \"https://user:pass@collector.example/\"\n",
            "[exporters.otel]\nurl = \"https://collector.example/\"\ntoken = \"sk-123\"\n",
            "[exporters.otel]\nurl = \"https://collector.example/\"\nheader = \"X-Api-Key\"\n",
            "[exporters.otel]\nurl = \"https://collector.example/\"\ncredential = \"otel\"\nheader = \"Host\"\n",
            "[exporters.otel]\ncredential = \"otel\"\n",
            "[exporters.Bad_Name]\nurl = \"https://collector.example/\"\n",
        ] {
            let read = read_one(body);
            assert!(read.destinations.is_empty(), "accepted: {body}");
            assert_eq!(read.refused.len(), 1, "{body}");
        }
        assert!(read("schema_version = 2\n").is_err());
        assert!(read("schema_version = 1\npassword = \"x\"\n").is_err());
    }

    // An override must be explicit: a plugin both files name is refused in
    // both.
    #[test]
    fn a_plugin_both_files_name_is_refused_in_both() {
        let merged = merge(read(ONE).unwrap(), read(ONE).unwrap());
        assert!(merged.destinations.is_empty());
        assert_eq!(merged.refused.len(), 2);
        // Even when one file's entry is itself refused.
        let broken = read(
            "schema_version = 1\n[exporters.otel]\nurl = \"https://a.example/v1\"\ntoken = \"x\"\n",
        )
        .unwrap();
        assert!(broken.of("otel").is_none());
        let merged = merge(broken, read(ONE).unwrap());
        assert!(merged.destinations.is_empty(), "{merged:?}");
    }

    #[test]
    fn a_project_is_never_read_and_files_are_read_from_both_directories() {
        let dir = tempfile::tempdir().unwrap();
        let system = dir.path().join("etc");
        let user = dir.path().join("config");
        std::fs::create_dir_all(&system).unwrap();
        std::fs::create_dir_all(&user).unwrap();
        std::fs::write(user.join("plugins.toml"), ONE).unwrap();
        std::fs::write(
            system.join("plugins.toml"),
            "schema_version = 1\n[exporters.other]\nurl = \"https://other.example/\"\n",
        )
        .unwrap();
        let loaded = load(&ExtensionDirectories {
            system: Some(system),
            user: Some(user),
            project: true,
        });
        assert!(loaded.of("otel").is_some() && loaded.of("other").is_some());
        assert!(loaded.refused.is_empty());
    }
}

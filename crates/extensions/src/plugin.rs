//! A runtime plugin's package, read: its `plugin.toml`.
//!
//! Nothing here grants anything. The interfaces a plugin declares are what it
//! may be asked to serve, the visibility it asks for is shown to the person who
//! enables it, and what it may see is the grant its run holds, never what its
//! manifest says.

use oath_core::extension::{ExtensionClass, ExtensionIdentity, valid_skill_name};
use oath_core::plugin::{ExportVisibility, PluginInterface};
use oath_execution::package::Package;

use crate::refusal::Refusal;
use crate::skill::package_digest;

/// The schema version of `plugin.toml` this build reads.
pub const MANIFEST_SCHEMA_VERSION: i64 = 1;

/// The longest description. **Provisional**: as a skill's, the Agent Skills
/// format's own bound.
pub const MAX_DESCRIPTION_CHARS: usize = 1024;

/// The most arguments a plugin's launch may name. **Provisional**: a launcher
/// takes a handful of flags; 64 is far beyond one.
pub const MAX_ARGS: usize = 64;

/// A runtime plugin, read and checked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Plugin {
    /// Its identity: class, publisher, name, version and its package's
    /// digest.
    pub identity: ExtensionIdentity,
    /// What it is for, as its author wrote it.
    pub description: String,
    /// How it is started.
    pub launch: Launch,
    /// The interfaces it declares, each with the versions it serves; at
    /// least one this host serves at a version it serves.
    pub interfaces: Vec<DeclaredInterface>,
    /// The most of the trace it asks to see, shown to the person who enables
    /// it; what it is given is its grant's.
    pub requested_visibility: ExportVisibility,
    /// A Python plugin's environment digest: its manifest and its
    /// `requirements.txt` together, naming the environment it runs in, as an
    /// executable skill's does.
    pub environment_digest: Option<oath_core::artifact::ContentDigest>,
}

/// How a plugin is started: an executable and its arguments, or a module run on
/// the managed Python runtime in an environment of its own.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Launch {
    /// An executable within its package, and its argument vector.
    Program {
        /// Its path within the package.
        path: String,
        /// Its arguments, passed as they are, never through a shell.
        args: Vec<String>,
    },
    /// A Python module within its package, its dependencies in a
    /// `requirements.txt` beside the manifest.
    Python {
        /// The module's path within the package.
        module: String,
    },
}

/// An interface a plugin declares.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeclaredInterface {
    /// The interface.
    pub interface: PluginInterface,
    /// The versions of it the plugin serves, ascending.
    pub versions: Vec<u32>,
}

impl Plugin {
    /// The newest version of `interface` that the plugin and this host both
    /// serve, if any: what its start agrees.
    #[must_use]
    pub fn agreeable(&self, interface: PluginInterface) -> Option<u32> {
        let declared = self.interfaces.iter().find(|d| d.interface == interface)?;
        declared
            .versions
            .iter()
            .rev()
            .find(|v| interface.served_versions().contains(v))
            .copied()
    }
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct RawManifest {
    schema_version: i64,
    name: String,
    version: String,
    publisher: Option<String>,
    description: String,
    launch: RawLaunch,
    interfaces: Vec<RawInterface>,
    #[serde(default)]
    requests: RawRequests,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct RawLaunch {
    program: Option<String>,
    #[serde(default)]
    args: Vec<String>,
    python: Option<String>,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct RawInterface {
    name: String,
    versions: Vec<u32>,
}

#[derive(serde::Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct RawRequests {
    visibility: Option<String>,
    #[serde(default)]
    overrides: Vec<String>,
}

/// Read the plugin in `package`, found in a directory named `dir_name`,
/// whose publisher defaults to `default_publisher`.
///
/// # Errors
///
/// Returns a [`Refusal`] naming what is wrong: the plugin is not recorded.
pub fn read(dir_name: &str, package: &Package, default_publisher: &str) -> Result<Plugin, Refusal> {
    let source = package
        .get("plugin.toml")
        .ok_or(Refusal::Plugin("a plugin directory holds a plugin.toml"))?;
    let text = std::str::from_utf8(&source.bytes)
        .map_err(|_| Refusal::Plugin("plugin.toml is not UTF-8"))?;
    let raw: RawManifest =
        toml::from_str(text).map_err(|_| Refusal::Plugin("plugin.toml does not parse"))?;
    if raw.schema_version != MANIFEST_SCHEMA_VERSION {
        return Err(Refusal::Plugin("plugin.toml's `schema_version` is not 1"));
    }
    if !valid_skill_name(&raw.name) {
        return Err(Refusal::Plugin(
            "`name` is 1 to 64 lowercase letters, digits and single hyphens",
        ));
    }
    if raw.name != dir_name {
        return Err(Refusal::Plugin("`name` is its directory's name"));
    }
    if raw.version.is_empty() || raw.version.len() > 64 {
        return Err(Refusal::Plugin("`version` is 1 to 64 characters"));
    }
    let publisher = raw
        .publisher
        .unwrap_or_else(|| default_publisher.to_owned());
    if !valid_skill_name(&publisher) {
        return Err(Refusal::Plugin(
            "`publisher` is 1 to 64 lowercase letters, digits and single hyphens",
        ));
    }
    if raw.description.trim().is_empty() || raw.description.chars().count() > MAX_DESCRIPTION_CHARS
    {
        return Err(Refusal::Plugin("`description` is 1 to 1,024 characters"));
    }
    let launch = match (raw.launch.program, raw.launch.python) {
        (Some(path), None) => {
            if raw.launch.args.len() > MAX_ARGS {
                return Err(Refusal::Plugin("a launch names at most 64 arguments"));
            }
            if raw.launch.args.iter().any(|a| a.contains('\0')) {
                return Err(Refusal::Plugin("an argument holds no NUL"));
            }
            Launch::Program {
                path: within(package, &path)?,
                args: raw.launch.args,
            }
        }
        (None, Some(module)) => {
            if !raw.launch.args.is_empty() {
                return Err(Refusal::Plugin(
                    "a Python plugin's launch names its module and no arguments",
                ));
            }
            if !module.ends_with(".py") {
                return Err(Refusal::Plugin("`python` names a .py file"));
            }
            if package.get("requirements.txt").is_none() {
                return Err(Refusal::Plugin(
                    "a Python plugin has a requirements.txt beside its manifest",
                ));
            }
            Launch::Python {
                module: within(package, &module)?,
            }
        }
        _ => {
            return Err(Refusal::Plugin(
                "`[launch]` names exactly one of `program` and `python`",
            ));
        }
    };
    let mut interfaces: Vec<DeclaredInterface> = Vec::new();
    for raw_interface in raw.interfaces {
        let interface = match raw_interface.name.as_str() {
            "TELEMETRY_EXPORTER" => PluginInterface::TelemetryExporter,
            _ => {
                return Err(Refusal::Plugin(
                    "it declares an interface this build has not",
                ));
            }
        };
        if interfaces.iter().any(|d| d.interface == interface) {
            return Err(Refusal::Plugin("it declares an interface twice"));
        }
        let mut versions = raw_interface.versions;
        versions.sort_unstable();
        versions.dedup();
        if versions.is_empty() || versions.contains(&0) {
            return Err(Refusal::Plugin(
                "an interface names the versions it serves, from 1",
            ));
        }
        interfaces.push(DeclaredInterface {
            interface,
            versions,
        });
    }
    let requested_visibility = match raw.requests.visibility.as_deref() {
        None | Some("METADATA") => ExportVisibility::Metadata,
        Some("SAFE") => ExportVisibility::Safe,
        Some("FULL") => {
            return Err(Refusal::Plugin(
                "a plugin is never given the full trace; it may ask for METADATA or SAFE",
            ));
        }
        Some(_) => return Err(Refusal::Plugin("`visibility` is METADATA or SAFE")),
    };
    // No built-in this build has is replaceable by a plugin, so a declared
    // override is refused rather than ignored.
    if !raw.requests.overrides.is_empty() {
        return Err(Refusal::Plugin(
            "it declares an override, and nothing in this build may be overridden by a plugin",
        ));
    }
    let plugin = Plugin {
        identity: ExtensionIdentity {
            class: ExtensionClass::RuntimePlugin,
            publisher,
            name: raw.name,
            version: raw.version,
            digest: package_digest(package),
        },
        description: raw.description.trim().to_owned(),
        environment_digest: matches!(launch, Launch::Python { .. })
            .then(|| environment_digest(&source.bytes, package)),
        launch,
        interfaces,
        requested_visibility,
    };
    if plugin
        .interfaces
        .iter()
        .all(|d| plugin.agreeable(d.interface).is_none())
    {
        return Err(Refusal::Plugin(
            "this build serves none of its interfaces at a version it declares",
        ));
    }
    Ok(plugin)
}

/// A Python plugin's environment digest over its manifest's bytes and its
/// `requirements.txt`, each length-prefixed.
fn environment_digest(manifest: &[u8], package: &Package) -> oath_core::artifact::ContentDigest {
    let requirements = package
        .get("requirements.txt")
        .map(|f| f.bytes.as_slice())
        .unwrap_or_default();
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"oath.plugin.environment.v1\0");
    for part in [manifest, requirements] {
        hasher.update(&(part.len() as u64).to_le_bytes());
        hasher.update(part);
    }
    oath_core::artifact::ContentDigest::new(
        oath_core::artifact::DigestAlgorithm::Blake3,
        hasher.finalize().as_bytes().to_vec(),
    )
    .expect("a BLAKE3 hash is 32 bytes")
}

/// `path` as a file of `package`: relative, with no parent or current
/// component, naming a file the package holds (the package was read through
/// handles that follow no link).
fn within(package: &Package, path: &str) -> Result<String, Refusal> {
    let relative = std::path::Path::new(path);
    let clean = !path.is_empty()
        && relative.is_relative()
        && relative
            .components()
            .all(|c| matches!(c, std::path::Component::Normal(_)));
    if !clean || package.get(path).is_none() {
        return Err(Refusal::Plugin(
            "a launch names a file within its package, by a plain relative path",
        ));
    }
    Ok(path.to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;
    use oath_execution::package::PackageFile;

    fn package(files: &[(&str, &str)]) -> Package {
        Package {
            files: files
                .iter()
                .map(|(path, text)| {
                    (
                        (*path).to_owned(),
                        PackageFile {
                            bytes: text.as_bytes().to_vec(),
                            mode: if path.starts_with("bin/") {
                                0o755
                            } else {
                                0o644
                            },
                        },
                    )
                })
                .collect(),
        }
    }

    const EXPORTER: &str = r#"
schema_version = 1
name = "otel"
version = "1.0.0"
description = "Exports the trace to an OpenTelemetry collector."

[launch]
program = "bin/otel"
args = ["--quiet"]

[[interfaces]]
name = "TELEMETRY_EXPORTER"
versions = [1, 2]
"#;

    #[test]
    fn a_plugin_reads_its_launch_its_interfaces_and_what_it_asks_to_see() {
        let plugin = read(
            "otel",
            &package(&[("plugin.toml", EXPORTER), ("bin/otel", "#!")]),
            "user",
        )
        .unwrap();
        assert_eq!(plugin.identity.class, ExtensionClass::RuntimePlugin);
        assert_eq!(plugin.identity.publisher, "user");
        assert_eq!(
            plugin.launch,
            Launch::Program {
                path: "bin/otel".into(),
                args: vec!["--quiet".into()],
            }
        );
        assert_eq!(plugin.requested_visibility, ExportVisibility::Metadata);
        assert_eq!(
            plugin.agreeable(PluginInterface::TelemetryExporter),
            Some(1),
            "the newest both serve"
        );
    }

    // What the host will not take from a manifest, each refused by name.
    #[test]
    fn a_manifest_that_reaches_too_far_is_refused() {
        let bin: Vec<(&str, &str)> = vec![("bin/otel", "#!")];
        let cases: Vec<(String, Vec<(&str, &str)>)> = vec![
            (EXPORTER.replace("bin/otel\"", "../otel\""), bin.clone()),
            (
                EXPORTER.replace("bin/otel\"", "/usr/bin/otel\""),
                bin.clone(),
            ),
            (EXPORTER.replace("bin/otel\"", "bin/absent\""), Vec::new()),
            (
                format!("{EXPORTER}\n[requests]\nvisibility = \"FULL\"\n"),
                bin.clone(),
            ),
            (
                format!("{EXPORTER}\n[requests]\noverrides = [\"core.workspace.backend\"]\n"),
                bin.clone(),
            ),
            (
                EXPORTER.replace("TELEMETRY_EXPORTER", "POLICY_PROVIDER"),
                bin.clone(),
            ),
            (EXPORTER.replace("[1, 2]", "[7]"), bin.clone()),
            (format!("shell = \"sh -c x\"\n{EXPORTER}"), bin.clone()),
            // A runtime plugin has no network and no secret of its own: what
            // lets a local server or a skill declare, its manifest refuses.
            (
                format!("network = [\"collector.example:4318\"]\n{EXPORTER}"),
                bin.clone(),
            ),
            (
                EXPORTER.replace("[launch]", "[env]\nTOKEN = \"otel\"\n[launch]"),
                bin.clone(),
            ),
        ];
        for (manifest, files) in &cases {
            let mut all = vec![("plugin.toml", manifest.as_str())];
            all.extend_from_slice(files);
            assert!(
                read("otel", &package(&all), "user").is_err(),
                "accepted:\n{manifest}"
            );
        }
    }
}

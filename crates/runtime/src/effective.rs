//! The effective configuration, and where each part of it came.
//!
//! [`inspect`] reads every configuration file a host looks for, with the
//! host's own readers, and says of each whether it was found, is absent or
//! was set aside, and why, placed in the file ([`oath_core::config_error`]);
//! every ordinary value of `config.toml`, the layer that set it and every
//! layer beneath, compiled default and flag included, order; and the
//! directories the host uses. It starts no host, takes no lock and writes
//! nothing, so `oath config validate` runs it beside a serving daemon, and a
//! serving daemon answers `config.inspect` with what it read at its start.
//!
//! A security value, a policy file's rule or its protected and secret
//! paths, is never merged into one value, since security values intersect: each
//! policy file is listed with its refusal or its warnings, each placed at its
//! line. No value is a credential, since none is configuration:
//! `credentials.toml` names where material is, and its bindings are not values
//! here.
//!
//! What a file changed since the host started, and the daemon's log
//! directory, are added by the unit that watches for change and writes the
//! log; until then a file's entry says nothing of change, and the directories
//! name no log.

use std::path::{Path, PathBuf};

use oath_core::config_error::{ConfigError, ConfigErrorKind, ConfigFault, ConfigLayer};

use crate::instructions::{ConfigFiles, FileState};

/// Which configuration file a looked-for file is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileKind {
    /// A `config.toml`.
    Config,
    /// A `models.toml`.
    Models,
    /// A `credentials.toml`.
    Credentials,
    /// A `harness.toml`.
    Harness,
    /// An `eval.toml`.
    Eval,
    /// A policy file.
    Policy,
}

/// What became of a looked-for file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileStatus {
    /// Read.
    Found,
    /// Not there.
    Absent,
    /// Set aside, or refused, with its reason.
    SetAside,
}

/// One file the host looked for, and what became of it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InspectedFile {
    /// Where.
    pub path: PathBuf,
    /// Whose.
    pub layer: ConfigLayer,
    /// Which file.
    pub kind: FileKind,
    /// What became of it.
    pub status: FileStatus,
    /// Why it was set aside, first, and what it warned of.
    pub reasons: Vec<ConfigError>,
    /// Whether what it holds refuses a host's start: a `models.toml` or a
    /// policy file that does not read, or a `config.toml` set aside that
    /// names `[grants]`.
    pub refuses_start: bool,
    /// Its digest, of its bytes, where they could be read.
    pub digest: Option<String>,
}

/// Where a value came from, order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum ValueSource {
    /// Compiled into this build.
    Default,
    /// The system's `config.toml`.
    System,
    /// The person's `config.toml`.
    Person,
    /// The host's command line.
    Flag,
}

/// One ordinary value, what is in effect and each layer that set it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InspectedValue {
    /// Its dotted key.
    pub key: String,
    /// What is in effect: the last layer's.
    pub effective: serde_json::Value,
    /// Each layer that set it, in order.
    pub layers: Vec<(ValueSource, serde_json::Value)>,
}

/// The directories a host uses.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HostDirectories {
    /// The system's configuration directory.
    pub config_system: Option<PathBuf>,
    /// The person's configuration directory.
    pub config_person: Option<PathBuf>,
    /// The store's and the artifacts' directory.
    pub data: Option<PathBuf>,
    /// The host's state directory.
    pub state: Option<PathBuf>,
    /// The host's runtime directory.
    pub runtime: Option<PathBuf>,
    /// The client socket.
    pub socket: Option<PathBuf>,
    /// The cache directory.
    pub cache: Option<PathBuf>,
}

/// What [`inspect`] found.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Inspection {
    /// Every file looked for, in layer order within each kind.
    pub files: Vec<InspectedFile>,
    /// Every ordinary value of `config.toml`.
    pub values: Vec<InspectedValue>,
    /// The directories.
    pub directories: HostDirectories,
}

impl Inspection {
    /// Whether anything here refuses a host's start: what `oath config
    /// validate` exits non-zero on.
    #[must_use]
    pub fn refuses_start(&self) -> bool {
        self.files.iter().any(|f| f.refuses_start)
    }
}

/// Where the files [`inspect`] reads are.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Sources {
    /// The two `config.toml`.
    pub config: ConfigFiles,
    /// The configuration directories `models.toml` and `credentials.toml`
    /// are in.
    pub extensions: oath_extensions::ExtensionDirectories,
    /// The two `harness.toml`.
    pub harness: crate::harness::HarnessDirectories,
    /// The two `eval.toml`.
    pub eval: crate::eval::mining::EvalDirectories,
    /// The policy directories.
    pub policy: crate::policy_files::PolicyDirectories,
    /// The folder whose project policy files are read, if any.
    pub folder: Option<PathBuf>,
}

impl Sources {
    /// What a host serving a person reads, a project's policy files from
    /// `folder`.
    #[must_use]
    pub fn host(folder: Option<PathBuf>) -> Self {
        Self {
            config: ConfigFiles::host(),
            extensions: oath_extensions::ExtensionDirectories::host(),
            harness: crate::harness::HarnessDirectories::host(),
            eval: crate::eval::mining::EvalDirectories::host(),
            policy: crate::policy_files::PolicyDirectories::host(),
            folder,
        }
    }
}

/// The values the host's command line gave, each by the dotted key of the
/// `config.toml` value it overrides: `--allow` is `grants.default`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Overrides(pub Vec<(String, serde_json::Value)>);

/// Read what `sources` name, the flags `overrides` gives over them, and the
/// host's `directories`: the effective configuration and its provenance.
#[must_use]
pub fn inspect(
    sources: &Sources,
    overrides: &Overrides,
    directories: HostDirectories,
) -> Inspection {
    let loaded = crate::instructions::load(&sources.config);
    let mut files = config_files(&loaded);
    files.extend(models_files(&sources.extensions));
    files.extend(credentials_files(&sources.extensions));
    files.extend(two(
        FileKind::Harness,
        sources.harness.system.as_deref(),
        sources.harness.user.as_deref(),
        |path, layer| crate::harness::read_file_in(path, Some(layer)).map(|_| ()),
    ));
    files.extend(two(
        FileKind::Eval,
        sources.eval.system.as_deref(),
        sources.eval.user.as_deref(),
        crate::eval::mining::check_eval_file,
    ));
    files.extend(policy_files(&sources.policy, sources.folder.as_deref()));
    Inspection {
        files,
        values: values(&loaded, overrides),
        directories,
    }
}

/// Each `config.toml`, its notices its warnings and a refusal of a file
/// that names `[grants]` its refusal of a start.
fn config_files(loaded: &crate::instructions::Loaded) -> Vec<InspectedFile> {
    loaded
        .files
        .iter()
        .map(|read| {
            let warnings: Vec<ConfigError> = loaded
                .notices
                .iter()
                .filter(|n| n.path == absolute(&read.path))
                .cloned()
                .collect();
            let refuses_start = loaded
                .refusal
                .as_ref()
                .is_some_and(|r| r.path == absolute(&read.path));
            let (status, digest) = match &read.state {
                FileState::Found { digest, .. } => (FileStatus::Found, Some(digest.to_string())),
                FileState::Absent => (FileStatus::Absent, None),
                FileState::SetAside { digest, .. } => (
                    FileStatus::SetAside,
                    digest.as_ref().map(ToString::to_string),
                ),
            };
            let mut reasons = warnings;
            if refuses_start && let Some(refusal) = &loaded.refusal {
                reasons.insert(0, refusal.clone());
            }
            InspectedFile {
                path: read.path.clone(),
                layer: read.layer,
                kind: FileKind::Config,
                status,
                reasons,
                refuses_start,
                digest,
            }
        })
        .collect()
}

/// `path`, absolute, as a [`ConfigError`] holds it.
fn absolute(path: &Path) -> PathBuf {
    std::path::absolute(path).unwrap_or_else(|_| path.to_owned())
}

/// The digest of the file at `path`'s bytes, where they can be read.
fn digest_of(path: &Path) -> Option<String> {
    std::fs::read(path)
        .ok()
        .map(|bytes| oath_store::artifact::content_digest(&bytes).to_string())
}

/// The system's and the person's file of `kind`, each read by `read`.
fn two(
    kind: FileKind,
    system: Option<&Path>,
    person: Option<&Path>,
    read: impl Fn(&Path, ConfigLayer) -> Result<(), ConfigError>,
) -> Vec<InspectedFile> {
    [(ConfigLayer::System, system), (ConfigLayer::Person, person)]
        .into_iter()
        .filter_map(|(layer, path)| path.map(|p| (layer, p)))
        .map(|(layer, path)| {
            let (status, reasons) = if !path.exists() {
                (FileStatus::Absent, Vec::new())
            } else {
                match read(path, layer) {
                    Ok(()) => (FileStatus::Found, Vec::new()),
                    Err(error) => (FileStatus::SetAside, vec![error]),
                }
            };
            InspectedFile {
                path: path.to_owned(),
                layer,
                kind,
                status,
                reasons,
                refuses_start: false,
                digest: digest_of(path),
            }
        })
        .collect()
}

/// The two `models.toml`, either refusing a start when it does not read,
/// and the person's, or else the system's, refusing it when the two do not
/// read together.
fn models_files(directories: &oath_extensions::ExtensionDirectories) -> Vec<InspectedFile> {
    let path = |dir: &Option<PathBuf>| dir.as_ref().map(|d| d.join(crate::models::MODELS_FILE));
    let mut files = two(
        FileKind::Models,
        path(&directories.system).as_deref(),
        path(&directories.user).as_deref(),
        |path, layer| crate::models::check_file(path, layer).map(|_| ()),
    );
    for file in &mut files {
        file.refuses_start = file.status == FileStatus::SetAside;
    }
    if files.iter().all(|f| !f.refuses_start)
        && let Err(error) = crate::models::read_declarations(directories)
        && let Some(file) = files
            .iter_mut()
            .rev()
            .find(|f| f.status == FileStatus::Found)
    {
        file.status = FileStatus::SetAside;
        file.refuses_start = true;
        file.reasons.push(ConfigError::of_file(
            &file.path,
            Some(file.layer),
            ConfigErrorKind::Conflict,
            error.to_string(),
        ));
    }
    files
}

/// The two `credentials.toml`: one that does not read is set aside and the
/// host goes on; each binding refused is a warning, placed at its entry.
fn credentials_files(directories: &oath_extensions::ExtensionDirectories) -> Vec<InspectedFile> {
    let path = |dir: &Option<PathBuf>| dir.as_ref().map(|d| d.join("credentials.toml"));
    let mut out = Vec::new();
    for (layer, path) in [
        (ConfigLayer::System, path(&directories.system)),
        (ConfigLayer::Person, path(&directories.user)),
    ] {
        let Some(path) = path else { continue };
        let mut file = InspectedFile {
            path: path.clone(),
            layer,
            kind: FileKind::Credentials,
            status: FileStatus::Absent,
            reasons: Vec::new(),
            refuses_start: false,
            digest: digest_of(&path),
        };
        if path.exists() {
            let text = std::fs::read(&path)
                .ok()
                .filter(|b| b.len() as u64 <= oath_extensions::credentials::MAX_CREDENTIALS_BYTES)
                .and_then(|b| String::from_utf8(b).ok());
            match text {
                None => {
                    file.status = FileStatus::SetAside;
                    file.reasons.push(ConfigError::of_file(
                        &path,
                        Some(layer),
                        ConfigErrorKind::Syntax,
                        "cannot be read whole as UTF-8 within its bound",
                    ));
                }
                Some(text) => match oath_extensions::credentials::parse(&text) {
                    Ok((_, refused)) => {
                        file.status = FileStatus::Found;
                        for (name, refusal) in refused {
                            let fault = refusal.unwrap_or_else(|refusal| {
                                ConfigFault::invalid(
                                    oath_core::config_error::KeyPath::of(&["credentials", &name]),
                                    refusal.to_string(),
                                )
                            });
                            file.reasons.push(ConfigError::in_file(
                                &path,
                                Some(layer),
                                &text,
                                fault,
                            ));
                        }
                    }
                    Err(fault) => {
                        file.status = FileStatus::SetAside;
                        file.reasons
                            .push(ConfigError::in_file(&path, Some(layer), &text, fault));
                    }
                },
            }
        }
        out.push(file);
    }
    out
}

/// Each policy file, its refusal refusing a start.
fn policy_files(
    directories: &crate::policy_files::PolicyDirectories,
    folder: Option<&Path>,
) -> Vec<InspectedFile> {
    crate::policy_files::check(directories, folder)
        .into_iter()
        .map(|checked| {
            let refuses_start = checked.refusal.is_some();
            let mut reasons: Vec<ConfigError> = checked.refusal.into_iter().collect();
            reasons.extend(checked.warnings);
            InspectedFile {
                digest: digest_of(&checked.path),
                path: checked.path,
                layer: checked.layer,
                kind: FileKind::Policy,
                status: if refuses_start {
                    FileStatus::SetAside
                } else {
                    FileStatus::Found
                },
                reasons,
                refuses_start,
            }
        })
        .collect()
}

/// Every ordinary value of `config.toml`: its compiled default, each file's
/// word on it in layer order and the flag's, the last in effect.
fn values(loaded: &crate::instructions::Loaded, overrides: &Overrides) -> Vec<InspectedValue> {
    let mut out: Vec<InspectedValue> = Vec::new();
    let mut set = |key: &str, source: ValueSource, value: serde_json::Value| {
        if let Some(entry) = out.iter_mut().find(|v| v.key == key) {
            entry.effective = value.clone();
            entry.layers.push((source, value));
        } else {
            out.push(InspectedValue {
                key: key.to_owned(),
                effective: value.clone(),
                layers: vec![(source, value)],
            });
        }
    };
    for (key, value) in crate::instructions::default_entries() {
        set(key, ValueSource::Default, value);
    }
    for read in &loaded.files {
        let FileState::Found { values, .. } = &read.state else {
            continue;
        };
        let source = match read.layer {
            ConfigLayer::System => ValueSource::System,
            _ => ValueSource::Person,
        };
        for (key, value) in values.entries() {
            set(key, source, value);
        }
    }
    for (key, value) in &overrides.0 {
        set(key, ValueSource::Flag, value.clone());
    }
    out
}

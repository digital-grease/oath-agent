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
//! It also lists the files a daemon's start read beyond those,
//! each profile, integration and runtime plugin's manifest and `plugins.toml`,
//! and the directories name the daemon's log. A serving daemon looks again
//! ([`Watch`]) every [`WATCH_EVERY`] and whenever a client asks, a `stat` of
//! each file and directory it looked in, reading a file only when that changed,
//! each `stat` the one taken before the read it stands for, so a file written
//! while it was read is read again at the next look; and a file changed,
//! appeared or disappeared since its start is marked
//! [`InspectedFile::changed`], with the error it would refuse a start with
//! where it would. Nothing is reloaded: a restart applies a change.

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
    /// An agent profile.
    Profile,
    /// An integration's configuration, an MCP server's or a remote agent's.
    Integration,
    /// A runtime plugin's `plugin.toml`.
    Plugin,
    /// `plugins.toml`, where the plugins' exporters send.
    Plugins,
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
    /// names `[grants]`, `[turn]` or `[verify]`.
    pub refuses_start: bool,
    /// Its digest, of its bytes, where they could be read.
    pub digest: Option<String>,
    /// Whether it changed, appeared or disappeared since the host started:
    /// `false` in an inspection that is no host's.
    pub changed: bool,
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
    /// The daemon's log.
    pub log: Option<PathBuf>,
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
    /// The profile directories, the system's and the person's.
    pub profiles: crate::profiles::ProfileDirectories,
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
            profiles: crate::profiles::ProfileDirectories::host(),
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
    files.extend(profile_files(&sources.profiles));
    files.extend(extension_files(&sources.extensions));
    Inspection {
        files,
        values: values(&loaded, overrides),
        directories,
    }
}

/// Each `config.toml`, its notices its warnings and a refusal of a file
/// that names `[grants]`, `[turn]` or `[verify]` its refusal of a start.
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
                changed: false,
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
                changed: false,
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
            changed: false,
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
                changed: false,
            }
        })
        .collect()
}

/// The `*.toml` files of `dir`, in order, none where it is not a directory.
fn listed(dir: &Path, wanted: impl Fn(&Path) -> Option<PathBuf>) -> Vec<PathBuf> {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut out: Vec<PathBuf> = entries
        .filter_map(Result::ok)
        .filter_map(|entry| wanted(&entry.path()))
        .collect();
    out.sort();
    out
}

/// A `.toml` file of a directory, as profiles and integrations are named.
fn toml_file(path: &Path) -> Option<PathBuf> {
    path.extension()
        .is_some_and(|x| x == "toml")
        .then(|| path.to_owned())
}

/// A file found by listing a directory: found, or set aside with `read`'s
/// reason; one that is not there now is absent.
fn listed_file(
    path: PathBuf,
    layer: ConfigLayer,
    kind: FileKind,
    read: impl Fn(&Path) -> Result<(), ConfigError>,
) -> InspectedFile {
    let (status, reasons) = if std::fs::symlink_metadata(&path).is_err() {
        (FileStatus::Absent, Vec::new())
    } else {
        match read(&path) {
            Ok(()) => (FileStatus::Found, Vec::new()),
            Err(error) => (FileStatus::SetAside, vec![error]),
        }
    };
    InspectedFile {
        digest: digest_of(&path),
        path,
        layer,
        kind,
        status,
        reasons,
        refuses_start: false,
        changed: false,
    }
}

/// The system's and the person's profiles, each refusal a notice, as
/// loading them gives it. A project's are read only for a root the person
/// trusts, a session's, and are not a host's start's.
fn profile_files(directories: &crate::profiles::ProfileDirectories) -> Vec<InspectedFile> {
    let mut out = Vec::new();
    for (layer, dir) in [
        (ConfigLayer::System, &directories.system),
        (ConfigLayer::Person, &directories.user),
    ] {
        let Some(dir) = dir else { continue };
        for path in listed(dir, toml_file) {
            out.push(listed_file(path, layer, FileKind::Profile, |path| {
                crate::profiles::read_file_in(path, false, Some(layer)).map(|_| ())
            }));
        }
    }
    out
}

/// A text file of at most `bound` bytes, read whole as UTF-8.
fn bounded_text(path: &Path, bound: u64, layer: ConfigLayer) -> Result<String, ConfigError> {
    use std::io::Read as _;
    let mut bytes = Vec::new();
    std::fs::File::open(path)
        .and_then(|f| f.take(bound + 1).read_to_end(&mut bytes))
        .map_err(|e| {
            ConfigError::of_file(
                path,
                Some(layer),
                ConfigErrorKind::Syntax,
                format!("cannot be read: {e}"),
            )
        })?;
    if bytes.len() as u64 > bound {
        return Err(ConfigError::of_file(
            path,
            Some(layer),
            ConfigErrorKind::TooLarge,
            format!("larger than {bound} bytes"),
        ));
    }
    String::from_utf8(bytes)
        .map_err(|_| ConfigError::of_file(path, Some(layer), ConfigErrorKind::Syntax, "not UTF-8"))
}

/// A refusal's words as a file's reason, without the path its words may
/// begin with, which the reason's own place names.
fn refusal_reason(
    path: &Path,
    layer: ConfigLayer,
    refusal: &impl std::fmt::Display,
) -> ConfigError {
    let words = refusal.to_string();
    let shown = path.display().to_string();
    let words = words
        .strip_prefix(&shown)
        .map_or(words.as_str(), |rest| rest.trim_start_matches([':', ' ']));
    ConfigError::of_file(path, Some(layer), ConfigErrorKind::InvalidValue, words)
}

/// Each integration's file, each runtime plugin's manifest and
/// `plugins.toml`, of the system's and the person's directories: what a host's
/// start loads beside the files above. Each refusal is the file's notice: none
/// refuses a start.
fn extension_files(directories: &oath_extensions::ExtensionDirectories) -> Vec<InspectedFile> {
    let mut out = Vec::new();
    for (layer, dir) in [
        (ConfigLayer::System, &directories.system),
        (ConfigLayer::Person, &directories.user),
    ] {
        let Some(dir) = dir else { continue };
        for path in listed(&dir.join("integrations"), toml_file) {
            out.push(listed_file(path, layer, FileKind::Integration, |path| {
                let text =
                    bounded_text(path, oath_extensions::integration::MAX_CONFIG_BYTES, layer)?;
                oath_extensions::integration::read(&text)
                    .map(|_| ())
                    .map_err(|refusal| refusal_reason(path, layer, &refusal))
            }));
        }
        let manifest = |plugin: &Path| {
            let manifest = plugin.join("plugin.toml");
            plugin.is_dir().then_some(manifest)
        };
        for path in listed(&dir.join("plugins"), manifest) {
            out.push(listed_file(path, layer, FileKind::Plugin, |path| {
                bounded_text(path, MAX_PLUGIN_MANIFEST_BYTES, layer).map(|_| ())
            }));
        }
        let plugins = dir.join("plugins.toml");
        if std::fs::symlink_metadata(&plugins).is_ok() {
            out.push(listed_file(plugins, layer, FileKind::Plugins, |path| {
                let text = bounded_text(path, MAX_PLUGIN_MANIFEST_BYTES, layer)?;
                oath_extensions::destination::read_file(path, layer, &text)
                    .map(|_| ())
                    .map_err(|refusal| refusal_reason(path, layer, &refusal))
            }));
        }
    }
    out
}

/// The most of a plugin's manifest or `plugins.toml` read to say whether it
/// reads. **Provisional**: either is a few lines, and 64 KiB is an
/// integration's own bound.
const MAX_PLUGIN_MANIFEST_BYTES: u64 = 64 * 1024;

/// How often a serving daemon looks again at the files its start read.
/// **Provisional**: a `stat` of each file and directory looked in, cheap; a
/// person told within half a minute of an edit, and nothing watches between.
pub const WATCH_EVERY: std::time::Duration = std::time::Duration::from_secs(30);

/// What a file or a directory looked like on its last `stat`: its device,
/// inode, size, and modification and change times, or nothing where it
/// was not there: of a link, its own and of what it names, which is written
/// with nothing of the link's changing.
type Stamp = [Option<(u64, u64, u64, i64, i64, i64, i64)>; 2];

fn stamp(path: &Path) -> Stamp {
    use std::os::unix::fs::MetadataExt as _;
    [std::fs::symlink_metadata(path), std::fs::metadata(path)].map(|found| {
        found.ok().map(|m| {
            (
                m.dev(),
                m.ino(),
                m.size(),
                m.mtime(),
                m.mtime_nsec(),
                m.ctime(),
                m.ctime_nsec(),
            )
        })
    })
}

/// A serving daemon's configuration as its start read it, looked at again:
/// every file [`inspect`] lists, its digest at the start, and what has become
/// of it since.
#[derive(Debug, Clone)]
pub struct Watch {
    sources: Sources,
    overrides: Overrides,
    directories: HostDirectories,
    started: Inspection,
    latest: Inspection,
    /// Each path's `stat` taken before the read `latest` is of, so a file
    /// changed while it was read differs from it at the next look and is
    /// read again; `None` for a path no `stat` before that read saw, which
    /// the next look reads again too.
    stamps: Vec<(PathBuf, Option<Stamp>)>,
    /// What each file said as it was taken up, by its path, where it could be read.
    held: std::collections::BTreeMap<PathBuf, String>,
}

/// One thing a file says that is another than what is held of it.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Differs {
    /// The file.
    pub path: PathBuf,
    /// The key, `turn.max_cost` or `rule[2].effect`; empty where the file is not one of keys, or
    /// is not read.
    pub key: String,
    /// What is held of it, as the file wrote it; `None` where nothing is.
    pub held: Option<String>,
    /// What the file says now.
    pub now: Option<String>,
    /// Whether the host's command line decides it, whatever the file says.
    pub overridden: bool,
}

impl Differs {
    /// Of the file at `path` whole, no key of it named.
    fn whole(path: &Path, held: Option<&str>, now: Option<&str>) -> Self {
        Self {
            path: path.to_owned(),
            key: String::new(),
            held: held.map(str::to_owned),
            now: now.map(str::to_owned),
            overridden: false,
        }
    }
}

/// Each value `text` gives, by its key; `None` for one that is not TOML.
fn flat(text: &str) -> Option<std::collections::BTreeMap<String, String>> {
    fn put(at: &str, value: &toml::Value, out: &mut std::collections::BTreeMap<String, String>) {
        match value {
            toml::Value::Table(entries) if !entries.is_empty() => {
                for (name, value) in entries {
                    let key = if at.is_empty() {
                        name.clone()
                    } else {
                        format!("{at}.{name}")
                    };
                    put(&key, value, out);
                }
            }
            // A list of tables, a policy's rules, by the place of each.
            toml::Value::Array(items) if items.iter().any(toml::Value::is_table) => {
                for (index, item) in items.iter().enumerate() {
                    put(&format!("{at}[{}]", index + 1), item, out);
                }
            }
            value => {
                out.insert(at.to_owned(), value.to_string());
            }
        }
    }
    let table: toml::Table = toml::from_str(text).ok()?;
    let mut out = std::collections::BTreeMap::new();
    put("", &toml::Value::Table(table), &mut out);
    out.remove("");
    Some(out)
}

/// What `now` says of the file at `path` that is another than `held` does, each value with what
/// has the shape of a key in it taken out; `None` where either is not TOML.
fn differences(path: &Path, held: Option<&str>, now: Option<&str>) -> Option<Vec<Differs>> {
    let read = |text: Option<&str>| text.map_or_else(|| Some(Default::default()), flat);
    let (was, is) = (read(held)?, read(now)?);
    let shown =
        |value: Option<&String>| value.map(|value| oath_core::secret::redact(value).into_owned());
    let keys: std::collections::BTreeSet<&String> = was.keys().chain(is.keys()).collect();
    Some(
        keys.into_iter()
            .filter(|key| was.get(*key) != is.get(*key))
            .map(|key| Differs {
                path: path.to_owned(),
                key: key.clone(),
                held: shown(was.get(key)),
                now: shown(is.get(key)),
                overridden: false,
            })
            .collect(),
    )
}

/// The most of a file read to say what of it differs. **Provisional**: past every file's own
/// bound.
const MAX_COMPARED_BYTES: u64 = 1024 * 1024;

fn text_of(path: &Path) -> Option<String> {
    use std::io::Read as _;
    let mut text = String::new();
    let file = std::fs::File::open(path).ok()?;
    file.take(MAX_COMPARED_BYTES)
        .read_to_string(&mut text)
        .ok()?;
    Some(text)
}

/// A host's one [`Watch`], held by whatever looks again at the files and by what tells a
/// session's agent what holds.
#[derive(Debug, Clone)]
pub struct Shared(std::sync::Arc<std::sync::Mutex<Watch>>);

impl Shared {
    /// `watch`, from now on shared.
    #[must_use]
    pub fn new(watch: Watch) -> Self {
        Self(std::sync::Arc::new(std::sync::Mutex::new(watch)))
    }

    /// The watch, nobody else's while this is held.
    pub fn lock(&self) -> std::sync::MutexGuard<'_, Watch> {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

impl Watch {
    /// Read what `sources` name, as [`inspect`] does, and remember it as
    /// the host's start read it.
    #[must_use]
    pub fn start(sources: Sources, overrides: Overrides, directories: HostDirectories) -> Self {
        let started = inspect(&sources, &overrides, directories.clone());
        #[cfg(test)]
        tests::during_read();
        let mut watch = Self {
            sources,
            overrides,
            directories,
            latest: started.clone(),
            started,
            stamps: Vec::new(),
            held: std::collections::BTreeMap::new(),
        };
        watch.held = watch.texts();
        // The start's read is what lists the files, so no `stat` of them
        // came before it: each is read again at the first look, and a file
        // changed while the start read it is noticed there.
        watch.stamps = watch.paths().into_iter().map(|p| (p, None)).collect();
        watch
    }

    /// What the host's start read.
    #[must_use]
    pub const fn started(&self) -> &Inspection {
        &self.started
    }

    /// Every file and directory whose `stat` says whether to read again:
    /// each file listed at the start or since, and each directory files
    /// are listed from, in order.
    fn paths(&self) -> Vec<PathBuf> {
        let mut paths: Vec<PathBuf> = self
            .started
            .files
            .iter()
            .chain(&self.latest.files)
            .map(|f| f.path.clone())
            .collect();
        for dir in [&self.sources.profiles.system, &self.sources.profiles.user]
            .into_iter()
            .flatten()
        {
            paths.push(dir.clone());
        }
        for dir in [
            &self.sources.extensions.system,
            &self.sources.extensions.user,
        ]
        .into_iter()
        .flatten()
        {
            paths.push(dir.clone());
            paths.push(dir.join("integrations"));
            paths.push(dir.join("plugins"));
        }
        for dir in [&self.sources.policy.system, &self.sources.policy.user]
            .into_iter()
            .flatten()
        {
            paths.push(dir.clone());
        }
        if self.sources.policy.project
            && let Some(folder) = &self.sources.folder
        {
            paths.push(crate::policy_files::PolicyDirectories::project_dir(folder));
        }
        paths.sort();
        paths.dedup();
        paths
    }

    /// Each of [`Watch::paths`] with its `stat` now.
    fn stamps_now(&self) -> Vec<(PathBuf, Stamp)> {
        self.paths()
            .into_iter()
            .map(|p| {
                let s = stamp(&p);
                (p, s)
            })
            .collect()
    }

    /// Look again: where any file or directory's `stat` changed since the
    /// last look, read every file again, as [`inspect`] does, and mark each
    /// whose bytes changed, appeared or disappeared since the start. What
    /// is in effect is unchanged: nothing is reloaded.
    pub fn look(&mut self) -> &Inspection {
        let now = self.stamps_now();
        let unmoved = now.len() == self.stamps.len()
            && now
                .iter()
                .zip(&self.stamps)
                .all(|((path, s), (was, before))| path == was && before.as_ref() == Some(s));
        if unmoved {
            return &self.latest;
        }
        let mut latest = inspect(&self.sources, &self.overrides, self.directories.clone());
        #[cfg(test)]
        tests::during_read();
        let at_start = |path: &Path| {
            self.started
                .files
                .iter()
                .find(|f| f.path == path)
                .map(|f| f.digest.clone())
        };
        for file in &mut latest.files {
            file.changed = match at_start(&file.path) {
                Some(digest) => digest != file.digest,
                None => file.digest.is_some(),
            };
        }
        for gone in &self.started.files {
            if gone.digest.is_some() && !latest.files.iter().any(|f| f.path == gone.path) {
                latest.files.push(InspectedFile {
                    status: FileStatus::Absent,
                    reasons: Vec::new(),
                    refuses_start: false,
                    digest: None,
                    changed: true,
                    ..gone.clone()
                });
            }
        }
        self.latest = latest;
        // The `stat`s taken before the read, not after it: a file written
        // while it was read would otherwise be stamped as written beside
        // the bytes from before, and never read again. A path this read listed
        // first was not among them.
        self.stamps = self
            .paths()
            .into_iter()
            .map(|p| {
                let before = now
                    .binary_search_by(|(known, _)| known.cmp(&p))
                    .ok()
                    .map(|at| now[at].1);
                (p, before)
            })
            .collect();
        &self.latest
    }

    /// What each file of the latest look says, where it is there and can be read.
    fn texts(&self) -> std::collections::BTreeMap<PathBuf, String> {
        self.latest
            .files
            .iter()
            .filter(|file| file.digest.is_some())
            .filter_map(|file| Some((file.path.clone(), text_of(&file.path)?)))
            .collect()
    }

    /// What the files say, as of the latest look, that is another than what is held, by file and
    /// key; and a digest of all of them as they are, by which a person's yes is to these and no
    /// others.
    #[must_use]
    pub fn differs(&self) -> (Vec<Differs>, oath_core::artifact::ContentDigest) {
        let now = self.texts();
        let changed = self.changed();
        let mut whole = String::new();
        let mut out = Vec::new();
        for file in changed {
            whole.push_str(&format!(
                "{} {}\n",
                file.path.display(),
                file.digest
                    .as_ref()
                    .map_or_else(String::new, ToString::to_string)
            ));
            let (was, is) = (self.held.get(&file.path), now.get(&file.path));
            // A file that is not read says why itself, and nothing of what it holds is shown: a
            // key put where only its name belongs is one such.
            if file.refuses_start || file.status == FileStatus::SetAside {
                out.push(Differs::whole(
                    &file.path,
                    was.map(|_| "what it said when it was read"),
                    Some("not read as it is"),
                ));
                continue;
            }
            let Some(found) =
                differences(&file.path, was.map(String::as_str), is.map(String::as_str))
            else {
                out.push(Differs::whole(
                    &file.path,
                    was.map(|_| "as it was"),
                    is.map(|_| "as it is now"),
                ));
                continue;
            };
            // One whose words or order changed and whose values did not.
            if found.is_empty() {
                out.push(Differs::whole(
                    &file.path,
                    Some("the same settings"),
                    Some("the same settings, written otherwise"),
                ));
            }
            // Something in it is no key oath reads, or no value it takes, so what is written there
            // may be anything, a key put where only its name belongs among it: only what is named
            // is shown.
            let unsure = !file.reasons.is_empty();
            let shown = |value: Option<String>| {
                value.map(|value| {
                    if unsure {
                        "something (not shown, since the file is not read whole)".to_owned()
                    } else {
                        value
                    }
                })
            };
            out.extend(found.into_iter().map(|one| Differs {
                overridden:
                    file.kind == FileKind::Config
                        && self.overrides.0.iter().any(|(key, _)| {
                            one.key == *key || one.key.starts_with(&format!("{key}."))
                        }),
                held: shown(one.held),
                now: shown(one.now),
                path: one.path,
                key: one.key,
            }));
        }
        let digest = oath_store::artifact::content_digest(whole.as_bytes());
        (out, digest)
    }

    /// What the host's command line decides, whatever a file says: by key, with its value.
    #[must_use]
    pub fn flags(&self) -> &[(String, serde_json::Value)] {
        &self.overrides.0
    }

    /// Each file of `kind` that is held: its path, whose it is and what it says, the person's
    /// before the system's, since a deployment, a model or the routing that both have is the
    /// person's.
    #[must_use]
    pub fn held_files(&self, kind: FileKind) -> Vec<(PathBuf, ConfigLayer, String)> {
        files_of(&self.started, &self.held, kind)
    }

    /// The same of the files as the latest look found them.
    #[must_use]
    pub fn latest_files(&self, kind: FileKind) -> Vec<(PathBuf, ConfigLayer, String)> {
        files_of(&self.latest, &self.texts(), kind)
    }

    /// Hold `layers`' texts for the person's three files: the host goes by them, whatever else the
    /// files say, which is then told as changed since.
    pub fn hold_texts(&mut self, layers: &crate::layers::Layers) {
        for (kind, text) in [
            (FileKind::Config, &layers.person.config),
            (FileKind::Models, &layers.person.models),
            (FileKind::Credentials, &layers.person.credentials),
        ] {
            let of = |files: &[InspectedFile]| {
                (files.iter())
                    .find(|file| file.kind == kind && file.layer != ConfigLayer::System)
                    .map(|file| file.path.clone())
            };
            // One that was not there as the host started is by now, where it holds something.
            if let Some(path) = of(&self.started.files).or_else(|| of(&self.latest.files)) {
                self.hold_file(&path, text.as_deref());
            }
        }
    }

    /// Hold `text` for the one file at `path`, or that there is none: the host goes by it, whatever
    /// it says by now, which is then told as changed since. One this does not watch is left alone.
    pub fn hold_file(&mut self, path: &Path, text: Option<&str>) {
        let known = |files: &[InspectedFile]| files.iter().find(|file| file.path == path).cloned();
        let Some(mut file) = known(&self.started.files).or_else(|| known(&self.latest.files))
        else {
            return;
        };
        let digest =
            text.map(|text| oath_store::artifact::content_digest(text.as_bytes()).to_string());
        file.digest.clone_from(&digest);
        file.changed = false;
        file.status = if text.is_some() {
            FileStatus::Found
        } else {
            FileStatus::Absent
        };
        match text {
            Some(text) => self.held.insert(path.to_owned(), text.to_owned()),
            None => self.held.remove(path),
        };
        self.started.files.retain(|one| one.path != path);
        if let Some(latest) = (self.latest.files.iter_mut()).find(|one| one.path == path) {
            latest.changed = latest.digest != digest;
        }
        self.started.files.push(file);
    }

    /// Hold what the latest look read: the host has taken it up, and what changes from now on is
    /// told as changed since.
    pub fn hold(&mut self) {
        for file in &mut self.latest.files {
            file.changed = false;
        }
        self.latest
            .files
            .retain(|file| file.digest.is_some() || file.status != FileStatus::Found);
        self.started = self.latest.clone();
        self.held = self.texts();
    }

    /// The latest look's files that changed since the start.
    #[must_use]
    pub fn changed(&self) -> Vec<&InspectedFile> {
        self.latest.files.iter().filter(|f| f.changed).collect()
    }
}

/// The files of `kind` that `found` lists and `texts` has the words of, the person's first.
fn files_of(
    found: &Inspection,
    texts: &std::collections::BTreeMap<PathBuf, String>,
    kind: FileKind,
) -> Vec<(PathBuf, ConfigLayer, String)> {
    let mut out: Vec<_> = (found.files.iter())
        .filter(|file| file.kind == kind)
        .filter_map(|file| {
            Some((
                file.path.clone(),
                file.layer,
                texts.get(&file.path)?.clone(),
            ))
        })
        .collect();
    out.sort_by_key(|(_, layer, _)| *layer == ConfigLayer::System);
    out
}

/// Every ordinary value of `config.toml`: its compiled default, each file's
/// word on it in layer order and the flag's, the last in effect.
/// `verify.required` is not ordinary: every file's entries apply, so what is in
/// effect is all of them, the system's first.
fn values(loaded: &crate::instructions::Loaded, overrides: &Overrides) -> Vec<InspectedValue> {
    let mut out: Vec<InspectedValue> = Vec::new();
    let mut set = |key: &str, source: ValueSource, value: serde_json::Value| {
        if let Some(entry) = out.iter_mut().find(|v| v.key == key) {
            entry.effective = match (key, &entry.effective, &value) {
                (
                    "verify.required",
                    serde_json::Value::Array(before),
                    serde_json::Value::Array(more),
                ) => serde_json::Value::Array(before.iter().chain(more).cloned().collect()),
                _ => value.clone(),
            };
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

#[cfg(test)]
mod tests {
    use super::*;

    thread_local! {
        /// What a test does once, between a read and the `stat`s after it.
        static DURING_READ: std::cell::RefCell<Option<Box<dyn FnOnce()>>> =
            std::cell::RefCell::new(None);
    }

    /// Run, once, the hook a test set, a read having run.
    pub(super) fn during_read() {
        if let Some(hook) = DURING_READ.with(|slot| slot.borrow_mut().take()) {
            hook();
        }
    }

    fn once_reading(hook: impl FnOnce() + 'static) {
        DURING_READ.with(|slot| *slot.borrow_mut() = Some(Box::new(hook)));
    }

    fn sources(person: &Path) -> Sources {
        Sources {
            config: ConfigFiles {
                system: None,
                user: Some(person.join("config.toml")),
            },
            extensions: oath_extensions::ExtensionDirectories {
                system: None,
                user: Some(person.to_owned()),
                project: false,
            },
            ..Sources::default()
        }
    }

    const MODELS: &str = "schema_version = 1\n[models.plain]\nfamily = \"scripted\"\n\
                          version = \"1\"\ncontext_limit = 128000\noutput_limit = 8192\n";

    fn changed(watch: &mut Watch) -> Vec<PathBuf> {
        watch
            .look()
            .files
            .iter()
            .filter(|f| f.changed)
            .map(|f| f.path.clone())
            .collect()
    }

    // Every key of `[turn]` and `[turn.unattended]` a file sets is shown as the
    // file's, and every one with a default shows it where no file sets it: a
    // level a person chose, or a limit they never heard of, is never missing
    // from what they are shown.
    #[test]
    fn every_turn_setting_is_shown_with_its_default_and_its_file() {
        use crate::settings::{TURN_KEYS, TURN_UNATTENDED_KEYS};
        let dir = tempfile::tempdir().unwrap();
        let shown = |dir: &Path| {
            inspect(
                &sources(dir),
                &Overrides::default(),
                HostDirectories::default(),
            )
            .values
        };
        let keys: Vec<String> = TURN_KEYS
            .iter()
            .filter(|key| **key != "unattended")
            .map(|key| format!("turn.{key}"))
            .chain(
                TURN_UNATTENDED_KEYS
                    .iter()
                    .map(|key| format!("turn.unattended.{key}")),
            )
            .collect();
        // A turn has no limit of these unless a file sets one.
        let unlimited = [
            "turn.max_model_calls",
            "turn.max_tool_calls",
            "turn.max_running_minutes",
            "turn.max_waiting_minutes",
            "turn.max_output_tokens",
            "turn.max_cost",
            "turn.unattended.max_output_tokens",
            "turn.unattended.max_cost",
        ];
        let before = shown(dir.path());
        for key in &keys {
            assert_eq!(
                before.iter().any(|v| &v.key == key),
                !unlimited.contains(&key.as_str()),
                "{key}'s default"
            );
        }
        let mut text = "schema_version = 1\n".to_owned();
        for (table, keys) in [
            ("turn", TURN_KEYS),
            ("turn.unattended", TURN_UNATTENDED_KEYS),
        ] {
            text += &format!("[{table}]\n");
            for key in keys.iter().filter(|key| **key != "unattended") {
                let value = if *key == "reasoning" { "\"high\"" } else { "7" };
                text += &format!("{key} = {value}\n");
            }
        }
        std::fs::write(dir.path().join("config.toml"), text).unwrap();
        let after = shown(dir.path());
        for key in &keys {
            let value = after
                .iter()
                .find(|v| &v.key == key)
                .unwrap_or_else(|| panic!("{key} is set and not shown"));
            let (source, set) = value.layers.last().unwrap();
            assert_eq!(*source, ValueSource::Person, "{key}");
            assert_eq!(set, &value.effective, "{key}");
        }
    }

    // A file written while a look reads it is noticed by the next look, its
    // `stat` taken before the read, not after it, so the bytes from before are
    // never kept beside the stamp of the write.
    #[test]
    fn a_file_written_while_a_look_reads_it_is_noticed_by_the_next() {
        let dir = tempfile::tempdir().unwrap();
        let models = dir.path().join("models.toml");
        std::fs::write(&models, MODELS).unwrap();
        let mut watch = Watch::start(
            sources(dir.path()),
            Overrides::default(),
            HostDirectories::default(),
        );
        assert!(changed(&mut watch).is_empty());
        // A touch makes the next look read, and the write lands once it has.
        let file = std::fs::File::options().append(true).open(&models).unwrap();
        file.set_modified(std::time::SystemTime::now() + std::time::Duration::from_secs(5))
            .unwrap();
        drop(file);
        let written = models.clone();
        once_reading(move || {
            std::fs::write(&written, MODELS.replace("8192", "4096")).unwrap();
        });
        assert!(changed(&mut watch).is_empty(), "read before the write");
        assert_eq!(changed(&mut watch), [models], "the write, noticed");
    }

    // What differs is said by file and key: a value changed, set or no longer set, one of a list of
    // tables by its place, one a flag of the host's decides as such, a file whose words alone
    // changed as that; nothing of a value where a file is not read whole. Once held, nothing
    // differs. A file that is a link is looked at as what it names.
    #[test]
    fn what_differs_from_what_is_held_is_said_by_file_and_key() {
        let dir = tempfile::tempdir().unwrap();
        let elsewhere = tempfile::tempdir().unwrap();
        let config = dir.path().join("config.toml");
        std::fs::write(
            elsewhere.path().join("mine.toml"),
            "schema_version = 1\n[turn]\nmax_tool_calls = 3\n[notify]\nbell = true\n",
        )
        .unwrap();
        std::os::unix::fs::symlink(elsewhere.path().join("mine.toml"), &config).unwrap();
        let mut watch = Watch::start(
            sources(dir.path()),
            Overrides(vec![(
                "memory.idle_consolidation_minutes".to_owned(),
                5.into(),
            )]),
            HostDirectories::default(),
        );
        watch.look();
        let (nothing, before) = watch.differs();
        assert!(nothing.is_empty(), "{nothing:?}");
        std::fs::write(
            elsewhere.path().join("mine.toml"),
            "schema_version = 1\n[turn]\nmax_tool_calls = 30\n\
             [memory]\nidle_consolidation_minutes = 0\n\
             [[verify.required]]\nfolder = \"/f\"\nchecks = [\"make check\"]\n",
        )
        .unwrap();
        let said = |watch: &mut Watch| -> Vec<(String, Option<String>, Option<String>, bool)> {
            watch.look();
            (watch.differs().0.into_iter())
                .map(|one| (one.key, one.held, one.now, one.overridden))
                .collect()
        };
        let text = |value: &str| Some(value.to_owned());
        assert_eq!(
            said(&mut watch),
            [
                (
                    "memory.idle_consolidation_minutes".to_owned(),
                    None,
                    text("0"),
                    true
                ),
                ("notify.bell".to_owned(), text("true"), None, false),
                (
                    "turn.max_tool_calls".to_owned(),
                    text("3"),
                    text("30"),
                    false
                ),
                (
                    "verify.required[1].checks".to_owned(),
                    None,
                    text("[\"make check\"]"),
                    false
                ),
                (
                    "verify.required[1].folder".to_owned(),
                    None,
                    text("\"/f\""),
                    false
                ),
            ]
        );
        assert_ne!(watch.differs().1, before);
        watch.hold();
        assert!(said(&mut watch).is_empty() && watch.changed().is_empty());
        assert_eq!(watch.differs().1, before, "nothing waits");

        let kept = std::fs::read_to_string(&config).unwrap();
        std::fs::write(&config, format!("# why\n{kept}")).unwrap();
        let words = said(&mut watch);
        assert_eq!(words.len(), 1);
        assert!(words[0].0.is_empty() && words[0].2.as_ref().unwrap().contains("otherwise"));
        // A key oath does not know may be anything, and so may what is written at it.
        std::fs::write(&config, format!("{kept}[shell]\ntokne = \"a-secret\"\n")).unwrap();
        let unsure = format!("{:?}", said(&mut watch));
        assert!(
            unsure.contains("shell.tokne") && !unsure.contains("a-secret"),
            "{unsure}"
        );
        // Nor is any of a file that is not read.
        std::fs::write(&config, "[turn]\nmax_tool_calls = \"a-secret\"\n").unwrap();
        let broken = format!("{:?}", said(&mut watch));
        assert!(
            broken.contains("not read as it is") && !broken.contains("a-secret"),
            "{broken}"
        );
        std::fs::remove_file(&config).unwrap();
        assert!(said(&mut watch).iter().all(|one| one.2.is_none()));
    }

    // A file a look lists for the first time, written while that look reads it,
    // is read again at the next, no `stat` of it having come before the read.
    #[test]
    fn a_file_listed_first_and_written_while_read_is_read_again_by_the_next_look() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("integrations")).unwrap();
        let mut watch = Watch::start(
            sources(dir.path()),
            Overrides::default(),
            HostDirectories::default(),
        );
        assert!(changed(&mut watch).is_empty());
        let notes = dir.path().join("integrations/notes.toml");
        std::fs::write(&notes, "schema_version = 1\n").unwrap();
        let written = notes.clone();
        once_reading(move || {
            std::fs::write(&written, "schema_version = 1\n# and a line more\n").unwrap();
        });
        let digest = |watch: &mut Watch| {
            watch
                .look()
                .files
                .iter()
                .find(|f| f.path == notes)
                .and_then(|f| f.digest.clone())
        };
        let before = digest(&mut watch);
        assert!(before.is_some(), "listed");
        let after = digest(&mut watch);
        assert!(after.is_some() && after != before, "read again: {after:?}");
    }

    // A file written while a daemon's start reads it is noticed by the first
    // look.
    #[test]
    fn a_file_written_while_the_start_reads_it_is_noticed_by_the_first_look() {
        let dir = tempfile::tempdir().unwrap();
        let models = dir.path().join("models.toml");
        std::fs::write(&models, MODELS).unwrap();
        let written = models.clone();
        once_reading(move || {
            std::fs::write(&written, MODELS.replace("8192", "4096")).unwrap();
        });
        let mut watch = Watch::start(
            sources(dir.path()),
            Overrides::default(),
            HostDirectories::default(),
        );
        assert_eq!(changed(&mut watch), [models], "the write, noticed");
    }
}

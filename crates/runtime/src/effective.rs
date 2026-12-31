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
/// was not there.
type Stamp = Option<(u64, u64, u64, i64, i64, i64, i64)>;

fn stamp(path: &Path) -> Stamp {
    use std::os::unix::fs::MetadataExt as _;
    std::fs::symlink_metadata(path).ok().map(|m| {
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
        };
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

    /// The latest look's files that changed since the start.
    #[must_use]
    pub fn changed(&self) -> Vec<&InspectedFile> {
        self.latest.files.iter().filter(|f| f.changed).collect()
    }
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

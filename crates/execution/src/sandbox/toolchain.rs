//! The person's toolchain in the sandbox.
//!
//! # What a person declares
//!
//! In the system's or their own `config.toml`, never a project's:
//!
//! ```toml
//! [sandbox]
//! toolchains = ["~/.rustup", "~/.cargo"]
//! path = ["~/.cargo/bin"]
//! cache = true
//! cache_environment = { CARGO_HOME = "cargo", UV_CACHE_DIR = "uv" }
//! ```
//!
//! The runtime reads it ([`ToolchainDeclaration`], each value's form
//! checked by [`check_folder`], [`check_path_entry`],
//! [`check_cache_variable`] and [`check_cache_value`]); this module judges
//! it against the host and places it in each sandbox that runs a command or
//! a kernel.
//!
//! # Toolchain folders
//!
//! Each is judged at the host's start ([`Toolchain::judge`]) and again at
//! each launch that binds it ([`Toolchain::place`]): canonicalized, and
//! refused, with its reason, when it is or holds the person's home, is,
//! holds or lies within one of the host's own directories (the rule a
//! session's folder meets, [`crate::reserved`]), resolves outside itself
//! through a link, or would lie over what every sandbox shows. One under
//! the home is bound read-only at the same place under the sandbox's home
//! (`~/.rustup` at `/home/agent/.rustup`), so a tool that finds its files
//! from `HOME` finds them; one outside it at its own path. The spec records
//! each as a `TOOLCHAIN` mount by its target alone, the declared form's
//! place inside, never the host path. A folder refused is left out of every sandbox, the
//! host's log saying why: nothing it would have shown is shown, so nothing widens
//! (a choice: a folder refused is left unbound rather than every launch refused, which would
//! leave a person who declared a folder too large unable to run anything).
//! Each launch says what it left out ([`Placed::left_out`], the folders refused at
//! the start among them), and the result of the command or background process it runs tells it
//! ([`left_out_notice`]), since a program missing its toolchain does not say why; `oath
//! doctor` reports each as `toolchain_folder_unbound`.
//!
//! # Secrets within one
//!
//! Each folder is walked as a read-only workspace is at launch
//! ([`crate::protected::toolchain_walk`]): every secret path, by the
//! built-in globs and the person's `secret_paths` (`~/.cargo/credentials.toml`
//! among them), and every socket and FIFO, is masked; no grant names a
//! path in a toolchain folder, so none is left readable. A folder of tens
//! of thousands of files is walked once per host and the walk kept, walked
//! again when any directory it listed has another change time, since an
//! entry's creation, removal or rename changes its directory's
//! (**Provisional**); bounded at 2,000,000 entries and 60 seconds
//! ([`crate::isolation::walk::Bounds::TOOLCHAIN`], which says why it is
//! past the host's walks' 200,000), a folder past its bound refused with
//! the reason, the person narrowing it by declaring its subfolders. A failed walk is kept too,
//! made again only when the folder's own directory changes, so a folder
//! too large costs one walk and not one per launch.
//!
//! A cargo configuration at a folder's top, `config.toml` or the legacy
//! `config`, is judged by its content at every launch
//! ([`crate::secret_paths::judge_cargo_config`]), since a file changed in
//! place changes no directory's change time: bound as it is when clean, as
//! a copy without its credentials when it holds any, and masked whole when
//! it cannot be judged. One that is a link refuses its folder for that
//! launch: what it names cannot be judged through it.
//!
//! # `PATH`
//!
//! The declared entries, each inside a declared folder and mapped as its
//! folder is, come before the constant: `PATH=/home/agent/.cargo/bin:/usr/
//! local/bin:/usr/bin:/bin`, and the spec records them (`SandboxSpec::path`).
//! With nothing declared `PATH` is exactly the constant (as amended).
//!
//! # The build cache
//!
//! With `cache = true`, one directory per person, `$XDG_CACHE_HOME/oath/
//! build-cache/`, `0700`, is bound writable at [`CACHE_TARGET`], and each
//! variable of `cache_environment` set to a directory under it. It is no
//! workspace: nothing in it is published, entered in a change set,
//! restored by undo or read by the host as an agent's work, and it is never
//! at or under a workspace mount, which the backend holds. It is not
//! walked: nothing a person put there is in it.

use std::collections::HashMap;
use std::path::{Component, Path, PathBuf};
use std::sync::{Arc, Mutex};

use crate::protected::{DirectoryStamp, Mask, MaskKind, ToolchainWalk, WalkRefusal};
use crate::reserved::ReservedDirectories;
use crate::secret_paths::{CargoConfig, MAX_GIT_CONFIG_BYTES, SecretRules};

/// Where the build cache appears inside a sandbox, writable: under the
/// sandbox's home, never at or under a workspace mount.
pub const CACHE_TARGET: &str = "/home/agent/.cache/oath-build";

/// The build cache's directory within the person's cache directory,
/// `$XDG_CACHE_HOME/oath/build-cache`.
pub const CACHE_DIR: &str = "build-cache";

/// What `cache_environment` names when a person turns the cache on and
/// names no variable (example): cargo's home, uv's and pip's caches, npm's, and
/// Go's module and build caches.
///
/// **Provisional**: these six as its example of the key; a person who writes
/// `cache = true` alone means the cache to be used, and these are the variables
/// the build tools a person is likeliest to run read for where their cache is.
pub const DEFAULT_CACHE_ENVIRONMENT: &[(&str, &str)] = &[
    ("CARGO_HOME", "cargo"),
    ("UV_CACHE_DIR", "uv"),
    ("PIP_CACHE_DIR", "pip"),
    ("npm_config_cache", "npm"),
    ("GOMODCACHE", "go/mod"),
    ("GOCACHE", "go/build"),
];

/// The files at a toolchain folder's top judged by their content as a
/// cargo configuration.
pub const CARGO_CONFIGURATIONS: &[&str] = &["config.toml", "config"];

/// The longest declared folder or `PATH` entry.
///
/// **Provisional**: the kernel's longest path.
pub const MAX_DECLARED_BYTES: usize = 4096;

/// The most folders, and the most `PATH` entries, a person may declare.
///
/// **Provisional**: each folder is a mount and a walk; sixteen is several
/// toolchains' worth.
pub const MAX_DECLARED: usize = 16;

/// The most variables `cache_environment` may name.
///
/// **Provisional**: one per build tool, and a dozen tools is more than a
/// person runs.
pub const MAX_CACHE_VARIABLES: usize = 32;

/// The places inside a sandbox a toolchain folder outside the home may not
/// be at, within or hold, since each is what every sandbox shows or a
/// place the host binds its own there: the system's files, the private
/// home and temporary directory, the pseudo-filesystems, the workspace,
/// and the host's own mounts under `/opt/oath`, `/oath` and `/run`.
pub const RESERVED_TARGETS: &[&str] = &[
    "/usr",
    "/bin",
    "/sbin",
    "/lib",
    "/lib32",
    "/lib64",
    "/etc",
    "/proc",
    "/dev",
    "/sys",
    "/tmp",
    "/run",
    "/workspace",
    "/opt/oath",
    "/oath",
    super::HOME_TARGET,
];

/// What a person declared in `[sandbox]`, each value's form checked as it
/// was read.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ToolchainDeclaration {
    /// The folders to bind read-only, each `~/…` or absolute.
    pub toolchains: Vec<String>,
    /// The `PATH` entries before the constant, each inside a folder.
    pub path: Vec<String>,
    /// Whether the build cache is bound.
    pub cache: bool,
    /// Each variable set to a directory under the cache, by its name, with
    /// that directory relative to the cache, in name order.
    pub cache_environment: Vec<(String, String)>,
}

impl ToolchainDeclaration {
    /// Whether it declares nothing: a sandbox then is exactly as before.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.toolchains.is_empty() && self.path.is_empty() && !self.cache
    }
}

/// Whether `declared` is a folder's form: `~/` and a path below the home,
/// or an absolute path, of plain components, at most
/// [`MAX_DECLARED_BYTES`], on one line.
///
/// # Errors
///
/// What it is not, naming no value.
pub fn check_folder(declared: &str) -> Result<(), String> {
    if declared.len() > MAX_DECLARED_BYTES || declared.chars().any(char::is_control) {
        return Err(format!(
            "is a path of at most {MAX_DECLARED_BYTES} bytes on one line"
        ));
    }
    let rest = if let Some(rest) = declared.strip_prefix("~/") {
        rest
    } else if let Some(rest) = declared.strip_prefix('/') {
        rest
    } else {
        return Err("is an absolute path or one under `~/`".to_owned());
    };
    if rest.is_empty() {
        return Err("names a folder below the home or the root, never either whole".to_owned());
    }
    if rest.split('/').any(|part| matches!(part, "" | "." | "..")) {
        return Err("has an empty, `.` or `..` component".to_owned());
    }
    Ok(())
}

/// Whether `entry` is a `PATH` entry's form: a folder's form, no `:`, and
/// inside one of `folders` as written ("each required to lie inside a declared
/// folder").
///
/// # Errors
///
/// What it is not, naming no value.
pub fn check_path_entry(entry: &str, folders: &[String]) -> Result<(), String> {
    check_folder(entry)?;
    if entry.contains(':') {
        return Err("holds a `:`, which separates `PATH`'s entries".to_owned());
    }
    if !folders.iter().any(|folder| lies_within(entry, folder)) {
        return Err(
            "lies inside none of `toolchains`' folders, written as the folder is".to_owned(),
        );
    }
    Ok(())
}

/// Whether the path `path` is `folder` or lies within it, as written.
fn lies_within(path: &str, folder: &str) -> bool {
    path == folder
        || path
            .strip_prefix(folder)
            .is_some_and(|rest| rest.starts_with('/'))
}

/// Whether `name` may be a variable of `cache_environment`: a variable's name,
/// `[A-Za-z_][A-Za-z0-9_]*`, at most 128 bytes; none lists reserve, in any
/// case; and no `LD_` variable, in any case.
///
/// # Errors
///
/// Why not.
pub fn check_cache_variable(name: &str) -> Result<(), String> {
    let mut bytes = name.bytes();
    let well_formed = bytes
        .next()
        .is_some_and(|b| b.is_ascii_alphabetic() || b == b'_')
        && bytes.all(|b| b.is_ascii_alphanumeric() || b == b'_')
        && name.len() <= 128;
    if !well_formed {
        return Err(
            "is not a variable's name: [A-Za-z_][A-Za-z0-9_]*, at most 128 bytes".to_owned(),
        );
    }
    let upper = name.to_ascii_uppercase();
    if upper.starts_with("LD_") {
        return Err("is the dynamic loader's, which no build cache sets".to_owned());
    }
    let reserved = super::ENVIRONMENT
        .iter()
        .map(|(n, _)| *n)
        .chain(crate::egress::PROXY_ENVIRONMENT.iter().map(|(n, _)| *n))
        .chain(crate::egress::AUTHORITY_ENVIRONMENT.iter().map(|(n, _)| *n))
        .chain(crate::capability::process::LAUNCH_VARIABLES.iter().copied())
        .any(|n| n.eq_ignore_ascii_case(name));
    if reserved || crate::capability::process::is_reserved_variable(&upper) {
        return Err(
            "is set by the sandbox itself, which the build cache never replaces".to_owned(),
        );
    }
    Ok(())
}

/// Whether `value` may be a directory of `cache_environment`'s: relative to
/// the cache, of plain components, at most 255 bytes, no `:`.
///
/// # Errors
///
/// Why not.
pub fn check_cache_value(value: &str) -> Result<(), String> {
    if value.is_empty()
        || value.len() > 255
        || value.starts_with('/')
        || value.contains(':')
        || value.chars().any(char::is_control)
        || value.split('/').any(|part| matches!(part, "" | "." | ".."))
    {
        return Err(
            "is a directory relative to the build cache, of plain components, at most 255 bytes"
                .to_owned(),
        );
    }
    Ok(())
}

/// One toolchain folder as judged at the host's start.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ToolchainFolder {
    /// As the person declared it, `~/.rustup`.
    pub declared: String,
    /// Where it is on the host, canonical.
    pub host: PathBuf,
    /// Where it appears inside a sandbox.
    pub target: String,
}

/// The build cache as judged at the host's start.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BuildCache {
    /// Where it is on the host.
    pub host: PathBuf,
    /// Each variable set, with its value inside the sandbox, in name order.
    pub variables: Vec<(String, String)>,
}

impl BuildCache {
    /// The directory beneath it that `variable` names, where one does.
    fn directory(&self, variable: &str) -> Option<PathBuf> {
        let (_, value) = self.variables.iter().find(|(name, _)| name == variable)?;
        let beneath = Path::new(value).strip_prefix(CACHE_TARGET).ok()?;
        beneath
            .components()
            .all(|part| matches!(part, std::path::Component::Normal(_)))
            .then(|| beneath.to_owned())
    }
}

/// What a person's toolchain is for one host: the folders judged at its
/// start, those refused and why, the `PATH` entries, the build cache, and
/// each folder's kept walk.
#[derive(Debug, Default)]
pub struct Toolchain {
    folders: Vec<ToolchainFolder>,
    refused: Vec<(String, String)>,
    path: Vec<(usize, String)>,
    cache: Option<BuildCache>,
    cache_refused: Option<String>,
    /// The rules every folder is walked by at every launch, whatever rules
    /// the launch passes, when set ([`Self::walked_by`]).
    secrets: Option<Arc<SecretRules>>,
    walks: Mutex<HashMap<PathBuf, Kept>>,
    /// What was brought over to the cache from the folders.
    brought: super::brought::Brought,
    /// How many walks were made, for a test of the kept one.
    #[cfg(test)]
    walks_made: std::sync::atomic::AtomicUsize,
}

/// A folder's last walk, kept, and the rules it was judged by.
#[derive(Debug, Clone)]
struct Kept {
    rules: Arc<SecretRules>,
    walked: Result<ToolchainWalk, (String, Option<DirectoryStamp>)>,
}

/// What one launch binds of a person's toolchain: each folder that holds
/// at the launch, the masks within them, the `PATH` entries, the build
/// cache, and what was left out and why.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Placed {
    /// Each folder bound, by its target, with where it is on the host.
    pub folders: Vec<(String, PathBuf)>,
    /// Each path masked within them, by its target inside the sandbox.
    pub masks: Vec<(String, MaskKind)>,
    /// The `PATH` entries, inside the sandbox, in order.
    pub path: Vec<String>,
    /// Which of them are files, each shown a server at its own place.
    pub files: Vec<String>,
    /// The build cache, if it is bound.
    pub cache: Option<BuildCache>,
    /// The folder that is a server's own home, kept between its runs.
    pub home: Option<PathBuf>,
    /// Each folder declared and not bound at this launch, and why.
    pub left_out: Vec<(String, String)>,
    /// What the folders were judged by.
    pub rules: Arc<SecretRules>,
}

impl Placed {
    /// Whether the launch binds nothing of a toolchain.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.folders.is_empty()
            && self.path.is_empty()
            && self.cache.is_none()
            && self.home.is_none()
    }

    /// Where its symbolic mounts are on the host, for the backend.
    #[must_use]
    pub fn binding(&self) -> ToolchainBinding {
        ToolchainBinding {
            folders: self.folders.iter().cloned().collect(),
            cache: self.cache.clone(),
            home: self.home.clone(),
        }
    }
}

/// A toolchain folder a person declared that a sandbox did not bind, and
/// why, as a command's result tells it.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct LeftOutFolder {
    /// The folder, as declared.
    pub folder: String,
    /// Why it was not bound, in the host's words.
    pub why: String,
}

impl LeftOutFolder {
    /// Each of `left_out`, as `Placed::left_out` holds them.
    #[must_use]
    pub fn all(left_out: &[(String, String)]) -> Vec<Self> {
        left_out
            .iter()
            .map(|(folder, why)| Self {
                folder: folder.clone(),
                why: why.clone(),
            })
            .collect()
    }
}

/// What a command's result says of the toolchain folders its sandbox left
/// out, one line each, or `None` where it left out none: a program from
/// one is then not found, or found without its files, and the program's
/// own error would not say why.
#[must_use]
pub fn left_out_notice(left_out: &[LeftOutFolder]) -> Option<String> {
    (!left_out.is_empty()).then(|| {
        left_out
            .iter()
            .map(|left| {
                format!(
                    "(the toolchain folder {} the person declares is not in this sandbox: {}; \
                     a program from it is not found here, or is found without its files)",
                    left.folder, left.why
                )
            })
            .collect::<Vec<_>>()
            .join("\n")
    })
}

/// Where a spec's `TOOLCHAIN`, `BUILD_CACHE` and `SERVER_HOME` mounts are on the host, by
/// target, and the cache's variables (a spec names no host path).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ToolchainBinding {
    /// Each folder, and each file, by its target.
    pub folders: std::collections::BTreeMap<String, PathBuf>,
    /// The build cache, if bound.
    pub cache: Option<BuildCache>,
    /// A server's own home, if bound.
    pub home: Option<PathBuf>,
}

impl Toolchain {
    /// The same, each folder walked for its secret paths by `secrets` at
    /// every launch, whatever rules the launch passes: an evaluation's
    /// toolchain, walked by the person's own `secret_paths` and
    /// `secret_paths_exempt`, the system's and the person's policy files',
    /// though a lab's roots read no policy file, and by the same rules for the
    /// agent's launches, the evaluator's commands and the probe of a case's
    /// programs alike, so each folder is walked once and not once for each.
    #[must_use]
    pub fn walked_by(mut self, secrets: Arc<SecretRules>) -> Self {
        self.secrets = Some(secrets);
        self
    }

    /// Judge `declared` at the host's start: each folder against the home
    /// `home` (the person's, as `$HOME` names it), `reserved` and what every
    /// sandbox shows; each `PATH` entry mapped as its folder is, one in a
    /// refused folder left out; and the build cache at `cache_dir`, made `0700`
    /// where it is not there, when it is on. Nothing is refused whole: each
    /// folder refused is left out with its reason ([`Self::refused`]), and the
    /// host's log says so.
    #[must_use]
    pub fn judge(
        declared: &ToolchainDeclaration,
        home: Option<&Path>,
        reserved: &ReservedDirectories,
        cache_dir: Option<&Path>,
    ) -> Self {
        let homes = home.and_then(|given| {
            std::fs::canonicalize(given)
                .ok()
                .map(|canonical| (given.to_path_buf(), canonical))
        });
        let mut out = Self::default();
        for folder in &declared.toolchains {
            let judged = check_folder(folder)
                .and_then(|()| judge_folder(folder, homes.as_ref(), reserved, cache_dir))
                .and_then(|judged| {
                    if out.folders.iter().any(|f| f.host == judged.host) {
                        Err("names a folder another of `toolchains` names".to_owned())
                    } else {
                        Ok(judged)
                    }
                });
            match judged {
                Ok(judged) => out.folders.push(judged),
                Err(why) => {
                    tracing::warn!(folder = %folder, %why,
                        "a toolchain folder is refused and no sandbox binds it");
                    out.refused.push((folder.clone(), why));
                }
            }
        }
        for entry in &declared.path {
            // The folder it lies in, written as the folder is: the longest.
            let found = out
                .folders
                .iter()
                .enumerate()
                .filter(|(_, f)| lies_within(entry, &f.declared))
                .max_by_key(|(_, f)| f.declared.len());
            if let Some((index, folder)) = found {
                let rest = &entry[folder.declared.len()..];
                out.path.push((index, format!("{}{rest}", folder.target)));
            }
        }
        if declared.cache {
            match cache_dir.map(|dir| prepare_cache(dir, reserved)) {
                Some(Ok(host)) => {
                    out.cache = Some(BuildCache {
                        host,
                        variables: declared
                            .cache_environment
                            .iter()
                            .map(|(name, value)| (name.clone(), format!("{CACHE_TARGET}/{value}")))
                            .collect(),
                    });
                }
                Some(Err(why)) => {
                    tracing::warn!(%why, "the build cache is refused and no sandbox binds it");
                    out.cache_refused = Some(why);
                }
                None => {
                    let why = "the host names no cache directory".to_owned();
                    tracing::warn!(%why, "the build cache is refused and no sandbox binds it");
                    out.cache_refused = Some(why);
                }
            }
        }
        out
    }

    /// Whether it binds nothing: a sandbox is then exactly as before.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.folders.is_empty() && self.cache.is_none()
    }

    /// The folders judged at the host's start.
    #[must_use]
    pub fn folders(&self) -> &[ToolchainFolder] {
        &self.folders
    }

    /// Each folder refused at the host's start, as declared, and why.
    #[must_use]
    pub fn refused(&self) -> &[(String, String)] {
        &self.refused
    }

    /// The build cache, if it is bound.
    #[must_use]
    pub fn cache(&self) -> Option<&BuildCache> {
        self.cache.as_ref()
    }

    /// Why the build cache is not bound, where it was asked for.
    #[must_use]
    pub fn cache_refused(&self) -> Option<&str> {
        self.cache_refused.as_deref()
    }

    /// What a launch binds: each folder judged again, as at the start, and
    /// walked for its secrets by `secrets`, the walk kept while every directory
    /// it listed holds; its cargo configurations judged by their content; the
    /// `PATH` entries of the folders bound; and the cache. A folder that no
    /// longer holds, whose walk fails, or whose cargo configuration is a link,
    /// is left out of this launch, the host's log saying why. What a folder
    /// bound holds of what the cache is for is brought over to it first
    /// (`super::brought`). Blocking: a walk lists the folder.
    #[must_use]
    pub fn place(&self, secrets: &Arc<SecretRules>, reserved: &ReservedDirectories) -> Placed {
        let secrets = self.secrets.as_ref().unwrap_or(secrets);
        // A folder refused at the start is left out of every launch, and
        // each launch says so as it says of the rest.
        let mut placed = Placed {
            cache: self.cache.clone(),
            left_out: self.refused.clone(),
            rules: Arc::clone(secrets),
            ..Placed::default()
        };
        let mut bound = Vec::new();
        for (index, folder) in self.folders.iter().enumerate() {
            match self.place_folder(folder, secrets, reserved) {
                Ok(masks) => {
                    bound.push(index);
                    placed
                        .folders
                        .push((folder.target.clone(), folder.host.clone()));
                    placed.masks.extend(masks);
                }
                Err(why) => {
                    tracing::warn!(folder = %folder.declared, %why,
                        "a toolchain folder is left out of a sandbox");
                    placed.left_out.push((folder.declared.clone(), why));
                }
            }
        }
        placed.path = self
            .path
            .iter()
            .filter(|(index, _)| bound.contains(index))
            .map(|(_, entry)| entry.clone())
            .collect();
        if let Some(cache) = &self.cache {
            for (_, folder) in &placed.folders {
                self.brought
                    .bring(folder, &cache.host, |variable| cache.directory(variable));
            }
        }
        placed
    }

    /// What a launch binds for a server its person's editor passed: [`Self::place`]'s, without the build
    /// cache, which their agents' builds run what is in, and `shown` with it: folders of this host bound
    /// read-only at their own places, what is secret in them masked as in the rest, and each file their
    /// person named, whatever it holds. One that may not be shown is left out, and said. `path` is where its
    /// `PATH` looks besides, within what is bound, and `home` the folder that is its home.
    #[must_use]
    pub fn place_for_a_server(
        &self,
        secrets: &Arc<SecretRules>,
        reserved: &ReservedDirectories,
        shown: &[PathBuf],
        path: &[String],
        home: Option<&Path>,
    ) -> Placed {
        let mut placed = self.place(secrets, reserved);
        placed.cache = None;
        if let Some(home) = home {
            match prepare_cache(home, reserved) {
                Ok(home) => placed.home = Some(home),
                Err(why) => {
                    tracing::warn!(%why, "a server's own home could not be kept; its home goes with its run");
                }
            }
        }
        let secrets = self.secrets.as_ref().unwrap_or(secrets);
        // Each file once every folder is, and what is hidden in it: one may be in a folder that is.
        let (files, folders): (Vec<_>, Vec<_>) = shown.iter().partition(|host| host.is_file());
        for host in folders.into_iter().chain(files) {
            if host.is_file() {
                match (judge_file(host, reserved), host.to_str()) {
                    (Ok(()), Some(target)) => {
                        // One in a folder that is hidden whole has no place to be shown at.
                        let hidden = (placed.masks.iter()).any(|(masked, _)| {
                            masked != target && Path::new(target).starts_with(masked)
                        });
                        if hidden {
                            let why = "lies in a folder that is kept from it as a secret";
                            placed.left_out.push((target.to_owned(), why.to_owned()));
                            continue;
                        }
                        placed.masks.retain(|(masked, _)| masked != target);
                        placed.folders.push((target.to_owned(), host.clone()));
                        placed.files.push(target.to_owned());
                    }
                    (Err(why), _) => {
                        let host = host.to_string_lossy().into_owned();
                        placed.left_out.push((host, why));
                    }
                    (Ok(()), None) => {}
                }
                continue;
            }
            let whole = host.to_string_lossy();
            let folder = if secrets.is_secret(whole.trim_start_matches('/')) {
                Err("is where secrets are kept".to_owned())
            } else {
                judge_shown(host, reserved)
            };
            let judged = folder.and_then(|folder| {
                self.place_folder(&folder, secrets, reserved)
                    .map(|masks| (folder, masks))
            });
            match judged {
                Ok((folder, masks)) => {
                    // One within another is shown with it.
                    let within = |(target, _): &(String, PathBuf)| {
                        Path::new(&folder.target).starts_with(target)
                            && !placed.files.contains(target)
                    };
                    if !placed.folders.iter().any(within) {
                        placed.folders.push((folder.target, folder.host));
                        placed.masks.extend(masks);
                    }
                }
                Err(why) => {
                    tracing::warn!(folder = %host.display(), %why,
                        "a folder a server is run from is left out of its sandbox");
                    placed
                        .left_out
                        .push((host.to_string_lossy().into_owned(), why));
                }
            }
        }
        for entry in path {
            let bound = placed
                .folders
                .iter()
                .any(|(target, _)| lies_within(entry, target));
            if bound && !placed.path.contains(entry) {
                placed.path.push(entry.clone());
            }
        }
        placed
    }

    /// Where a program of the person's toolchain is inside a sandbox, `program` being where it is on
    /// this host: within a folder that is bound, as it was judged at the start. None for one that is in
    /// none of them.
    #[must_use]
    pub fn place_of(&self, program: &Path) -> Option<String> {
        self.folders.iter().find_map(|folder| {
            let rest = program.strip_prefix(&folder.host).ok()?.to_str()?;
            Some(if rest.is_empty() {
                folder.target.clone()
            } else {
                format!("{}/{rest}", folder.target)
            })
        })
    }

    /// The rules what is shown of it is judged by: its own where it has them, and else the built-in ones.
    #[must_use]
    pub fn secret_rules(&self) -> Arc<SecretRules> {
        self.secrets.clone().unwrap_or_default()
    }

    /// The `PATH` entries a person declared, on this host, in their order.
    #[must_use]
    pub fn path_on_this_host(&self) -> Vec<PathBuf> {
        (self.path.iter())
            .filter_map(|(index, entry)| {
                let folder = self.folders.get(*index)?;
                let rest = entry.strip_prefix(&folder.target)?;
                Some(folder.host.join(rest.trim_start_matches('/')))
            })
            .collect()
    }

    /// One folder's masks at a launch, or why it is not bound.
    fn place_folder(
        &self,
        folder: &ToolchainFolder,
        secrets: &Arc<SecretRules>,
        reserved: &ReservedDirectories,
    ) -> Result<Vec<(String, MaskKind)>, String> {
        still_holds(folder, reserved)?;
        let walked = self.walked(folder, &Arc::new(secrets.within(&folder.host)))?;
        let mut masks = walked.masked().to_vec();
        with_cargo_configurations(&mut masks, &folder.host)?;
        Ok(masks
            .into_iter()
            .map(|mask| (format!("{}/{}", folder.target, mask.relative), mask.kind))
            .collect())
    }

    /// `folder`'s walk by `secrets`: the kept one while it holds, else a new
    /// one, kept. A failed walk is kept until the folder's own directory
    /// changes.
    fn walked(
        &self,
        folder: &ToolchainFolder,
        secrets: &Arc<SecretRules>,
    ) -> Result<ToolchainWalk, String> {
        {
            let walks = self
                .walks
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(kept) = walks.get(&folder.host)
                && *kept.rules == **secrets
            {
                match &kept.walked {
                    Ok(walk) if walk.holds_under(&folder.host) => return Ok(walk.clone()),
                    Err((why, Some(stamp))) if stamp.holds_under(&folder.host) => {
                        return Err(why.clone());
                    }
                    _ => {}
                }
            }
        }
        let root_stamp = root_stamp(&folder.host);
        #[cfg(test)]
        self.walks_made
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let walked = crate::protected::toolchain_walk(
            &folder.host,
            Arc::clone(secrets),
            crate::isolation::walk::Bounds::TOOLCHAIN,
            ("", true),
        )
        .map_err(|refusal| (folder_refusal(&refusal), root_stamp));
        let result = walked.clone().map_err(|(why, _)| why);
        self.walks
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(
                folder.host.clone(),
                Kept {
                    rules: Arc::clone(secrets),
                    walked,
                },
            );
        result
    }
}

/// The words for a folder's walk's refusal.
fn folder_refusal(refusal: &WalkRefusal) -> String {
    match refusal {
        WalkRefusal::Bounded(why) => why.clone(),
        other => format!("its walk for secret paths was refused: {other}"),
    }
}

/// The stamp of the folder `root` itself, by which a failed walk is kept.
fn root_stamp(root: &Path) -> Option<DirectoryStamp> {
    let stat = rustix::fs::lstat(root).ok()?;
    let stamp = DirectoryStamp::of(PathBuf::new(), &stat);
    stamp.holds_under(root).then_some(stamp)
}

/// Judge the folder `declared` names.
fn judge_folder(
    declared: &str,
    homes: Option<&(PathBuf, PathBuf)>,
    reserved: &ReservedDirectories,
    cache_dir: Option<&Path>,
) -> Result<ToolchainFolder, String> {
    // The path as written, beneath the home's canonical name when it is
    // written beneath the home, so a home reached through a link (a
    // `/home` that names `/var/home`) is not taken for a link out of the
    // folder; nothing else of it may be a link.
    let home = homes.map(|(_, canonical)| canonical.as_path());
    let written = if let Some(rest) = declared.strip_prefix("~/") {
        let Some(home) = home else {
            return Err("names the home, and this host has none".to_owned());
        };
        home.join(rest)
    } else {
        let declared = PathBuf::from(declared);
        match homes {
            Some((given, canonical)) => declared
                .strip_prefix(given)
                .map_or_else(|_| declared.clone(), |rest| canonical.join(rest)),
            None => declared,
        }
    };
    let host =
        std::fs::canonicalize(&written).map_err(|e| format!("cannot be found: {}", e.kind()))?;
    if host != written {
        return Err("resolves outside itself through a link".to_owned());
    }
    if !host.is_dir() {
        return Err("is not a directory".to_owned());
    }
    // Bound read-only, so a program the host runs may be in it.
    reserved
        .for_reading()
        .check_root(&host)
        .map_err(|refused| refused.to_string())?;
    if let Some(cache) = cache_dir.and_then(crate::reserved::canonical)
        && (host == cache || host.starts_with(&cache) || cache.starts_with(&host))
    {
        return Err("is, holds or lies within the build cache".to_owned());
    }
    let target = match home.and_then(|home| host.strip_prefix(home).ok()) {
        Some(rest) if !rest.as_os_str().is_empty() => {
            let rest = rest
                .to_str()
                .ok_or("is named in bytes a spec cannot hold")?;
            format!("{}/{rest}", super::HOME_TARGET)
        }
        _ => host
            .to_str()
            .ok_or("is named in bytes a spec cannot hold")?
            .to_owned(),
    };
    check_target(&target, home.is_some_and(|home| host.starts_with(home)))?;
    Ok(ToolchainFolder {
        declared: declared.to_owned(),
        host,
        target,
    })
}

/// Judge `host`, a folder of this host's to show a server at its own place: as one of a toolchain is
/// judged, and never the person's own folder of programs' data and state, `~/.local`, which holds
/// everybody's. What is under it may be.
///
/// # Errors
///
/// Why it may not be shown.
pub fn judge_shown(host: &Path, reserved: &ReservedDirectories) -> Result<ToolchainFolder, String> {
    let host = std::fs::canonicalize(host).map_err(|e| format!("cannot be found: {}", e.kind()))?;
    if !host.is_dir() {
        return Err("is not a directory".to_owned());
    }
    for home in reserved.homes() {
        for of_all in [
            ".local",
            ".local/share",
            ".local/state",
            ".config",
            ".cache",
        ] {
            if home.join(of_all) == host {
                return Err("holds what every program of yours keeps".to_owned());
            }
        }
    }
    (reserved.for_reading().check_root(&host)).map_err(|refused| refused.to_string())?;
    let target = (host.to_str())
        .ok_or("is named in bytes a spec cannot hold")?
        .to_owned();
    check_target(&target, false)?;
    Ok(ToolchainFolder {
        declared: target.clone(),
        host,
        target,
    })
}

/// Judge `file`, one of this host's to show a server at its own place: never the home's or the host's
/// own, nor one that would lie over what every sandbox shows.
///
/// # Errors
///
/// Why it may not be shown.
pub fn judge_file(file: &Path, reserved: &ReservedDirectories) -> Result<(), String> {
    let real = std::fs::canonicalize(file).map_err(|e| format!("cannot be found: {}", e.kind()))?;
    if real != file || !real.is_file() {
        return Err("is no file at its own place".to_owned());
    }
    // What a person's programs keep their sign-ins in is named by its folder's rules as by its own.
    (reserved.for_reading().check_root(&real)).map_err(|refused| refused.to_string())?;
    let target = real
        .to_str()
        .ok_or("is named in bytes a spec cannot hold")?;
    check_target(target, false)
}

/// Whether `target`, a toolchain folder's place inside a sandbox, lies over
/// nothing every sandbox shows: under the sandbox's home for one `in_home`,
/// never at, within or holding the build cache's place; elsewhere never at,
/// within or holding any of [`RESERVED_TARGETS`].
///
/// # Errors
///
/// Why it would.
pub fn check_target(target: &str, in_home: bool) -> Result<(), String> {
    let target_path = Path::new(target);
    if !target_path.is_absolute()
        || target_path
            .components()
            .any(|c| matches!(c, Component::ParentDir | Component::CurDir))
    {
        return Err("is not a plain absolute path inside the sandbox".to_owned());
    }
    let meets = |place: &str| {
        let place = Path::new(place);
        target_path.starts_with(place) || place.starts_with(target_path)
    };
    if meets(CACHE_TARGET) {
        return Err("would lie over the build cache's place inside a sandbox".to_owned());
    }
    if in_home {
        let home = Path::new(super::HOME_TARGET);
        if !target_path.starts_with(home) || target_path == home {
            return Err("is not below the sandbox's home".to_owned());
        }
        return Ok(());
    }
    if let Some(place) = RESERVED_TARGETS.iter().find(|place| meets(place)) {
        return Err(format!(
            "would lie over {place}, which every sandbox shows or the host binds its own at"
        ));
    }
    Ok(())
}

/// Whether `folder` is still what its start judged: canonical, a
/// directory, and none of `reserved`'s ("again at each launch that binds it").
fn still_holds(folder: &ToolchainFolder, reserved: &ReservedDirectories) -> Result<(), String> {
    let now = std::fs::canonicalize(&folder.host)
        .map_err(|e| format!("cannot be found: {}", e.kind()))?;
    if now != folder.host {
        return Err("resolves outside itself through a link".to_owned());
    }
    let metadata = std::fs::symlink_metadata(&folder.host)
        .map_err(|e| format!("cannot be read: {}", e.kind()))?;
    if !metadata.is_dir() {
        return Err("is not a directory".to_owned());
    }
    reserved
        .for_reading()
        .check_root(&folder.host)
        .map_err(|refused| refused.to_string())
}

/// What a launch would mask of the toolchain folder at `root` as it is now, by
/// `secrets`: at `below`, a path relative to it, or at a folder it lies in, and,
/// where `deep`, within it.
///
/// # Errors
///
/// Why it cannot be judged.
pub(crate) fn masked_now(
    root: &Path,
    secrets: &Arc<SecretRules>,
    below: &str,
    deep: bool,
) -> Result<Vec<Mask>, String> {
    let bounds = crate::isolation::walk::Bounds::TOOLCHAIN;
    let secrets = Arc::clone(secrets);
    let mut masks = crate::protected::toolchain_walk(root, secrets, bounds, (below, deep))
        .map_err(|refusal| folder_refusal(&refusal))?
        .masked_at(below);
    if CARGO_CONFIGURATIONS.contains(&below) {
        with_cargo_configurations(&mut masks, root)?;
        masks.retain(|mask| mask.relative == below);
    }
    Ok(masks)
}

/// `masks` of the folder at `root` with its cargo configurations that hold a
/// credential, but for one masked already, in path order.
fn with_cargo_configurations(masks: &mut Vec<Mask>, root: &Path) -> Result<(), String> {
    for (name, judged) in judge_cargo_configurations(root)? {
        if masks.iter().any(|mask| mask.relative == name) {
            continue;
        }
        let kind = match judged {
            CargoConfig::Clean => continue,
            CargoConfig::Redacted(copy) => MaskKind::Redacted(copy),
            CargoConfig::Masked => {
                tracing::warn!(folder = %root.display(), file = %name,
                    "a toolchain folder's cargo configuration cannot be judged, and is masked \
                     whole");
                MaskKind::SecretFile
            }
        };
        masks.push(Mask {
            relative: name.to_owned(),
            kind,
        });
    }
    masks.sort_by(|a, b| a.relative.cmp(&b.relative));
    Ok(())
}

/// Judge each cargo configuration at the top of the folder at `root`, each read
/// through the folder's handle without following a link and without blocking:
/// one absent or not a regular file is not judged (a socket or a FIFO is masked
/// by the walk); one that cannot be read is masked whole.
///
/// # Errors
///
/// When one is a link, which its content cannot be judged through, or the
/// folder cannot be opened.
fn judge_cargo_configurations(root: &Path) -> Result<Vec<(&'static str, CargoConfig)>, String> {
    use rustix::fs::{FileType, Mode, OFlags};
    use std::io::Read as _;
    let folder = rustix::fs::open(
        root,
        OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::RDONLY,
        Mode::empty(),
    )
    .map_err(|e| format!("cannot be opened: {}", std::io::Error::from(e).kind()))?;
    let mut out = Vec::new();
    for name in CARGO_CONFIGURATIONS {
        let stat = match rustix::fs::statat(&folder, *name, rustix::fs::AtFlags::SYMLINK_NOFOLLOW) {
            Ok(stat) => stat,
            Err(rustix::io::Errno::NOENT) => continue,
            Err(_) => {
                out.push((*name, CargoConfig::Masked));
                continue;
            }
        };
        match FileType::from_raw_mode(stat.st_mode) {
            FileType::RegularFile => {}
            FileType::Symlink => {
                return Err(format!(
                    "its {name} is a link, which its content cannot be judged through"
                ));
            }
            _ => continue,
        }
        let judged = rustix::fs::openat(
            &folder,
            *name,
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .ok()
        .and_then(|fd| {
            let mut bytes = Vec::new();
            std::fs::File::from(fd)
                .take(MAX_GIT_CONFIG_BYTES + 1)
                .read_to_end(&mut bytes)
                .ok()
                .map(|_| bytes)
        })
        .map_or(CargoConfig::Masked, |bytes| {
            crate::secret_paths::judge_cargo_config(&bytes)
        });
        out.push((*name, judged));
    }
    Ok(out)
}

/// Make the build cache at `dir` ready: made `0700`, its parent too where
/// it is not there; a link or another user's directory refused; one open to
/// others tightened; and none of `reserved`'s.
///
/// # Errors
///
/// Why it cannot be the build cache.
pub fn prepare_cache(dir: &Path, reserved: &ReservedDirectories) -> Result<PathBuf, String> {
    use std::os::unix::fs::{DirBuilderExt as _, MetadataExt as _, PermissionsExt as _};
    if !dir.is_absolute() {
        return Err("is not an absolute path".to_owned());
    }
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dir)
        .map_err(|e| format!("{} cannot be made: {e}", dir.display()))?;
    let metadata = std::fs::symlink_metadata(dir)
        .map_err(|e| format!("{} cannot be read: {e}", dir.display()))?;
    if !metadata.is_dir() {
        return Err(format!(
            "{} is not a directory, or is a link",
            dir.display()
        ));
    }
    if metadata.uid() != rustix::process::geteuid().as_raw() {
        return Err(format!("{} is another user's", dir.display()));
    }
    if metadata.mode() & 0o077 != 0 {
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))
            .map_err(|e| format!("{} cannot be made the person's alone: {e}", dir.display()))?;
    }
    let host = std::fs::canonicalize(dir)
        .map_err(|e| format!("{} cannot be found: {e}", dir.display()))?;
    // Judged against every reserved directory but itself: the cache is
    // reserved so that no session's folder is or holds it.
    reserved
        .except(&host)
        .check_binding(&host)
        .map_err(|refused| refused.to_string())?;
    Ok(host)
}

/// The masks of `placed`, with the masks of a workspace's walk, as the
/// spec and the mask files name them: each by its target inside the
/// sandbox.
#[must_use]
pub fn mask_targets<'a>(
    workspace: Option<&'a crate::protected::ProtectedLaunch>,
    placed: Option<&'a Placed>,
) -> Vec<(String, &'a MaskKind)> {
    let mut out: Vec<(String, &MaskKind)> = workspace
        .into_iter()
        .flat_map(|launch| launch.masked())
        .map(|mask: &Mask| (super::workspace_path(&mask.relative), &mask.kind))
        .collect();
    out.extend(
        placed
            .into_iter()
            .flat_map(|placed| placed.masks.iter())
            .map(|(target, kind)| (target.clone(), kind)),
    );
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sandbox::bubblewrap::BubblewrapBackend;
    use crate::sandbox::{
        HostBindings, SystemLayout, WorkspaceAccess, derive_spec, with_toolchain,
    };
    use oath_core::sandbox::{MountAccess, MountSource, SandboxDenialReason};
    use std::os::unix::fs::PermissionsExt as _;

    /// A person's home with a rustup's and a cargo's folders, and the
    /// directories reserved for it, under a temporary root.
    struct Home {
        top: tempfile::TempDir,
        home: PathBuf,
        data: PathBuf,
    }

    impl Home {
        fn new() -> Self {
            let top = tempfile::tempdir().unwrap();
            let home = top.path().join("home/person");
            let data = home.join(".local/share/oath");
            for dir in [".rustup/toolchains", ".cargo/bin", ".cargo/registry"] {
                std::fs::create_dir_all(home.join(dir)).unwrap();
            }
            std::fs::create_dir_all(&data).unwrap();
            std::fs::write(home.join(".cargo/bin/cargo"), b"#!/bin/sh\n").unwrap();
            Self {
                home: std::fs::canonicalize(&home).unwrap(),
                data: std::fs::canonicalize(&data).unwrap(),
                top,
            }
        }

        fn reserved(&self) -> ReservedDirectories {
            ReservedDirectories::with_homes(
                [self.home.clone()],
                [(self.data.clone(), "the host's data directory")],
            )
        }

        fn cache(&self) -> PathBuf {
            self.top.path().join("cache/oath/build-cache")
        }

        fn judge(&self, declared: &ToolchainDeclaration) -> Toolchain {
            Toolchain::judge(
                declared,
                Some(&self.home),
                &self.reserved(),
                Some(&self.cache()),
            )
        }
    }

    fn declared(toolchains: &[&str], path: &[&str], cache: bool) -> ToolchainDeclaration {
        ToolchainDeclaration {
            toolchains: toolchains.iter().map(|s| (*s).to_owned()).collect(),
            path: path.iter().map(|s| (*s).to_owned()).collect(),
            cache,
            cache_environment: DEFAULT_CACHE_ENVIRONMENT
                .iter()
                .map(|(n, v)| ((*n).to_owned(), (*v).to_owned()))
                .collect(),
        }
    }

    fn built_in() -> Arc<SecretRules> {
        Arc::new(SecretRules::built_in())
    }

    // A folder is an absolute path or one under `~/`, of plain components; a
    // `PATH` entry is one inside a declared folder, written as the folder is,
    // with no `:`.
    #[test]
    fn a_folder_is_absolute_or_under_the_home_and_a_path_entry_lies_inside_one() {
        for good in ["~/.rustup", "/opt/rust", "~/a/b"] {
            check_folder(good).unwrap();
        }
        for bad in [
            "~",
            "~/",
            "/",
            ".rustup",
            "~/../etc",
            "/opt/./rust",
            "~//x",
            "~user/x",
            "/a\nb",
        ] {
            assert!(check_folder(bad).is_err(), "{bad:?}");
        }
        for whole in ["~/", "/"] {
            assert!(
                check_folder(whole)
                    .unwrap_err()
                    .contains("never either whole")
            );
        }
        let folders = vec!["~/.cargo".to_owned()];
        check_path_entry("~/.cargo/bin", &folders).unwrap();
        check_path_entry("~/.cargo", &folders).unwrap();
        for bad in [
            "~/.cargox/bin",
            "~/.local/bin",
            "/home/person/.cargo/bin",
            "~/.cargo/b:in",
        ] {
            assert!(check_path_entry(bad, &folders).is_err(), "{bad:?}");
        }
    }

    // A variable of `cache_environment` is none lists reserve, in any case, and
    // no `LD_` one; its directory lies within the cache.
    #[test]
    fn a_cache_variable_the_sandbox_sets_or_the_loaders_is_refused() {
        for (good, _) in DEFAULT_CACHE_ENVIRONMENT {
            check_cache_variable(good).unwrap();
        }
        for bad in [
            "LD_PRELOAD",
            "ld_library_path",
            "PATH",
            "path",
            "HOME",
            "LANG",
            "PWD",
            "SHLVL",
            "_",
            "HTTP_PROXY",
            "http_proxy",
            "https_proxy",
            "NO_PROXY",
            "SSL_CERT_FILE",
            "GIT_SSL_CAINFO",
            "1X",
            "A-B",
            "",
        ] {
            assert!(check_cache_variable(bad).is_err(), "{bad:?}");
        }
        for good in ["cargo", "go/mod", "a.b"] {
            check_cache_value(good).unwrap();
        }
        for bad in ["", "/abs", "..", "a/../b", "a//b", "a:b", "./a"] {
            assert!(check_cache_value(bad).is_err(), "{bad:?}");
        }
    }

    // A folder under the home is bound at the same place under the sandbox's
    // home, one outside it at its own path; one that is the home, holds it,
    // lies within a host's directory, resolves outside itself through a link,
    // lies over what every sandbox shows, or is named twice, is refused with
    // its reason.
    #[test]
    fn a_folder_is_mapped_under_the_sandboxs_home_and_one_the_rules_refuse_is_left_out() {
        let home = Home::new();
        // Outside the home and outside `/tmp`, whose place inside is the
        // sandbox's own private directory.
        let elsewhere =
            tempfile::tempdir_in(concat!(env!("CARGO_MANIFEST_DIR"), "/../../target")).unwrap();
        let outside = std::fs::canonicalize(elsewhere.path()).unwrap();
        let in_tmp = home.top.path().join("opt/rust");
        std::fs::create_dir_all(&in_tmp).unwrap();
        std::os::unix::fs::symlink("/etc", home.home.join("etc-link")).unwrap();
        std::os::unix::fs::symlink(home.home.join(".rustup"), home.home.join("rustup-link"))
            .unwrap();
        std::fs::write(home.home.join("a-file"), b"").unwrap();
        let judged = home.judge(&declared(
            &[
                "~/.rustup",
                outside.to_str().unwrap(),
                home.home.to_str().unwrap(),
                home.top.path().to_str().unwrap(),
                "~/etc-link",
                "~/rustup-link",
                "~/.local/share/oath",
                "/usr/share",
                in_tmp.to_str().unwrap(),
                "~/a-file",
                "~/missing",
                "~/.rustup",
            ],
            &[],
            false,
        ));
        let targets: Vec<&str> = judged.folders().iter().map(|f| f.target.as_str()).collect();
        assert_eq!(targets, ["/home/agent/.rustup", outside.to_str().unwrap()]);
        assert_eq!(judged.folders()[0].host, home.home.join(".rustup"));
        let refused: Vec<&str> = judged.refused().iter().map(|(d, _)| d.as_str()).collect();
        assert_eq!(refused.len(), 10, "{:?}", judged.refused());
        let why = |declared: &str| {
            judged
                .refused()
                .iter()
                .find(|(d, _)| d == declared)
                .map(|(_, why)| why.clone())
                .unwrap()
        };
        assert!(why(home.home.to_str().unwrap()).contains("is the home folder"));
        assert!(why(home.top.path().to_str().unwrap()).contains("holds the home folder"));
        assert!(why("~/etc-link").contains("link"));
        assert!(why("~/rustup-link").contains("link"));
        assert!(why("~/.local/share/oath").contains("data directory"));
        assert!(why("/usr/share").contains("/usr"));
        assert!(why(in_tmp.to_str().unwrap()).contains("/tmp"));
        assert!(why("~/a-file").contains("not a directory"));
        assert!(why("~/missing").contains("cannot be found"));
        assert!(judged.refused().last().unwrap().1.contains("another"));

        // Every launch says what it leaves out, the folders refused at the
        // start among them, and a command's result tells each, with why.
        let placed = judged.place(&built_in(), &home.reserved());
        assert_eq!(placed.left_out, judged.refused());
        let notice = left_out_notice(&LeftOutFolder::all(&placed.left_out)).unwrap();
        assert_eq!(notice.lines().count(), 10, "{notice}");
        assert!(
            notice.contains(&format!(
                "the toolchain folder ~/missing the person declares is not in this sandbox: {}",
                why("~/missing")
            )),
            "{notice}"
        );
        assert_eq!(left_out_notice(&[]), None);
    }

    // A toolchain folder's walk keeps no entry, only its masks and a stamp per
    // directory, so its bound on entries is past the host's, whose walks keep
    // every one; its bytes and its time are the host's. A folder past the
    // host's bound and within its own is walked whole.
    #[test]
    fn a_toolchain_folders_walk_lists_more_than_a_hosts_walk_keeps() {
        use crate::isolation::walk::Bounds;
        const {
            assert!(Bounds::TOOLCHAIN.entries >= 10 * Bounds::HOST.entries);
            assert!(Bounds::TOOLCHAIN.bytes == Bounds::HOST.bytes);
        }
        assert_eq!(Bounds::TOOLCHAIN.time, Bounds::HOST.time);
        let home = Home::new();
        let root = home.home.join(".rustup");
        for n in 0..8 {
            std::fs::write(root.join(format!("f{n}")), b"").unwrap();
        }
        let host = Bounds {
            entries: 4,
            ..Bounds::HOST
        };
        let toolchain = Bounds {
            entries: 40,
            ..Bounds::TOOLCHAIN
        };
        assert!(crate::protected::toolchain_walk(&root, built_in(), host, ("", true)).is_err());
        assert!(crate::protected::toolchain_walk(&root, built_in(), toolchain, ("", true)).is_ok());
    }

    // Each `PATH` entry is mapped as its folder is, and one in a folder refused
    // is left out with it.
    #[test]
    fn path_entries_are_mapped_as_their_folders_are() {
        let home = Home::new();
        let judged = home.judge(&declared(
            &["~/.cargo", "~/missing"],
            &["~/.cargo/bin", "~/missing/bin", "~/.cargo"],
            false,
        ));
        let placed = judged.place(&built_in(), &home.reserved());
        assert_eq!(
            placed.path,
            ["/home/agent/.cargo/bin", "/home/agent/.cargo"]
        );
    }

    // A folder's walk is kept while every directory it listed keeps its change
    // time, and made again once one changes, so a secret file added between two
    // launches is masked at the second; a cargo configuration is judged at
    // every launch, since a file changed in place changes no directory's change
    // time.
    #[test]
    fn a_kept_walk_holds_until_a_directory_changes_and_a_configuration_is_judged_each_launch() {
        let home = Home::new();
        let toolchain = home.judge(&declared(&["~/.cargo"], &[], false));
        std::fs::write(home.home.join(".cargo/config.toml"), "[build]\njobs = 2\n").unwrap();
        let first = toolchain.place(&built_in(), &home.reserved());
        assert_eq!(first.masks, Vec::new());
        let again = toolchain.place(&built_in(), &home.reserved());
        assert_eq!(again, first);
        assert_eq!(
            toolchain
                .walks_made
                .load(std::sync::atomic::Ordering::Relaxed),
            1,
            "kept"
        );
        // In place: no directory changes, and the content is judged anew.
        std::fs::OpenOptions::new()
            .append(true)
            .open(home.home.join(".cargo/config.toml"))
            .and_then(|mut f| {
                std::io::Write::write_all(&mut f, b"[registry]\ntoken = \"CANARY\"\n")
            })
            .unwrap();
        let judged = toolchain.place(&built_in(), &home.reserved());
        match judged.masks.as_slice() {
            [(target, MaskKind::Redacted(copy))] => {
                assert_eq!(target, "/home/agent/.cargo/config.toml");
                assert!(
                    !copy.contains("CANARY") && copy.contains("jobs = 2"),
                    "{copy}"
                );
            }
            other => panic!("{other:?}"),
        }
        assert_eq!(
            toolchain
                .walks_made
                .load(std::sync::atomic::Ordering::Relaxed),
            1
        );
        std::fs::write(home.home.join(".cargo/registry/credentials.toml"), b"t").unwrap();
        let walked = toolchain.place(&built_in(), &home.reserved());
        assert!(
            walked.masks.iter().any(|(target, kind)| target
                == "/home/agent/.cargo/registry/credentials.toml"
                && *kind == MaskKind::SecretFile),
            "{:?}",
            walked.masks
        );
        assert_eq!(
            toolchain
                .walks_made
                .load(std::sync::atomic::Ordering::Relaxed),
            2
        );
        // Other rules are another judgment: walked again.
        let added = Arc::new(SecretRules::of(vec!["*.lock".to_owned()], Vec::new()));
        let _ = toolchain.place(&added, &home.reserved());
        assert_eq!(
            toolchain
                .walks_made
                .load(std::sync::atomic::Ordering::Relaxed),
            3
        );
    }

    // A toolchain walked by rules of its own masks what they name whatever
    // rules a launch passes, and one walk serves every launch, however their
    // rules differ.
    #[test]
    fn a_toolchain_walked_by_its_own_rules_masks_what_they_name_at_every_launch() {
        let home = Home::new();
        std::fs::write(home.home.join(".cargo/registry-token"), b"PERSONS-SECRET").unwrap();
        let toolchain = home
            .judge(&declared(&["~/.cargo"], &[], false))
            .walked_by(Arc::new(SecretRules::of(
                vec!["registry-token".to_owned()],
                Vec::new(),
            )));
        let other = Arc::new(SecretRules::of(vec!["*.lock".to_owned()], Vec::new()));
        for rules in [built_in(), other, built_in()] {
            let placed = toolchain.place(&rules, &home.reserved());
            assert!(
                placed.masks.iter().any(|(target, kind)| target
                    == "/home/agent/.cargo/registry-token"
                    && *kind == MaskKind::SecretFile),
                "{:?}",
                placed.masks
            );
        }
        assert_eq!(
            toolchain
                .walks_made
                .load(std::sync::atomic::Ordering::Relaxed),
            1
        );
    }

    // A folder's walk is bounded as the host's walks are; past it, the folder
    // is refused with the reason, and a failed walk is kept until the folder's
    // own directory changes.
    #[test]
    fn a_folder_past_its_bound_is_refused_with_why() {
        let home = Home::new();
        let root = home.home.join(".rustup");
        for n in 0..5 {
            std::fs::write(root.join(format!("f{n}")), b"").unwrap();
        }
        let bounds = crate::isolation::walk::Bounds {
            bytes: 0,
            entries: 4,
            time: std::time::Duration::from_secs(60),
        };
        let refused =
            crate::protected::toolchain_walk(&root, built_in(), bounds, ("", true)).unwrap_err();
        assert!(matches!(refused, WalkRefusal::Bounded(_)), "{refused:?}");
        assert!(
            refused.to_string().contains("more than 4 entries"),
            "{refused}"
        );
        let late = crate::isolation::walk::Bounds {
            bytes: 0,
            entries: 100,
            time: std::time::Duration::ZERO,
        };
        let refused =
            crate::protected::toolchain_walk(&root, built_in(), late, ("", true)).unwrap_err();
        assert!(refused.to_string().contains("longer than"), "{refused}");
        let whole = crate::protected::toolchain_walk(
            &root,
            built_in(),
            crate::isolation::walk::Bounds::HOST,
            ("", true),
        )
        .unwrap();
        assert!(whole.holds_under(&root));
        std::fs::write(root.join("toolchains/new"), b"").unwrap();
        assert!(!whole.holds_under(&root), "a listed directory changed");
    }

    // A cargo configuration that is a link refuses its folder for that launch;
    // a socket in a folder is masked as a channel.
    #[test]
    fn a_configuration_that_is_a_link_leaves_its_folder_out() {
        let home = Home::new();
        let toolchain = home.judge(&declared(&["~/.cargo"], &["~/.cargo/bin"], false));
        std::os::unix::fs::symlink("registry/real", home.home.join(".cargo/config")).unwrap();
        let placed = toolchain.place(&built_in(), &home.reserved());
        assert!(placed.folders.is_empty());
        assert!(placed.path.is_empty());
        assert!(
            placed.left_out[0].1.contains("link"),
            "{:?}",
            placed.left_out
        );
    }

    // No folder is, holds or lies within the build cache, nor would lie over
    // its place inside; a cargo configuration that cannot be read is masked
    // whole.
    #[test]
    fn a_folder_meeting_the_build_cache_is_refused_and_an_unreadable_configuration_masked() {
        let home = Home::new();
        let cache = home.home.join(".cache/oath/build-cache");
        for dir in [cache.join("cargo"), home.home.join(".cache/oath-build")] {
            std::fs::create_dir_all(dir).unwrap();
        }
        let judged = Toolchain::judge(
            &declared(
                &[
                    "~/.cache",
                    "~/.cache/oath/build-cache/cargo",
                    "~/.cache/oath-build",
                ],
                &[],
                false,
            ),
            Some(&home.home),
            &home.reserved(),
            Some(&cache),
        );
        assert!(judged.folders().is_empty(), "{:?}", judged.folders());
        let why: Vec<&str> = judged.refused().iter().map(|(_, w)| w.as_str()).collect();
        assert!(why[0].contains("build cache"), "{why:?}");
        assert!(why[1].contains("build cache"), "{why:?}");
        assert!(why[2].contains("build cache's place"), "{why:?}");

        let toolchain = home.judge(&declared(&["~/.cargo"], &[], false));
        let config = home.home.join(".cargo/config.toml");
        std::fs::write(&config, b"[build]\njobs = 1\n").unwrap();
        std::fs::set_permissions(&config, std::fs::Permissions::from_mode(0o000)).unwrap();
        let placed = toolchain.place(&built_in(), &home.reserved());
        std::fs::set_permissions(&config, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(
            placed.masks,
            [(
                "/home/agent/.cargo/config.toml".to_owned(),
                MaskKind::SecretFile
            )]
        );
    }

    // The build cache is made `0700`, one open to others tightened, a link or a
    // file refused.
    #[test]
    fn the_build_cache_is_made_the_persons_alone_and_a_link_is_refused() {
        let home = Home::new();
        let cache = home.cache();
        let made = prepare_cache(&cache, &home.reserved()).unwrap();
        let mode = std::fs::metadata(&made).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o700);
        std::fs::set_permissions(&made, std::fs::Permissions::from_mode(0o755)).unwrap();
        prepare_cache(&cache, &home.reserved()).unwrap();
        assert_eq!(
            std::fs::metadata(&made).unwrap().permissions().mode() & 0o777,
            0o700
        );
        let linked = home.top.path().join("linked-cache");
        std::os::unix::fs::symlink(&made, &linked).unwrap();
        assert!(prepare_cache(&linked, &home.reserved()).is_err());
        assert!(
            prepare_cache(&home.home, &home.reserved()).is_err(),
            "the home"
        );
        let judged = home.judge(&declared(&[], &[], true));
        let cache = judged.cache().unwrap();
        assert_eq!(
            cache.variables[0],
            ("CARGO_HOME".to_owned(), format!("{CACHE_TARGET}/cargo"))
        );
    }

    fn bindings(placed: &Placed) -> HostBindings {
        HostBindings {
            shared: None,
            tools: None,
            reader: None,
            looked_at: None,
            workspace_root: PathBuf::from("/host/projects/app"),
            layout: SystemLayout::discover_under(Path::new("/nonexistent-root")),
            python_runtime: None,
            extensions: Default::default(),
            reserved: Default::default(),
            egress: None,
            masks: None,
            landlock: None,
            toolchain: Some(placed.binding()),
            files: None,
        }
    }

    fn rendered(spec: &oath_core::sandbox::SandboxSpec, bindings: &HostBindings) -> Vec<String> {
        BubblewrapBackend::options(spec, bindings)
            .unwrap()
            .into_iter()
            .map(|o| o.to_string_lossy().into_owned())
            .collect()
    }

    // With nothing declared the spec is exactly as before, byte for byte; a
    // placed toolchain's folders, masks and cache lie after the private home
    // and before the workspace, the folders read-only, the cache writable at
    // its place, `PATH` the entries then the constant, and the cache's
    // variables named after the rest.
    #[test]
    fn a_toolchain_is_laid_after_the_home_and_bound_from_what_the_host_judged() {
        let home = Home::new();
        let base = derive_spec(
            WorkspaceAccess::ReadWrite,
            false,
            &SystemLayout::discover_under(Path::new("/nonexistent-root")),
        );
        let nothing = with_toolchain(base.clone(), &Placed::default());
        assert_eq!(nothing.canonical_bytes(), base.canonical_bytes());

        let toolchain = home.judge(&declared(&["~/.cargo"], &["~/.cargo/bin"], true));
        std::fs::write(home.home.join(".cargo/credentials.toml"), b"secret").unwrap();
        let placed = toolchain.place(&built_in(), &home.reserved());
        let spec = with_toolchain(base, &placed);
        let at = |source: MountSource| spec.mounts.iter().position(|m| m.source == source).unwrap();
        let home_at = spec
            .mounts
            .iter()
            .position(|m| m.target == crate::sandbox::HOME_TARGET)
            .unwrap();
        assert!(home_at < at(MountSource::Toolchain));
        assert!(at(MountSource::Toolchain) < at(MountSource::SecretPath));
        assert!(at(MountSource::SecretPath) < at(MountSource::BuildCache));
        assert!(at(MountSource::BuildCache) < at(MountSource::Workspace));
        assert_eq!(spec.path, ["/home/agent/.cargo/bin"]);
        let text = String::from_utf8(spec.canonical_bytes()).unwrap();
        assert!(!text.contains(home.home.to_str().unwrap()), "{text}");
        assert_eq!(
            spec.environment[3..],
            DEFAULT_CACHE_ENVIRONMENT
                .iter()
                .map(|(n, _)| (*n).to_owned())
                .collect::<Vec<_>>()[..]
        );

        let mut bound = bindings(&placed);
        bound.masks = Some(
            crate::sandbox::MaskFiles::write_targets(&mask_targets(None, Some(&placed)), None)
                .unwrap(),
        );
        let options = rendered(&spec, &bound);
        let folder = home.home.join(".cargo").display().to_string();
        let cache = toolchain.cache().unwrap().host.display().to_string();
        let run = |needle: &[&str]| options.windows(needle.len()).any(|w| w == needle);
        assert!(
            run(&["--ro-bind", &folder, "/home/agent/.cargo"]),
            "{options:?}"
        );
        assert!(run(&["--bind", &cache, CACHE_TARGET]), "{options:?}");
        assert!(
            run(&[
                "--setenv",
                "PATH",
                "/home/agent/.cargo/bin:/usr/local/bin:/usr/bin:/bin"
            ]),
            "{options:?}"
        );
        assert!(
            run(&[
                "--setenv",
                "CARGO_HOME",
                "/home/agent/.cache/oath-build/cargo"
            ]),
            "{options:?}"
        );
        assert!(
            run(&[
                "--ro-bind",
                &bound.masks.as_ref().unwrap().empty().display().to_string(),
                "/home/agent/.cargo/credentials.toml"
            ]),
            "{options:?}"
        );
        // A folder changed since it was judged is refused, never followed.
        std::fs::rename(home.home.join(".cargo"), home.home.join(".cargo-moved")).unwrap();
        std::os::unix::fs::symlink("/etc", home.home.join(".cargo")).unwrap();
        let refused = BubblewrapBackend::options(&spec, &bound).unwrap_err();
        assert_eq!(
            refused.reason,
            SandboxDenialReason::BackendFailed,
            "{refused:?}"
        );
        assert!(
            refused
                .detail
                .contains("toolchain folder at /home/agent/.cargo changed"),
            "{refused:?}"
        );
        // And the next launch leaves it out, saying why.
        let next = toolchain.place(&built_in(), &home.reserved());
        assert!(next.folders.is_empty());
        assert!(next.path.is_empty());
        assert!(next.left_out[0].1.contains("link"), "{:?}", next.left_out);
    }

    // The build cache is never at or under a workspace mount; a `PATH` entry
    // lies inside a folder the spec binds; a mask within a folder lies over it;
    // no secret reference names a cache variable; and a cache open to others is
    // refused.
    #[test]
    fn the_backend_refuses_a_toolchain_that_does_not_hold_together() {
        let home = Home::new();
        let toolchain = home.judge(&declared(&["~/.cargo"], &["~/.cargo/bin"], true));
        let placed = toolchain.place(&built_in(), &home.reserved());
        let base = with_toolchain(
            derive_spec(
                WorkspaceAccess::ReadWrite,
                false,
                &SystemLayout::discover_under(Path::new("/nonexistent-root")),
            ),
            &placed,
        );
        let bound = bindings(&placed);
        BubblewrapBackend::options(&base, &bound).unwrap();
        let refused = |spec: &oath_core::sandbox::SandboxSpec, bound: &HostBindings| {
            BubblewrapBackend::options(spec, bound).unwrap_err().detail
        };

        let mut under = base.clone();
        for mount in &mut under.mounts {
            if mount.source == MountSource::Workspace {
                mount.target = "/home/agent/.cache".to_owned();
            }
        }
        assert!(refused(&under, &bound).contains("workspace mount"));

        let mut writable = base.clone();
        for mount in &mut writable.mounts {
            if mount.source == MountSource::Toolchain {
                mount.access = MountAccess::ReadWrite;
            }
        }
        assert!(refused(&writable, &bound).contains("not read-only"));

        let mut astray = base.clone();
        astray.path = vec!["/home/agent/.local/bin".to_owned()];
        assert!(refused(&astray, &bound).contains("PATH entry"));

        let mut beneath = base.clone();
        let mask = oath_core::sandbox::SandboxMount {
            target: "/home/agent/.cargo/credentials.toml".to_owned(),
            source: MountSource::SecretPath,
            host_path: None,
            access: MountAccess::ReadOnly,
        };
        let folder = beneath
            .mounts
            .iter()
            .position(|m| m.source == MountSource::Toolchain)
            .unwrap();
        beneath.mounts.insert(folder, mask);
        assert!(refused(&beneath, &bound).contains("beneath"));

        let mut named = base.clone();
        named.secrets.push(oath_core::sandbox::SecretReference {
            variable: "CARGO_HOME".to_owned(),
            binding_id: oath_core::ids::CredentialBindingId::generate(),
            form: oath_core::sandbox::SecretForm::Value,
        });
        assert!(refused(&named, &bound).contains("CARGO_HOME"));

        let mut over = base.clone();
        for mount in &mut over.mounts {
            if mount.source == MountSource::Toolchain {
                mount.target = "/usr/lib/rust".to_owned();
            }
        }
        over.path.clear();
        assert!(refused(&over, &bound).contains("would lie over /usr"));

        let mut read_only = base.clone();
        for mount in &mut read_only.mounts {
            if mount.source == MountSource::BuildCache {
                mount.access = MountAccess::ReadOnly;
            }
        }
        assert!(refused(&read_only, &bound).contains("not writable"));

        let mut twice = base.clone();
        let cache_at = twice
            .mounts
            .iter()
            .position(|m| m.source == MountSource::BuildCache)
            .unwrap();
        let again = twice.mounts[cache_at].clone();
        twice.mounts.insert(cache_at, again);
        assert!(refused(&twice, &bound).contains("twice"));

        for (name, value) in [
            ("LD_PRELOAD", format!("{CACHE_TARGET}/x")),
            ("CARGO_HOME", "/workspace/cargo".to_owned()),
            ("CARGO_HOME", format!("{CACHE_TARGET}/../escape")),
        ] {
            let mut odd = bound.clone();
            let cache = odd.toolchain.as_mut().unwrap().cache.as_mut().unwrap();
            cache.variables[0] = (name.to_owned(), value.clone());
            let mut spec = base.clone();
            spec.environment[3] = name.to_owned();
            assert!(
                BubblewrapBackend::options(&spec, &odd).is_err(),
                "{name}={value}"
            );
        }

        let mut climbing = base.clone();
        climbing.mounts.push(oath_core::sandbox::SandboxMount {
            target: "/home/agent/.cargo/../.ssh/id_ed25519".to_owned(),
            source: MountSource::SecretPath,
            host_path: None,
            access: MountAccess::ReadOnly,
        });
        let mut masked = bound.clone();
        masked.masks = Some(crate::sandbox::MaskFiles::write_targets(&[], None).unwrap());
        assert!(refused(&climbing, &masked).contains("toolchain folder"));

        let mut reserving = bound.clone();
        reserving.reserved = ReservedDirectories::with_homes(
            std::iter::empty(),
            [(home.home.join(".cargo"), "the host's data directory")],
        );
        let refusal = BubblewrapBackend::options(&base, &reserving).unwrap_err();
        assert_eq!(refusal.reason, SandboxDenialReason::RestrictionUnavailable);
        assert!(refusal.detail.contains("data directory"), "{refusal:?}");

        let mut unbound = bound.clone();
        unbound.toolchain = None;
        let refusal = BubblewrapBackend::options(&base, &unbound).unwrap_err();
        assert_eq!(refusal.reason, SandboxDenialReason::RestrictionUnavailable);

        std::fs::set_permissions(
            &toolchain.cache().unwrap().host,
            std::fs::Permissions::from_mode(0o750),
        )
        .unwrap();
        assert!(refused(&base, &bound).contains("alone"));
    }
}

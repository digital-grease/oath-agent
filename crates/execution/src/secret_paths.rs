//! Secret paths: a protected class for reading.
//!
//! # What is a secret path
//!
//! A path that matches a secret glob, or lies within a directory that does,
//! by the same syntax as `protected_paths` and its matcher
//! ([`crate::capability::glob`]), in any case and in its 8.3 short form
//! ([`crate::capability::glob::matches_folded`]), as the file tools match a
//! protected name. The globs are the built-in list ([`BUILT_IN_SECRET_GLOBS`]),
//! less what an exemption takes away ([`BUILT_IN_SECRET_EXEMPT`] and a system's
//! or the person's `secret_paths_exempt`), and what any policy file's
//! `secret_paths` adds, a project's honoured before trust since it only
//! restricts. An exemption takes a built-in entry away and never an added one,
//! and is matched in any case but never by a short name, which stands for more
//! than one long name. A `.git/config` that holds a credential is one too,
//! judged from its content ([`judge_git_config`]): to the file tools, as to the
//! launch walk, any repository's configuration, a `config` in a `.git`, in a
//! submodule's repository under `.git/modules` or in a directory git takes as a
//! repository without a `.git`.
//!
//! # What reading one does
//!
//! `workspace.secret_path_read` ([`secret_path_read`]) over the path, which
//! the host's built-in rule asks a person about
//! ([`oath_core::capability::BUILT_IN_SECRET_PATH_RULE`]): the file tools ask
//! it before a read of one and before a patch of an existing one, a search
//! leaves one out unless it is held standing, a process asks it among its
//! own grants, and a sandbox masks every one its process holds no grant
//! for: an empty read-only file over a file, an empty read-only directory
//! over a directory, and over a `.git/config` that holds a credential a copy
//! of it with the credential removed ([`crate::protected`],
//! [`crate::sandbox`]). A copy view carries one as an empty file, and a
//! manifest, so a change set, never carries one ([`crate::isolation`]).
//!
//! # Not covered
//!
//! Content a process prints from a secret file it was granted; a secret in a
//! file no glob names; a secret inside a file read whole by a granted tool.
//! A secret path a person creates while a long-running process runs is
//! readable by that process until it ends, and one the process itself writes
//! it already held.

use std::collections::HashMap;
use std::sync::{Arc, RwLock};

use oath_core::capability::Capability;

use crate::capability::glob::Lowered;

/// The built-in secret globs, at the system layer.
///
/// **Provisional**: the shapes credentials take in a developer's folder, with
/// the templates people commit beside them left out
/// ([`BUILT_IN_SECRET_EXEMPT`]). A name with a directory in it is written from
/// any depth (`**/`), since a pattern with a `/` matches the whole path.
pub const BUILT_IN_SECRET_GLOBS: &[&str] = &[
    ".env",
    ".env.*",
    "*.pem",
    "*.key",
    "*.p12",
    "*.pfx",
    "*.jks",
    "*.keystore",
    "id_rsa",
    "id_dsa",
    "id_ecdsa",
    "id_ed25519",
    "id_rsa.*",
    "id_dsa.*",
    "id_ecdsa.*",
    "id_ed25519.*",
    ".netrc",
    ".npmrc",
    ".pypirc",
    ".pgpass",
    ".git-credentials",
    ".dockercfg",
    "**/.docker/config.json",
    "credentials",
    "credentials.json",
    "credentials.toml",
    "**/.aws/credentials",
    "**/.aws/config",
    "**/.aws/cli/cache",
    "**/.aws/sso/cache",
    "**/.config/gcloud",
    "application_default_credentials.json",
    "**/.kube/config",
    "*.tfstate",
    "*.tfvars",
];

/// What the built-in list leaves out: the templates people commit beside a
/// `.env`, and a key's public half. **Provisional**, with
/// [`BUILT_IN_SECRET_GLOBS`].
pub const BUILT_IN_SECRET_EXEMPT: &[&str] = &[
    ".env.example",
    ".env.sample",
    ".env.template",
    ".env.dist",
    "id_rsa.pub",
    "id_dsa.pub",
    "id_ecdsa.pub",
    "id_ed25519.pub",
];

/// The largest `.git/config` the host reads to judge whether it holds a
/// credential. One larger is masked whole rather than read: a credential in
/// it cannot be ruled out.
///
/// **Provisional.** A repository's configuration is a few kilobytes; a
/// mebibyte is a policy file's bound too (`MAX_POLICY_FILE_BYTES`).
pub const MAX_GIT_CONFIG_BYTES: u64 = 1024 * 1024;

/// The capability a secret path's read needs.
#[must_use]
pub fn secret_path_read() -> Capability {
    "workspace.secret_path_read"
        .parse()
        .expect("workspace.secret_path_read is a capability")
}

/// What makes a path secret for one root: the globs policy files add, and
/// those a system's or the person's take away from the built-in list.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SecretRules {
    added: Vec<String>,
    exempt: Vec<String>,
    /// `added` and `exempt`, each compiled once ([`Lowered`]), for a walk
    /// that judges every path it meets.
    compiled: Compiled,
}

/// A rule set's globs compiled, in one case.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct Compiled {
    added: Vec<Lowered>,
    exempt: Vec<Lowered>,
}

/// The built-in globs and exemptions, in one case, compiled once, for
/// matching many paths.
fn built_in_lowered() -> &'static Compiled {
    static LOWERED: std::sync::OnceLock<Compiled> = std::sync::OnceLock::new();
    LOWERED.get_or_init(|| Compiled {
        added: BUILT_IN_SECRET_GLOBS
            .iter()
            .map(|g| Lowered::new(&g.to_lowercase()))
            .collect(),
        exempt: BUILT_IN_SECRET_EXEMPT
            .iter()
            .map(|g| Lowered::new(&g.to_lowercase()))
            .collect(),
    })
}

impl SecretRules {
    /// The built-in list alone.
    #[must_use]
    pub fn built_in() -> Self {
        Self::default()
    }

    /// The built-in list, with `added` and less `exempt`, each glob already
    /// checked ([`crate::protected::check_glob`]).
    #[must_use]
    pub fn of(added: Vec<String>, exempt: Vec<String>) -> Self {
        // Kept in one case, as every path is matched.
        let lowered = |globs: Vec<String>| {
            let mut globs: Vec<String> = globs.iter().map(|g| g.to_lowercase()).collect();
            globs.sort();
            globs.dedup();
            globs
        };
        let (added, exempt) = (lowered(added), lowered(exempt));
        let compiled = Compiled {
            added: added.iter().map(|g| Lowered::new(g)).collect(),
            exempt: exempt.iter().map(|g| Lowered::new(g)).collect(),
        };
        Self {
            added,
            exempt,
            compiled,
        }
    }

    /// The globs policy files add, in one case.
    #[must_use]
    pub fn added(&self) -> &[String] {
        &self.added
    }

    /// The globs a system's or the person's file exempts, in one case.
    #[must_use]
    pub fn exempt(&self) -> &[String] {
        &self.exempt
    }

    /// The same rules, as they hold within `folder`, one shown by itself whose paths are judged from it: a
    /// rule that names a folder on the way, `**/.docker/config.json`, names `config.json` in a `.docker`.
    #[must_use]
    pub fn within(&self, folder: &std::path::Path) -> Self {
        let way: Vec<String> = (folder.components())
            .filter_map(|part| match part {
                std::path::Component::Normal(part) => Some(part.to_string_lossy().to_lowercase()),
                _ => None,
            })
            .collect();
        // What is left of a rule whose first names the last of the way are.
        let left = |glob: &String| -> Vec<String> {
            let Some(rest) = glob.strip_prefix("**/") else {
                return Vec::new();
            };
            let parts: Vec<&str> = rest.split('/').collect();
            let way: Vec<&str> = way.iter().map(String::as_str).collect();
            (1..parts.len())
                .filter(|&n| {
                    let named = Lowered::new(&format!("**/{}", parts[..n].join("/")));
                    // What follows is at any depth below where there is a `**` between: then those may be
                    // any names of the way, and else its last.
                    let ends = if parts[n] == "**" {
                        1..=way.len()
                    } else {
                        way.len()..=way.len()
                    };
                    ends.into_iter()
                        .any(|end| end >= n && named.matches(&way[end - n..end], false))
                })
                .map(|n| parts[n..].join("/"))
                .collect()
        };
        let built_in = BUILT_IN_SECRET_GLOBS.iter().map(|g| g.to_lowercase());
        let mut added = self.added.clone();
        added.extend(
            self.added
                .iter()
                .cloned()
                .chain(built_in)
                .flat_map(|glob| left(&glob)),
        );
        let mut exempt = self.exempt.clone();
        exempt.extend(self.exempt.iter().flat_map(left));
        Self::of(added, exempt)
    }

    /// The secret path `relative`, a workspace-relative path, is or lies
    /// within: the shortest of it and the directories it lies within that
    /// is secret, the one a grant must name or lie within. `None` when it is
    /// not secret.
    #[must_use]
    pub fn secret(&self, relative: &str) -> Option<String> {
        let parts: Vec<&str> = relative
            .split('/')
            .filter(|p| !p.is_empty() && *p != ".")
            .collect();
        // No character's lower case is a separator, so the parts stay the
        // parts.
        let lowered = parts.join("/").to_lowercase();
        let lowered: Vec<&str> = lowered.split('/').collect();
        (1..=parts.len())
            .find(|&n| self.judges(&lowered[..n]))
            .map(|n| parts[..n].join("/"))
    }

    /// Whether `relative` is, or lies within, a secret path.
    #[must_use]
    pub fn is_secret(&self, relative: &str) -> bool {
        self.secret(relative).is_some()
    }

    /// Whether something named `name` may be a secret path, or a folder on the
    /// way to one, wherever it lies: what is worth judging by its whole path.
    #[must_use]
    pub fn may_name(&self, name: &str) -> bool {
        let lowered = name.to_lowercase();
        self.added
            .iter()
            .map(String::as_str)
            .chain(BUILT_IN_SECRET_GLOBS.iter().copied())
            .any(|glob| {
                // A glob of the whole path, by its last name: a folder on the
                // way is judged with what is in it.
                let last = glob.rsplit('/').next().unwrap_or(glob);
                crate::capability::glob::matches(last, &lowered)
            })
    }

    /// Whether `relative` is itself a secret path, not judging the
    /// directories it lies within: for a walk, which judged them on its way
    /// down ([`SecretJudge`]). What the globs that read a name alone say of
    /// each name is kept in `names`, so a name a walk meets again, a
    /// `mod.rs` in every directory, is judged by them once; every other glob is
    /// matched against the whole path each time.
    fn judges_leaf(&self, relative: &str, names: &mut HashMap<String, Named>) -> bool {
        let lowered = relative.to_lowercase();
        let parts: Vec<&str> = lowered.split('/').collect();
        let name = parts.last().copied().unwrap_or("");
        let named = match names.get(name) {
            Some(named) => *named,
            None => {
                let named = Named {
                    added: self
                        .compiled
                        .added
                        .iter()
                        .filter(|g| g.reads_name_alone())
                        .any(|g| g.matches(&parts, true)),
                    built_in: built_in_lowered()
                        .added
                        .iter()
                        .filter(|g| g.reads_name_alone())
                        .any(|g| g.matches(&parts, true)),
                };
                names.insert(name.to_owned(), named);
                named
            }
        };
        if named.added
            || self
                .compiled
                .added
                .iter()
                .filter(|g| !g.reads_name_alone())
                .any(|g| g.matches(&parts, true))
        {
            return true;
        }
        (named.built_in
            || built_in_lowered()
                .added
                .iter()
                .filter(|g| !g.reads_name_alone())
                .any(|g| g.matches(&parts, true)))
            && !self.exempted(&parts)
    }

    /// Whether the path `parts` names, in one case, is secret itself: an
    /// added glob matches it, or a built-in one does and no exemption takes
    /// it away.
    fn judges(&self, parts: &[&str]) -> bool {
        if self.compiled.added.iter().any(|g| g.matches(parts, true)) {
            return true;
        }
        built_in_lowered()
            .added
            .iter()
            .any(|g| g.matches(parts, true))
            && !self.exempted(parts)
    }

    /// Whether an exemption takes the path `parts` names, in one case, away:
    /// it, or a directory it lies within, matches one, and never by a short
    /// name.
    fn exempted(&self, parts: &[&str]) -> bool {
        (1..=parts.len()).any(|n| {
            built_in_lowered()
                .exempt
                .iter()
                .chain(&self.compiled.exempt)
                .any(|g| g.matches(&parts[..n], false))
        })
    }
}

/// [`SecretRules`] applied by a walk, which meets each directory before
/// what it holds: a path is judged itself, and the directories it lies
/// within are judged once each and remembered along the walk's way down, so
/// a path's judgment costs its own length, not its depth times its length,
/// however deep a process nests directories.
#[derive(Debug)]
pub struct SecretJudge {
    rules: Arc<SecretRules>,
    /// The directories on the way to the last path judged, each with
    /// whether it is, or lies within, a secret path.
    way: Vec<(String, bool)>,
    /// What the globs that read a name alone said of each name met, in one
    /// case.
    names: HashMap<String, Named>,
}

/// What the globs that read a name alone say of one name: whether an added
/// one matches it, and whether a built-in one does.
#[derive(Debug, Clone, Copy)]
struct Named {
    added: bool,
    built_in: bool,
}

impl SecretJudge {
    /// A judge applying `rules`.
    #[must_use]
    pub fn new(rules: Arc<SecretRules>) -> Self {
        Self {
            rules,
            way: Vec::new(),
            names: HashMap::new(),
        }
    }

    /// The rules it applies.
    #[must_use]
    pub fn rules(&self) -> &Arc<SecretRules> {
        &self.rules
    }

    /// As [`SecretRules::is_secret`].
    pub fn is_secret(&mut self, relative: &str) -> bool {
        let relative = relative.trim_start_matches("./");
        let within = match relative.rsplit_once('/') {
            Some((directory, _)) => self.directory(directory),
            None => false,
        };
        within || self.rules.judges_leaf(relative, &mut self.names)
    }

    /// Whether the directory `directory` is, or lies within, a secret path,
    /// the way to it judged from what is remembered of the last.
    fn directory(&mut self, directory: &str) -> bool {
        while let Some((last, _)) = self.way.last() {
            if directory == last
                || directory
                    .strip_prefix(last.as_str())
                    .is_some_and(|rest| rest.starts_with('/'))
            {
                break;
            }
            self.way.pop();
        }
        let (mut at, mut secret) = self
            .way
            .last()
            .map_or((0, false), |(last, secret)| (last.len() + 1, *secret));
        while at <= directory.len() {
            let end = directory[at..]
                .find('/')
                .map_or(directory.len(), |slash| at + slash);
            let prefix = &directory[..end];
            if !prefix.is_empty() {
                secret = secret || self.rules.judges_leaf(prefix, &mut self.names);
                self.way.push((prefix.to_owned(), secret));
            }
            at = end + 1;
        }
        secret
    }
}

/// One root's [`SecretRules`], shared: the host replaces them when it reads
/// the root's policy files again, and every launcher, walker and file tool
/// over the root sees the new ones. The built-in list until then.
#[derive(Debug, Clone, Default)]
pub struct SecretPaths {
    rules: Arc<RwLock<Arc<SecretRules>>>,
}

impl SecretPaths {
    /// The built-in list alone.
    #[must_use]
    pub fn built_in() -> Self {
        Self::default()
    }

    /// The built-in list, with `added` and less `exempt`.
    #[must_use]
    pub fn of(added: Vec<String>, exempt: Vec<String>) -> Self {
        let paths = Self::default();
        paths.replace(added, exempt);
        paths
    }

    /// Replace what the policy files add and exempt, read again.
    pub fn replace(&self, added: Vec<String>, exempt: Vec<String>) {
        *self
            .rules
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) =
            Arc::new(SecretRules::of(added, exempt));
    }

    /// The rules as they stand.
    #[must_use]
    pub fn rules(&self) -> Arc<SecretRules> {
        Arc::clone(
            &self
                .rules
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
        )
    }

    /// As [`SecretRules::secret`], under the rules as they stand.
    #[must_use]
    pub fn secret(&self, relative: &str) -> Option<String> {
        self.rules().secret(relative)
    }
}

/// What a `.git/config` holds, as the host judges it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GitConfig {
    /// No credential: left as it is.
    Clean,
    /// A credential, removed from this copy of it, which a sandbox is shown
    /// instead, so `git` keeps the remote's address without its password.
    Redacted(String),
    /// A credential, or perhaps one, that no copy can be made without: a
    /// file larger than [`MAX_GIT_CONFIG_BYTES`], or one that is not UTF-8
    /// and holds one. Masked whole, as any secret path is.
    Masked,
}

/// Judge a `.git/config`'s bytes, read through a handle: it holds a credential
/// when a URL in it carries a password in its user part, or, for `http`,
/// `https`, `ftp` and `ftps`, any user part, which a token is often written as,
/// or when an `extraheader` key names `Authorization`. The copy keeps each
/// URL's user without its password, drops a user part that may be a token, and
/// drops each such header line and the lines it continues onto, writing a
/// comment in its place.
///
/// **Provisional**: a URL is found wherever `://` is, section headers (`[url
/// "…"]`) and comments included, since a credential in either is as readable.
#[must_use]
pub fn judge_git_config(bytes: &[u8]) -> GitConfig {
    if bytes.len() as u64 > MAX_GIT_CONFIG_BYTES {
        return GitConfig::Masked;
    }
    let Ok(text) = std::str::from_utf8(bytes) else {
        return match redact_git_config(&String::from_utf8_lossy(bytes)) {
            None => GitConfig::Clean,
            Some(_) => GitConfig::Masked,
        };
    };
    redact_git_config(text).map_or(GitConfig::Clean, GitConfig::Redacted)
}

/// Whether the repository configuration `file`, opened through a handle
/// without following a link and without blocking, holds a credential, as
/// [`judge_git_config`] judges one from at most [`MAX_GIT_CONFIG_BYTES`]
/// and one byte of it: what makes it a secret path to the file tools. One that
/// cannot be read is judged to hold one, as the launch walk masks it whole: a
/// credential in it cannot be ruled out.
#[must_use]
pub fn configuration_holds_credential(file: std::fs::File) -> bool {
    use std::io::Read as _;
    let mut bytes = Vec::new();
    if file
        .take(MAX_GIT_CONFIG_BYTES + 1)
        .read_to_end(&mut bytes)
        .is_err()
    {
        return true;
    }
    judge_git_config(&bytes) != GitConfig::Clean
}

/// What a cargo configuration at a toolchain folder's top holds, as the
/// host judges it by its content: the sibling of [`GitConfig`] for a
/// `config.toml` or a legacy `config`, which no secret glob names.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CargoConfig {
    /// No credential: bound as it is.
    Clean,
    /// A credential, removed from this copy of it, which a sandbox is shown
    /// instead.
    Redacted(String),
    /// One that cannot be judged: larger than [`MAX_GIT_CONFIG_BYTES`], not
    /// UTF-8, not TOML, a registry's table not a table, or a credential
    /// that the copy could not be shown to be without. Masked whole,
    /// failing closed.
    Masked,
}

/// The keys of `[registry]` and of each `[registries.<name>]` that hold or
/// name a credential: a registry's token, its secret key, and the provider a
/// credential is fetched by.
pub const CARGO_CREDENTIAL_KEYS: &[&str] = &["token", "secret-key", "credential-provider"];

/// The key of `[registry]` alone naming the providers every registry's
/// credential is fetched.
pub const CARGO_GLOBAL_PROVIDERS: &str = "global-credential-providers";

/// Judge a cargo configuration's bytes, read through a handle: it holds a credential
/// exactly when a `token`, `secret-key` or `credential-provider` key stands in
/// `[registry]` or in any `[registries.<name>]` table, `[registry]` holds
/// `global-credential-providers`, or any string anywhere is a URL with a user part, by
/// a `.git/config`'s rule ([`judge_git_config`]), in any form TOML writes them: a
/// table, a dotted key or an inline table. Values under `[env]` are not judged.
///
/// The copy has each such key removed and each URL's user part dropped, its
/// comments and order kept, and a comment at its top naming the keys the
/// host removed (one comment at the top, not one in each key's place, since
/// a key removed from a dotted key or an inline table has no line of its
/// own). The copy is read again and judged clean before it is
/// used, a string written with escapes that hide a user part among what
/// that finds; one that is not is masked whole.
#[must_use]
pub fn judge_cargo_config(bytes: &[u8]) -> CargoConfig {
    if bytes.len() as u64 > MAX_GIT_CONFIG_BYTES {
        return CargoConfig::Masked;
    }
    let Ok(text) = std::str::from_utf8(bytes) else {
        return CargoConfig::Masked;
    };
    let Ok(mut document) = text.parse::<toml_edit::DocumentMut>() else {
        return CargoConfig::Masked;
    };
    let Some(removed) = remove_cargo_credentials(document.as_table_mut()) else {
        return CargoConfig::Masked;
    };
    // Each URL's user part, wherever `://` stands: a value, a key or a
    // comment, by the `.git/config` rule, line by line.
    let written = document.to_string();
    let mut copy = String::with_capacity(written.len());
    let mut changed = !removed.is_empty();
    for line in written.split_inclusive('\n') {
        let body = line.trim_end_matches(['\n', '\r']);
        // The whole user part: the `.git/config` rule keeps a user beside
        // a dropped password, and a web URL's user is dropped by its second
        // pass.
        let mut redacted = None;
        while let Some(again) = without_userinfo(redacted.as_deref().unwrap_or(body)) {
            redacted = Some(again);
        }
        match redacted {
            Some(redacted) => {
                changed = true;
                copy.push_str(&redacted);
                copy.push_str(&line[body.len()..]);
            }
            None => copy.push_str(line),
        }
    }
    if !changed {
        // Nothing the text shows: unless an escape hides a user part, which
        // the copy's judgment below finds, it is clean as it is.
        return if holds_cargo_credential(&document) {
            CargoConfig::Masked
        } else {
            CargoConfig::Clean
        };
    }
    if !removed.is_empty() {
        copy.insert_str(
            0,
            &format!(
                "# the host removed what named a credential here: {}\n",
                removed.join(", ")
            ),
        );
    }
    match copy.parse::<toml_edit::DocumentMut>() {
        Ok(read) if !holds_cargo_credential(&read) => CargoConfig::Redacted(copy),
        _ => CargoConfig::Masked,
    }
}

/// Remove each credential key of `[registry]` and each `[registries.<name>]`
/// from `root`, returning the dotted paths removed, or `None` when either is
/// there but not a table, which no copy can be judged without.
fn remove_cargo_credentials(root: &mut toml_edit::Table) -> Option<Vec<String>> {
    let mut removed = Vec::new();
    if let Some(registry) = root.get_mut("registry") {
        let registry = registry.as_table_like_mut()?;
        for key in CARGO_CREDENTIAL_KEYS
            .iter()
            .chain(std::iter::once(&CARGO_GLOBAL_PROVIDERS))
        {
            if registry.remove(key).is_some() {
                removed.push(format!("registry.{key}"));
            }
        }
    }
    if let Some(registries) = root.get_mut("registries") {
        let registries = registries.as_table_like_mut()?;
        for (name, registry) in registries.iter_mut() {
            let registry = registry.as_table_like_mut()?;
            for key in CARGO_CREDENTIAL_KEYS {
                if registry.remove(key).is_some() {
                    // A registry's name as TOML would quote it, never a
                    // value.
                    removed.push(format!(
                        "registries.{}.{key}",
                        toml_edit::Key::new(name.get())
                    ));
                }
            }
        }
    }
    Some(removed)
}

/// Whether `document` holds what [`judge_cargo_config`] calls a credential:
/// any of its keys where a credential stands, or a URL with a user part in
/// any string or key.
fn holds_cargo_credential(document: &toml_edit::DocumentMut) -> bool {
    let root = document.as_table();
    let holds = |item: Option<&toml_edit::Item>, keys: &[&str]| {
        item.is_some_and(|item| {
            item.as_table_like()
                .is_none_or(|table| keys.iter().any(|key| table.contains_key(key)))
        })
    };
    let mut registry_keys = CARGO_CREDENTIAL_KEYS.to_vec();
    registry_keys.push(CARGO_GLOBAL_PROVIDERS);
    if holds(root.get("registry"), &registry_keys) {
        return true;
    }
    if let Some(registries) = root.get("registries") {
        let Some(registries) = registries.as_table_like() else {
            return true;
        };
        if registries
            .iter()
            .any(|(_, registry)| holds(Some(registry), CARGO_CREDENTIAL_KEYS))
        {
            return true;
        }
    }
    item_holds_userinfo(document.as_item())
}

/// Whether any key or string within `item` is a URL with a user part.
fn item_holds_userinfo(item: &toml_edit::Item) -> bool {
    match item {
        toml_edit::Item::None => false,
        toml_edit::Item::Value(value) => value_holds_userinfo(value),
        toml_edit::Item::Table(table) => table
            .iter()
            .any(|(key, item)| without_userinfo(key).is_some() || item_holds_userinfo(item)),
        toml_edit::Item::ArrayOfTables(tables) => tables.iter().any(|table| {
            table
                .iter()
                .any(|(key, item)| without_userinfo(key).is_some() || item_holds_userinfo(item))
        }),
    }
}

fn value_holds_userinfo(value: &toml_edit::Value) -> bool {
    match value {
        toml_edit::Value::String(text) => without_userinfo(text.value()).is_some(),
        toml_edit::Value::Array(array) => array.iter().any(value_holds_userinfo),
        toml_edit::Value::InlineTable(table) => table
            .iter()
            .any(|(key, value)| without_userinfo(key).is_some() || value_holds_userinfo(value)),
        _ => false,
    }
}

/// `text` with every credential removed, or `None` when it holds none.
fn redact_git_config(text: &str) -> Option<String> {
    let mut out = String::with_capacity(text.len());
    let mut changed = false;
    let mut dropping = false;
    for line in text.split_inclusive('\n') {
        let body = line.trim_end_matches(['\n', '\r']);
        let ending = &line[body.len()..];
        if dropping || names_authorization(body) {
            changed = true;
            // A value continued onto the next line goes with it.
            dropping = body.ends_with('\\');
            out.push_str("# a credential the host removed");
            out.push_str(ending);
            continue;
        }
        match without_userinfo(body) {
            Some(redacted) => {
                changed = true;
                out.push_str(&redacted);
                out.push_str(ending);
            }
            None => out.push_str(line),
        }
    }
    changed.then_some(out)
}

/// Whether `line` sets an `extraheader` naming `Authorization`, in any case.
fn names_authorization(line: &str) -> bool {
    let Some((key, value)) = line.split_once('=') else {
        return false;
    };
    key.trim().eq_ignore_ascii_case("extraheader")
        && value.to_ascii_lowercase().contains("authorization")
}

/// `line` with the credential in each URL's user part removed, or `None`
/// when no URL in it carries one.
fn without_userinfo(line: &str) -> Option<String> {
    let mut out = String::with_capacity(line.len());
    let mut rest = line;
    let mut changed = false;
    while let Some(at) = rest.find("://") {
        let (before, after) = rest.split_at(at + 3);
        let scheme: String = before[..at]
            .chars()
            .rev()
            .take_while(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'))
            .collect::<Vec<_>>()
            .into_iter()
            .rev()
            .collect();
        out.push_str(before);
        let end = after
            .find(|c: char| c == '/' || c == '"' || c == ']' || c.is_whitespace())
            .unwrap_or(after.len());
        let authority = &after[..end];
        let Some(sign) = authority.rfind('@') else {
            rest = after;
            continue;
        };
        let userinfo = &authority[..sign];
        let host = &authority[sign + 1..];
        let web = matches!(
            scheme.to_ascii_lowercase().as_str(),
            "http" | "https" | "ftp" | "ftps"
        );
        if let Some((user, _password)) = userinfo.split_once(':') {
            changed = true;
            out.push_str(user);
            out.push('@');
            out.push_str(host);
        } else if web {
            changed = true;
            out.push_str(host);
        } else {
            out.push_str(authority);
        }
        rest = &after[end..];
    }
    out.push_str(rest);
    changed.then_some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    // A folder shown by itself is judged by the whole way to it: what a rule names under a folder it is, or is
    // within, is as secret as it is from the top.
    #[test]
    fn what_a_rule_names_by_its_way_is_secret_within_a_folder_on_that_way() {
        let of = |added: &[&str]| {
            SecretRules::of(
                added.iter().map(|&glob| glob.to_owned()).collect(),
                Vec::new(),
            )
        };
        let docker = of(&[]).within(std::path::Path::new("/home/me/.docker"));
        assert!(docker.is_secret("config.json") && !docker.is_secret("cli.toml"));
        assert!(!of(&[]).is_secret("config.json"));
        let rules = of(&["**/private/**/*.db", "**/a/b/c"]);
        let deep = rules.within(std::path::Path::new("/home/me/Private/finance/2026"));
        assert!(deep.is_secret("x/clients.db") && !deep.is_secret("notes.md"));
        let b = rules.within(std::path::Path::new("/x/a/b"));
        assert!(b.is_secret("c"));
        assert!(!rules.within(std::path::Path::new("/x/a/z")).is_secret("c"));
    }

    // To the file tools a repository's configuration holds a credential when it
    // does, when it is larger than the host reads to judge one, and when it
    // cannot be read, each failing closed; a clean one does not.
    #[test]
    fn a_configuration_too_large_or_unreadable_is_judged_to_hold_a_credential() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config");
        let judged = |content: &[u8]| {
            std::fs::write(&path, content).unwrap();
            configuration_holds_credential(std::fs::File::open(&path).unwrap())
        };
        assert!(!judged(b"[core]\n\tbare = false\n"));
        assert!(judged(
            b"[remote \"o\"]\n\turl = https://u:pw@example.com/r\n"
        ));
        let mut large = b"# clean\n".to_vec();
        large.resize(usize::try_from(MAX_GIT_CONFIG_BYTES).unwrap() + 1, b'\n');
        assert!(judged(&large));
        // Opened to write alone: no byte of it can be read.
        assert!(configuration_holds_credential(
            std::fs::File::create(&path).unwrap()
        ));
    }

    // A cargo configuration holds a credential exactly when a registry's token,
    // secret key or credential provider stands in `[registry]` or a
    // `[registries.<name>]`, in any form TOML writes it, `[registry]` names its
    // global providers, or a string anywhere is a URL with a user part; the
    // copy has none of them and keeps the rest.
    #[test]
    fn a_cargo_configurations_credentials_are_removed_and_the_rest_kept() {
        let redacted = |text: &str| match judge_cargo_config(text.as_bytes()) {
            CargoConfig::Redacted(copy) => copy,
            other => panic!("{text:?} judged {other:?}"),
        };
        for (text, canary) in [
            (
                "[registries.corp]\nindex = \"sparse+https://c/\"\ntoken = \"CANARY\"\n",
                "CANARY",
            ),
            (
                "[registry]\ntoken = \"CANARY\"\ndefault = \"corp\"\n",
                "CANARY",
            ),
            (
                "[registries.corp]\nsecret-key = \"k3.secret.CANARY\"\n",
                "CANARY",
            ),
            (
                "[registries.corp]\ncredential-provider = [\"CANARY\"]\n",
                "CANARY",
            ),
            (
                "[registry]\nglobal-credential-providers = [\"CANARY\"]\n",
                "CANARY",
            ),
            ("registry.token = \"CANARY\"\n", "CANARY"),
            ("registries = { corp = { token = \"CANARY\" } }\n", "CANARY"),
            (
                "[source.mirror]\nregistry = \"https://user:CANARY@mirror.example/\"\n",
                "CANARY",
            ),
            (
                "[net]\n# https://CANARY@git.example/\ngit-fetch-with-cli = true\n",
                "CANARY",
            ),
        ] {
            let copy = redacted(text);
            assert!(!copy.contains(canary), "{text:?} -> {copy:?}");
            assert_eq!(
                judge_cargo_config(copy.as_bytes()),
                CargoConfig::Clean,
                "{copy:?}"
            );
        }
        let copy = redacted(
            "[registries.corp]\nindex = \"sparse+https://c/\"\ntoken = \"t\"\n\n[build]\njobs = 4 # kept\n",
        );
        assert!(copy.contains("index = \"sparse+https://c/\""), "{copy}");
        assert!(copy.contains("jobs = 4 # kept"), "{copy}");
        assert!(copy.starts_with("# the host removed"), "{copy}");
        assert!(copy.contains("registries.corp.token"), "{copy}");
        // A user part an escape hides from the text is found as read, in a
        // value, a list, an inline table or a key, and beside a removed
        // token.
        for hidden in [
            &b"[source.m]\nregistry = \"https://u:pw\\u0040host/\"\n"[..],
            b"[source.m]\nmirrors = [\"https://u:pw\\u0040host/\"]\n",
            b"[source]\nm = { registry = \"https://u:pw\\u0040host/\" }\n",
            b"[source.\"https://u:pw\\u0040host/\"]\nx = 1\n",
            b"[registry]\ntoken = \"t\"\n[source.m]\nregistry = \"https://u:pw\\u0040host/\"\n",
        ] {
            assert_eq!(
                judge_cargo_config(hidden),
                CargoConfig::Masked,
                "{hidden:?}"
            );
        }
    }

    // One holding none is bound as it is; one too large, not TOML, not UTF-8,
    // or whose registry is not a table, is masked whole; `[env]` is not judged.
    #[test]
    fn a_cargo_configuration_that_cannot_be_judged_is_masked_whole() {
        for clean in [
            &b"[build]\njobs = 4\n[env]\nTOKEN = \"not judged\"\n"[..],
            b"[registries.corp]\nindex = \"sparse+https://c/\"\n",
            b"",
        ] {
            assert_eq!(judge_cargo_config(clean), CargoConfig::Clean);
        }
        let mut large = b"# clean\n".to_vec();
        large.resize(usize::try_from(MAX_GIT_CONFIG_BYTES).unwrap() + 1, b'\n');
        for masked in [
            &large[..],
            b"[registry\ntoken = 1",
            b"[build]\njobs = \xff\n",
            b"registry = \"a string\"\n",
            b"registries = [1]\n",
            b"[registries]\ncorp = \"a string\"\n",
        ] {
            assert_eq!(
                judge_cargo_config(masked),
                CargoConfig::Masked,
                "{masked:?}"
            );
        }
    }

    fn secret(relative: &str) -> bool {
        SecretRules::built_in().is_secret(relative)
    }

    // Every entry of the built-in list is secret, at the root and at depth, and
    // nothing else is.
    #[test]
    fn every_built_in_entry_is_secret_at_any_depth() {
        for path in [
            ".env",
            ".env.local",
            ".env.production",
            "server.pem",
            "tls.key",
            "store.p12",
            "cert.pfx",
            "keys.jks",
            "release.keystore",
            "id_rsa",
            "id_dsa",
            "id_ecdsa",
            "id_ed25519",
            "id_rsa.old",
            "id_dsa.bak",
            "id_ecdsa.2024",
            "id_ed25519.backup",
            ".netrc",
            ".npmrc",
            ".pypirc",
            ".pgpass",
            ".git-credentials",
            ".dockercfg",
            ".docker/config.json",
            "credentials",
            "credentials.json",
            "credentials.toml",
            ".aws/credentials",
            ".kube/config",
            "prod.tfstate",
            "prod.tfvars",
        ] {
            assert!(secret(path), "{path}");
            assert!(secret(&format!("deep/er/{path}")), "deep/er/{path}");
        }
        for path in [
            "src/lib.rs",
            "README.md",
            "credentials.rs",
            "environment",
            ".envrc",
            "docker/config.json",
            ".kube/other",
            "keys",
            "id_rsa_notes.md",
        ] {
            assert!(!secret(path), "{path}");
        }
    }

    // The templates beside a `.env` and a key's public half are not secret.
    #[test]
    fn the_templates_and_a_keys_public_half_are_left_out() {
        for path in [
            ".env.example",
            ".env.sample",
            ".env.template",
            ".env.dist",
            "id_rsa.pub",
            "id_dsa.pub",
            "id_ecdsa.pub",
            "id_ed25519.pub",
            "app/.env.example",
        ] {
            assert!(!secret(path), "{path}");
        }
    }

    // Matched in any case and by an 8.3 short name, as the file tools match
    // `.git`.
    #[test]
    fn a_secret_is_found_in_any_case_and_by_its_short_name() {
        for path in [
            ".ENV",
            ".Env.Local",
            "SERVER.PEM",
            "ID_RSA",
            "ENV~1",
            "ENV~1.LOC",
            "CREDEN~1.JSO",
            "AWS~1/CREDEN~1",
            "ID_ED2~1",
            "TERRAF~1.TFS",
            "NETRC~1",
            "sub/ENV~12",
        ] {
            assert!(secret(path), "{path}");
        }
        for path in ["README~1.MD", "SRC~1/LIB~1.RS", "NOTES~1.TXT"] {
            assert!(!secret(path), "{path}");
        }
        // A short name is never exempt: it may be a `.env.local`.
        assert!(secret("ENV~1.EXA"));
    }

    // A directory a glob names is secret whole, with everything within it, and
    // the secret path a grant must name is the directory.
    #[test]
    fn a_path_within_a_secret_directory_is_secret_and_names_the_directory() {
        let rules = SecretRules::of(vec!["vault".to_owned()], Vec::new());
        assert_eq!(
            rules.secret("app/vault/a/b.txt").as_deref(),
            Some("app/vault")
        );
        assert_eq!(rules.secret("./.env").as_deref(), Some(".env"));
        assert_eq!(rules.secret("src/lib.rs"), None);
    }

    // A walk's judge agrees with the rules for every path, whatever order it
    // meets them in, and judges a path in a chain thousands of directories deep
    // in bounded time.
    #[test]
    fn a_walks_judge_agrees_with_the_rules_and_is_fast_at_any_depth() {
        let rules = Arc::new(SecretRules::of(
            vec!["vault".to_owned(), "**/deep/config".to_owned()],
            vec!["fixtures/**".to_owned()],
        ));
        let mut judge = SecretJudge::new(Arc::clone(&rules));
        for path in [
            "src/lib.rs",
            "vault/a/b.txt",
            "src/.env",
            "vault/c",
            "fixtures/x.pem",
            "a/deep/config",
            "a/deep/config/inner",
            "a/deep/other",
            ".env",
            "src/sub/.env.example",
        ] {
            assert_eq!(judge.is_secret(path), rules.is_secret(path), "{path}");
        }
        let deep = "d/".repeat(2000) + ".env";
        let started = std::time::Instant::now();
        let mut judge = SecretJudge::new(rules);
        for depth in 1..2000 {
            assert!(!judge.is_secret("d/".repeat(depth).trim_end_matches('/')));
        }
        assert!(judge.is_secret(&deep));
        assert!(
            started.elapsed() < std::time::Duration::from_secs(20),
            "{:?}",
            started.elapsed()
        );
    }

    /// The rules judged a path, each glob matched on the joined path by the
    /// uncompiled matcher: the reference the compiled rules are held.
    fn reference_secret(rules: &SecretRules, relative: &str) -> Option<String> {
        use crate::capability::glob::matches_lowered;
        let judges = |parts: &[&str]| {
            let path = parts.join("/");
            if rules
                .added()
                .iter()
                .any(|g| matches_lowered(g, &path, true))
            {
                return true;
            }
            let lowered = |globs: &[&str]| -> Vec<String> {
                globs.iter().map(|g| g.to_lowercase()).collect()
            };
            let exempted = (1..=parts.len()).any(|n| {
                let prefix = parts[..n].join("/");
                lowered(BUILT_IN_SECRET_EXEMPT)
                    .iter()
                    .chain(rules.exempt())
                    .any(|g| matches_lowered(g, &prefix, false))
            });
            lowered(BUILT_IN_SECRET_GLOBS)
                .iter()
                .any(|g| matches_lowered(g, &path, true))
                && !exempted
        };
        let parts: Vec<&str> = relative
            .split('/')
            .filter(|p| !p.is_empty() && *p != ".")
            .collect();
        let lowered = parts.join("/").to_lowercase();
        let lowered: Vec<&str> = lowered.split('/').collect();
        (1..=parts.len())
            .find(|&n| judges(&lowered[..n]))
            .map(|n| parts[..n].join("/"))
    }

    // The compiled rules, and a walk's judge over them, say of every path of a
    // varied corpus exactly what the rules said before their globs were
    // compiled: the built-in list alone, and with globs added and exempted, a
    // short name, a case and a name that is not ASCII among them, so no secret
    // path is judged otherwise for a faster scan.
    #[test]
    fn the_compiled_rules_judge_every_path_as_the_rules_did() {
        let (globs, paths) = crate::capability::glob::tests::corpus();
        let sets = [
            SecretRules::built_in(),
            SecretRules::of(
                vec!["vault".to_owned(), "**/deep/config".to_owned()],
                vec!["fixtures/**".to_owned(), "*.pem".to_owned()],
            ),
            SecretRules::of(
                globs.iter().take(18).cloned().collect(),
                globs.iter().skip(18).cloned().collect(),
            ),
            SecretRules::of(vec!["**".to_owned()], vec!["**/test*".to_owned()]),
            SecretRules::of(Vec::new(), vec!["*".to_owned(), "LEGACY".to_owned()]),
        ];
        for rules in sets {
            let rules = Arc::new(rules);
            let mut judge = SecretJudge::new(Arc::clone(&rules));
            let mut sorted = paths.clone();
            sorted.sort();
            for path in paths.iter().chain(&sorted) {
                let reference = reference_secret(&rules, path);
                assert_eq!(rules.secret(path), reference, "{path:?} under {rules:?}");
                // A walk's judge, which meets a path after the directories
                // it lies within, over paths a walk could name.
                if !path.split('/').any(str::is_empty) {
                    assert_eq!(
                        judge.is_secret(path),
                        reference.is_some(),
                        "{path:?} walked under {rules:?}"
                    );
                }
            }
        }
    }

    // What a policy file adds is secret, and an exemption takes a built-in
    // entry away and never an added one.
    #[test]
    fn an_added_glob_is_secret_and_an_exemption_takes_only_a_built_in_entry_away() {
        let rules = SecretRules::of(
            vec![
                "config/master.key.enc".to_owned(),
                "fixtures/.env".to_owned(),
            ],
            vec![
                "fixtures/**".to_owned(),
                "*.pem".to_owned(),
                "legacy".to_owned(),
            ],
        );
        // A directory an exemption names takes away what lies within it.
        assert!(!rules.is_secret("app/legacy/old.key"));
        assert!(rules.is_secret("config/master.key.enc"));
        assert!(rules.is_secret("CONFIG/MASTER.KEY.ENC"));
        assert!(!rules.is_secret("fixtures/tls.key"));
        assert!(!rules.is_secret("FIXTURES/tls.key"));
        assert!(rules.is_secret("fixtures/.env"), "an added glob stands");
        assert!(!rules.is_secret("server.pem"));
        assert!(rules.is_secret("tls.key"));
    }

    // A remote's password and an Authorization header are credentials, removed
    // from the copy, which keeps the remote's address.
    #[test]
    fn a_git_configs_credentials_are_removed_and_its_addresses_kept() {
        let config = "[core]\n\trepositoryformatversion = 0\n\
            [remote \"origin\"]\n\turl = https://alice:s3cret@example.com/a/b.git\n\
            \tfetch = +refs/heads/*:refs/remotes/origin/*\n\
            [remote \"mirror\"]\n\turl = https://ghp_token@github.com/a/b.git\n\
            [remote \"ssh\"]\n\turl = ssh://git@example.com/a/b.git\n\
            [http \"https://example.com/\"]\n\textraHeader = AUTHORIZATION: bearer abc\n";
        let GitConfig::Redacted(copy) = judge_git_config(config.as_bytes()) else {
            panic!("a credential is found");
        };
        assert!(!copy.contains("s3cret"), "{copy}");
        assert!(!copy.contains("ghp_token"), "{copy}");
        assert!(!copy.contains("bearer abc"), "{copy}");
        assert!(
            copy.contains("url = https://alice@example.com/a/b.git"),
            "{copy}"
        );
        assert!(copy.contains("url = https://github.com/a/b.git"), "{copy}");
        assert!(
            copy.contains("url = ssh://git@example.com/a/b.git"),
            "{copy}"
        );
        assert!(copy.contains("fetch = +refs/heads/*:refs/remotes/origin/*"));
        assert_eq!(copy.lines().count(), config.lines().count());
    }

    // A configuration with no credential is left as it is.
    #[test]
    fn a_git_config_without_a_credential_is_clean() {
        let config = "[remote \"origin\"]\n\turl = git@github.com:a/b.git\n\
            [remote \"up\"]\n\turl = https://github.com/a/b.git\n\
            [user]\n\temail = a@example.com\n";
        assert_eq!(judge_git_config(config.as_bytes()), GitConfig::Clean);
    }

    // A credential in a section header, and a header continued onto the next
    // line, are removed whole.
    #[test]
    fn a_credential_in_a_section_header_or_a_continued_line_is_removed() {
        let config = "[url \"https://u:p4ss@example.com/\"]\n\tinsteadOf = https://example.com/\n\
            [http]\n\textraheader = Authorization: \\\n\t  Basic Zm9vOmJhcg==\n[core]\n";
        let GitConfig::Redacted(copy) = judge_git_config(config.as_bytes()) else {
            panic!("a credential is found");
        };
        assert!(!copy.contains("p4ss"), "{copy}");
        assert!(!copy.contains("Zm9vOmJhcg"), "{copy}");
        assert!(copy.contains("[core]"), "{copy}");
    }

    // One too large to read, or not UTF-8 and holding a credential, is masked
    // whole.
    #[test]
    fn a_git_config_too_large_or_not_utf8_with_a_credential_is_masked_whole() {
        let large = vec![b'#'; usize::try_from(MAX_GIT_CONFIG_BYTES).unwrap() + 1];
        assert_eq!(judge_git_config(&large), GitConfig::Masked);
        let mut odd = b"[remote \"o\"]\n\turl = https://u:pw@h/x\n#".to_vec();
        odd.push(0xff);
        assert_eq!(judge_git_config(&odd), GitConfig::Masked);
        let mut clean = b"[core]\n#".to_vec();
        clean.push(0xff);
        assert_eq!(judge_git_config(&clean), GitConfig::Clean);
    }
}

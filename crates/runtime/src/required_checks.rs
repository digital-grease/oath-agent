//! `[verify]` in `config.toml`: the checks a person requires of a pass in a
//! folder before a standing answer publishes it.
//!
//! ```toml
//! [[verify.required]]
//! folder = "/home/me/src/project"
//! checks = ["cargo test --workspace", "cargo clippy --workspace -- -D warnings"]
//! ```
//!
//! A verifier's pass with evidence publishes under a standing answer only
//! when, for each check its folder requires, the latest of the verifier's
//! own runs in its view the check names is an entry of that evidence,
//! listed and exited 0: the latest run the check names decides, as a
//! check's subject's does
//! ([`oath_core::workspace::ChangeSetVerification::lacking`]). One lacking
//! any is asked about, as a pass without evidence is, and is refused at the
//! write under a standing answer
//! ([`oath_execution::publication`]).
//!
//! **Where they are named.** In the system's and the person's
//! `config.toml` alone, never a project's: a repository naming the checks its own
//! pass must run would be a repository deciding what a person's standing answer
//! publishes. Both files' entries apply, and for one folder their checks are
//! joined, since a required check only narrows: neither file can take away the
//! other's. `folder` is absolute, a folder a session works in and never a view,
//! and applies to a root at it or within it, since a host started in a folder
//! within a project roots there, and a required check only narrows
//! (**provisional**: a root's path is compared with the folder's). Each is
//! compared made canonical as written, where it exists, so `/a/link/../p` names
//! what the operating system would; one that does not exist yet is compared
//! lexically normalized. Each check is a command as a verifier would name the
//! command it runs ([`oath_core::process::CommandLine::is_named_by`]).
//!
//! **Trust**: a required check applies to its folder whether the folder is
//! trusted or not. Trust governs what a repository's own files may do; this is
//! the person's own file, and requiring trust would let a publish in a folder
//! never trusted escape a check the person named.
//!
//! **It fails closed.** `[verify]` is one of the tables a file set aside
//! cannot be ignored for ([`crate::instructions::Loaded::refusal`]): a file
//! naming it that cannot be read, or naming an entry that is not valid (a
//! relative `folder`, an empty `checks`, a blank check, an unknown key),
//! stops the host from starting, since setting it aside would publish what
//! the person said must not be. An unknown key here is a fault, not the
//! warning it is elsewhere in the file: a misspelt `checks` would drop
//! every check it lists.
//!
//! **Every broker and every workspace service the runtime builds is given
//! them**, through `policy_broker` and `workspace_service`, the one place in the
//! runtime either is built.

use std::path::{Component, Path, PathBuf};
use std::sync::Arc;

use oath_core::config_error::{ConfigFault, KeyPath};
use oath_core::time::Clock;
use oath_execution::publication::RequiredChecks;
use oath_store::artifact::ArtifactStore;
use oath_store::{Database, EventWriter};

/// The keys `[verify]` reads.
pub const VERIFY_KEYS: &[&str] = &["required"];

/// The keys each `[[verify.required]]` entry reads.
pub const VERIFY_REQUIRED_KEYS: &[&str] = &["folder", "checks"];

/// The most checks one entry names. **Provisional**: a project's gate is a
/// handful of commands, and every one is named in each publish question.
pub const MAX_CHECKS_PER_ENTRY: usize = 64;

/// The most characters one check holds. **Provisional**: a command line,
/// or a short script given to a shell; a question shows at most its first
/// 120 characters.
pub const MAX_CHECK_CHARS: usize = 4096;

/// The most characters a `folder` holds. **Provisional**: past any path a
/// session's folder has.
pub const MAX_FOLDER_CHARS: usize = 4096;

/// One `[[verify.required]]` entry: a folder and the checks required of a
/// pass published into it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RequiredEntry {
    /// The folder, absolute, as written.
    pub folder: PathBuf,
    /// Its checks, each as written, each once.
    pub checks: Vec<String>,
}

/// What one `config.toml`'s `[verify]` gives: its entries, in order.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct VerifyKeys {
    /// `[[verify.required]]`, absent where the file names none.
    pub required: Option<Vec<RequiredEntry>>,
}

/// The required checks in effect: the system's entries and the person's,
/// both applying.
///
/// They are these, or those a host holds, read each time they are asked for.
#[derive(Debug, Clone, Default)]
pub struct VerifySettings {
    entries: Vec<RequiredEntry>,
    held: Option<crate::held::Held>,
}

/// Two are the same where they require the same now.
impl PartialEq for VerifySettings {
    fn eq(&self, other: &Self) -> bool {
        self.entries() == other.entries()
    }
}

impl Eq for VerifySettings {}

impl VerifySettings {
    /// None required anywhere.
    #[must_use]
    pub fn none() -> Self {
        Self::default()
    }

    /// These settings with `keys`' entries joined to them: a required check
    /// narrows, so a later file adds to an earlier one and takes nothing
    /// from it.
    #[must_use]
    pub fn with(mut self, keys: &VerifyKeys) -> Self {
        if let Some(entries) = &keys.required {
            self.entries.extend(entries.iter().cloned());
        }
        self
    }

    /// Those `held` holds, whatever they are when they are asked for: what every part
    /// of a host that lasts is given.
    #[must_use]
    pub(crate) const fn following(held: crate::held::Held) -> Self {
        Self {
            entries: Vec::new(),
            held: Some(held),
        }
    }

    /// Every entry, the system's first.
    #[must_use]
    pub fn entries(&self) -> Vec<RequiredEntry> {
        self.held.as_ref().map_or_else(
            || self.entries.clone(),
            |held| held.now().required_checks.entries.clone(),
        )
    }

    /// The checks required of a pass published into the folder at `root`:
    /// every entry's whose folder is it or holds it, both made canonical
    /// where they exist, each check once, in the order the files name them.
    /// A path is compared by its components, so `/p` holds `/p/src` and not
    /// `/project`.
    #[must_use]
    pub fn for_folder(&self, root: &Path) -> Vec<String> {
        let entries = self.entries();
        if entries.is_empty() {
            return Vec::new();
        }
        let root = canonical(root);
        let mut out: Vec<String> = Vec::new();
        for entry in &entries {
            if !root.starts_with(canonical(&entry.folder)) {
                continue;
            }
            for check in &entry.checks {
                if !out.contains(check) {
                    out.push(check.clone());
                }
            }
        }
        out
    }

    /// These settings as the execution layer reads them.
    #[must_use]
    pub fn shared(&self) -> Arc<dyn RequiredChecks> {
        Arc::new(self.clone())
    }
}

impl RequiredChecks for VerifySettings {
    fn required(&self, root: &Path) -> Vec<String> {
        self.for_folder(root)
    }
}

/// `path` made canonical as written where it exists, so a `..` after a
/// link is read past the link as the operating system reads it; else
/// lexically normalized.
fn canonical(path: &Path) -> PathBuf {
    std::fs::canonicalize(path).unwrap_or_else(|_| lexical(path))
}

/// `path` with its `.` components dropped and each `..` taking away the
/// component before it, read as written, touching nothing on disk.
fn lexical(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for component in path.components() {
        match component {
            Component::Prefix(_) | Component::RootDir => out.push(component.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            Component::Normal(part) => out.push(part),
        }
    }
    out
}

/// `[verify]`.
///
/// # Errors
///
/// The fault that sets the file aside, and, since a file naming `[verify]`
/// set aside refuses every start, stops the host: a value of the wrong
/// type; a key `[verify]` or an entry does not read; an entry naming no
/// `folder` or no `checks`; a `folder` that is not absolute, or is blank or
/// holds a control character; an empty `checks`, or more than
/// [`MAX_CHECKS_PER_ENTRY`]; or a check that is blank, holds a NUL or is
/// longer than [`MAX_CHECK_CHARS`]. No refusal quotes a value.
pub fn parse_verify(value: &toml::Value) -> Result<VerifyKeys, ConfigFault> {
    let at = KeyPath::of(&["verify"]);
    let section = value
        .as_table()
        .ok_or_else(|| ConfigFault::wrong_type(at.clone(), "is a table"))?;
    refuse_unknown(section, &at, VERIFY_KEYS)?;
    let Some(required) = section.get("required") else {
        return Ok(VerifyKeys::default());
    };
    let at = at.key("required");
    let items = required.as_array().ok_or_else(|| {
        ConfigFault::wrong_type(
            at.clone(),
            "is a list of entries, each `[[verify.required]]` naming a folder and its checks",
        )
    })?;
    let mut entries = Vec::with_capacity(items.len());
    for (index, item) in items.iter().enumerate() {
        entries.push(parse_entry(item, at.clone().index(index))?);
    }
    Ok(VerifyKeys {
        required: Some(entries),
    })
}

/// One `[[verify.required]]` entry, at `at`.
fn parse_entry(value: &toml::Value, at: KeyPath) -> Result<RequiredEntry, ConfigFault> {
    let entry = value.as_table().ok_or_else(|| {
        ConfigFault::wrong_type(at.clone(), "is a table naming a folder and its checks")
    })?;
    refuse_unknown(entry, &at, VERIFY_REQUIRED_KEYS)?;
    let folder = entry.get("folder").ok_or_else(|| {
        ConfigFault::invalid(
            at.clone(),
            "names `folder`, the absolute path of the folder its checks are required in",
        )
    })?;
    let here = at.clone().key("folder");
    let folder = folder
        .as_str()
        .ok_or_else(|| ConfigFault::wrong_type(here.clone(), "is a folder's absolute path"))?;
    if folder.trim().is_empty()
        || folder.chars().count() > MAX_FOLDER_CHARS
        || folder.chars().any(char::is_control)
    {
        return Err(ConfigFault::invalid(
            here,
            format!(
                "is a folder's absolute path, of 1 to {MAX_FOLDER_CHARS} characters on one line"
            ),
        ));
    }
    if !Path::new(folder).is_absolute() {
        return Err(ConfigFault::invalid(
            here,
            "is a folder's absolute path: the folder a session works in, never relative",
        ));
    }
    let checks = entry.get("checks").ok_or_else(|| {
        ConfigFault::invalid(
            at.clone(),
            "names `checks`, the commands a pass in its folder must have run",
        )
    })?;
    let here = at.key("checks");
    let items = checks
        .as_array()
        .ok_or_else(|| ConfigFault::wrong_type(here.clone(), "is a list of commands"))?;
    if items.is_empty() || items.len() > MAX_CHECKS_PER_ENTRY {
        return Err(ConfigFault::invalid(
            here,
            format!("lists 1 to {MAX_CHECKS_PER_ENTRY} commands; leave the entry out for none"),
        ));
    }
    let mut out: Vec<String> = Vec::with_capacity(items.len());
    for (index, item) in items.iter().enumerate() {
        let at = here.clone().index(index);
        let check = item
            .as_str()
            .ok_or_else(|| ConfigFault::wrong_type(at.clone(), "is a command, as text"))?;
        if check.trim().is_empty()
            || check.contains('\0')
            || check.chars().count() > MAX_CHECK_CHARS
        {
            return Err(ConfigFault::invalid(
                at,
                format!(
                    "is a command of 1 to {MAX_CHECK_CHARS} characters, as a verifier would name \
                     the command it runs, never blank"
                ),
            ));
        }
        if !out.iter().any(|c| c == check) {
            out.push(check.to_owned());
        }
    }
    Ok(RequiredEntry {
        folder: PathBuf::from(folder),
        checks: out,
    })
}

/// Refuse the first key of `table`, the table at `at`, that is not one of
/// `known`, naming its nearest known key.
fn refuse_unknown(table: &toml::Table, at: &KeyPath, known: &[&str]) -> Result<(), ConfigFault> {
    match oath_core::config_error::unknown_keys(table, at, known)
        .into_iter()
        .next()
    {
        Some(fault) => Err(fault),
        None => Ok(()),
    }
}

/// What `keys` gives, by its dotted path, as the inspection shows it.
#[must_use]
pub fn verify_entries(keys: &VerifyKeys) -> Vec<(&'static str, serde_json::Value)> {
    keys.required
        .as_ref()
        .map(|entries| vec![("verify.required", entries_value(entries))])
        .unwrap_or_default()
}

/// `entries` as the inspection shows them: each folder and its checks.
#[must_use]
pub fn entries_value(entries: &[RequiredEntry]) -> serde_json::Value {
    entries
        .iter()
        .map(|entry| {
            serde_json::json!({
                "folder": entry.folder.to_string_lossy(),
                "checks": entry.checks,
            })
        })
        .collect::<Vec<_>>()
        .into()
}

/// A policy broker over `db`, as every broker the runtime builds is: holding no
/// host grant, enforcing this build's capabilities, and given `required`, so an
/// agent's publish of a pass lacking a run of a check its folder requires is
/// asked of its person wherever the request is decided. The one place in the
/// runtime a [`oath_execution::PolicyBroker`] is built.
#[must_use]
pub(crate) fn policy_broker(
    db: &Arc<Database>,
    writer: &Arc<EventWriter>,
    clock: &Arc<dyn Clock>,
    required: &VerifySettings,
) -> oath_execution::PolicyBroker {
    oath_execution::PolicyBroker::new(
        Arc::clone(db),
        Arc::clone(writer),
        Arc::clone(clock),
        Vec::new(),
        oath_execution::SupportedCapabilities::this_build(),
    )
    .with_required_checks(required.shared())
}

/// A workspace service keeping its views under `state_dir`, as every
/// workspace service the runtime builds is: given `required`, so the write
/// refuses a standing publish of a pass lacking a run of a check its folder
/// requires. The one place in the runtime a
/// [`oath_execution::isolation::WorkspaceService`] is built.
///
/// # Errors
///
/// As [`oath_execution::isolation::WorkspaceService::new`].
pub(crate) fn workspace_service(
    db: &Arc<Database>,
    writer: &Arc<EventWriter>,
    artifacts: &Arc<dyn ArtifactStore>,
    clock: &Arc<dyn Clock>,
    state_dir: &Path,
    required: &VerifySettings,
) -> std::io::Result<oath_execution::isolation::WorkspaceService> {
    Ok(oath_execution::isolation::WorkspaceService::new(
        Arc::clone(db),
        Arc::clone(writer),
        Arc::clone(artifacts),
        Arc::clone(clock),
        state_dir,
    )?
    .with_required_checks(required.shared()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parsed(text: &str) -> Result<VerifyKeys, ConfigFault> {
        let table: toml::Table = toml::from_str(text).unwrap();
        parse_verify(table.get("verify").unwrap())
    }

    // A folder applies to a root at it or within it, never to its parent or a
    // sibling sharing its name's start; both are made canonical as written
    // where they exist, so a `..` after a link is read past the link, as the
    // operating system reads it, and a folder not there yet is read lexically
    // normalized; its checks are joined with every other entry's for it, each
    // once.
    #[test]
    fn a_required_check_is_read_for_the_root_its_folder_names_however_written() {
        let dir = tempfile::tempdir().unwrap();
        let project = dir.path().join("project");
        std::fs::create_dir_all(project.join("crates/core")).unwrap();
        std::fs::create_dir_all(dir.path().join("project-two")).unwrap();
        let link = dir.path().join("link");
        std::os::unix::fs::symlink(&project, &link).unwrap();
        // A link to a folder within the project: its `..` is the project,
        // where read lexically it would be `dir` itself.
        let deep = dir.path().join("deep");
        std::os::unix::fs::symlink(project.join("crates/core"), &deep).unwrap();
        let keys = parsed(&format!(
            "[[verify.required]]\nfolder = \"{}/crates/../\"\nchecks = [\"make check\", \"make check\"]\n\
             [[verify.required]]\nfolder = \"{}\"\nchecks = [\"make lint\", \"make check\"]\n\
             [[verify.required]]\nfolder = \"{}/..\"\nchecks = [\"make crates\"]\n\
             [[verify.required]]\nfolder = \"{}/not-yet/./here/\"\nchecks = [\"make later\"]\n",
            project.display(),
            link.display(),
            deep.display(),
            dir.path().display(),
        ))
        .unwrap();
        let settings = VerifySettings::none().with(&keys);
        let root = std::fs::canonicalize(&project).unwrap();
        assert_eq!(settings.for_folder(&root), ["make check", "make lint"]);
        assert_eq!(
            settings.for_folder(&root.join("crates/core")),
            ["make check", "make lint", "make crates"],
            "a root within it"
        );
        assert!(
            settings
                .for_folder(&std::fs::canonicalize(dir.path()).unwrap())
                .is_empty(),
            "its parent"
        );
        assert!(
            settings
                .for_folder(&std::fs::canonicalize(dir.path().join("project-two")).unwrap())
                .is_empty(),
            "a sibling whose name begins with its name"
        );
        assert_eq!(
            settings.for_folder(&dir.path().join("not-yet/here/below")),
            ["make later"]
        );
        assert!(VerifySettings::none().for_folder(&root).is_empty());
    }
}

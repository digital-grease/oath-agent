//! Project instructions on the host's side: which files are read, reading
//! them where a root turn's work reaches, whether each is followed, and a
//! person's acceptance (A).
//!
//! # Which files
//!
//! `AGENTS.md`, and the compatible names the system's or the person's
//! `config.toml` lists under `[instructions] compatible`, never a
//! project's: a repository cannot name the files that direct an agent in
//! it. In a directory holding both, both are read, `AGENTS.md` first, each
//! its own fragment, never merged.
//!
//! # When they are read
//!
//! At the start of each root turn, for the folder's root and the
//! directories its task's work had reached, and once more for a directory
//! its work reaches during the turn, from the call after; each file is held
//! for the rest of the turn, so a change shows from the next turn. Read
//! from the person's folder through no-follow directory handles, never from
//! a view, so a child's own write never instructs anyone until a published
//! change set carries it, and then as changed by an agent.
//!
//! # Whether each is followed
//!
//! An untrusted folder's are not compiled and nothing is recorded; the
//! turn's notice names them. A trusted folder's are recorded as
//! `InstructionFile`s: a file whose content is the record's is as the
//! record says; one whose content changed is accepted on reading, the
//! host's acceptance, when no agent of this host could have written it
//! since its last acceptance, and otherwise recorded as changed and not
//! followed until a person accepts its digest
//! (`workspace.instruction.changed`). "Could have written" is a root agent's
//! `patch`, a published change set holding the path, a process that ran with
//! the folder writable, or a session deleted since, whose records are gone with
//! it, each in the folder or in any folder that holds it or that it holds
//! ([`oath_store::repository::instruction::writers_since`]). A changed file is
//! read again, judged and its record committed in one transaction of the
//! ledger's writer, so nothing an agent starts comes between the read and the
//! record that follows it.
//!
//! Nothing here grants anything: a file decides only whose words a fragment
//! carries, and no fragment reaches the broker.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use oath_cognition::context::FragmentSource;
use oath_cognition::context::instructions::{
    self as rules, AGENTS_FILE, HeldContent, HeldFile, MAX_INSTRUCTION_FILE_BYTES,
};
use oath_core::Timestamp;
use oath_core::artifact::ContentDigest;
use oath_core::event::{
    ContentRef, DomainEvent, NewEvent, StreamRef, WorkspaceInstructionAccepted,
    WorkspaceInstructionChanged,
};
use oath_core::ids::{PrincipalId, WorkspaceId};
use oath_core::time::Clock;
use oath_core::workspace::{InstructionFile, InstructionWriter, Workspace};
use oath_store::artifact::ArtifactStore;
use oath_store::repository::instruction as instruction_repo;
use oath_store::{Database, EventWriter, StateMutation};

use crate::error::{RuntimeError, RuntimeResult};

/// The configuration file `[instructions]` is read.
pub const CONFIG_FILE: &str = "config.toml";

/// The version a `config.toml` names.
pub const CONFIG_FILE_VERSION: u32 = 1;

/// The most compatible names a configuration lists.
///
/// **Provisional**: each name is looked for in every directory a task's
/// work reaches, so the list bounds how many files a turn looks for; eight
/// covers every assistant's convention a person might want honoured.
pub const MAX_COMPATIBLE_NAMES: usize = 8;

/// The most of a `config.toml` read.
///
/// **Provisional**: a configuration file is a few hundred bytes; 64 KiB is
/// the harness file's bound, and keeps a stray large file from being read.
pub const MAX_CONFIG_FILE_BYTES: u64 = 64 * 1024;

/// The instruction file names a host reads: `AGENTS.md`, then the
/// compatible names configured, in their order.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct InstructionNames {
    compatible: Vec<String>,
}

impl InstructionNames {
    /// `AGENTS.md` alone.
    #[must_use]
    pub const fn agents_only() -> Self {
        Self {
            compatible: Vec::new(),
        }
    }

    /// `AGENTS.md` and `compatible`, each a plain file name, at most
    /// [`MAX_COMPATIBLE_NAMES`]; `AGENTS.md` itself and a name given twice
    /// are kept once.
    ///
    /// # Errors
    ///
    /// Says which name is not a plain file name, or that there are too
    /// many.
    pub fn with_compatible(compatible: impl IntoIterator<Item = String>) -> Result<Self, String> {
        let mut out = Vec::new();
        for name in compatible {
            let plain = !name.is_empty()
                && name.len() <= 255
                && name != "."
                && name != ".."
                && name != ".git"
                && name != ".oath"
                && !name.contains(['/', '\\', '\0']);
            if !plain {
                return Err(format!("`{name}` is not a plain file name"));
            }
            if name != AGENTS_FILE && !out.contains(&name) {
                out.push(name);
            }
        }
        if out.len() > MAX_COMPATIBLE_NAMES {
            return Err(format!(
                "{} compatible names, more than the {MAX_COMPATIBLE_NAMES} read",
                out.len()
            ));
        }
        Ok(Self { compatible: out })
    }

    /// Every name read, `AGENTS.md` first.
    pub fn names(&self) -> impl Iterator<Item = &str> {
        std::iter::once(AGENTS_FILE).chain(self.compatible.iter().map(String::as_str))
    }

    /// The compatible names configured, in order.
    #[must_use]
    pub fn compatible(&self) -> &[String] {
        &self.compatible
    }

    /// Whether `name` is one read.
    #[must_use]
    pub fn reads(&self, name: &str) -> bool {
        self.names().any(|n| n == name)
    }
}

/// Where the system's and the person's `config.toml` are.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ConfigFiles {
    /// The system's, `/etc/oath/config.toml`.
    pub system: Option<PathBuf>,
    /// The person's, `$XDG_CONFIG_HOME/oath/config.toml`.
    pub user: Option<PathBuf>,
}

impl ConfigFiles {
    /// Read neither: `AGENTS.md` alone.
    #[must_use]
    pub fn none() -> Self {
        Self::default()
    }

    /// The host's files.
    #[must_use]
    pub fn host() -> Self {
        let config = std::env::var_os("XDG_CONFIG_HOME")
            .map(PathBuf::from)
            .filter(|p| p.is_absolute())
            .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".config")));
        Self {
            system: Some(PathBuf::from("/etc/oath").join(CONFIG_FILE)),
            user: config.map(|dir| dir.join("oath").join(CONFIG_FILE)),
        }
    }
}

/// The names in effect, `[undo]` as the files give it, and what was set
/// aside on the way.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Loaded {
    /// The names.
    pub names: InstructionNames,
    /// Undo's settings: the defaults, the system's keys over them and the
    /// person's over those, each key on its own.
    pub undo: crate::restore_points::UndoSettings,
    /// Each file set aside or key not read, and why, for the caller to
    /// report (unknown keys warn).
    pub notices: Vec<String>,
}

/// The names `files` give: the person's list when their file gives one,
/// else the system's, else `AGENTS.md` alone (an ordinary value the more
/// specific layer gives); and `[undo]`, each of its keys the person's where
/// their file gives it, else the system's, else its default. A project's
/// `config.toml` is never read for either: a repository neither names the files
/// that instruct an agent nor narrows what a person's undo keeps. A file set
/// aside whole gives nothing.
#[must_use]
pub fn load(files: &ConfigFiles) -> Loaded {
    let mut out = Loaded::default();
    for path in [&files.system, &files.user].into_iter().flatten() {
        if !path.exists() {
            continue;
        }
        match read_config_values(path) {
            Ok((values, notices)) => {
                if let Some(names) = values.names {
                    out.names = names;
                }
                out.undo = out.undo.with(&values.undo);
                out.notices.extend(
                    notices
                        .into_iter()
                        .map(|n| format!("{}: {n}", path.display())),
                );
            }
            Err(why) => out.notices.push(format!("{}: {why}", path.display())),
        }
    }
    out
}

/// What one `config.toml` gives: its `[instructions] compatible`, and its
/// `[undo]` keys, each absent where it gives none.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ConfigValues {
    /// `[instructions] compatible`, with `AGENTS.md`.
    pub names: Option<InstructionNames>,
    /// `[undo]`'s keys.
    pub undo: crate::restore_points::UndoKeys,
}

/// Read one `config.toml`: its `[instructions] compatible`, if it gives
/// one, and a notice for each key this build does not read.
///
/// # Errors
///
/// Says why the file is set aside whole: unreadable, too large, not UTF-8
/// or TOML, a `schema_version` that is not [`CONFIG_FILE_VERSION`], a
/// compatible name that is not a plain file name, or an `[undo]` value
/// that is not one ([`parse_config_values`]).
pub fn read_config(path: &Path) -> Result<(Option<InstructionNames>, Vec<String>), String> {
    read_config_values(path).map(|(values, notices)| (values.names, notices))
}

/// Read one `config.toml`, as [`read_config`] does, with its `[undo]`.
///
/// # Errors
///
/// As [`read_config`].
pub fn read_config_values(path: &Path) -> Result<(ConfigValues, Vec<String>), String> {
    use std::io::Read as _;
    let mut bytes = Vec::new();
    std::fs::File::open(path)
        .and_then(|f| f.take(MAX_CONFIG_FILE_BYTES + 1).read_to_end(&mut bytes))
        .map_err(|e| format!("cannot be read: {e}"))?;
    if bytes.len() as u64 > MAX_CONFIG_FILE_BYTES {
        return Err(format!("larger than {MAX_CONFIG_FILE_BYTES} bytes"));
    }
    let text = String::from_utf8(bytes).map_err(|_| "not UTF-8".to_owned())?;
    parse_config_values(&text)
}

/// Read a `config.toml`'s text, as [`read_config`] does.
///
/// # Errors
///
/// As [`read_config`].
pub fn parse_config(text: &str) -> Result<(Option<InstructionNames>, Vec<String>), String> {
    parse_config_values(text).map(|(values, notices)| (values.names, notices))
}

/// Read a `config.toml`'s text: `[instructions]` and `[undo]`, a notice for
/// each key this build does not read.
///
/// # Errors
///
/// Says why the file is set aside whole, as [`read_config`]; and for an
/// `[undo]` value of the wrong type, a count that is not a whole number
/// from 1, a size that is not one ([`crate::restore_points::parse_size`]),
/// or a glob that is not one (a value of the wrong type sets the file aside
/// whole, as `[instructions]` is).
pub fn parse_config_values(text: &str) -> Result<(ConfigValues, Vec<String>), String> {
    let table: toml::Table =
        toml::from_str(text).map_err(|e| format!("not a configuration file: {}", e.message()))?;
    match table
        .get("schema_version")
        .and_then(toml::Value::as_integer)
    {
        Some(v) if v == i64::from(CONFIG_FILE_VERSION) => {}
        Some(v) => return Err(format!("schema_version {v} is not {CONFIG_FILE_VERSION}")),
        None => return Err("names no schema_version".to_owned()),
    }
    let mut notices = Vec::new();
    for key in table.keys() {
        if key != "schema_version" && key != "instructions" && key != "undo" {
            notices.push(format!("`{key}` is not read by this build"));
        }
    }
    let undo = match table.get("undo") {
        Some(undo) => parse_undo(undo, &mut notices)?,
        None => crate::restore_points::UndoKeys::default(),
    };
    let Some(instructions) = table.get("instructions") else {
        return Ok((ConfigValues { names: None, undo }, notices));
    };
    let instructions = instructions
        .as_table()
        .ok_or_else(|| "`instructions` is not a table".to_owned())?;
    for key in instructions.keys() {
        if key != "compatible" {
            notices.push(format!("`instructions.{key}` is not read by this build"));
        }
    }
    let Some(compatible) = instructions.get("compatible") else {
        return Ok((ConfigValues { names: None, undo }, notices));
    };
    let names = compatible
        .as_array()
        .ok_or_else(|| "`instructions.compatible` is not a list".to_owned())?
        .iter()
        .map(|v| {
            v.as_str()
                .map(str::to_owned)
                .ok_or_else(|| "`instructions.compatible` lists something not a name".to_owned())
        })
        .collect::<Result<Vec<_>, _>>()?;
    Ok((
        ConfigValues {
            names: Some(InstructionNames::with_compatible(names)?),
            undo,
        },
        notices,
    ))
}

/// `[undo]`'s keys: `enabled`, `keep_turns`, `keep_days`, `keep_bytes`,
/// `keep_present_bytes`, `include` and `exclude`, any other set aside with a
/// notice.
fn parse_undo(
    undo: &toml::Value,
    notices: &mut Vec<String>,
) -> Result<crate::restore_points::UndoKeys, String> {
    let undo = undo
        .as_table()
        .ok_or_else(|| "`undo` is not a table".to_owned())?;
    let mut keys = crate::restore_points::UndoKeys::default();
    for (key, value) in undo {
        let wrong = |what: &str| format!("`undo.{key}` {what}");
        match key.as_str() {
            "enabled" => {
                keys.enabled = Some(
                    value
                        .as_bool()
                        .ok_or_else(|| wrong("is not true or false"))?,
                );
            }
            "keep_turns" | "keep_days" => {
                let count = value
                    .as_integer()
                    .and_then(|n| u32::try_from(n).ok())
                    .filter(|n| *n > 0)
                    .ok_or_else(|| wrong("is not a whole number from 1"))?;
                if key == "keep_turns" {
                    keys.keep_turns = Some(count);
                } else {
                    keys.keep_days = Some(count);
                }
            }
            "keep_bytes" | "keep_present_bytes" => {
                let bytes = crate::restore_points::parse_size(value).map_err(|why| wrong(&why))?;
                if key == "keep_bytes" {
                    keys.keep_bytes = Some(bytes);
                } else {
                    keys.keep_present_bytes = Some(bytes);
                }
            }
            "include" | "exclude" => {
                let globs = value
                    .as_array()
                    .ok_or_else(|| wrong("is not a list"))?
                    .iter()
                    .map(|v| {
                        v.as_str()
                            .map(str::to_owned)
                            .ok_or_else(|| wrong("lists something not a glob"))
                    })
                    .collect::<Result<Vec<_>, _>>()?;
                if key == "include" {
                    keys.include = Some(globs);
                } else {
                    keys.exclude = Some(globs);
                }
            }
            _ => notices.push(format!("`undo.{key}` is not read by this build")),
        }
    }
    // Each glob checked as a scan will match it, so a file whose globs are
    // not globs is set aside whole rather than read in part.
    oath_execution::isolation::restore::UndoPaths::new(
        keys.include.as_deref().unwrap_or_default(),
        keys.exclude.as_deref().unwrap_or_default(),
    )?;
    Ok(keys)
}

/// What the host reads instruction files and records their standing with.
#[derive(Clone, Copy)]
pub struct Reader<'a> {
    /// The store.
    pub db: &'a Database,
    /// The ledger's writer, for the records a read changes.
    pub writer: &'a EventWriter,
    /// Where a call's arguments past the inline bound are kept. Not read
    /// to judge a patch, which is judged by the targets its dispatch mark
    /// names, never by its arguments, and kept for the reader's callers.
    pub artifacts: &'a dyn ArtifactStore,
    /// The host's clock.
    pub clock: &'a dyn Clock,
}

impl std::fmt::Debug for Reader<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Reader").finish_non_exhaustive()
    }
}

/// The folder a turn's instruction files are read from: its root
/// workspace and where it is.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Folder {
    workspace_id: WorkspaceId,
    host_path: PathBuf,
}

/// What one root turn holds of its folder's instruction files: read at its
/// start for the root and the directories its task's work had reached, then for
/// each directory its work reaches, each file held for the rest of the turn.
#[derive(Debug, Clone)]
pub struct Held {
    folder: Option<Folder>,
    trusted: bool,
    names: InstructionNames,
    /// The paths the task's work reached, normalized.
    reached: BTreeSet<String>,
    /// The directories already looked in.
    looked: BTreeSet<String>,
    /// A trusted folder's files, as found.
    files: Vec<HeldFile>,
    /// An untrusted folder's files, by path, as found.
    untrusted: Vec<String>,
}

impl Held {
    /// Nothing held: a session with no folder on the host.
    #[must_use]
    pub fn nothing() -> Self {
        Self {
            folder: None,
            trusted: false,
            names: InstructionNames::agents_only(),
            reached: BTreeSet::new(),
            looked: BTreeSet::new(),
            files: Vec::new(),
            untrusted: Vec::new(),
        }
    }

    /// Begin a root turn in `root`, its task's work having reached
    /// `reached`: whether a person trusts the folder now, read once for the
    /// turn so a change of trust applies from the next, and each file of the
    /// directories that apply.
    ///
    /// # Errors
    ///
    /// Returns the store's error if trust or a record cannot be read, or a
    /// record a read changes cannot be committed.
    pub fn begin(
        reader: &Reader<'_>,
        root: &Workspace,
        names: &InstructionNames,
        reached: impl IntoIterator<Item = String>,
    ) -> RuntimeResult<Self> {
        let mut held = Self::nothing();
        held.names = names.clone();
        let Some(host_path) = root
            .host_path
            .as_ref()
            .filter(|_| root.parent_workspace_id.is_none())
        else {
            return Ok(held);
        };
        held.trusted = trusted(reader.db, reader.clock, host_path)?;
        held.folder = Some(Folder {
            workspace_id: root.id,
            host_path: PathBuf::from(host_path),
        });
        held.reached.extend(reached);
        held.look(reader)?;
        Ok(held)
    }

    /// Note the paths a call reached; the directories they add are looked
    /// in at [`Self::look`], before the next call's compilation.
    pub fn note(&mut self, tool: &str, arguments: &serde_json::Value) {
        self.reached.extend(rules::reached_by(tool, arguments));
    }

    /// Look in each directory that applies and has not been looked in yet
    /// this turn: the root's at once, a nested one from the call after its
    /// directory was reached.
    ///
    /// # Errors
    ///
    /// As [`Self::begin`].
    pub fn look(&mut self, reader: &Reader<'_>) -> RuntimeResult<()> {
        let Some(folder) = self.folder.clone() else {
            return Ok(());
        };
        for directory in rules::applicable(self.reached.iter().map(String::as_str)) {
            if !self.looked.insert(directory.clone()) {
                continue;
            }
            let names: Vec<String> = self.names.names().map(str::to_owned).collect();
            for name in names {
                let path = rules::file_in(&directory, &name);
                self.read(reader, &folder, path)?;
            }
        }
        // Shallower first, then by directory, `AGENTS.md` first in each.
        let order = |path: &str| {
            let directory = rules::directory_of(path).to_owned();
            let name = path.rsplit('/').next().unwrap_or(path).to_owned();
            let rank = self
                .names
                .names()
                .position(|n| n == name)
                .unwrap_or(usize::MAX);
            (rules::depth(&directory), directory, rank)
        };
        self.files.sort_by_cached_key(|f| order(&f.path));
        self.untrusted.sort_by_cached_key(|p| order(p));
        Ok(())
    }

    /// Read the file at `path`, and hold what it is.
    fn read(&mut self, reader: &Reader<'_>, folder: &Folder, path: String) -> RuntimeResult<()> {
        if !self.trusted {
            // An untrusted folder's file is only named, so none of it is
            // read: named in the notice, nothing recorded.
            if read_file(folder, &path, 0).is_some() {
                self.untrusted.push(path);
            }
            return Ok(());
        }
        // Read and judged first without the writer: a file whose content
        // is its record's commits nothing, as one read every turn is.
        let now = reader.clock.now();
        let mut changed_text = None;
        let first = match read_file(folder, &path, MAX_INSTRUCTION_FILE_BYTES) {
            None => return Ok(()),
            Some((size, Read::NotShown(why))) => Some((size, HeldContent::NotShown { why })),
            Some((size, Read::Text { text, digest })) => {
                match instruction_repo::get(&reader.db.reader()?, folder.workspace_id, &path)?
                    .filter(|record| record.digest == digest)
                {
                    Some(record) => Some((size, held_content(text, &digest, as_recorded(&record)))),
                    None => {
                        changed_text = Some((text, digest));
                        None
                    }
                }
            }
        };
        let held = match first {
            Some(held) => held,
            // Changed: read again, judged and recorded under the ledger's
            // writer, so an agent's write that begins after this read is
            // recorded after the record it makes, and is in the next
            // window.
            None => {
                // The content as read, kept first, outside the writer an
                // artifact's put takes: what `oath instructions show` prints,
                // and once accepted what a later change is compared. Named by
                // the record only when the read under the writer finds the same
                // content.
                let kept = match changed_text {
                    Some((text, digest)) => Some((digest, keep(reader.artifacts, &text)?)),
                    None => None,
                };
                let (held, _) = reader.writer.commit_deciding(
                    |connection| -> RuntimeResult<(Option<(u64, HeldContent)>, Vec<_>)> {
                        Ok(match read_file(folder, &path, MAX_INSTRUCTION_FILE_BYTES) {
                            None => (None, Vec::new()),
                            Some((size, Read::NotShown(why))) => {
                                (Some((size, HeldContent::NotShown { why })), Vec::new())
                            }
                            Some((size, Read::Text { text, digest })) => {
                                let workspace_id = folder.workspace_id;
                                let record =
                                    instruction_repo::get(connection, workspace_id, &path)?;
                                let writers = || {
                                    let since = instruction_repo::last_accepted(
                                        connection,
                                        workspace_id,
                                        &path,
                                    )?;
                                    instruction_repo::writers_since(
                                        connection,
                                        workspace_id,
                                        &path,
                                        since,
                                    )
                                };
                                let kept = kept
                                    .as_ref()
                                    .filter(|(kept, _)| *kept == digest)
                                    .map(|(_, id)| *id);
                                // The content last accepted, which is
                                // followed again whatever wrote it since: a
                                // restore that put the accepted file back
                                // among them.
                                let accepted_at = match record
                                    .as_ref()
                                    .and_then(|record| record.accepted_artifact_id)
                                {
                                    Some(id) => instruction_repo::accepted_digest(connection, id)?,
                                    None => None,
                                };
                                let (standing, commit) = decide(
                                    record,
                                    writers,
                                    workspace_id,
                                    &path,
                                    (&digest, accepted_at.as_deref()),
                                    kept,
                                    now,
                                )?;
                                (
                                    Some((size, held_content(text, &digest, standing))),
                                    commit.into_iter().collect(),
                                )
                            }
                        })
                    },
                )?;
                match held {
                    Some(held) => held,
                    None => return Ok(()),
                }
            }
        };
        let (size, content) = held;
        self.files.push(HeldFile {
            path,
            size,
            content,
        });
        Ok(())
    }

    /// The fragments the files held become in a call: a trusted folder's,
    /// each its own; an untrusted folder's none.
    #[must_use]
    pub fn fragments(&self) -> Vec<FragmentSource> {
        if self.trusted {
            rules::fragments(&self.files)
        } else {
            Vec::new()
        }
    }

    /// The turn's notice for an untrusted folder that has instruction
    /// files.
    #[must_use]
    pub fn notice(&self) -> Option<FragmentSource> {
        rules::untrusted_notice(&self.untrusted)
    }

    /// Whether the folder was trusted when the turn began.
    #[must_use]
    pub const fn trusted(&self) -> bool {
        self.trusted
    }

    /// The files held, a trusted folder's.
    #[must_use]
    pub fn files(&self) -> &[HeldFile] {
        &self.files
    }

    /// The paths of an untrusted folder's files found.
    #[must_use]
    pub fn untrusted(&self) -> &[String] {
        &self.untrusted
    }
}

/// Keep `text`, an instruction file's content as read, as an artifact:
/// referenced by its record's `read_artifact_id` and, once accepted, its
/// `accepted_artifact_id`, which reference walk reads, so the collection keeps
/// it while either names it.
///
/// # Errors
///
/// Returns the artifact store's error: a full disk stops the read honestly
/// rather than recording content no one could be shown.
fn keep(artifacts: &dyn ArtifactStore, text: &str) -> RuntimeResult<oath_core::ids::ArtifactId> {
    Ok(artifacts
        .put(
            text.as_bytes(),
            oath_store::artifact::PutRequest::new(
                oath_core::artifact::ArtifactKind::Blob,
                "text/plain; charset=utf-8",
            ),
        )?
        .id)
}

/// Whether a person's trust in the folder at `host_path` is in force now,
/// matched by its path as policy files' trust is.
fn trusted(db: &Database, clock: &dyn Clock, host_path: &str) -> RuntimeResult<bool> {
    let subject = oath_core::workspace::WorkspaceTrustSubject::repository_path(host_path)?;
    Ok(
        oath_store::repository::trust::find_in_force(&db.reader()?, &subject)?
            .is_some_and(|record| record.is_in_force(clock.now())),
    )
}

/// Whether a trusted folder's file read now is followed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Standing {
    Followed,
    Changed(Option<InstructionWriter>),
}

/// An event and the records it commits with.
type Commit = (NewEvent, Vec<StateMutation>);

/// What a read of a folder's file found.
enum Read {
    /// Text shown whole, and its digest.
    Text { text: String, digest: ContentDigest },
    /// A file not shown, and why.
    NotShown(&'static str),
}

/// Read the folder's file at `path` through no-follow handles, at most
/// `limit` bytes of it: its size and what was read, or `None` when there
/// is nothing at the path, a link or something not a regular file, which
/// is never read, or it cannot be read.
fn read_file(folder: &Folder, path: &str, limit: u64) -> Option<(u64, Read)> {
    let found = match oath_execution::isolation::read_project_file(&folder.host_path, path, limit) {
        Ok(found) => found,
        Err(error) => {
            tracing::warn!(%error, %path, "an instruction file could not be read");
            return None;
        }
    };
    let oath_execution::isolation::Bounded::File { size, content } = found else {
        return None;
    };
    Some((
        size,
        match content.map(String::from_utf8) {
            None => Read::NotShown("more than the 32768 bytes one file is shown whole"),
            Some(Err(_)) => Read::NotShown("not UTF-8 text"),
            Some(Ok(text)) => {
                let digest = oath_store::artifact::content_digest(text.as_bytes());
                Read::Text { text, digest }
            }
        },
    ))
}

/// What a file read with `digest` is held as, standing as it does.
fn held_content(text: String, digest: &ContentDigest, standing: Standing) -> HeldContent {
    match standing {
        Standing::Followed => HeldContent::Followed {
            text,
            digest: digest.to_string(),
        },
        Standing::Changed(writer) => HeldContent::ChangedByAgent {
            text,
            digest: digest.to_string(),
            writer,
        },
    }
}

/// How a file whose content is its record's stands: as the record says.
fn as_recorded(record: &InstructionFile) -> Standing {
    if record.accepted {
        Standing::Followed
    } else {
        Standing::Changed(None)
    }
}

/// Decide whether the file at `path`, read now with `digest`, is followed,
/// and what to commit for it, from its `record` and, for changed content, `writers`,
/// what could have written it since its last acceptance: content the record holds is as
/// the record says, and nothing is committed; content that is the record's last
/// accepted, `accepted_at`, is followed and accepted again by the host whatever wrote
/// it; other changed content is accepted by the host when nothing could have written
/// it, and otherwise recorded as changed, not followed until a person accepts it; a
/// file already not accepted stays so until a person accepts it. Both are read, and
/// what it decides committed, through [`EventWriter::commit_deciding`], so the
/// acceptance's position in the ledger is the read's.
#[allow(clippy::too_many_arguments)]
fn decide(
    record: Option<InstructionFile>,
    writers: impl FnOnce() -> oath_store::StoreResult<Option<InstructionWriter>>,
    workspace_id: WorkspaceId,
    path: &str,
    (digest, accepted_at): (&ContentDigest, Option<&str>),
    kept: Option<oath_core::ids::ArtifactId>,
    now: Timestamp,
) -> RuntimeResult<(Standing, Option<Commit>)> {
    if let Some(record) = &record
        && &record.digest == digest
    {
        return Ok((as_recorded(record), None));
    }
    // Content that is the record's last accepted is followed, whatever
    // wrote it since: those are the bytes the person or the host accepted,
    // and a restore that put the file back to them leaves it as accepted.
    // Accepted again by the host on reading it, its kept content the accepted
    // one.
    if let Some(record) = &record
        && accepted_at == Some(digest.to_string().as_str())
    {
        return Ok((
            Standing::Followed,
            Some(accepted(
                workspace_id,
                path,
                digest,
                None,
                record.accepted_artifact_id,
                now,
            )),
        ));
    }
    let writer = writers()?;
    let held_back = writer.is_some() || record.as_ref().is_some_and(|r| !r.accepted);
    if !held_back {
        // Accepted by the host on reading it: what it accepted is the
        // content kept.
        return Ok((
            Standing::Followed,
            Some(accepted(workspace_id, path, digest, None, kept, now)),
        ));
    }
    let file = InstructionFile {
        workspace_id,
        path: path.to_owned(),
        digest: digest.clone(),
        accepted: false,
        accepted_by: None,
        accepted_at: None,
        read_at: now,
        // The content held back, as read; and what was last accepted, kept
        // to compare it.
        read_artifact_id: kept,
        accepted_artifact_id: record.and_then(|r| r.accepted_artifact_id),
    };
    Ok((
        Standing::Changed(writer),
        Some((
            NewEvent::builder(
                StreamRef::workspace(workspace_id),
                now,
                DomainEvent::WorkspaceInstructionChanged(WorkspaceInstructionChanged {
                    workspace_id,
                    path: path.to_owned(),
                    digest: digest.clone(),
                    could_have_written: writer,
                }),
            )
            .workspace(workspace_id)
            .build(),
            vec![StateMutation::RecordInstructionFile(file)],
        )),
    ))
}

/// The commit of `digest` of the folder's file at `path` as accepted, by
/// `by` or by the host on reading it, its content kept as `content` when it
/// was: the content as read and as accepted, one artifact.
fn accepted(
    workspace_id: WorkspaceId,
    path: &str,
    digest: &ContentDigest,
    by: Option<PrincipalId>,
    content: Option<oath_core::ids::ArtifactId>,
    now: Timestamp,
) -> Commit {
    let file = InstructionFile {
        workspace_id,
        path: path.to_owned(),
        digest: digest.clone(),
        accepted: true,
        accepted_by: by,
        accepted_at: Some(now),
        read_at: now,
        read_artifact_id: content,
        accepted_artifact_id: content,
    };
    let mut event = NewEvent::builder(
        StreamRef::workspace(workspace_id),
        now,
        DomainEvent::WorkspaceInstructionAccepted(WorkspaceInstructionAccepted {
            workspace_id,
            path: path.to_owned(),
            digest: digest.clone(),
            accepted_by: by,
        }),
    )
    .workspace(workspace_id);
    if let Some(by) = by {
        event = event.principal(by);
    }
    (
        event.build(),
        vec![StateMutation::RecordInstructionFile(file)],
    )
}

/// One instruction file a person accepted, or found accepted already.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Accepted {
    /// The file, relative to the folder.
    pub path: String,
    /// The digest accepted.
    pub digest: ContentDigest,
    /// Whether this acceptance recorded it; false when it was accepted at
    /// that digest already.
    pub recorded: bool,
    /// The characters the content accepted holds that no person can see or
    /// that reorder what they see, each once, read from the bytes the
    /// acceptance compared, so the person is told what they accepted holds.
    pub invisible: Vec<char>,
}

/// The root folder whose workspace is `workspace_id`, and where it is.
fn folder_of(db: &Database, workspace_id: WorkspaceId) -> RuntimeResult<Folder> {
    let root = oath_store::repository::workspace::get(&db.reader()?, workspace_id)?
        .ok_or_else(|| RuntimeError::NotFound(format!("folder {workspace_id}")))?;
    let Some(host_path) = root
        .host_path
        .clone()
        .filter(|_| root.parent_workspace_id.is_none())
    else {
        return Err(RuntimeError::Refused(
            "instruction files are a folder's, and this workspace is not one".to_owned(),
        ));
    };
    Ok(Folder {
        workspace_id,
        host_path: PathBuf::from(host_path),
    })
}

/// `path` as a folder holds an instruction file at.
fn instruction_path(path: &str) -> RuntimeResult<String> {
    rules::normalize(path)
        .filter(|p| !p.is_empty() && !rules::within_protected(p))
        .ok_or_else(|| RuntimeError::Refused(format!("`{path}` is not a path in the folder")))
}

/// A person's acceptance of the instruction file at `path` in the folder
/// whose root workspace is `workspace_id`, at `digest`, the digest of the
/// content `oath instructions show` printed: the person's act on authority,
/// recorded as `workspace.instruction.accepted` naming them. One file at a
/// time, its path and digest both given. **Judgment:** no acceptance of every
/// file at once, since the hold is persistence defence and its review the one
/// release. The content accepted is kept as what a later change is shown
/// against, the content shown, copied from the record's `read_artifact_id`.
///
/// # Errors
///
/// Returns [`RuntimeError::Refused`] for a folder that is not a trusted
/// root, a path the host never read as an instruction file of it, a file
/// not shown whole, a digest that is not the content the host recorded,
/// which is what was shown, or that is not the file's content now, and
/// [`RuntimeError::NotFound`] for a folder not recorded.
pub fn accept(
    db: &Database,
    writer: &EventWriter,
    clock: &dyn Clock,
    by: PrincipalId,
    workspace_id: WorkspaceId,
    path: &str,
    digest: &ContentDigest,
) -> RuntimeResult<Accepted> {
    let folder = folder_of(db, workspace_id)?;
    if !trusted(db, clock, &folder.host_path.to_string_lossy())? {
        return Err(RuntimeError::Refused(
            "this folder is not trusted, so its instruction files are not followed; trust it \
             first"
                .to_owned(),
        ));
    }
    let path = instruction_path(path)?;
    let wanted = digest.clone();
    // Read, compared and recorded under the ledger's writer, so an agent's
    // write that begins after the person's read is recorded after their
    // acceptance, and is in the next window.
    let (accepted_now, _) = writer.commit_deciding(|connection| -> RuntimeResult<_> {
        let record = instruction_repo::get(connection, workspace_id, &path)?.ok_or_else(|| {
            RuntimeError::Refused(format!(
                "the host has not read {path} as an instruction file of this folder"
            ))
        })?;
        // What was shown is the content the host recorded: a digest of
        // anything else is not what the person read.
        if record.digest != wanted {
            return Err(RuntimeError::Refused(format!(
                "{path} was read as {} and shown so, not as {wanted}: run `oath instructions \
                 show {path}` and accept what it shows",
                record.digest
            )));
        }
        let (now, invisible) = match oath_execution::isolation::read_project_file(
            &folder.host_path,
            &path,
            MAX_INSTRUCTION_FILE_BYTES,
        ) {
            Ok(oath_execution::isolation::Bounded::File {
                content: Some(bytes),
                ..
            }) => (
                oath_store::artifact::content_digest(&bytes),
                oath_core::text::invisible_in(&String::from_utf8_lossy(&bytes)),
            ),
            Ok(oath_execution::isolation::Bounded::File { content: None, .. }) => {
                return Err(RuntimeError::Refused(format!(
                    "{path} is larger than an instruction file is shown whole, so there is \
                     nothing of it to accept"
                )));
            }
            Ok(_) => {
                return Err(RuntimeError::Refused(format!(
                    "{path} is not a regular file in the folder now"
                )));
            }
            Err(error) => {
                return Err(RuntimeError::Refused(format!(
                    "{path} cannot be read: {error}"
                )));
            }
        };
        if now != wanted {
            return Err(RuntimeError::Refused(format!(
                "{path} is not {wanted} now but {now}: it changed since it was shown; show it \
                 again and accept what it says now"
            )));
        }
        if record.accepted {
            return Ok((
                Accepted {
                    path: path.clone(),
                    digest: now,
                    recorded: false,
                    invisible,
                },
                Vec::new(),
            ));
        }
        let commit = accepted(
            workspace_id,
            &path,
            &now,
            Some(by),
            record.read_artifact_id,
            clock.now(),
        );
        Ok((
            Accepted {
                path: path.clone(),
                digest: now,
                recorded: true,
                invisible,
            },
            vec![commit],
        ))
    })?;
    Ok(accepted_now)
}

/// An instruction file as a person is shown it before accepting it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Shown {
    /// The file, relative to the folder.
    pub path: String,
    /// The digest of the content as last read: what an acceptance names.
    pub digest: ContentDigest,
    /// Whether that content is accepted, and so followed.
    pub accepted: bool,
    /// The content as last read; `None` when it was not kept, a record, and the
    /// file no longer holds it.
    pub content: Option<String>,
    /// The characters it holds that no person can see or that reorder what
    /// they see, each once.
    pub invisible: Vec<char>,
    /// The content last accepted, when it was kept and is not this.
    pub accepted_content: Option<String>,
}

/// The content an artifact keeps of a file whose content is `digest`:
/// `None` for one that is not kept, cannot be read, or holds other content,
/// which is never shown as this.
fn kept_text(
    artifacts: &dyn ArtifactStore,
    id: Option<oath_core::ids::ArtifactId>,
    digest: Option<&ContentDigest>,
) -> Option<String> {
    let bytes = artifacts.get(id?).ok()?;
    if let Some(digest) = digest
        && oath_store::artifact::content_digest(&bytes) != *digest
    {
        return None;
    }
    String::from_utf8(bytes).ok()
}

/// The content of `file` as the host last read it in `folder`: from the
/// artifact it kept, or, for a record that kept none, the file now when its
/// content is still that digest, read through the folder's handles. `None`
/// otherwise.
fn content_read(
    artifacts: &dyn ArtifactStore,
    folder: &Path,
    file: &InstructionFile,
) -> Option<String> {
    kept_text(artifacts, file.read_artifact_id, Some(&file.digest)).or_else(|| {
        match oath_execution::isolation::read_project_file(
            folder,
            &file.path,
            MAX_INSTRUCTION_FILE_BYTES,
        ) {
            Ok(oath_execution::isolation::Bounded::File {
                content: Some(bytes),
                ..
            }) if oath_store::artifact::content_digest(&bytes) == file.digest => {
                String::from_utf8(bytes).ok()
            }
            _ => None,
        }
    })
}

/// The instruction file at `path` of the folder whose root workspace is
/// `workspace_id`, as a person is shown it before accepting it: its content as
/// the host read it, the characters it holds that no person can see, and, for
/// one not accepted, the content last accepted, to show the difference.
///
/// # Errors
///
/// Returns [`RuntimeError::Refused`] for a workspace that is not a folder
/// or a path the host never read as an instruction file of it, and
/// [`RuntimeError::NotFound`] for a folder not recorded.
pub fn show(
    db: &Database,
    artifacts: &dyn ArtifactStore,
    workspace_id: WorkspaceId,
    path: &str,
) -> RuntimeResult<Shown> {
    let folder = folder_of(db, workspace_id)?;
    let path = instruction_path(path)?;
    let record = instruction_repo::get(&db.reader()?, workspace_id, &path)?.ok_or_else(|| {
        RuntimeError::Refused(format!(
            "the host has not read {path} as an instruction file of this folder"
        ))
    })?;
    let content = content_read(artifacts, &folder.host_path, &record);
    let accepted_content = if record.accepted {
        None
    } else {
        kept_text(artifacts, record.accepted_artifact_id, None)
    };
    Ok(Shown {
        invisible: content
            .as_deref()
            .map(oath_core::text::invisible_in)
            .unwrap_or_default(),
        path,
        digest: record.digest,
        accepted: record.accepted,
        content,
        accepted_content,
    })
}

/// The characters a held-back instruction file holds that no person can see
/// or that reorder what they see, each once, read from the content the host
/// kept when it held the file back, as `oath instructions show` prints it: what
/// a listing of a held-back file names, so a person reviewing it before
/// accepting is told. For a record, which kept no content, the file in `folder`
/// read through its handles when its content is still the digest held back.
/// None otherwise.
#[must_use]
pub fn invisible_in_held(
    artifacts: &dyn ArtifactStore,
    folder: &Path,
    file: &InstructionFile,
) -> Vec<char> {
    content_read(artifacts, folder, file)
        .as_deref()
        .map(oath_core::text::invisible_in)
        .unwrap_or_default()
}

/// The instruction files of the folder `root` not accepted, by path, while
/// a person's trust in it is in force: what the snapshot lists. None for a
/// folder not trusted, whose files are not followed at all, and for a workspace
/// that is not a folder.
///
/// # Errors
///
/// Returns the store's error if trust or the records cannot be read.
pub fn unaccepted(
    db: &Database,
    clock: &dyn Clock,
    root: &Workspace,
) -> RuntimeResult<Vec<InstructionFile>> {
    let Some(host_path) = root
        .host_path
        .as_ref()
        .filter(|_| root.parent_workspace_id.is_none())
    else {
        return Ok(Vec::new());
    };
    if !trusted(db, clock, host_path)? {
        return Ok(Vec::new());
    }
    Ok(instruction_repo::unaccepted(&db.reader()?, root.id)?)
}

/// The paths `agent`'s calls for `task` reached, read from the ledger: each
/// call it requested, from the model or from code, as its arguments name
/// them. What a turn begins with, so a nested directory applies for the rest of
/// the task whichever turn reached it.
///
/// # Errors
///
/// Returns the store's error if the ledger cannot be read.
pub fn reached_in_task(
    events: &dyn oath_store::EventStore,
    artifacts: &dyn ArtifactStore,
    session_id: oath_core::ids::SessionId,
    task_id: oath_core::ids::TaskId,
    agent_id: oath_core::ids::AgentId,
) -> RuntimeResult<Vec<String>> {
    let mut out = Vec::new();
    let mut query = oath_store::EventQuery::for_session(session_id);
    query.task_id = Some(task_id);
    for event in events.read(&query)? {
        if event.agent_id != Some(agent_id) {
            continue;
        }
        let DomainEvent::ToolCallRequested(requested) = &event.payload else {
            continue;
        };
        let text = match &requested.arguments {
            ContentRef::Inline { text, .. } => Some(text.clone()),
            ContentRef::Artifact { artifact_id, .. } => artifacts
                .get(*artifact_id)
                .ok()
                .and_then(|bytes| String::from_utf8(bytes).ok()),
        };
        if let Some(arguments) = text.and_then(|t| serde_json::from_str(&t).ok()) {
            out.extend(rules::reached_by(&requested.tool_name, &arguments));
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests;

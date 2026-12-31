//! `oath backup` and `oath restore`.
//!
//! **A backup** is taken beside a serving daemon. Each store is copied by
//! `VACUUM INTO` from a read-only connection, which sees it as one
//! transaction did ([`oath_store::backup::copy_database`]); every artifact
//! content the copied catalog holds is placed beside it, hard-linked where
//! the backup is on the data directory's filesystem and copied and checked
//! against its digest elsewhere; the evaluation store's directory and the
//! person's configuration directory are copied; and the manifest,
//! `backup.toml`, is written last, so a backup without one is incomplete and
//! never restored. A content the copy names that a deletion removed before
//! it was placed makes the whole snapshot again, up to [`ATTEMPTS`] times.
//! A copy holding work open on a person's folder, a publish journal or an
//! undo restore, is never kept: beside a serving host the snapshot is taken
//! again once the work settles, within [`SETTLE_WITHIN`], and refused naming
//! the work where it does not; from a stopped host's store it is refused,
//! saying to start a host, whose recovery settles it. A refused or failed
//! backup leaves nothing behind. Its directory is judged where it will be
//! written ([`resolved`]) and is refused inside any directory oath keeps: the
//! configuration directory, which it copies, would copy the backup into itself
//! without end, and `oath uninstall` removes all five (s).
//!
//! Left out: the managed Python and its environments, made again; undo's
//! restore store, unless `--with-restore-points`, its rows removed from the
//! backup's copy and the copy rewritten so no page keeps them
//! (`oath_store::restore::leave_out_of_backup`); the conversations agent
//! programs' tasks are held in; and every token and key.
//! `--with-credentials` adds, said first, the state directory's accounts,
//! remote servers' and agent programs' sign-ins and protected key files, and each keyring entry
//! under service `oath` read into a file, all `0600` in a `0700`
//! `credentials/`. The host's identity and the egress authority are the
//! machine's and never in a backup.
//!
//! **A restore** takes the data directory's lock, so no host works there
//! meanwhile; refuses a backup with no manifest, or whose stores are at a
//! schema newer than this build's; onto a data directory that holds data
//! asks, then moves what it replaces to `<data>.replaced-<time>`. What it
//! restores is put together beside the data directory first, each content
//! checked against its digest, and moved into place once whole. It then
//! runs doctor's store check on what it restored and reports it.
//! Credentials are restored only from a backup that holds them and only
//! with `--with-credentials`.
//!
//! A restore records itself: the staged state store is migrated where it is
//! behind this build, its copy taken first in the staging directory, and
//! `store.restored` appended to it, all before anything of the data directory
//! changes, so a store in place after a restore always holds its record, and a
//! restore that fails before its renames leaves the data directory, and
//! `host.lock`'s record, as it found them. Once the stores are in place, and
//! before it lets the lock go, it cuts the record the lock held to nothing
//! ([`oath_daemon::HostLock::clear_found`]): that was the heartbeat of whatever
//! host last ran here, not of the host that ran the restored turns. A daemon
//! starting then holds every task the restored store left mid-turn for its
//! person, `RESTORED`.

use std::io::{BufRead as _, Write as _};
use std::os::unix::fs::OpenOptionsExt as _;
use std::path::{Component, Path, PathBuf};

use serde::{Deserialize, Serialize};

use oath_core::time::Clock as _;
use oath_runtime::first_run::{AccountKeyring, KEYRING_SERVICE, Secret};
use oath_store::backup::{self as copies, Content, Placed};
use oath_store::paths;

use crate::{Cli, CliError};

/// The manifest's file in a backup, written last.
pub(crate) const MANIFEST_FILE: &str = "backup.toml";

/// The manifest's format, which a restore must know.
pub(crate) const MANIFEST_FORMAT: u32 = 1;

/// How many times a backup takes its snapshot again when content its copy
/// names was removed before it could be placed.
///
/// **Provisional**: a deletion that removes content is rare, a person's or
/// a host's start's, so a second snapshot nearly always holds; a store that
/// keeps changing after three is said, and the person asked to try again.
pub(crate) const ATTEMPTS: u32 = 3;

/// How long a backup's read waits for a writer holding the store.
///
/// **Provisional**: a host's longest write, a deletion's rewrite, is far
/// shorter; a read in write-ahead mode is otherwise never kept waiting.
const BUSY: std::time::Duration = std::time::Duration::from_secs(30);

/// How long a backup beside a serving host waits for work it holds open on
/// a folder, a publish or an undo restore, to settle before it takes its
/// snapshot again, and is refused once it has waited this long.
///
/// **Provisional**: a publish writes one change set's files and an undo
/// restore one turn's, each within seconds; a minute leaves room for a
/// restore's own restore point over a large folder, and work open longer is
/// a host that cannot settle it, which the refusal names.
pub(crate) const SETTLE_WITHIN: std::time::Duration = std::time::Duration::from_secs(60);

/// How often a backup waiting for open work to settle reads the store.
///
/// **Provisional**: each look is one read-only query; a few a second ends
/// the wait soon after the work settles.
const SETTLE_EVERY: std::time::Duration = std::time::Duration::from_millis(250);

/// The state directory's parts a backup with credentials takes: a plan's
/// accounts, a remote server's sign-ins, agent programs', sites' and the protected key
/// files, each a record and its tokens or a key. Never `host-id` or `egress-authority/`,
/// the machine's own, nor `workload/`, the access cloud identities were given,
/// which runs out within a day and is given again.
const CREDENTIAL_DIRS: &[&str] = &[
    "accounts",
    "oauth",
    oath_runtime::program_agents::SIGN_INS_DIRECTORY,
    oath_runtime::browsers::SITE_SIGN_INS.directory,
    oath_runtime::first_run::KEYS_DIRECTORY,
];

/// What the data directory holds that a restore replaces, each moved aside
/// whole.
const REPLACED: &[&str] = &[
    "state.db",
    "state.db-wal",
    "state.db-shm",
    "artifacts",
    "restore",
    "eval",
];

/// `oath backup`'s arguments.
#[derive(Debug, Clone, clap::Args)]
pub(crate) struct BackupArgs {
    /// The directory to write the backup in: one not there, or empty, and
    /// not inside a directory oath keeps.
    pub(crate) directory: PathBuf,
    /// Add your credentials: account and sign-in records with their tokens,
    /// protected key files, and every keyring entry under service oath.
    #[arg(long)]
    pub(crate) with_credentials: bool,
    /// Add undo's restore points and the content they keep.
    #[arg(long)]
    pub(crate) with_restore_points: bool,
}

/// `oath restore`'s arguments.
#[derive(Debug, Clone, clap::Args)]
pub(crate) struct RestoreArgs {
    /// The backup's directory, holding its backup.toml.
    pub(crate) directory: PathBuf,
    /// Restore the credentials the backup holds.
    #[arg(long)]
    pub(crate) with_credentials: bool,
    /// Replace what the data directory holds without asking.
    #[arg(long)]
    pub(crate) yes: bool,
}

/// A backup's manifest, `backup.toml`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Manifest {
    /// [`MANIFEST_FORMAT`].
    pub(crate) format: u32,
    /// The version of oath that took it.
    pub(crate) oath_version: String,
    /// When, RFC 3339, UTC.
    pub(crate) taken_at: String,
    /// Each store it holds, at its schema.
    pub(crate) stores: Vec<StoreEntry>,
    /// What else it holds.
    pub(crate) holds: Holds,
    /// What it left out, and why.
    pub(crate) left_out: Vec<LeftOut>,
}

/// One store a backup holds.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct StoreEntry {
    /// `state` or `eval`.
    pub(crate) name: String,
    /// Its file, below the backup's directory.
    pub(crate) file: String,
    /// The schema it is at.
    pub(crate) schema: i64,
}

/// What a backup holds beside its stores.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Holds {
    /// Artifact contents, each once.
    pub(crate) artifacts: u64,
    /// Their bytes as kept.
    pub(crate) artifact_bytes: u64,
    /// Undo's restore points and their content.
    pub(crate) restore_points: bool,
    /// Restore blobs.
    pub(crate) restore_contents: u64,
    /// The person's configuration directory.
    pub(crate) configuration: bool,
    /// Credentials, under `credentials/`.
    pub(crate) credentials: bool,
    /// Keyring entries read into files.
    pub(crate) keyring_entries: u64,
}

/// Something a backup left out.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct LeftOut {
    /// What.
    pub(crate) what: String,
    /// Why.
    pub(crate) why: String,
}

/// Where the host keeps what a backup takes, and the two directories more
/// a backup is never written inside.
#[derive(Debug, Clone)]
struct Places {
    data: PathBuf,
    config: Option<PathBuf>,
    state: Option<PathBuf>,
    runtime: Option<PathBuf>,
    cache: Option<PathBuf>,
}

impl Places {
    fn host(cli: &Cli) -> Result<Self, CliError> {
        let data = paths::data_dir(cli.data_dir.clone()).ok_or(CliError::NoDataDirectory)?;
        let config = oath_runtime::extensions::ExtensionDirectories::host().user;
        let state = oath_runtime::accounts::StateDirectory::host()
            .ok()
            .map(|state| state.root().to_path_buf());
        let directories = crate::configuration::host_directories(cli);
        Ok(Self {
            data,
            config,
            state,
            runtime: directories.runtime,
            cache: directories.cache,
        })
    }

    /// Each directory oath keeps, named, with why a backup inside it is
    /// refused: the configuration directory, and with credentials the state
    /// directory's folders, are copied into the backup, which would copy
    /// itself level after level until the disk filled; and `oath uninstall`
    /// removes all five, so a backup in any is lost with it.
    fn kept(&self) -> Vec<(&'static str, &Path, &'static str)> {
        let lost = "a backup there is lost with it";
        let copied = "a backup there copies itself without end, and is lost with it";
        let mut kept = vec![("the data directory", self.data.as_path(), lost)];
        if let Some(config) = &self.config {
            kept.push(("the configuration directory", config, copied));
        }
        if let Some(state) = &self.state {
            let why = "a backup there is lost with it, and one with credentials copies itself \
                       without end";
            kept.push(("the state directory", state, why));
        }
        if let Some(runtime) = &self.runtime {
            kept.push(("the runtime directory", runtime, lost));
        }
        if let Some(cache) = &self.cache {
            kept.push(("the cache directory", cache, lost));
        }
        kept
    }
}

fn failed(message: impl Into<String>) -> CliError {
    CliError::Backup(message.into())
}

fn io(path: &Path) -> impl FnOnce(std::io::Error) -> CliError + '_ {
    move |source| CliError::Io {
        what: path.display().to_string(),
        source,
    }
}

/// The time now in a name, UTC, `YYYYMMDDTHHMMSSZ`, and as RFC 3339.
fn now() -> (String, String) {
    let rfc3339 = oath_runtime::host_clock().now().to_rfc3339();
    let digits: String = rfc3339
        .chars()
        .take(19)
        .filter(|c| c.is_ascii_digit() || *c == 'T')
        .collect();
    (format!("{digits}Z"), rfc3339)
}

/// `path` as the system will reach it, as `oath_execution::reserved`'s
/// `canonical` judges a folder: made absolute against the current
/// directory, then each component in turn resolved where it is there,
/// links and all, and appended where it is not, a `..` taking back the
/// component before it, which is then a real directory or a name not
/// there yet. A path not there yet is judged as it will be made, so a relative
/// one or one walking through `..` is compared where it will be written. `None`
/// where the current directory cannot be read, or a component is there but
/// cannot be resolved (a dangling link, a directory that cannot be searched):
/// judged as nothing, it is refused.
fn resolved(path: &Path) -> Option<PathBuf> {
    let absolute = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir().ok()?.join(path)
    };
    let mut out = PathBuf::from("/");
    for part in absolute.components() {
        match part {
            Component::Prefix(_) | Component::RootDir => out = PathBuf::from("/"),
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            Component::Normal(name) => {
                out.push(name);
                match std::fs::canonicalize(&out) {
                    Ok(found) => out = found,
                    Err(_) if std::fs::symlink_metadata(&out).is_err() => {}
                    Err(_) => return None,
                }
            }
        }
    }
    Some(out)
}

/// Whether `inner` is `outer` or below it, both [`resolved`]; one that
/// cannot be resolved is judged within, so the overlap it might hide is
/// refused.
fn within(inner: &Path, outer: &Path) -> bool {
    match (resolved(inner), resolved(outer)) {
        (Some(inner), Some(outer)) => inner.starts_with(outer),
        _ => true,
    }
}

// ---------------------------------------------------------------------------
// The backup.
// ---------------------------------------------------------------------------

/// `oath backup <directory>`.
pub(crate) fn backup(cli: &Cli, args: &BackupArgs) -> Result<(), CliError> {
    let places = Places::host(cli)?;
    let keyring = oath_runtime::first_run::keyring();
    if args.with_credentials {
        println!(
            "this backup holds your credentials: account and sign-in records with their \
             tokens, protected key files and every keyring entry under service {KEYRING_SERVICE}, \
             in credentials/, mode 0600; keep it as you keep your keys"
        );
    } else {
        println!("this backup holds no token, key or keyring value; --with-credentials adds them");
    }
    let data = places.data.clone();
    let settling = Settling {
        serving: &|| oath_daemon::host_lock::held_elsewhere(&data),
        within: SETTLE_WITHIN,
        every: SETTLE_EVERY,
    };
    let manifest = take(&places, args, keyring.as_ref(), &settling)?;
    println!("backup    {}", args.directory.display());
    for store in &manifest.stores {
        println!("store     {} at schema {}", store.file, store.schema);
    }
    println!(
        "content   {} artifact(s), {} byte(s)",
        manifest.holds.artifacts, manifest.holds.artifact_bytes
    );
    if manifest.holds.restore_points {
        println!(
            "undo      restore points and {} content(s)",
            manifest.holds.restore_contents
        );
    }
    if manifest.holds.configuration {
        println!("config    the configuration directory");
    }
    if manifest.holds.credentials {
        println!(
            "secrets   credentials/, {} keyring entr(ies)",
            manifest.holds.keyring_entries
        );
    }
    for left in &manifest.left_out {
        println!("left out  {}: {}", left.what, left.why);
    }
    Ok(())
}

/// How a backup meets work its store's copy holds open on a folder
/// ([`SETTLE_WITHIN`]).
struct Settling<'a> {
    /// Whether a host holds the data directory now, which settles it.
    serving: &'a dyn Fn() -> bool,
    /// How long to wait for it, at most.
    within: std::time::Duration,
    /// How often to look.
    every: std::time::Duration,
}

/// Take a backup of `places` in `args.directory`, reading `keyring` for
/// credentials when asked, and return its manifest, written last. One
/// refused or failed once its directory is made leaves nothing behind: the
/// directory removed where it made it, the directories above it with it,
/// and emptied where it found it empty.
fn take(
    places: &Places,
    args: &BackupArgs,
    keyring: &dyn AccountKeyring,
    settling: &Settling<'_>,
) -> Result<Manifest, CliError> {
    let database = paths::database_path(&places.data);
    if !database.is_file() {
        return Err(failed(format!(
            "there is no store to back up at {}",
            database.display()
        )));
    }
    let out = &backup_directory(places, &args.directory)?;
    // The highest directory this backup makes, if it makes any.
    let made = out
        .ancestors()
        .take_while(|dir| std::fs::symlink_metadata(dir).is_err())
        .last()
        .map(Path::to_path_buf);
    prepare_directory(out)?;
    let taken = take_into(places, args, keyring, settling, out);
    if taken.is_err() {
        let _ = match &made {
            Some(made) => remove_any(made),
            None => std::fs::read_dir(out).map_err(io(out)).and_then(|entries| {
                entries
                    .flatten()
                    .try_for_each(|entry| remove_any(&entry.path()))
            }),
        };
    }
    taken
}

/// [`take`]'s work, into `out`, made and empty.
fn take_into(
    places: &Places,
    args: &BackupArgs,
    keyring: &dyn AccountKeyring,
    settling: &Settling<'_>,
    out: &Path,
) -> Result<Manifest, CliError> {
    let mut left_out = vec![
        LeftOut {
            what: "the managed Python and its environments".to_owned(),
            why: "made again where they are needed".to_owned(),
        },
        LeftOut {
            what: "the host's identity and the egress authority".to_owned(),
            why: "this machine's own, never moved".to_owned(),
        },
    ];
    let (stores, holds) = snapshot(places, args, out, settling)?;
    let mut holds = holds;
    if !args.with_restore_points {
        left_out.push(LeftOut {
            what: "undo's restore points".to_owned(),
            why: "--with-restore-points adds them; without, the backup's restore points read \
                  as expired"
                .to_owned(),
        });
    }
    if places
        .data
        .join(oath_runtime::program_agents::TASKS_DIRECTORY)
        .is_dir()
    {
        left_out.push(LeftOut {
            what: "agent programs' conversations".to_owned(),
            why: "each holds its project's text in the clear, for its task alone; what a program \
                  changed is in its change set, and one that was paused is given its task again"
                .to_owned(),
        });
    }

    // The evaluation store's own files beside its database.
    let eval = places.data.join(oath_runtime::eval::mining::EVAL_DIR);
    if eval.is_dir() {
        copy_tree_with(
            &eval,
            &out.join("eval"),
            &|relative| {
                let name = relative.to_string_lossy();
                name.starts_with(oath_store::eval::EVAL_DATABASE_FILE)
                    || relative.starts_with(copies::COPIES_DIR)
            },
            Links::Refuse,
        )?;
    }

    // The person's configuration directory.
    if let Some(config) = places.config.as_ref().filter(|c| c.is_dir()) {
        let skipped = copy_tree(config, &out.join("config"), &|_| false)?;
        note_skipped(&mut left_out, &skipped);
        holds.configuration = true;
    }

    if args.with_credentials {
        holds.credentials = true;
        holds.keyring_entries =
            credentials(places, &out.join("credentials"), keyring, &mut left_out)?;
    } else {
        left_out.push(LeftOut {
            what: "every token, key and keyring value".to_owned(),
            why: "--with-credentials adds them".to_owned(),
        });
    }

    let (_, taken_at) = now();
    let manifest = Manifest {
        format: MANIFEST_FORMAT,
        oath_version: env!("CARGO_PKG_VERSION").to_owned(),
        taken_at,
        stores,
        holds,
        left_out,
    };
    write_manifest(out, &manifest)?;
    Ok(manifest)
}

/// The directory a backup named `given` is written in, [`resolved`], so
/// what is judged is what is written: refused where it is a link, cannot
/// be resolved, or is or lies inside a directory oath keeps
/// ([`Places::kept`]).
fn backup_directory(places: &Places, given: &Path) -> Result<PathBuf, CliError> {
    if std::fs::symlink_metadata(given).is_ok_and(|found| found.file_type().is_symlink()) {
        return Err(failed(format!(
            "{} is a link; a backup is written to a directory of its own",
            given.display()
        )));
    }
    let out = resolved(given).ok_or_else(|| {
        failed(format!(
            "{} cannot be resolved to where a backup would be written; name a directory by a \
             path that is there",
            given.display()
        ))
    })?;
    for (what, kept, why) in places.kept() {
        if within(&out, kept) {
            return Err(failed(format!(
                "{} is inside {what} {}, and {why}; name a directory elsewhere",
                given.display(),
                kept.display()
            )));
        }
    }
    Ok(out)
}

/// Make `out` the backup's directory: one not there made, `0700`; one
/// there must be an empty directory, this user's, and is made `0700`.
fn prepare_directory(out: &Path) -> Result<(), CliError> {
    if let Ok(found) = std::fs::symlink_metadata(out) {
        if !found.is_dir() {
            return Err(failed(format!("{} is not a directory", out.display())));
        }
        if std::fs::read_dir(out).map_err(io(out))?.next().is_some() {
            return Err(failed(format!(
                "{} is not empty; a backup is written to a directory of its own",
                out.display()
            )));
        }
    }
    oath_store::paths::secure_root(out)?;
    Ok(())
}

/// The stores' copies and the content their catalogs name, placed whole:
/// taken again when content was removed before it was placed, and when the
/// state store's copy holds work open on a folder that a serving host
/// settles ([`settled`]).
fn snapshot(
    places: &Places,
    args: &BackupArgs,
    out: &Path,
    settling: &Settling<'_>,
) -> Result<(Vec<StoreEntry>, Holds), CliError> {
    let mut missing = Vec::new();
    let mut attempts = 0;
    let mut waiting = None;
    while attempts < ATTEMPTS {
        for leftover in ["state.db", "eval/eval.db", "artifacts", "restore"] {
            remove_any(&out.join(leftover))?;
        }
        let mut stores = Vec::new();
        let state = out.join("state.db");
        let schema = copies::copy_database(&paths::database_path(&places.data), &state, BUSY)?;
        stores.push(StoreEntry {
            name: "state".to_owned(),
            file: "state.db".to_owned(),
            schema,
        });
        let eval = places
            .data
            .join(oath_runtime::eval::mining::EVAL_DIR)
            .join(oath_store::eval::EVAL_DATABASE_FILE);
        if eval.is_file() {
            let target = out.join("eval");
            copies::private_dirs(&target)?;
            let file = format!("eval/{}", oath_store::eval::EVAL_DATABASE_FILE);
            let schema = copies::copy_database(&eval, &out.join(&file), BUSY)?;
            stores.push(StoreEntry {
                name: "eval".to_owned(),
                file,
                schema,
            });
        }
        // Judged on the copy itself, so what is kept is what was judged.
        let open = oath_store::doctor::open_folder_work(&state, BUSY)?;
        if !open.is_empty() {
            settled(places, settling, &open, &mut waiting)?;
            continue;
        }
        let has_restore = copies::has_restore_store(&state)?;
        if has_restore && !args.with_restore_points {
            // The open restore it would refuse is refused above.
            copies::leave_restore_store_out(&state)?;
        }
        // The stores are copied; no content placed and no manifest written.
        oath_core::failpoint!("backup.stores_copied");

        let mut holds = Holds::default();
        missing.clear();
        for content in copies::artifact_contents(&state)? {
            match copies::place_content(
                &content,
                &paths::artifact_root(&places.data),
                &out.join(paths::ARTIFACT_DIR),
                false,
            )? {
                Placed::Missing => missing.push(content),
                Placed::Linked | Placed::Copied => {
                    holds.artifacts += 1;
                    holds.artifact_bytes += size_of(&out.join(paths::ARTIFACT_DIR), &content);
                }
            }
        }
        if args.with_restore_points && has_restore {
            holds.restore_points = true;
            for content in copies::restore_contents(&state)? {
                match copies::place_content(
                    &content,
                    &paths::restore_root(&places.data),
                    &out.join(paths::RESTORE_DIR),
                    false,
                )? {
                    Placed::Missing => missing.push(content),
                    Placed::Linked | Placed::Copied => holds.restore_contents += 1,
                }
            }
        }
        if missing.is_empty() {
            return Ok((stores, holds));
        }
        attempts += 1;
    }
    Err(failed(format!(
        "{} content(s) the store's copy names could not be found, {ATTEMPTS} times: the store \
         kept changing, or lacks content `oath doctor` reports; try again, and if it persists \
         run `oath doctor`",
        missing.len()
    )))
}

fn size_of(root: &Path, content: &Content) -> u64 {
    std::fs::metadata(root.join(&content.relative)).map_or(0, |m| m.len())
}

/// Wait for `open`, the work a copy of the store holds open on a folder,
/// to settle, so the snapshot can be taken again: a store no host holds is
/// refused at once, saying to start one, whose recovery settles it; beside a
/// host, said once, the store is read every [`Settling::every`] until it holds
/// no such work, and refused, naming what is open, once `waiting`, the moment
/// the wait began, is [`Settling::within`] ago. A store the work settled in
/// returns, for the snapshot again.
fn settled(
    places: &Places,
    settling: &Settling<'_>,
    open: &[oath_store::doctor::OpenWork],
    waiting: &mut Option<std::time::Instant>,
) -> Result<(), CliError> {
    let what = |open: &[oath_store::doctor::OpenWork]| {
        open.iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join("; ")
    };
    let began = match *waiting {
        Some(began) => began,
        None if (settling.serving)() => {
            println!(
                "waiting   the store holds {}, which the host serving here settles: waiting \
                 at most {} s",
                what(open),
                settling.within.as_secs()
            );
            *waiting.insert(std::time::Instant::now())
        }
        None => {
            return Err(failed(format!(
                "the store holds work open on a folder, {}: a backup keeps none, since its \
                 restore would have the next start settle it against the folder as it is then; \
                 no host is running here, so start one (`oath daemon restart` starts one where \
                 none runs), whose recovery settles it, and back up then",
                what(open)
            )));
        }
    };
    let live = paths::database_path(&places.data);
    let mut still = open.to_vec();
    while !still.is_empty() {
        if began.elapsed() >= settling.within {
            return Err(failed(format!(
                "the store still holds work open on a folder after {} s beside the host serving \
                 here, {}: a backup keeps none; back up again once the host has settled it",
                settling.within.as_secs(),
                what(&still)
            )));
        }
        std::thread::sleep(settling.every);
        still = oath_store::doctor::open_folder_work(&live, BUSY)?;
    }
    Ok(())
}

fn remove_any(path: &Path) -> Result<(), CliError> {
    match std::fs::symlink_metadata(path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(io(path)(e)),
        Ok(found) if found.is_dir() => std::fs::remove_dir_all(path).map_err(io(path)),
        Ok(_) => std::fs::remove_file(path).map_err(io(path)),
    }
}

fn note_skipped(left_out: &mut Vec<LeftOut>, skipped: &[PathBuf]) {
    for path in skipped {
        left_out.push(LeftOut {
            what: path.display().to_string(),
            why: "not a file or a directory: a link is never followed".to_owned(),
        });
    }
}

/// Copy the tree at `from` to `to`, regular files `0600` and synced,
/// directories `0700`, leaving out every entry `skip` names by its path
/// below `from`; a link or anything but a file or a directory is never
/// followed or copied, and is returned.
fn copy_tree(
    from: &Path,
    to: &Path,
    skip: &dyn Fn(&Path) -> bool,
) -> Result<Vec<PathBuf>, CliError> {
    copy_tree_with(from, to, skip, Links::LeaveOut)
}

/// What a copied tree does with a link or anything but a file or a
/// directory it finds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Links {
    /// Leave it out and return it, for the person's own configuration.
    LeaveOut,
    /// Refuse the whole copy: a backup's own files and the data
    /// directory's hold none.
    Refuse,
}

/// [`copy_tree`], `links` saying what a link found does; the tree's root
/// itself is never a link.
fn copy_tree_with(
    from: &Path,
    to: &Path,
    skip: &dyn Fn(&Path) -> bool,
    links: Links,
) -> Result<Vec<PathBuf>, CliError> {
    refuse_links(from, Path::new(""))?;
    let mut skipped = Vec::new();
    copy_below(from, to, Path::new(""), skip, &mut skipped)?;
    if links == Links::Refuse
        && let Some(first) = skipped.first()
    {
        return Err(failed(format!(
            "{} is a link or not a regular file; nothing is read through a link",
            first.display()
        )));
    }
    Ok(skipped)
}

fn copy_below(
    from: &Path,
    to: &Path,
    relative: &Path,
    skip: &dyn Fn(&Path) -> bool,
    skipped: &mut Vec<PathBuf>,
) -> Result<(), CliError> {
    let source = from.join(relative);
    let target = to.join(relative);
    copies::private_dirs(&target)?;
    let mut entries: Vec<_> = std::fs::read_dir(&source)
        .map_err(io(&source))?
        .collect::<Result<_, _>>()
        .map_err(io(&source))?;
    entries.sort_by_key(std::fs::DirEntry::file_name);
    for entry in entries {
        let below = relative.join(entry.file_name());
        if skip(&below) {
            continue;
        }
        let kind = entry.file_type().map_err(io(&entry.path()))?;
        if kind.is_dir() {
            copy_below(from, to, &below, skip, skipped)?;
        } else if kind.is_file() {
            copy_file(&entry.path(), &to.join(&below))?;
        } else {
            skipped.push(from.join(&below));
        }
    }
    Ok(())
}

/// Copy one file, `0600`, synced; one at the target is replaced. The
/// source is read only where it is a regular file, never through a link.
fn copy_file(from: &Path, to: &Path) -> Result<(), CliError> {
    let bytes = read_regular(from)?;
    write_private(to, &bytes)
}

/// The bytes of the regular file at `path`, opened without following a
/// link: a link, or anything but a regular file, refused, so a backup
/// received from elsewhere can name nothing outside itself, and a backup
/// reads nothing a link in the data directory points at.
fn read_regular(path: &Path) -> Result<Vec<u8>, CliError> {
    use std::io::Read as _;
    let refused = || {
        failed(format!(
            "{} is a link or not a regular file; nothing is read through a link",
            path.display()
        ))
    };
    let nofollow = i32::try_from(rustix::fs::OFlags::NOFOLLOW.bits()).unwrap_or(0);
    let mut file = match std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(nofollow)
        .open(path)
    {
        Ok(file) => file,
        Err(e) if e.raw_os_error() == Some(rustix::io::Errno::LOOP.raw_os_error()) => {
            return Err(refused());
        }
        Err(e) => return Err(io(path)(e)),
    };
    if !file.metadata().map_err(io(path))?.is_file() {
        return Err(refused());
    }
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes).map_err(io(path))?;
    Ok(bytes)
}

/// Refuse `relative` below `root` where `root` or any component is a link:
/// the files of a backup, and the data directory's a backup copies, are
/// reached through real directories alone.
fn refuse_links(root: &Path, relative: &Path) -> Result<(), CliError> {
    let mut path = root.to_path_buf();
    let check = |path: &Path| match std::fs::symlink_metadata(path) {
        Ok(found) if found.file_type().is_symlink() => Err(failed(format!(
            "{} is a link; nothing is read through a link",
            path.display()
        ))),
        _ => Ok(()),
    };
    check(&path)?;
    for part in relative.components() {
        path.push(part);
        check(&path)?;
    }
    Ok(())
}

fn write_private(to: &Path, bytes: &[u8]) -> Result<(), CliError> {
    let _ = std::fs::remove_file(to);
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(to)
        .map_err(io(to))?;
    file.write_all(bytes)
        .and_then(|()| file.sync_all())
        .map_err(io(to))
}

/// A keyring entry's account as a file's name: its own where it is plain,
/// so a person can read which is which; refused otherwise.
fn entry_file_name(account: &str) -> Option<String> {
    let plain = !account.is_empty()
        && !account.starts_with('.')
        && account.len() <= 255
        && account
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':' | b'@'));
    plain.then(|| account.to_owned())
}

/// The state directory's credentials and every keyring entry under
/// [`KEYRING_SERVICE`], into `out`, `0700`, each file `0600`. Returns how
/// many keyring entries were read; what could not be read is left out and
/// said.
fn credentials(
    places: &Places,
    out: &Path,
    keyring: &dyn AccountKeyring,
    left_out: &mut Vec<LeftOut>,
) -> Result<u64, CliError> {
    oath_store::paths::secure_root(out)?;
    match &places.state {
        Some(state) => {
            for dir in CREDENTIAL_DIRS {
                let from = state.join(dir);
                if from.is_dir() {
                    copy_tree_with(
                        &from,
                        &out.join("state").join(dir),
                        &|relative| relative.extension().is_some_and(|e| e == "lock"),
                        Links::Refuse,
                    )?;
                }
            }
        }
        None => left_out.push(LeftOut {
            what: "the state directory's credentials".to_owned(),
            why: "no state directory: neither XDG_STATE_HOME nor HOME is set".to_owned(),
        }),
    }
    keyring_entries(keyring, &out.join("keyring"), left_out)
}

/// Each keyring entry under [`KEYRING_SERVICE`] read into a file of `dir`
/// named by its account; how many were read.
fn keyring_entries(
    keyring: &dyn AccountKeyring,
    dir: &Path,
    left_out: &mut Vec<LeftOut>,
) -> Result<u64, CliError> {
    let mut why_not = |why: String| {
        left_out.push(LeftOut {
            what: format!("the keyring's entries under service {KEYRING_SERVICE}"),
            why,
        });
    };
    if let Err(unreachable) = keyring.reachable() {
        why_not(format!("the keyring could not be reached ({unreachable})"));
        return Ok(0);
    }
    let accounts = match keyring.accounts(KEYRING_SERVICE) {
        Ok(accounts) => accounts,
        Err(error) => {
            why_not(format!("its entries could not be listed ({error})"));
            return Ok(0);
        }
    };
    oath_store::paths::secure_root(dir)?;
    let mut read = 0;
    for account in accounts {
        // Nor is its record's directory taken ([`CREDENTIAL_DIRS`]).
        if oath_runtime::first_run::is_given_access(&account) {
            left_out.push(LeftOut {
                what: format!("the keyring entry {KEYRING_SERVICE}/{account}"),
                why: "it is access a cloud identity was given, which runs out within a day \
                      and is given again"
                    .to_owned(),
            });
            continue;
        }
        let what = format!("the keyring entry {KEYRING_SERVICE}/{account}");
        let Some(name) = entry_file_name(&account) else {
            left_out.push(LeftOut {
                what,
                why: "its account is not a plain name".to_owned(),
            });
            continue;
        };
        match keyring.get(KEYRING_SERVICE, &account) {
            Ok(Some(material)) => {
                write_private(&dir.join(name), material.expose_to_send().as_bytes())?;
                read += 1;
            }
            Ok(None) => {}
            Err(error) => left_out.push(LeftOut {
                what,
                why: format!("it could not be read ({error})"),
            }),
        }
    }
    Ok(read)
}

/// Write the manifest, whole and last: to a temporary beside it, synced,
/// renamed, the directory synced.
fn write_manifest(out: &Path, manifest: &Manifest) -> Result<(), CliError> {
    let text = toml::to_string(manifest)
        .map_err(|e| failed(format!("the manifest could not be written: {e}")))?;
    let temporary = out.join(format!(".{MANIFEST_FILE}.tmp"));
    write_private(&temporary, text.as_bytes())?;
    let path = out.join(MANIFEST_FILE);
    std::fs::rename(&temporary, &path).map_err(io(&path))?;
    copies::sync_directory(out)?;
    Ok(())
}

// ---------------------------------------------------------------------------
// The restore.
// ---------------------------------------------------------------------------

/// A backup's manifest, read and judged restorable by this build.
///
/// # Errors
///
/// [`CliError::Backup`] for a backup with no manifest, one that cannot be
/// read, one of another format, and one whose store is at a schema newer
/// than this build's.
pub(crate) fn read_manifest(directory: &Path) -> Result<Manifest, CliError> {
    let path = directory.join(MANIFEST_FILE);
    let text = match read_regular(&path).map(String::from_utf8) {
        Ok(Ok(text)) => text,
        Ok(Err(e)) => return Err(failed(format!("{} cannot be read: {e}", path.display()))),
        Err(CliError::Io { source: e, .. }) if e.kind() == std::io::ErrorKind::NotFound => {
            return Err(failed(format!(
                "{} has no {MANIFEST_FILE}: a backup's manifest is written last, so this backup \
                 is incomplete and is not restored",
                directory.display()
            )));
        }
        Err(other) => return Err(other),
    };
    let manifest: Manifest = toml::from_str(&text)
        .map_err(|e| failed(format!("{} cannot be read: {e}", path.display())))?;
    if manifest.format != MANIFEST_FORMAT {
        return Err(failed(format!(
            "{} is of format {}, which this build does not know; restore it with the oath that \
             took it, {}",
            path.display(),
            manifest.format,
            manifest.oath_version
        )));
    }
    let mut named = std::collections::BTreeSet::new();
    for store in &manifest.stores {
        if !named.insert(store.name.as_str()) {
            return Err(failed(format!(
                "the backup names its {} store twice",
                store.name
            )));
        }
        let schema = match store.name.as_str() {
            "state" => oath_store::migration::Schema::Operational,
            "eval" => oath_store::migration::Schema::Evaluation,
            other => {
                return Err(failed(format!(
                    "the backup names a store {other:?} this build does not know"
                )));
            }
        };
        if store.schema > schema.target_version() {
            return Err(failed(format!(
                "the backup's {} is at schema {}, newer than this build's {}: it was taken by \
                 oath {}; restore it with that version or a later one",
                store.file,
                store.schema,
                schema.target_version(),
                manifest.oath_version
            )));
        }
        if store.file != store.name_file() {
            return Err(failed(format!(
                "the backup names its {} store at {:?}, not where a backup keeps it",
                store.name, store.file
            )));
        }
    }
    if !manifest.stores.iter().any(|s| s.name == "state") {
        return Err(failed("the backup holds no state.db"));
    }
    Ok(manifest)
}

impl StoreEntry {
    /// Where a backup keeps this store.
    fn name_file(&self) -> String {
        match self.name.as_str() {
            "eval" => format!("eval/{}", oath_store::eval::EVAL_DATABASE_FILE),
            _ => "state.db".to_owned(),
        }
    }
}

/// `oath restore <directory>`.
pub(crate) fn restore(cli: &Cli, args: &RestoreArgs) -> Result<(), CliError> {
    let places = Places::host(cli)?;
    let backup = &args.directory;
    let manifest = read_manifest(backup)?;
    let taken_at = taken_at(&manifest)?;
    if args.with_credentials && !manifest.holds.credentials {
        return Err(failed(
            "this backup holds no credentials: it was taken without --with-credentials",
        ));
    }
    if within(backup, &places.data) || within(&places.data, backup) {
        return Err(failed(format!(
            "the backup {} and the data directory {} overlap",
            backup.display(),
            places.data.display()
        )));
    }
    crate::refuse_if_a_daemon_is_serving(cli)?;
    oath_store::paths::secure_root(&places.data)?;
    // No host works here while the restore does. Taken as found, writing no
    // record of its own, so the record it finds can be cut once the restored
    // store is in place.
    if crate::HOST_LOCK.get().is_none() {
        let lock = oath_daemon::hold_host_lock_as_found(&places.data).map_err(CliError::Daemon)?;
        let _ = crate::HOST_LOCK.set(lock);
    }
    if crate::HOST_LOCK
        .get()
        .is_none_or(|lock| lock.record().is_some())
    {
        return Err(failed(
            "this command holds the data directory's lock as a host, and a restore is not run \
             beside one",
        ));
    }
    let (stamp, _) = now();
    let replaced = aside_path(&places.data, &stamp);
    let holds_data = REPLACED
        .iter()
        .any(|entry| places.data.join(entry).exists());
    if holds_data && !args.yes && !asked(&places.data, &replaced)? {
        println!("nothing was restored");
        return Ok(());
    }

    let staging = places.data.join(format!(".restore-{stamp}"));
    remove_any(&staging)?;
    oath_store::paths::secure_root(&staging)?;
    // Staged whole, then migrated and recorded where it is staged: every way
    // staging, migrating or recording can fail fails before the data directory
    // changes. What fails after the renames, doctor's check and the
    // credentials, says where what was replaced is.
    let migrated = stage(backup, &manifest, &staging, args.with_credentials)
        .and_then(|()| record_restore(&staging, &manifest, taken_at, args.with_credentials));
    let migrated = match migrated {
        Ok(migrated) => migrated,
        Err(error) => {
            let _ = remove_any(&staging);
            return Err(error);
        }
    };

    // What it replaces, moved aside whole; then what was staged, into place.
    let config = places.config.as_ref();
    let replaced_config =
        config.filter(|c| manifest.holds.configuration && std::fs::symlink_metadata(c).is_ok());
    let replacing: Vec<&str> = REPLACED
        .iter()
        .copied()
        .filter(|entry| std::fs::symlink_metadata(places.data.join(entry)).is_ok())
        .collect();
    // Staged, migrated and recorded, nothing of the data directory moved
    // yet.
    oath_core::failpoint!("restore.renaming");
    if !replacing.is_empty() || replaced_config.is_some() {
        // What it keeps holds the store: its user's alone.
        copies::private_dirs(&replaced)?;
    }
    let mut moved = Vec::new();
    for entry in replacing {
        move_tree(&places.data.join(entry), &replaced.join(entry))?;
        moved.push(entry.to_owned());
    }
    if let Some(config) = replaced_config {
        move_tree(config, &replaced.join("config"))?;
        moved.push("the configuration directory".to_owned());
    }
    // Said as soon as it is so, so a restore that fails from here on has
    // told the person where what it replaced is.
    if !moved.is_empty() {
        println!(
            "replaced  {} moved to {}",
            moved.join(", "),
            replaced.display()
        );
    }
    let aside = if moved.is_empty() {
        String::new()
    } else {
        format!("; what it replaced is at {}", replaced.display())
    };
    // The store's write-ahead files with it, should a connection have
    // left them: the store is the three together.
    for entry in [
        "state.db",
        "state.db-wal",
        "state.db-shm",
        "artifacts",
        "restore",
        "eval",
    ] {
        let from = staging.join(entry);
        if from.exists() {
            std::fs::rename(&from, places.data.join(entry)).map_err(io(&from))?;
        }
    }
    copies::sync_directory(&places.data)?;
    if manifest.holds.configuration
        && let Some(config) = config
    {
        if let Some(parent) = config.parent() {
            std::fs::create_dir_all(parent).map_err(io(parent))?;
        }
        move_tree(&staging.join("config"), config)?;
    }
    oath_core::failpoint!("restore.recorded");
    // The record of the host before, cut while the lock is held: the next host
    // reads none, and judges the host that ran the restored turns by the
    // restored store's events alone.
    if let Some(lock) = crate::HOST_LOCK.get() {
        lock.clear_found().map_err(|e| {
            failed(format!(
                "the restored store is in place, and the host lock's record of the host \
                 before could not be cleared: {e}"
            ))
        })?;
    }
    // The copy taken before the staged store's migration, kept where the
    // store's copies are.
    let copy = match migrated.as_ref().and_then(|m| m.copy.as_ref()) {
        Some(copy) => Some(keep_copy(&copy.path, &places.data)?),
        None => None,
    };
    println!(
        "restored  {} into {}",
        backup.display(),
        places.data.display()
    );

    let mut failures = 0;
    if args.with_credentials {
        failures = restore_credentials(
            &places,
            &staging.join("credentials"),
            &replaced,
            oath_runtime::first_run::keyring().as_ref(),
        )?;
    } else if manifest.holds.credentials {
        println!(
            "secrets   the backup holds credentials, not restored: --with-credentials restores them"
        );
    }

    remove_any(&staging)?;

    if let Some(migrated) = &migrated {
        println!(
            "migrated  the store moved from schema {} to {}{}",
            migrated.from,
            migrated.to,
            migrated
                .copy
                .as_ref()
                .zip(copy.as_ref())
                .map(|(c, kept)| format!("; a copy at {} is at {}", c.from, kept.display()))
                .unwrap_or_default()
        );
    }
    // Doctor's store check of what was restored, in place: it judges the
    // data directory's own parts beside the store, the managed Python and
    // the environments a backup leaves out, which the staging directory
    // does not hold (the unit's judgment).
    let defects = crate::doctor::check_restored(&places.data)?;
    if defects > 0 {
        return Err(failed(format!(
            "the restored store is in place and has {defects} defect(s), listed above, to see to \
             before you start a host{aside}"
        )));
    }
    if failures > 0 {
        return Err(failed(format!(
            "the restored store is in place, and {failures} credential(s) could not be restored, \
             listed above{aside}"
        )));
    }
    Ok(())
}

/// When the backup was taken, which a restored store's holds name: a manifest
/// whose time is not one is refused, never recorded as a guess.
fn taken_at(manifest: &Manifest) -> Result<oath_core::time::Timestamp, CliError> {
    oath_core::time::Timestamp::parse_rfc3339(&manifest.taken_at).map_err(|e| {
        failed(format!(
            "the backup's manifest says it was taken at {:?}, which cannot be read: {e}",
            manifest.taken_at
        ))
    })
}

/// Migrate the staged stores where they are behind this build and record
/// the restore on the state store: `store.restored` on the system stream,
/// naming the backup by its manifest. Each store's copy before its migration is
/// taken in the staging directory, the state store's at `<staging>/backups/`
/// and the evaluation store's in its own directory, which moves into place
/// whole. Returns what the state store's opening migrated.
fn record_restore(
    staging: &Path,
    manifest: &Manifest,
    taken_at: oath_core::time::Timestamp,
    with_credentials: bool,
) -> Result<Option<oath_store::migration::Migrated>, CliError> {
    use oath_core::event::{DomainEvent, NewEvent, StoreRestored, StreamRef};
    let schema = manifest
        .stores
        .iter()
        .find(|store| store.name == "state")
        .map_or(0, |store| store.schema);
    let db = std::sync::Arc::new(oath_store::Database::open(
        oath_store::DatabaseConfig::new(paths::database_path(staging)),
    )?);
    let migrated = db.migrated().cloned();
    let clock = oath_runtime::host_clock();
    let writer = oath_store::EventWriter::new(std::sync::Arc::clone(&db), clock.clone(), 1);
    writer.commit(
        NewEvent::builder(
            StreamRef::system(),
            clock.now(),
            DomainEvent::StoreRestored(StoreRestored::new(
                taken_at,
                &manifest.oath_version,
                schema,
                with_credentials,
            )),
        )
        .build(),
        Vec::new(),
    )?;
    drop(writer);
    drop(db);
    let eval = staging.join(oath_runtime::eval::mining::EVAL_DIR);
    if eval.join(oath_store::eval::EVAL_DATABASE_FILE).is_file() {
        drop(oath_store::eval::EvalStore::open(&eval)?);
    }
    Ok(migrated)
}

/// Move the copy a staged store's migration took into the data
/// directory's own copies, `<data>/backups/`, never over one there.
/// Returns where it is kept.
fn keep_copy(copy: &Path, data: &Path) -> Result<PathBuf, CliError> {
    let copies_dir = data.join(oath_store::backup::COPIES_DIR);
    oath_store::paths::make_root(&copies_dir)?;
    let name = copy
        .file_name()
        .ok_or_else(|| failed(format!("{} names no file", copy.display())))?;
    let kept = copies_dir.join(name);
    if std::fs::symlink_metadata(&kept).is_ok() {
        return Err(failed(format!(
            "the copy taken before the restored store's migration is not kept: {} is there",
            kept.display()
        )));
    }
    std::fs::rename(copy, &kept).map_err(io(copy))?;
    copies::sync_directory(&copies_dir)?;
    Ok(kept)
}

/// `<data>.replaced-<time>`, numbered where one of that second is there.
fn aside_path(data: &Path, stamp: &str) -> PathBuf {
    let name = data
        .file_name()
        .map_or_else(|| "data".to_owned(), |n| n.to_string_lossy().into_owned());
    let mut n = 0;
    loop {
        let suffix = if n == 0 {
            String::new()
        } else {
            format!("-{n}")
        };
        let path = data.with_file_name(format!("{name}.replaced-{stamp}{suffix}"));
        if std::fs::symlink_metadata(&path).is_err() {
            return path;
        }
        n += 1;
    }
}

/// Ask whether to replace what the data directory holds, reading the
/// answer from standard input; anything but yes declines.
fn asked(data: &Path, replaced: &Path) -> Result<bool, CliError> {
    print!(
        "{} holds a store; restoring replaces it, moving what it replaces to {}. Restore? [y/N] ",
        data.display(),
        replaced.display()
    );
    let _ = std::io::stdout().flush();
    let mut line = String::new();
    std::io::stdin()
        .lock()
        .read_line(&mut line)
        .map_err(|source| CliError::Io {
            what: "the terminal".to_owned(),
            source,
        })?;
    Ok(matches!(
        line.trim().to_ascii_lowercase().as_str(),
        "y" | "yes"
    ))
}

/// Put the backup together in `staging`: each store copied and checked
/// whole, each content its catalog names placed and checked against its
/// digest; nothing of the data directory touched.
fn stage(
    backup: &Path,
    manifest: &Manifest,
    staging: &Path,
    credentials: bool,
) -> Result<(), CliError> {
    // The configuration and, when asked, the credentials, staged too, so a
    // link among them refuses the restore before anything is moved.
    if manifest.holds.configuration {
        copy_tree_with(
            &backup.join("config"),
            &staging.join("config"),
            &|_| false,
            Links::Refuse,
        )?;
    }
    if credentials {
        copy_tree_with(
            &backup.join("credentials"),
            &staging.join("credentials"),
            &|_| false,
            Links::Refuse,
        )?;
    }
    for store in &manifest.stores {
        let from = backup.join(&store.file);
        refuse_links(backup, Path::new(&store.file))?;
        let to = staging.join(&store.file);
        if let Some(parent) = to.parent() {
            copies::private_dirs(parent)?;
        }
        copy_file(&from, &to)?;
        let schema = copies::check_whole(&to).map_err(|error| {
            failed(format!("the backup's {} is not whole: {error}", store.file))
        })?;
        if schema != store.schema {
            return Err(failed(format!(
                "the backup's {} is at schema {schema}, where its manifest says {}",
                store.file, store.schema
            )));
        }
    }
    // The evaluation store's own files beside its database.
    let eval = backup.join("eval");
    if eval.is_dir() {
        copy_tree_with(
            &eval,
            &staging.join("eval"),
            &|relative| {
                relative
                    .to_string_lossy()
                    .starts_with(oath_store::eval::EVAL_DATABASE_FILE)
            },
            Links::Refuse,
        )?;
    }
    let state = staging.join("state.db");
    let mut lacking = 0;
    for content in copies::artifact_contents(&state)? {
        if copies::place_content(
            &content,
            &backup.join(paths::ARTIFACT_DIR),
            &staging.join(paths::ARTIFACT_DIR),
            true,
        )? == Placed::Missing
        {
            lacking += 1;
        }
    }
    if manifest.holds.restore_points {
        for content in copies::restore_contents(&state)? {
            if copies::place_content(
                &content,
                &backup.join(paths::RESTORE_DIR),
                &staging.join(paths::RESTORE_DIR),
                true,
            )? == Placed::Missing
            {
                lacking += 1;
            }
        }
    }
    if lacking > 0 {
        return Err(failed(format!(
            "the backup lacks {lacking} content(s) its store names, and is not restored"
        )));
    }
    Ok(())
}

/// Move `from` to `to`: renamed, or on another filesystem copied and then
/// removed.
fn move_tree(from: &Path, to: &Path) -> Result<(), CliError> {
    match std::fs::rename(from, to) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::CrossesDevices => {
            if std::fs::symlink_metadata(from).map_err(io(from))?.is_dir() {
                copy_tree(from, to, &|_| false)?;
            } else {
                copy_file(from, to)?;
            }
            remove_any(from)
        }
        Err(error) => Err(io(from)(error)),
    }
}

/// The backup's credentials put back: the state directory's, what they
/// replace moved to `replaced`, and each keyring entry kept again. Returns
/// how many could not be.
fn restore_credentials(
    places: &Places,
    from: &Path,
    replaced: &Path,
    keyring: &dyn AccountKeyring,
) -> Result<usize, CliError> {
    let state = places.state.as_ref().ok_or_else(|| {
        failed(
            "no state directory to restore credentials to: neither XDG_STATE_HOME nor HOME is set",
        )
    })?;
    oath_store::paths::secure_root(state)?;
    for dir in CREDENTIAL_DIRS {
        let source = from.join("state").join(dir);
        if !source.is_dir() {
            continue;
        }
        let target = state.join(dir);
        if std::fs::symlink_metadata(&target).is_ok() {
            let aside = replaced.join("credentials");
            copies::private_dirs(&aside)?;
            move_tree(&target, &aside.join(dir))?;
        }
        copy_tree_with(&source, &target, &|_| false, Links::Refuse)?;
        println!("secrets   {} restored", target.display());
    }
    let mut failures = 0;
    let keyring_dir = from.join("keyring");
    if keyring_dir.is_dir() {
        let reachable = keyring.reachable();
        let mut files: Vec<_> = std::fs::read_dir(&keyring_dir)
            .map_err(io(&keyring_dir))?
            .collect::<Result<_, _>>()
            .map_err(io(&keyring_dir))?;
        files.sort_by_key(std::fs::DirEntry::file_name);
        for file in files {
            let account = file.file_name().to_string_lossy().into_owned();
            let restored = match (&reachable, entry_file_name(&account)) {
                (Err(why), _) => Err(format!("the keyring could not be reached ({why})")),
                (Ok(()), None) => Err("its account is not a plain name".to_owned()),
                (Ok(()), Some(_)) => read_regular(&file.path())
                    .map_err(|e| e.to_string())
                    .and_then(|bytes| String::from_utf8(bytes).map_err(|e| e.to_string()))
                    .and_then(|material| {
                        keyring.set(KEYRING_SERVICE, &account, &Secret::new(material))
                    }),
            };
            match restored {
                Ok(()) => println!("secrets   keyring entry {KEYRING_SERVICE}/{account} restored"),
                Err(why) => {
                    failures += 1;
                    println!(
                        "secrets   keyring entry {KEYRING_SERVICE}/{account} not restored: {why}"
                    );
                }
            }
        }
    }
    Ok(failures)
}

// ---------------------------------------------------------------------------
// `oath status`'s line.
// ---------------------------------------------------------------------------

/// What `oath status` says of the copies taken before migrations: for each
/// store whose latest copy is at a schema below the store's now, "the store
/// moved from schema 44 to 45; a copy at 44 is at …".
pub(crate) fn status_lines(data: &Path) -> Vec<String> {
    let eval = data.join(oath_runtime::eval::mining::EVAL_DIR);
    let stores = [
        (
            "store",
            data.to_path_buf(),
            "state",
            paths::database_path(data),
        ),
        (
            "eval",
            eval.clone(),
            "eval",
            eval.join(oath_store::eval::EVAL_DATABASE_FILE),
        ),
    ];
    let mut lines = Vec::new();
    for (label, dir, stem, database) in stores {
        let Ok(found) = copies::migration_copies(&dir.join(copies::COPIES_DIR), stem) else {
            continue;
        };
        let Some(latest) = found.last() else {
            continue;
        };
        let Ok(now) = copies::version_of(&database) else {
            continue;
        };
        if now > latest.from {
            lines.push(format!(
                "{label:<10}moved from schema {} to {now}; a copy at {} is at {}",
                latest.from,
                latest.from,
                latest.path.display()
            ));
        }
    }
    lines
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;
    use std::sync::Mutex;

    /// A keyring in memory that may refuse to be reached or listed.
    #[derive(Debug, Default)]
    struct Memory {
        entries: Mutex<BTreeMap<(String, String), String>>,
        unreachable: bool,
    }

    impl oath_runtime::first_run::Keyring for Memory {
        fn get(&self, service: &str, account: &str) -> Result<Option<Secret>, String> {
            Ok(self
                .entries
                .lock()
                .unwrap()
                .get(&(service.to_owned(), account.to_owned()))
                .cloned()
                .map(Secret::new))
        }

        fn reachable(&self) -> Result<(), String> {
            if self.unreachable {
                Err("no session bus".to_owned())
            } else {
                Ok(())
            }
        }
    }

    impl AccountKeyring for Memory {
        fn set(&self, service: &str, account: &str, material: &Secret) -> Result<(), String> {
            self.entries.lock().unwrap().insert(
                (service.to_owned(), account.to_owned()),
                material.expose_to_send().to_owned(),
            );
            Ok(())
        }

        fn delete(&self, service: &str, account: &str) -> Result<(), String> {
            self.entries
                .lock()
                .unwrap()
                .remove(&(service.to_owned(), account.to_owned()));
            Ok(())
        }

        fn accounts(&self, service: &str) -> Result<Vec<String>, String> {
            Ok(self
                .entries
                .lock()
                .unwrap()
                .keys()
                .filter(|(of, _)| of == service)
                .map(|(_, account)| account.clone())
                .collect())
        }
    }

    fn mode(path: &Path) -> u32 {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::metadata(path).unwrap().permissions().mode() & 0o7777
    }

    // With credentials, each keyring entry under service `oath` is read into a
    // file of its own, `0600` in a `0700` directory, and another service's
    // never; an entry whose account is not a plain name, access a cloud
    // identity was given, which runs out within a day, and a keyring that
    // cannot be reached are left out and said.
    #[test]
    fn a_backup_with_credentials_reads_every_keyring_entry_under_oath_and_no_other() {
        let keyring = Memory::default();
        keyring
            .set(
                KEYRING_SERVICE,
                "anthropic",
                &Secret::new("sk-ant-one".into()),
            )
            .unwrap();
        keyring
            .set(
                KEYRING_SERVICE,
                "chatgpt:work",
                &Secret::new("{\"t\":1}".into()),
            )
            .unwrap();
        keyring
            .set(KEYRING_SERVICE, "../escape", &Secret::new("x".into()))
            .unwrap();
        keyring
            .set("another", "anthropic", &Secret::new("not ours".into()))
            .unwrap();
        let given = "workload:0123456789abcdef0123456789abcdef";
        keyring
            .set(KEYRING_SERVICE, given, &Secret::new("for an hour".into()))
            .unwrap();
        let dir = tempfile::tempdir().unwrap();
        let out = dir.path().join("keyring");
        let mut left_out = Vec::new();
        let read = keyring_entries(&keyring, &out, &mut left_out).unwrap();
        assert_eq!(read, 2);
        assert_eq!(mode(&out), 0o700);
        assert_eq!(
            std::fs::read_to_string(out.join("anthropic")).unwrap(),
            "sk-ant-one"
        );
        assert_eq!(mode(&out.join("anthropic")), 0o600);
        assert_eq!(
            std::fs::read_to_string(out.join("chatgpt:work")).unwrap(),
            "{\"t\":1}"
        );
        let names: Vec<_> = std::fs::read_dir(&out)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(names.len(), 2, "{names:?}");
        assert!(
            left_out.iter().any(|l| l.what.contains("../escape")),
            "{left_out:?}"
        );
        assert!(
            left_out
                .iter()
                .any(|l| l.what.contains(given) && l.why.contains("given again")),
            "{left_out:?}"
        );

        let unreachable = Memory {
            unreachable: true,
            ..Memory::default()
        };
        let mut left_out = Vec::new();
        let out = dir.path().join("none");
        assert_eq!(
            keyring_entries(&unreachable, &out, &mut left_out).unwrap(),
            0
        );
        assert!(!out.exists(), "nothing written");
        assert!(
            left_out[0].why.contains("could not be reached"),
            "{left_out:?}"
        );
    }

    // A restore with credentials keeps each entry the backup read back in the
    // keyring under service `oath`, and one it cannot keep is counted and said,
    // never dropped in silence.
    #[test]
    fn restored_keyring_entries_are_kept_again_and_one_not_kept_is_counted() {
        let dir = tempfile::tempdir().unwrap();
        let from = dir.path().join("credentials");
        std::fs::create_dir_all(from.join("keyring")).unwrap();
        std::fs::write(from.join("keyring").join("anthropic"), "sk-ant-one").unwrap();
        let places = Places {
            data: dir.path().join("data"),
            config: None,
            state: Some(dir.path().join("state")),
            runtime: None,
            cache: None,
        };
        let keyring = Memory::default();
        let failures =
            restore_credentials(&places, &from, &dir.path().join("aside"), &keyring).unwrap();
        assert_eq!(failures, 0);
        assert_eq!(
            keyring
                .entries
                .lock()
                .unwrap()
                .get(&(KEYRING_SERVICE.to_owned(), "anthropic".to_owned()))
                .map(String::as_str),
            Some("sk-ant-one")
        );
        let unreachable = Memory {
            unreachable: true,
            ..Memory::default()
        };
        assert_eq!(
            restore_credentials(&places, &from, &dir.path().join("aside"), &unreachable).unwrap(),
            1
        );
    }

    // A manifest is the restore's gate: one of another format or a store newer
    // than this build's is refused, and one naming a store outside where a
    // backup keeps it.
    #[test]
    fn a_manifest_this_build_cannot_restore_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let good = Manifest {
            format: MANIFEST_FORMAT,
            oath_version: "0.0.0".to_owned(),
            taken_at: "2026-11-10T00:00:00Z".to_owned(),
            stores: vec![StoreEntry {
                name: "state".to_owned(),
                file: "state.db".to_owned(),
                schema: oath_store::migration::target_version(),
            }],
            holds: Holds::default(),
            left_out: Vec::new(),
        };
        let write = |manifest: &Manifest| {
            std::fs::write(
                dir.path().join(MANIFEST_FILE),
                toml::to_string(manifest).unwrap(),
            )
            .unwrap();
        };
        write(&good);
        assert_eq!(read_manifest(dir.path()).unwrap(), good);
        let mut newer = good.clone();
        newer.stores[0].schema += 1;
        let mut format = good.clone();
        format.format += 1;
        let mut elsewhere = good.clone();
        elsewhere.stores[0].file = "../state.db".to_owned();
        let mut other = good.clone();
        other.stores[0].file = "other.db".to_owned();
        let mut twice = good.clone();
        twice.stores.push(twice.stores[0].clone());
        let mut none = good.clone();
        none.stores.clear();
        for (bad, says) in [
            (newer, "newer than this build's"),
            (format, "does not know"),
            (elsewhere, "not where a backup keeps it"),
            (other, "not where a backup keeps it"),
            (twice, "names its state store twice"),
            (none, "holds no state.db"),
        ] {
            write(&bad);
            let refused = read_manifest(dir.path()).unwrap_err().to_string();
            assert!(refused.contains(says), "{refused}");
        }
        std::fs::remove_file(dir.path().join(MANIFEST_FILE)).unwrap();
        assert!(
            read_manifest(dir.path())
                .unwrap_err()
                .to_string()
                .contains("incomplete")
        );
        // The time a restore's holds name is the manifest's, and one that is
        // not a time is refused, never guessed.
        assert_eq!(
            taken_at(&good).unwrap(),
            oath_core::time::Timestamp::parse_rfc3339("2026-11-10T00:00:00Z").unwrap()
        );
        let unreadable = Manifest {
            taken_at: "last tuesday".to_owned(),
            ..good
        };
        assert!(
            taken_at(&unreadable)
                .unwrap_err()
                .to_string()
                .contains("which cannot be read")
        );
    }

    // The copy a staged store's migration took is moved into the data
    // directory's copies, and never over a copy of the same name there, which
    // stays as it was.
    #[test]
    fn a_staged_migrations_copy_is_kept_beside_the_stores_copies_and_never_over_one() {
        let dir = tempfile::tempdir().unwrap();
        let data = dir.path().join("data");
        let staged = dir.path().join("staged");
        std::fs::create_dir_all(&staged).unwrap();
        let copy = staged.join("state-44-20261111T000000Z.db");
        std::fs::write(&copy, b"the staged copy").unwrap();
        let kept = keep_copy(&copy, &data).unwrap();
        assert_eq!(
            kept,
            data.join(oath_store::backup::COPIES_DIR)
                .join("state-44-20261111T000000Z.db")
        );
        assert_eq!(std::fs::read(&kept).unwrap(), b"the staged copy");
        assert!(!copy.exists());

        std::fs::write(&copy, b"another copy").unwrap();
        let refused = keep_copy(&copy, &data).unwrap_err().to_string();
        assert!(refused.contains("is not kept"), "{refused}");
        assert_eq!(std::fs::read(&kept).unwrap(), b"the staged copy");
        assert!(copy.exists());
    }

    // Sweep (security-2): a path not there yet is judged where it will be
    // written: through a link among the directories that are there, and with a
    // `..` after a name not there taking that name back, so neither hides the
    // data directory; one that is there but cannot be resolved, a dangling
    // link, is judged within.
    #[test]
    fn a_path_not_there_yet_is_judged_where_it_will_be_written() {
        let dir = tempfile::tempdir().unwrap();
        let top = dir.path().canonicalize().unwrap();
        let data = top.join("data");
        std::fs::create_dir_all(&data).unwrap();
        std::os::unix::fs::symlink(&data, top.join("link")).unwrap();
        std::os::unix::fs::symlink(top.join("gone"), top.join("dangling")).unwrap();

        assert_eq!(resolved(&top.join("link/snap")), Some(data.join("snap")));
        assert!(within(&top.join("link/snap"), &data));
        assert_eq!(
            resolved(&top.join("nowhere/../data/./snap")),
            Some(data.join("snap"))
        );
        assert!(within(&top.join("nowhere/../link/a/../snap"), &data));
        assert!(!within(&top.join("data/../elsewhere"), &data));
        assert_eq!(resolved(&top.join("dangling/snap")), None);
        assert!(within(&top.join("dangling/snap"), &data));
        assert!(!top.join("nowhere").exists());
    }

    /// Work a host leaves open on a folder, as a store holds it.
    #[derive(Debug, Clone, Copy)]
    enum Open {
        /// A publish journal still `OPEN`.
        Publish,
        /// An undo restore still `OPEN`.
        Restore,
    }

    /// A store at this build's schema in `data`, holding `open` as a host
    /// stopped mid-publish or mid-restore leaves it, its row written beneath
    /// the repositories and its references unchecked: a backup judges the
    /// journal's state alone. Returns the journal's id.
    fn a_store_holding(data: &Path, open: Open) -> String {
        use oath_core::ids as id;
        std::fs::create_dir_all(data).unwrap();
        let database = paths::database_path(data);
        drop(oath_store::Database::open(oath_store::DatabaseConfig::new(&database)).unwrap());
        let connection = rusqlite::Connection::open(&database).unwrap();
        connection
            .pragma_update(None, "foreign_keys", "OFF")
            .unwrap();
        let now = oath_core::time::SystemClock.now().to_rfc3339();
        match open {
            Open::Publish => {
                let journal = id::PublishJournalId::generate().to_string();
                connection
                    .execute(
                        "INSERT INTO publish_journals (id, changeset_id, target_workspace_id, \
                         operation_id, status, started_at) VALUES (?1, ?2, ?3, ?4, 'OPEN', ?5)",
                        rusqlite::params![
                            journal,
                            id::ChangeSetId::generate().to_string(),
                            id::WorkspaceId::generate().to_string(),
                            id::OperationId::generate().to_string(),
                            now
                        ],
                    )
                    .unwrap();
                journal
            }
            Open::Restore => {
                let restore = id::RestoreId::generate().to_string();
                connection
                    .execute(
                        "INSERT INTO restore_journals (id, session_id, workspace_id, requested_by, \
                         target, target_turn_id, plan_digest, plan_artifact_id, checkpoint_id, \
                         fork_session_id, status, started_at) VALUES (?1, ?2, ?3, ?4, 'TURN', ?5, \
                         'plan', ?6, ?7, ?8, 'OPEN', ?9)",
                        rusqlite::params![
                            restore,
                            id::SessionId::generate().to_string(),
                            id::WorkspaceId::generate().to_string(),
                            id::PrincipalId::generate().to_string(),
                            id::TurnId::generate().to_string(),
                            id::ArtifactId::generate().to_string(),
                            id::CheckpointId::generate().to_string(),
                            id::SessionId::generate().to_string(),
                            now
                        ],
                    )
                    .unwrap();
                restore
            }
        }
    }

    /// `open`'s journal in the store at `data` settled, as a host settles it.
    fn settle(data: &Path, open: Open) {
        let connection = rusqlite::Connection::open(paths::database_path(data)).unwrap();
        connection
            .busy_timeout(std::time::Duration::from_secs(10))
            .unwrap();
        let now = oath_core::time::SystemClock.now().to_rfc3339();
        let table = match open {
            Open::Publish => "publish_journals",
            Open::Restore => "restore_journals",
        };
        connection
            .execute(
                &format!("UPDATE {table} SET status = 'COMPLETED', ended_at = ?1"),
                [now],
            )
            .unwrap();
    }

    fn places_at(dir: &Path) -> Places {
        Places {
            data: dir.join("data"),
            config: None,
            state: None,
            runtime: None,
            cache: None,
        }
    }

    fn backup_into(out: &Path, with_restore_points: bool) -> BackupArgs {
        BackupArgs {
            directory: out.to_path_buf(),
            with_credentials: false,
            with_restore_points,
        }
    }

    // A store no host holds that has a publish or an undo restore open is not
    // backed up, with restore points or without: the backup says to start a
    // host, whose recovery settles it, and leaves nothing behind, neither a
    // directory it made nor anything in one it found empty.
    #[test]
    fn a_stopped_hosts_store_with_work_open_on_a_folder_is_refused_and_leaves_nothing() {
        for open in [Open::Publish, Open::Restore] {
            for with_restore_points in [false, true] {
                let dir = tempfile::tempdir().unwrap();
                let places = places_at(dir.path());
                let journal = a_store_holding(&places.data, open);
                let stopped = Settling {
                    serving: &|| false,
                    within: SETTLE_WITHIN,
                    every: SETTLE_EVERY,
                };
                let out = dir.path().join("made/backup");
                let refused = take(
                    &places,
                    &backup_into(&out, with_restore_points),
                    &Memory::default(),
                    &stopped,
                )
                .unwrap_err()
                .to_string();
                assert!(refused.contains(&journal), "{open:?}: {refused}");
                assert!(
                    refused.contains("no host is running here, so start one"),
                    "{refused}"
                );
                // (`restore-doc-2`): the refusal named `oath daemon start`,
                // which oath has never had; the command it names is one a
                // person can run.
                let named: Vec<&str> = refused
                    .split('`')
                    .skip(1)
                    .step_by(2)
                    .filter(|span| span.starts_with("oath "))
                    .collect();
                assert!(!named.is_empty(), "it names a command: {refused}");
                for command in named {
                    <crate::Cli as clap::Parser>::try_parse_from(command.split_whitespace())
                        .unwrap_or_else(|e| panic!("`{command}` is not a command: {e}"));
                }
                assert!(!dir.path().join("made").exists(), "{open:?}: nothing left");

                let found = dir.path().join("empty");
                std::fs::create_dir(&found).unwrap();
                take(
                    &places,
                    &backup_into(&found, with_restore_points),
                    &Memory::default(),
                    &stopped,
                )
                .unwrap_err();
                assert_eq!(std::fs::read_dir(&found).unwrap().count(), 0, "{open:?}");
            }
        }
    }

    // Beside a host serving the store, a backup whose copy holds a publish or
    // an undo restore open waits for it to settle and takes its snapshot again,
    // so what it keeps holds none.
    #[test]
    fn a_backup_beside_a_host_takes_its_snapshot_again_once_the_open_work_settles() {
        for open in [Open::Publish, Open::Restore] {
            let dir = tempfile::tempdir().unwrap();
            let places = places_at(dir.path());
            a_store_holding(&places.data, open);
            let data = places.data.clone();
            let host = std::thread::spawn(move || {
                std::thread::sleep(std::time::Duration::from_millis(200));
                settle(&data, open);
            });
            let serving = Settling {
                serving: &|| true,
                within: std::time::Duration::from_secs(30),
                every: std::time::Duration::from_millis(20),
            };
            let out = dir.path().join("backup");
            let manifest = take(
                &places,
                &backup_into(&out, true),
                &Memory::default(),
                &serving,
            )
            .unwrap();
            host.join().unwrap();
            assert_eq!(manifest.stores[0].file, "state.db");
            assert!(
                oath_store::doctor::open_folder_work(&out.join("state.db"), BUSY)
                    .unwrap()
                    .is_empty(),
                "{open:?}: the backup holds nothing open"
            );
            assert!(out.join(MANIFEST_FILE).is_file());
        }
    }

    // Work open beside a serving host that does not settle within the bound
    // refuses the backup, naming what is open, and the refused backup leaves
    // nothing behind.
    #[test]
    fn a_backup_beside_a_host_whose_open_work_does_not_settle_is_refused_naming_it() {
        for open in [Open::Publish, Open::Restore] {
            let dir = tempfile::tempdir().unwrap();
            let places = places_at(dir.path());
            let journal = a_store_holding(&places.data, open);
            let serving = Settling {
                serving: &|| true,
                within: std::time::Duration::from_millis(300),
                every: std::time::Duration::from_millis(20),
            };
            let out = dir.path().join("backup");
            let began = std::time::Instant::now();
            let refused = take(
                &places,
                &backup_into(&out, false),
                &Memory::default(),
                &serving,
            )
            .unwrap_err()
            .to_string();
            assert!(
                began.elapsed() < std::time::Duration::from_secs(10),
                "refused once the bound has passed, not long after"
            );
            assert!(refused.contains(&journal), "{open:?}: {refused}");
            assert!(
                refused.contains("beside the host serving here"),
                "{refused}"
            );
            assert!(!out.exists(), "{open:?}: nothing left");
        }
    }
}

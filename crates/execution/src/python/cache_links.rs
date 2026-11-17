//! An environment linked to `uv`'s cache.
//!
//! Until every install copied (`provision::LINK_MODE_COPY`), `uv` hard-linked
//! what it installed to its cache wherever the filesystem could not reflink,
//! ext4 and tmpfs among them: a runtime's `site`, a folder's kernel
//! environment and a skill's environment made then may hold files that are
//! the cache's own inodes, so a file changed in place in one changes the
//! cache and every environment made from it after. Such an environment is
//! found here, reported by `oath doctor` (`environment_linked_to_cache`),
//! and made again, whole, the next time the host uses it.
//!
//! **What is linked.** A regular file of the environment with more than one
//! name whose device and inode are a file's under the cache: the
//! environment is walked for its files with more than one name and, only
//! where it holds any, the cache for those identities, each through the
//! host's walker of a tree ([`crate::isolation::walk`]): every directory
//! opened from its parent's handle without following a link, each entry
//! judged on its directory's handle, bounded as the host's other walks are
//! ([`Bounds::HOST`]). A file a person linked on purpose to one outside the
//! cache is not counted. A walk past its bounds cannot tell, and is taken
//! as linked, failing closed: making an environment again changes nothing
//! it holds.
//!
//! **Made again from what it holds.** **Judgment**: an environment is made
//! again by copying every one of its files into a new directory beside it,
//! files of their own, and exchanging the two in one step, the old one set
//! aside under a `.retired-` name a host's start removes, as `kernel_env`'s
//! "Made again whole" sets aside one found altered; a folder's environment is
//! put in place by `KernelEnvironments::place` itself. `uv` is not run again: a
//! package installed from a person's directory of wheels is in no index `uv`
//! can reach offline, and a kernel's start never reaches the network. What it
//! holds is what the cache holds now, which `uv` would have installed from the
//! cache too: the cache itself is left as it is.
//!
//! **Once a host.** Every install this build makes copies, so nothing the
//! host does links an environment: a directory found to hold files of its
//! own is not walked again by the same host process, by its device and
//! inode, which one made again does not share.

use std::collections::{HashMap, HashSet};
use std::ffi::OsStr;
use std::os::fd::OwnedFd;
use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};

use rustix::fs::{AtFlags, FileType, Mode};

use super::provision::ProvisionError;
use crate::isolation::handles::{DIRECTORY, Tree, identity};
use crate::isolation::walk::{self, Bounds, Budget, Partial, TooLarge, Visitor};

/// How an environment stands to `uv`'s cache.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Linking {
    /// None of its files is the cache's.
    Own,
    /// Some of its regular files are the cache's own inodes.
    Linked {
        /// How many.
        files: u64,
        /// The first by name, relative to the environment.
        first: String,
    },
    /// A walk past its bounds could not tell: taken as linked.
    Unknown(Partial),
}

impl Linking {
    /// Whether it holds files of its own alone, as far as a walk could
    /// tell: an environment that could not be judged is not.
    #[must_use]
    pub const fn is_own(&self) -> bool {
        matches!(self, Self::Own)
    }
}

impl std::fmt::Display for Linking {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Own => f.write_str("it holds files of its own"),
            Self::Linked { files, first } => write!(
                f,
                "{files} of its files are uv's cache's own, {first} the first by name"
            ),
            Self::Unknown(partial) => write!(
                f,
                "whether its files are uv's cache's could not be told ({partial}), so it is \
                 taken as linked"
            ),
        }
    }
}

/// How the environment at `dir` stands to `uv`'s cache at `cache`, walked
/// within [`Bounds::HOST`].
///
/// # Errors
///
/// Returns the I/O error a walk met, naming where.
pub fn linking(dir: &Path, cache: &Path) -> std::io::Result<Linking> {
    linking_within(dir, cache, Bounds::HOST)
}

/// As [`linking`], within `bounds`.
///
/// # Errors
///
/// As [`linking`].
pub fn linking_within(dir: &Path, cache: &Path, bounds: Bounds) -> std::io::Result<Linking> {
    let mut named = Multiples::default();
    if let Some(partial) = walk_whole("linked", dir, bounds, &mut named)? {
        return Ok(Linking::Unknown(partial));
    }
    if named.found.is_empty() {
        return Ok(Linking::Own);
    }
    // No cache, no file of it: what has another name has it elsewhere.
    if !std::fs::symlink_metadata(cache).is_ok_and(|found| found.is_dir()) {
        return Ok(Linking::Own);
    }
    let mut matching = Matching {
        wanted: &named.found,
        matched: HashSet::new(),
    };
    let partial = walk_whole("linked", cache, bounds, &mut matching)?;
    let mut linked: Vec<&PathBuf> = matching
        .matched
        .iter()
        .filter_map(|identity| named.found.get(identity))
        .collect();
    linked.sort();
    match (linked.first(), partial) {
        (Some(first), _) => Ok(Linking::Linked {
            files: linked.len() as u64,
            first: first.to_string_lossy().into_owned(),
        }),
        (None, Some(partial)) => Ok(Linking::Unknown(partial)),
        (None, None) => Ok(Linking::Own),
    }
}

/// Walk the tree at `dir` whole with `visitor`, within `bounds`: why it
/// stopped short, if it did.
fn walk_whole(
    what: &'static str,
    dir: &Path,
    bounds: Bounds,
    visitor: &mut dyn Visitor,
) -> std::io::Result<Option<Partial>> {
    let tree = Tree::open(dir)?;
    let start = rustix::fs::openat(tree.root(), c".", DIRECTORY, Mode::empty())?;
    let mut budget = Budget::new(bounds);
    walk::walk(
        what,
        &tree,
        start,
        PathBuf::new(),
        PathBuf::new(),
        false,
        &mut budget,
        visitor,
    )?;
    Ok(budget.stopped())
}

/// The status of `name` in `dir`, not following a link: `None` when it is
/// gone since it was listed.
fn status(dir: &OwnedFd, name: &OsStr, shown: &Path) -> std::io::Result<Option<rustix::fs::Stat>> {
    match rustix::fs::statat(dir, name, AtFlags::SYMLINK_NOFOLLOW) {
        Ok(stat) => Ok(Some(stat)),
        Err(rustix::io::Errno::NOENT) => Ok(None),
        Err(errno) => Err(walk::at(shown, errno.into())),
    }
}

/// An environment's regular files with more than one name, by identity,
/// each with the first path it was found at.
#[derive(Debug, Default)]
struct Multiples {
    found: HashMap<(u64, u64), PathBuf>,
}

impl Visitor for Multiples {
    fn file(
        &mut self,
        dir: &OwnedFd,
        name: &OsStr,
        shown: &Path,
        _budget: &mut Budget,
    ) -> std::io::Result<()> {
        if let Some(stat) = status(dir, name, shown)?
            && FileType::from_raw_mode(stat.st_mode) == FileType::RegularFile
            && stat.st_nlink > 1
        {
            self.found
                .entry(identity(&stat))
                .or_insert_with(|| shown.to_path_buf());
        }
        Ok(())
    }

    fn other(&mut self, _shown: &Path) -> std::io::Result<()> {
        Ok(())
    }
}

/// The cache's files that are among an environment's, by identity.
#[derive(Debug)]
struct Matching<'a> {
    wanted: &'a HashMap<(u64, u64), PathBuf>,
    matched: HashSet<(u64, u64)>,
}

impl Visitor for Matching<'_> {
    fn file(
        &mut self,
        dir: &OwnedFd,
        name: &OsStr,
        shown: &Path,
        _budget: &mut Budget,
    ) -> std::io::Result<()> {
        if let Some(stat) = status(dir, name, shown)?
            && FileType::from_raw_mode(stat.st_mode) == FileType::RegularFile
            && stat.st_nlink > 1
            && self.wanted.contains_key(&identity(&stat))
        {
            self.matched.insert(identity(&stat));
        }
        Ok(())
    }

    fn other(&mut self, _shown: &Path) -> std::io::Result<()> {
        Ok(())
    }

    fn done(&self) -> bool {
        self.matched.len() == self.wanted.len()
    }
}

/// The directories this host process found holding files of their own, by
/// device and inode (the module's "Once a host").
static FOUND_OWN: std::sync::Mutex<Option<HashSet<(u64, u64)>>> = std::sync::Mutex::new(None);

/// A directory's identity, read without following a link at its last name.
fn directory_identity(dir: &Path) -> Option<(u64, u64)> {
    rustix::fs::lstat(dir).ok().map(|stat| identity(&stat))
}

/// Whether this host process already found `dir`, as it stands, holding
/// files of its own.
fn known_own(dir: &Path) -> bool {
    let Some(found) = directory_identity(dir) else {
        return false;
    };
    FOUND_OWN
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .as_ref()
        .is_some_and(|own| own.contains(&found))
}

/// Remember `dir`, as it stands, as holding files of its own.
fn remember_own(dir: &Path) {
    if let Some(found) = directory_identity(dir) {
        FOUND_OWN
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get_or_insert_with(HashSet::new)
            .insert(found);
    }
}

/// Whether the environment at `dir` must be made again before it is used:
/// linked to the cache at `cache`, or not judged, a walk that failed or
/// stopped short taken as linked. Read once a host process for one that
/// holds files of its own.
pub(crate) fn to_make_again(dir: &Path, cache: &Path) -> Option<String> {
    if known_own(dir) {
        return None;
    }
    match linking(dir, cache) {
        Ok(Linking::Own) => {
            remember_own(dir);
            None
        }
        Ok(found) => Some(found.to_string()),
        Err(error) => Some(format!(
            "whether its files are uv's cache's could not be read ({error}), so it is taken as \
             linked"
        )),
    }
}

/// Copy the environment at `from`, whole, into the empty directory `to`,
/// within `bounds`: every regular file a file of its own with the content
/// and mode it had, every link a link to the same target, and every
/// directory with its mode once its entries are in; anything else, which
/// no environment holds, left out.
///
/// # Errors
///
/// Returns the I/O error that stopped it, and [`TooLarge`] as an I/O error
/// past `bounds`; what was copied is left for the caller to remove.
pub(crate) fn copy_whole(from: &Path, to: &Path, bounds: Bounds) -> std::io::Result<()> {
    let mut copying = Copying { to };
    if let Some(partial) = walk_whole("remade", from, bounds, &mut copying)? {
        return Err(TooLarge(partial).into_io());
    }
    Ok(())
}

/// An environment being copied into a directory of the host's own beside
/// it, which no process reaches, written by name.
#[derive(Debug)]
struct Copying<'a> {
    to: &'a Path,
}

impl Visitor for Copying<'_> {
    fn entered(&mut self, shown: &Path, _dir: &OwnedFd) -> std::io::Result<()> {
        if shown.as_os_str().is_empty() {
            return Ok(());
        }
        std::fs::create_dir(self.to.join(shown))
    }

    fn left(&mut self, shown: &Path, dir: &OwnedFd) -> std::io::Result<()> {
        let mode = rustix::fs::fstat(dir)?.st_mode & 0o7777;
        std::fs::set_permissions(self.to.join(shown), std::fs::Permissions::from_mode(mode))
    }

    fn file(
        &mut self,
        dir: &OwnedFd,
        name: &OsStr,
        shown: &Path,
        budget: &mut Budget,
    ) -> std::io::Result<()> {
        use std::io::Read as _;
        let Some((file, stat)) = walk::open_regular(dir, name).map_err(|e| walk::at(shown, e))?
        else {
            return Ok(());
        };
        let size = u64::try_from(stat.st_size).unwrap_or(u64::MAX);
        if !budget.bytes(size) {
            return Ok(());
        }
        let mode = stat.st_mode & 0o7777;
        let mut target = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(mode)
            .custom_flags(rustix::fs::OFlags::NOFOLLOW.bits() as i32)
            .open(self.to.join(shown))?;
        std::io::copy(&mut file.take(size), &mut target).map_err(|e| walk::at(shown, e))?;
        target.set_permissions(std::fs::Permissions::from_mode(mode))
    }

    fn link(
        &mut self,
        dir: &OwnedFd,
        name: &OsStr,
        shown: &Path,
        _real: &Path,
        _budget: &mut Budget,
    ) -> std::io::Result<Option<PathBuf>> {
        match rustix::fs::readlinkat(dir, name, Vec::new()) {
            Ok(target) => {
                use std::os::unix::ffi::OsStringExt as _;
                let target = std::ffi::OsString::from_vec(target.into_bytes());
                std::os::unix::fs::symlink(target, self.to.join(shown))?;
            }
            Err(rustix::io::Errno::INVAL | rustix::io::Errno::NOENT) => {}
            Err(errno) => return Err(walk::at(shown, errno.into())),
        }
        Ok(None)
    }

    fn other(&mut self, _shown: &Path) -> std::io::Result<()> {
        Ok(())
    }
}

/// The prefix of an environment set aside when one made again took its
/// place: `kernel_env`'s, so one rule removes both.
const RETIRED: &str = ".retired-";

/// The prefix of a directory an environment is copied into to be made
/// again.
const REMAKING: &str = ".remaking-";

/// A name under `root` beginning `prefix`, then this process's pid and
/// start time, so a later host can tell a dead process's from a live one's,
/// and an attempt's number.
fn name_for(root: &Path, prefix: &str) -> Result<PathBuf, ProvisionError> {
    static ATTEMPTS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let start = crate::egress::own_start_time().ok_or_else(|| ProvisionError::Failed {
        step: "making an environment again",
        detail: "this process's start time cannot be read".to_owned(),
    })?;
    Ok(root.join(format!(
        "{prefix}{}-{start}-{}",
        std::process::id(),
        ATTEMPTS.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    )))
}

/// The file under `root` whose lock a builder of what `root` holds takes.
const BUILDING: &str = ".building.lock";

/// One build at a time of what `root` holds, the managed runtime or a
/// skill's environment, across processes as well as within one: an
/// advisory lock on `root`'s [`BUILDING`] file, waited for and held until
/// the file returned is dropped. A second builder then finds the first's
/// made rather than building it too, and [`place_whole`] never meets
/// another builder's copy half placed.
///
/// # Errors
///
/// Returns [`ProvisionError::Io`] when the file cannot be made or locked.
pub(crate) fn one_builder(root: &Path) -> Result<std::fs::File, ProvisionError> {
    let path = root.join(BUILDING);
    crate::isolation::lock_file(&path).map_err(|source| ProvisionError::Io { path, source })
}

/// Put `staging`, built whole, in place at `dir` under `root`, its builder
/// holding [`one_builder`], last, so what is there is whole or not at all:
/// renamed there; or, where `whole` finds what is there made whole, by a
/// builder of an older host that took no lock, `staging` removed; or, where
/// anything else stands there, one never completed or part removed by something
/// not a builder, a cache restored in part or a deletion stopped short,
/// exchanged for `staging` in one step and set aside under a [`RETIRED`] name
/// for a host's start to remove ([`remove_set_aside`]). Never removed here: a
/// running sandbox may hold it mounted. Until this, such a directory refused
/// every build after it, the rename onto it failing whatever was built, as the
/// managed runtime of the test host's restored build cache did.
///
/// # Errors
///
/// Returns [`ProvisionError::Io`] when it cannot be put in place, `staging`
/// then removed.
pub(crate) fn place_whole(
    staging: &Path,
    dir: &Path,
    root: &Path,
    whole: impl Fn(&Path) -> bool,
) -> Result<(), ProvisionError> {
    let io = |path: &Path| {
        let path = path.to_path_buf();
        move |source| ProvisionError::Io { path, source }
    };
    let Err(refused) = std::fs::rename(staging, dir) else {
        return Ok(());
    };
    if std::fs::symlink_metadata(dir).is_err() || whole(dir) {
        let _ = std::fs::remove_dir_all(staging);
        return if whole(dir) {
            Ok(())
        } else {
            Err(io(dir)(refused))
        };
    }
    // Named first, so nothing after the exchange can fail and leave what
    // was there under a name no start removes.
    let retired = match name_for(root, RETIRED) {
        Ok(retired) => retired,
        Err(error) => {
            let _ = std::fs::remove_dir_all(staging);
            return Err(error);
        }
    };
    if let Err(errno) = rustix::fs::renameat_with(
        rustix::fs::CWD,
        staging,
        rustix::fs::CWD,
        dir,
        rustix::fs::RenameFlags::EXCHANGE,
    ) {
        let _ = std::fs::remove_dir_all(staging);
        return Err(io(dir)(errno.into()));
    }
    // `staging` now holds what was at `dir`.
    match std::fs::rename(staging, &retired) {
        Ok(()) => tracing::warn!(directory = %dir.display(), set_aside = %retired.display(),
            "what stood where a build was put was not made whole; it was set aside"),
        Err(error) => tracing::warn!(%error, directory = %staging.display(),
            "a build is in place, and what stood there, not made whole, could not be set aside"),
    }
    Ok(())
}

/// A fresh directory beside the environments under `root`, its name
/// beginning [`REMAKING`], into which [`copy_whole`] copies one.
///
/// # Errors
///
/// Returns [`ProvisionError::Io`] when it cannot be made.
pub(crate) fn remaking_dir(root: &Path) -> Result<PathBuf, ProvisionError> {
    let staging = name_for(root, REMAKING)?;
    std::fs::create_dir(&staging).map_err(|source| ProvisionError::Io {
        path: staging.clone(),
        source,
    })?;
    Ok(staging)
}

/// Make the environment at `dir`, under `root`, again from what it holds:
/// copied whole into a new directory beside it, exchanged for it in one
/// step, so whatever starts meanwhile finds one or the other whole, and the
/// old one set aside under a [`RETIRED`] name, never removed here, since a
/// running sandbox may have it mounted (the module's "Made again from what
/// it holds"). Returns where the old one was set aside.
///
/// # Errors
///
/// Returns [`ProvisionError::Io`] when the copy or the exchange fails;
/// nothing at `dir` has changed then, and the copy is removed.
pub(crate) fn make_again(dir: &Path, root: &Path) -> Result<PathBuf, ProvisionError> {
    static MAKING: std::sync::Mutex<()> = std::sync::Mutex::new(());
    let _one = MAKING
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let io = |path: &Path| {
        let path = path.to_path_buf();
        move |source| ProvisionError::Io { path, source }
    };
    let staging = remaking_dir(root)?;
    if let Err(error) = copy_whole(dir, &staging, Bounds::HOST) {
        let _ = std::fs::remove_dir_all(&staging);
        return Err(io(dir)(error));
    }
    // Named first, so nothing after the exchange can fail and leave the old
    // one where it would be removed as a copy.
    let retired = name_for(root, RETIRED)?;
    if let Err(errno) = rustix::fs::renameat_with(
        rustix::fs::CWD,
        &staging,
        rustix::fs::CWD,
        dir,
        rustix::fs::RenameFlags::EXCHANGE,
    ) {
        let _ = std::fs::remove_dir_all(&staging);
        return Err(io(dir)(errno.into()));
    }
    // `staging` now holds what was at `dir`.
    match std::fs::rename(&staging, &retired) {
        Ok(()) => {
            tracing::info!(directory = %dir.display(), set_aside = %retired.display(),
                "an environment linked to uv's cache was made again, and the old one set aside");
            Ok(retired)
        }
        Err(error) => {
            // Left under its copy's name, which a host's start removes once
            // this process is gone.
            tracing::warn!(%error, directory = %staging.display(),
                "an environment made again is in place, and the one it replaced could not be \
                 set aside");
            Ok(staging)
        }
    }
}

/// What a host's start removes under `root`: every environment set aside
/// under a `.retired-` name, and every copy, under a `.remaking-` name, of
/// a process that is gone, returning what was removed and what could not
/// be. Only at a host's start, once every sandbox a dead host left is
/// ended, as `KernelEnvironments::remove_retired`.
#[must_use]
pub fn remove_set_aside(
    root: &Path,
    processes: &dyn crate::sandbox::orphans::ProcessTable,
) -> (Vec<PathBuf>, Vec<String>) {
    let Ok(entries) = std::fs::read_dir(root) else {
        return (Vec::new(), Vec::new());
    };
    let mut found: Vec<PathBuf> = entries
        .flatten()
        .filter(|entry| {
            let name = entry.file_name();
            let name = name.to_string_lossy();
            name.starts_with(RETIRED)
                || copier_of(&name)
                    .is_some_and(|(pid, start)| processes.start_time(pid) != Some(start))
        })
        .map(|entry| entry.path())
        .collect();
    found.sort();
    let mut removed = Vec::new();
    let mut failures = Vec::new();
    for path in found {
        let gone = match std::fs::symlink_metadata(&path) {
            Ok(entry) if entry.is_dir() => remove_writable(&path),
            Ok(_) => std::fs::remove_file(&path),
            Err(error) => Err(error),
        };
        match gone {
            Ok(()) => removed.push(path),
            Err(e) => failures.push(format!("{} could not be removed: {e}", path.display())),
        }
    }
    (removed, failures)
}

/// Remove the directory at `path` whole, its owner's write given first to
/// every directory in it that has none, as a runtime's own may not
/// (`interpreters/`), never following a link.
fn remove_writable(path: &Path) -> std::io::Result<()> {
    if std::fs::remove_dir_all(path).is_ok() {
        return Ok(());
    }
    let mut pending = vec![path.to_path_buf()];
    while let Some(dir) = pending.pop() {
        let found = std::fs::symlink_metadata(&dir)?;
        if !found.is_dir() {
            continue;
        }
        let mode = found.permissions().mode();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(mode | 0o700))?;
        for entry in std::fs::read_dir(&dir)?.flatten() {
            if entry.file_type().is_ok_and(|kind| kind.is_dir()) {
                pending.push(entry.path());
            }
        }
    }
    std::fs::remove_dir_all(path)
}

/// The pid and start time a copy's name gives.
fn copier_of(name: &str) -> Option<(u32, u64)> {
    let rest = name.strip_prefix(REMAKING)?;
    let mut parts = rest.splitn(3, '-');
    let pid: u32 = parts.next()?.parse().ok()?;
    let start: u64 = parts.next()?.parse().ok()?;
    let _attempt: u64 = parts.next()?.parse().ok()?;
    (pid > 0).then_some((pid, start))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A tree under `root`: `env` with a module and a link, and `cache`
    /// beside it.
    fn tree(root: &Path) -> (PathBuf, PathBuf) {
        let env = root.join("env");
        let cache = root.join("cache");
        std::fs::create_dir_all(env.join("site/pkg")).unwrap();
        std::fs::create_dir_all(cache.join("archive-v0/abc/pkg")).unwrap();
        std::fs::write(cache.join("archive-v0/abc/pkg/__init__.py"), "V = 1\n").unwrap();
        std::fs::write(env.join("site/pkg/data.txt"), "data\n").unwrap();
        std::os::unix::fs::symlink("pkg", env.join("site/alias")).unwrap();
        (env, cache)
    }

    // An environment whose file is the cache's own inode is linked to it, named
    // by that file; one holding files of its own is not.
    #[test]
    fn a_file_that_is_the_caches_own_inode_links_the_environment() {
        let root = tempfile::tempdir().unwrap();
        let (env, cache) = tree(root.path());
        assert_eq!(linking(&env, &cache).unwrap(), Linking::Own);
        // The cache's own files with more names, none the environment's,
        // walked first: they are not what the walk looks for, and it goes on
        // until it finds what it does.
        std::fs::write(cache.join("a-first.py"), "").unwrap();
        std::fs::hard_link(cache.join("a-first.py"), cache.join("a-second.py")).unwrap();
        std::fs::hard_link(
            cache.join("archive-v0/abc/pkg/__init__.py"),
            env.join("site/pkg/__init__.py"),
        )
        .unwrap();
        assert_eq!(
            linking(&env, &cache).unwrap(),
            Linking::Linked {
                files: 1,
                first: "site/pkg/__init__.py".to_owned()
            }
        );
    }

    // A file a person linked on purpose to one outside the cache has another
    // name too, and is not counted.
    #[test]
    fn a_link_a_person_made_elsewhere_is_not_counted() {
        let root = tempfile::tempdir().unwrap();
        let (env, cache) = tree(root.path());
        std::fs::write(root.path().join("elsewhere.py"), "W = 2\n").unwrap();
        std::fs::hard_link(root.path().join("elsewhere.py"), env.join("site/pkg/w.py")).unwrap();
        // Two names of one file inside the environment, neither the cache's.
        std::fs::hard_link(
            env.join("site/pkg/data.txt"),
            env.join("site/pkg/again.txt"),
        )
        .unwrap();
        // A cache file with more names of its own, none the environment's.
        std::fs::hard_link(
            cache.join("archive-v0/abc/pkg/__init__.py"),
            cache.join("archive-v0/again.py"),
        )
        .unwrap();
        assert_eq!(linking(&env, &cache).unwrap(), Linking::Own);
        assert_eq!(
            linking(&env, &root.path().join("no-cache")).unwrap(),
            Linking::Own
        );
    }

    // Failing closed: an environment that cannot be read is not judged its own,
    // and is made again before it is given.
    #[test]
    fn an_environment_that_cannot_be_read_is_taken_as_linked() {
        let root = tempfile::tempdir().unwrap();
        let (env, cache) = tree(root.path());
        std::fs::hard_link(
            env.join("site/pkg/data.txt"),
            root.path().join("outside.txt"),
        )
        .unwrap();
        std::fs::set_permissions(env.join("site/pkg"), std::fs::Permissions::from_mode(0o000))
            .unwrap();
        let said = to_make_again(&env, &cache);
        std::fs::set_permissions(env.join("site/pkg"), std::fs::Permissions::from_mode(0o755))
            .unwrap();
        assert!(
            said.as_deref()
                .is_some_and(|said| said.contains("could not be read")),
            "{said:?}"
        );
        assert!(!known_own(&env));
    }

    // The walk does not follow a link out of the environment, so a cache file
    // reached only through one is not the environment's.
    #[test]
    fn a_cache_file_reached_through_a_link_is_not_the_environments() {
        let root = tempfile::tempdir().unwrap();
        let (env, cache) = tree(root.path());
        std::fs::hard_link(
            cache.join("archive-v0/abc/pkg/__init__.py"),
            root.path().join("second-name.py"),
        )
        .unwrap();
        std::os::unix::fs::symlink(cache.join("archive-v0"), env.join("site/cached")).unwrap();
        assert_eq!(linking(&env, &cache).unwrap(), Linking::Own);
    }

    // A walk past its bounds cannot tell, and is taken as linked, failing
    // closed.
    #[test]
    fn a_walk_past_its_bounds_is_taken_as_linked() {
        let root = tempfile::tempdir().unwrap();
        let (env, cache) = tree(root.path());
        let tight = Bounds {
            entries: 2,
            ..Bounds::HOST
        };
        let found = linking_within(&env, &cache, tight).unwrap();
        assert!(
            matches!(found, Linking::Unknown(Partial::Entries(2))),
            "{found:?}"
        );
        assert!(!found.is_own());
        // The cache's walk stopping short with none of the environment's
        // files found is as unknown.
        std::fs::hard_link(
            env.join("site/pkg/data.txt"),
            root.path().join("outside.txt"),
        )
        .unwrap();
        for i in 0..10 {
            std::fs::write(cache.join(format!("f{i}")), "x").unwrap();
        }
        let tight = Bounds {
            entries: 8,
            ..Bounds::HOST
        };
        assert!(matches!(
            linking_within(&env, &cache, tight).unwrap(),
            Linking::Unknown(_)
        ));
    }

    // Made again, an environment holds everything it held, content, modes and
    // links, as files of its own, the old one set aside whole under a
    // `.retired-` name, and nothing left of the copy.
    #[test]
    fn an_environment_made_again_holds_what_it_held_as_files_of_its_own() {
        use std::os::unix::fs::MetadataExt as _;
        let root = tempfile::tempdir().unwrap();
        let (env, cache) = tree(root.path());
        std::fs::hard_link(
            cache.join("archive-v0/abc/pkg/__init__.py"),
            env.join("site/pkg/__init__.py"),
        )
        .unwrap();
        std::fs::write(env.join("site/run.sh"), "#!/bin/sh\n").unwrap();
        std::fs::set_permissions(
            env.join("site/run.sh"),
            std::fs::Permissions::from_mode(0o755),
        )
        .unwrap();
        std::fs::set_permissions(env.join("site/pkg"), std::fs::Permissions::from_mode(0o555))
            .unwrap();
        let cached = std::fs::metadata(cache.join("archive-v0/abc/pkg/__init__.py")).unwrap();

        let set_aside = make_again(&env, root.path()).unwrap();
        assert_eq!(linking(&env, &cache).unwrap(), Linking::Own);
        let remade = std::fs::metadata(env.join("site/pkg/__init__.py")).unwrap();
        assert_ne!((remade.dev(), remade.ino()), (cached.dev(), cached.ino()));
        assert_eq!(remade.nlink(), 1);
        assert_eq!(
            std::fs::read_to_string(env.join("site/pkg/__init__.py")).unwrap(),
            "V = 1\n"
        );
        assert_eq!(
            std::fs::read_to_string(env.join("site/pkg/data.txt")).unwrap(),
            "data\n"
        );
        assert_eq!(
            std::fs::read_link(env.join("site/alias")).unwrap(),
            Path::new("pkg")
        );
        assert_eq!(
            std::fs::metadata(env.join("site/run.sh")).unwrap().mode() & 0o7777,
            0o755
        );
        assert_eq!(
            std::fs::metadata(env.join("site/pkg")).unwrap().mode() & 0o7777,
            0o555
        );
        assert!(
            set_aside
                .file_name()
                .unwrap()
                .to_string_lossy()
                .starts_with(RETIRED)
        );
        assert!(
            set_aside.join("site/pkg/__init__.py").is_file(),
            "set aside whole"
        );
        assert_eq!(
            std::fs::metadata(cache.join("archive-v0/abc/pkg/__init__.py"))
                .unwrap()
                .ino(),
            cached.ino(),
            "the cache is left as it is"
        );
        let copies: Vec<_> = std::fs::read_dir(root.path())
            .unwrap()
            .flatten()
            .filter(|e| e.file_name().to_string_lossy().starts_with(REMAKING))
            .collect();
        assert!(copies.is_empty(), "{copies:?}");

        // A host's start removes what was set aside, a directory without
        // its owner's write within it too, and a dead process's copy; a
        // live one's, and the environment, stay.
        struct Table;
        impl crate::sandbox::orphans::ProcessTable for Table {
            fn start_time(&self, pid: u32) -> Option<u64> {
                (pid == 10).then_some(99)
            }
        }
        std::fs::create_dir(root.path().join(".remaking-10-99-0")).unwrap();
        std::fs::create_dir(root.path().join(".remaking-11-5-0")).unwrap();
        let (removed, failures) = remove_set_aside(root.path(), &Table);
        assert!(failures.is_empty(), "{failures:?}");
        assert_eq!(
            removed,
            vec![root.path().join(".remaking-11-5-0"), set_aside]
        );
        assert!(root.path().join(".remaking-10-99-0").is_dir());
        assert!(env.join("site/pkg/data.txt").is_file());
        std::fs::set_permissions(env.join("site/pkg"), std::fs::Permissions::from_mode(0o755))
            .unwrap();
    }

    // And the test host's build cache restored on 2026-11-16 holding a runtime
    // without its mark: a build is put in place whole whatever stands there.
    // Renamed where nothing does; where another's made whole does, that is as
    // good and this one removed; and where one never made whole does, exchanged
    // for it in one step and that set aside for a host's start to remove, never
    // removed here, a sandbox perhaps holding it.
    #[test]
    fn a_build_is_put_in_place_whole_and_what_stood_there_not_whole_is_set_aside() {
        let root = tempfile::tempdir().unwrap();
        let whole = |dir: &Path| dir.join("COMPLETE").is_file();
        let built = |name: &str, said: &str| {
            let staging = root.path().join(name);
            std::fs::create_dir(&staging).unwrap();
            std::fs::write(staging.join("said"), said).unwrap();
            std::fs::write(staging.join("COMPLETE"), "").unwrap();
            staging
        };
        let said = |dir: &Path| std::fs::read_to_string(dir.join("said")).unwrap();
        let dir = root.path().join("runtime");
        place_whole(&built(".staging-a", "first"), &dir, root.path(), whole).unwrap();
        assert_eq!(said(&dir), "first");

        let second = built(".staging-b", "second");
        place_whole(&second, &dir, root.path(), whole).unwrap();
        assert_eq!(said(&dir), "first", "another's made whole is as good");
        assert!(!second.exists());

        // Part of a runtime, its mark gone, as the restored cache held it.
        std::fs::remove_file(dir.join("COMPLETE")).unwrap();
        let third = built(".staging-c", "third");
        place_whole(&third, &dir, root.path(), whole).unwrap();
        assert_eq!(said(&dir), "third");
        assert!(whole(&dir));
        assert!(!third.exists());
        let set_aside: Vec<PathBuf> = std::fs::read_dir(root.path())
            .unwrap()
            .flatten()
            .map(|entry| entry.path())
            .filter(|path| {
                path.file_name()
                    .is_some_and(|name| name.to_string_lossy().starts_with(RETIRED))
            })
            .collect();
        assert_eq!(set_aside.len(), 1, "{set_aside:?}");
        assert_eq!(said(&set_aside[0]), "first");

        struct Gone;
        impl crate::sandbox::orphans::ProcessTable for Gone {
            fn start_time(&self, _: u32) -> Option<u64> {
                None
            }
        }
        let (removed, failures) = remove_set_aside(root.path(), &Gone);
        assert!(failures.is_empty(), "{failures:?}");
        assert_eq!(removed, set_aside);
        assert_eq!(said(&dir), "third");
    }

    // A second builder of what one root holds waits for the first to be
    // done, so it finds the first's made: the lock is held by the file the
    // first opened, so a second open waits whether it is another process's
    // or this one's.
    #[test]
    fn a_second_builder_waits_for_the_first() {
        let root = tempfile::tempdir().unwrap();
        let first = one_builder(root.path()).unwrap();
        let (went_on, gone_on) = std::sync::mpsc::channel();
        let path = root.path().to_path_buf();
        let second = std::thread::spawn(move || {
            let _held = one_builder(&path).unwrap();
            went_on.send(()).unwrap();
        });
        assert!(
            gone_on
                .recv_timeout(std::time::Duration::from_millis(200))
                .is_err(),
            "the second builder went on while the first held the lock"
        );
        drop(first);
        gone_on
            .recv_timeout(std::time::Duration::from_secs(10))
            .expect("the second builder goes on once the first is done");
        second.join().unwrap();
    }

    // The module's "Once a host": a directory found holding files of its own
    // is not walked again, and one in another directory's place is.
    #[test]
    fn a_directory_found_holding_files_of_its_own_is_judged_once() {
        let root = tempfile::tempdir().unwrap();
        let (env, cache) = tree(root.path());
        assert_eq!(to_make_again(&env, &cache), None);
        assert!(known_own(&env));
        let other = root.path().join("other");
        std::fs::create_dir(&other).unwrap();
        std::fs::hard_link(
            cache.join("archive-v0/abc/pkg/__init__.py"),
            other.join("x.py"),
        )
        .unwrap();
        assert!(to_make_again(&other, &cache).is_some());
        assert!(!known_own(&other));
    }
}

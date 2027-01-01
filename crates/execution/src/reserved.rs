//! The directories no session works.
//!
//! A session's folder is what its agent's file tools may reach and what a
//! writable sandbox mounts. A folder that is or holds the person's home
//! would put `~/.ssh`, the keyrings and every credential the home keeps in
//! front of both planes, and one that holds the host's own directories, or
//! lies within one, would let an agent write the store its own authority is
//! recorded in, a policy file that speaks with a person's authority, or a
//! socket that answers as the person. So: every folder, the host's own included, that
//! is or holds a reserved directory, or lies within one of the host's, is refused.
//!
//! Two kinds, by what may lie within them:
//!
//! * **the home**, read from `$HOME` and from the user's entry in
//!   `/etc/passwd`, either sufficing: a folder may lie within it, since that
//!   is where a person keeps their projects, and may not be or hold it;
//! * **the host's directories**: its data, state and runtime directories,
//!   the system's and the person's configuration, and their policy and
//!   extension directories. A folder may neither be, hold, nor lie within
//!   one.
//!
//! And two kinds of file, for a credential that comes from one: a program the
//! host runs outside every sandbox to be given it, which an agent that could
//! write it would run as the person ([`ReservedDirectories::reserving_program`]);
//! and a file an identity token is kept in, which an agent that could read it
//! would be the person to whoever takes one
//! ([`ReservedDirectories::reserving_secret`]). Each is reserved with every
//! link on the way to it, since whoever writes a link chooses what it names.
//!
//! A file of the configuration may be a link to one kept elsewhere, among a person's dotfiles. The
//! folder it is kept in may be worked in as any other, and the file itself, with every link on the
//! way to it, is no agent's to write ([`ReservedDirectories::linked_within`]); a directory of the
//! configuration kept elsewhere, or the whole of it, may lie in a folder that is worked in too, all in it kept
//! the same way, and is itself one no session's folder is, or lies within.
//!
//! Each is canonicalized, so a link to one is the directory it names. A
//! directory that does not exist yet is judged by where it would be: the
//! deepest part of it that exists, canonicalized, with the rest after it.
//!
//! Two checks use them. [`ReservedDirectories::check_root`] is the rule at a
//! session's opening, in the runtime. [`ReservedDirectories::check_binding`]
//! is the backend's defence in depth at a sandbox's preparation, for a root
//! recorded before this rule: a workspace binding that is or holds a
//! reserved directory is refused. It does not refuse one lying within the
//! host's data directory, since a child's view is made there by the host.

use std::path::{Component, Path, PathBuf};

/// A reserved directory, and what it is, for a refusal a person can act on.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Reserved {
    path: PathBuf,
    what: String,
    /// Whether reading it does no harm: a program, which a folder bound
    /// read-only may hold.
    readable: bool,
}

/// The directories no session works in, canonicalized.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReservedDirectories {
    /// The person's home, by every name it is known by.
    homes: Vec<PathBuf>,
    /// The host's own.
    host: Vec<Reserved>,
    /// The folders of the configuration, what in them is a link looked for as it is asked.
    configuration: Vec<PathBuf>,
}

/// How deep in a folder of the configuration a link is looked for. **Provisional**: a plugin's
/// file is two directories down, `plugins/<name>/plugin.toml`, and nothing is deeper.
const CONFIGURATION_DEPTH: usize = 3;

/// What of the configuration is kept in a folder, a link leading to it.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct KeptHere {
    /// Where, relative to the folder.
    pub relative: String,
    /// Whether it is a directory of the configuration, all in it kept with it.
    pub directory: bool,
}

/// The most entries of the configuration looked at for a link. **Provisional**: past what anybody
/// keeps there, so that a link to a directory of thousands is not walked whole.
const MAX_CONFIGURATION_ENTRIES: usize = 4096;

impl Default for ReservedDirectories {
    /// The home alone: what every check refuses, whoever built it.
    fn default() -> Self {
        Self::new(std::iter::empty::<(PathBuf, &str)>())
    }
}

/// How a folder stands to a reserved directory.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Relation {
    /// It is the directory.
    Is,
    /// It holds the directory.
    Holds,
    /// It lies within the directory.
    Within,
}

/// Why a folder was refused: the folder, the reserved directory and what it
/// is, and how the two stand. Its text names both, so the person who named
/// the folder can choose another.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{}", self.describe())]
pub struct ReservedRefusal {
    /// The folder, canonicalized.
    pub folder: PathBuf,
    /// The reserved directory.
    pub reserved: PathBuf,
    /// What the reserved directory is: "the home folder", "the host's data
    /// directory", and so on.
    pub what: String,
    /// How the folder stands to it.
    pub relation: Relation,
}

impl ReservedRefusal {
    fn describe(&self) -> String {
        let folder = self.folder.display();
        let reserved = self.reserved.display();
        let what = &self.what;
        match self.relation {
            Relation::Is => format!("{folder} is {what}"),
            Relation::Holds => format!("{folder} holds {what}, {reserved}"),
            Relation::Within => format!("{folder} lies within {what}, {reserved}"),
        }
    }
}

impl ReservedDirectories {
    /// The home, read from this process's environment and the user's entry
    /// in `/etc/passwd`, and the host's directories in `host`, each with
    /// what it is, such as "the host's data directory".
    pub fn new<P: Into<PathBuf>, W: Into<String>>(host: impl IntoIterator<Item = (P, W)>) -> Self {
        Self::with_homes(homes(), host)
    }

    /// As [`ReservedDirectories::new`], with `homes` as the home's names
    /// rather than this process's: for a test that cannot change its
    /// process's environment.
    pub fn with_homes<P: Into<PathBuf>, W: Into<String>>(
        homes: impl IntoIterator<Item = PathBuf>,
        host: impl IntoIterator<Item = (P, W)>,
    ) -> Self {
        let mut canonical_homes: Vec<PathBuf> = homes
            .into_iter()
            .filter(|home| home.is_absolute())
            .filter_map(|home| canonical(&home))
            // A home of `/` would refuse every folder there is, and is no
            // person's home: a system account's.
            .filter(|home| home.parent().is_some())
            .collect();
        canonical_homes.sort();
        canonical_homes.dedup();
        let mut reserved = Vec::new();
        for (path, what) in host {
            let path: PathBuf = path.into();
            if !path.is_absolute() {
                continue;
            }
            if let Some(path) = canonical(&path)
                && path.parent().is_some()
            {
                reserved.push(Reserved {
                    path,
                    what: what.into(),
                    readable: false,
                });
            }
        }
        Self {
            homes: canonical_homes,
            host: reserved,
            configuration: Vec::new(),
        }
    }

    /// The same, with `path`, what `what` says it is, reserved besides.
    #[must_use]
    pub fn reserving(mut self, path: impl Into<PathBuf>, what: impl Into<String>) -> Self {
        let path: PathBuf = path.into();
        if path.is_absolute()
            && let Some(path) = canonical(&path)
            && path.parent().is_some()
        {
            self.host.push(Reserved {
                path,
                what: what.into(),
                readable: false,
            });
        }
        self
    }

    /// The same, with the program at `path`, what `what` says it is, and
    /// every link on the way to it reserved: no folder an agent may write
    /// holds one. One that is only read may ([`Self::for_reading`]).
    #[must_use]
    pub fn reserving_program(self, path: &Path, what: &str) -> Self {
        self.reserving_way(path, what, true)
    }

    /// The same, with the file at `path` that holds a secret, what `what` says
    /// it is, and every link on the way to it reserved.
    #[must_use]
    pub fn reserving_secret(self, path: &Path, what: &str) -> Self {
        self.reserving_way(path, what, false)
    }

    fn reserving_way(mut self, path: &Path, what: &str, readable: bool) -> Self {
        self.host
            .extend(way_to(path).into_iter().map(|path| Reserved {
                path,
                what: what.to_owned(),
                readable,
            }));
        self
    }

    /// The same, without what reading does no harm to: for judging a folder
    /// that is bound read-only, a person's toolchain's, which may hold a
    /// program the host runs.
    #[must_use]
    pub fn for_reading(&self) -> Self {
        Self {
            homes: self.homes.clone(),
            configuration: self.configuration.clone(),
            host: self
                .host
                .iter()
                .filter(|reserved| !reserved.readable)
                .cloned()
                .collect(),
        }
    }

    /// The same, without `path` among the host's: for judging that
    /// directory itself, the person's build cache, against the rest.
    #[must_use]
    pub fn except(&self, path: &Path) -> Self {
        let path = canonical(path).unwrap_or_else(|| path.to_path_buf());
        Self {
            homes: self.homes.clone(),
            configuration: self.configuration.clone(),
            host: self
                .host
                .iter()
                .filter(|reserved| reserved.path != path)
                .cloned()
                .collect(),
        }
    }

    /// The same, what the files of the configuration in `folders` are links to reserved too.
    #[must_use]
    pub fn configured_in(mut self, folders: impl IntoIterator<Item = PathBuf>) -> Self {
        self.configuration.extend(folders);
        self.configuration.sort();
        self.configuration.dedup();
        self
    }

    /// What of the configuration is kept outside its own folders, now: what each link in them
    /// names, and every link on the way to it, and whether it is a directory.
    fn linked(&self) -> Vec<(PathBuf, bool)> {
        let mut out: Vec<(PathBuf, bool)> = Vec::new();
        let mut left = MAX_CONFIGURATION_ENTRIES;
        for folder in &self.configuration {
            let Some(base) = canonical(folder) else {
                continue;
            };
            // The whole of it kept elsewhere: a link on the way to the folder itself.
            let way = way_to(folder);
            if way.len() > 1 {
                for path in way {
                    let directory = path == base;
                    if !out.iter().any(|(had, _)| *had == path) {
                        out.push((path, directory));
                    }
                }
            }
            let mut pending = vec![(base.clone(), 0)];
            while let Some((dir, depth)) = pending.pop() {
                let Ok(entries) = std::fs::read_dir(&dir) else {
                    continue;
                };
                for entry in entries.flatten() {
                    if left == 0 {
                        tracing::warn!(folder = %folder.display(),
                            "too much is kept among the configuration to look at all of it for links");
                        return out;
                    }
                    left -= 1;
                    let Ok(kind) = entry.file_type() else {
                        continue;
                    };
                    let mut within = kind.is_dir().then(|| entry.path());
                    if kind.is_symlink() {
                        for path in way_to(&entry.path()) {
                            let directory = path.is_dir() && !path.is_symlink();
                            if directory {
                                within = Some(path.clone());
                            }
                            if !path.starts_with(&base) && !out.iter().any(|(had, _)| *had == path)
                            {
                                out.push((path, directory));
                            }
                        }
                    }
                    if let Some(within) = within.filter(|_| depth < CONFIGURATION_DEPTH) {
                        pending.push((within, depth + 1));
                    }
                }
            }
        }
        out
    }

    /// The files and directories within `folder` that a file of the configuration is a link to,
    /// or is reached by, as they are now, each relative to it: no agent's to write, whatever it
    /// is granted.
    #[must_use]
    pub fn linked_within(&self, folder: &Path) -> Vec<KeptHere> {
        if self.configuration.is_empty() {
            return Vec::new();
        }
        let folder = canonical(folder).unwrap_or_else(|| folder.to_path_buf());
        let mut within: Vec<KeptHere> = self
            .linked()
            .into_iter()
            .filter_map(|(path, directory)| {
                let relative = path.strip_prefix(&folder).ok()?.to_str()?.to_owned();
                (!relative.is_empty()).then_some(KeptHere {
                    relative,
                    directory,
                })
            })
            .collect();
        within.sort();
        within
    }

    /// Whether what is reserved at `path` may lie in a folder that is worked in: a directory of
    /// the configuration that a link leads to, or a program the host runs that is kept in one,
    /// since all in it is kept from every agent there ([`Self::linked_within`]). One of the host's
    /// that no link leads to may not, nor a file that holds a secret, which may not be read.
    fn may_be_held(&self, reserved: &Reserved) -> bool {
        let configuration = || {
            self.configuration
                .iter()
                .any(|folder| canonical(folder).as_ref() == Some(&reserved.path))
        };
        (reserved.readable || configuration())
            && self
                .linked()
                .iter()
                .any(|(path, directory)| *directory && reserved.path.starts_with(path))
    }

    /// The home's names, canonicalized.
    #[must_use]
    pub fn homes(&self) -> &[PathBuf] {
        &self.homes
    }

    /// Whether `folder` may be a session's root ("At open"): refused when it is
    /// or holds any reserved directory, or lies within one of the host's.
    ///
    /// # Errors
    ///
    /// Returns the first reserved directory the folder stands to, and how.
    pub fn check_root(&self, folder: &Path) -> Result<(), ReservedRefusal> {
        self.check(folder, true)
    }

    /// Whether a sandbox may bind `folder` as its workspace ("At prepare"):
    /// refused when it is or holds any reserved directory. One lying within a
    /// reserved directory is not refused here, since a child's view is made
    /// within the host's data directory by the host, and a root lying within
    /// one was refused when it was opened.
    ///
    /// # Errors
    ///
    /// As [`ReservedDirectories::check_root`].
    pub fn check_binding(&self, folder: &Path) -> Result<(), ReservedRefusal> {
        self.check(folder, false)
    }

    fn check(&self, folder: &Path, within: bool) -> Result<(), ReservedRefusal> {
        // A folder that cannot be resolved is judged as written, absolute:
        // nothing a sandbox binds can be anywhere else.
        let folder = canonical(folder).unwrap_or_else(|| folder.to_path_buf());
        let refusal = |reserved: &Path, what: &str, relation| ReservedRefusal {
            folder: folder.clone(),
            reserved: reserved.to_path_buf(),
            what: what.to_owned(),
            relation,
        };
        for home in &self.homes {
            if folder == *home {
                return Err(refusal(home, "the home folder", Relation::Is));
            }
            if home.starts_with(&folder) {
                return Err(refusal(home, "the home folder", Relation::Holds));
            }
        }
        for reserved in &self.host {
            if folder == reserved.path {
                return Err(refusal(&reserved.path, &reserved.what, Relation::Is));
            }
            if reserved.path.starts_with(&folder) && !self.may_be_held(reserved) {
                return Err(refusal(&reserved.path, &reserved.what, Relation::Holds));
            }
            if within && folder.starts_with(&reserved.path) {
                return Err(refusal(&reserved.path, &reserved.what, Relation::Within));
            }
        }
        if within {
            const WHAT: &str = "a folder oath's configuration is linked to";
            for (path, _) in self.linked().iter().filter(|(_, directory)| *directory) {
                if folder == *path {
                    return Err(refusal(path, WHAT, Relation::Is));
                }
                if folder.starts_with(path) {
                    return Err(refusal(path, WHAT, Relation::Within));
                }
            }
        }
        Ok(())
    }
}

/// The home's names: `$HOME`, and the user's entry in `/etc/passwd`, either
/// sufficing. Neither may be relied on alone: a host started by a service
/// manager may have no `$HOME`, and one started with `HOME` set elsewhere still
/// has its user's home on disk.
#[must_use]
pub fn homes() -> Vec<PathBuf> {
    let mut homes = Vec::new();
    if let Some(home) = std::env::var_os("HOME").filter(|v| !v.is_empty()) {
        homes.push(PathBuf::from(home));
    }
    #[cfg(unix)]
    if let Ok(passwd) = std::fs::read_to_string("/etc/passwd")
        && let Some(home) = passwd_home(&passwd, rustix::process::getuid().as_raw())
    {
        homes.push(home);
    }
    homes
}

/// The home directory `passwd`, `/etc/passwd`'s text, gives the user `uid`:
/// the sixth field of the first line whose third is `uid`.
fn passwd_home(passwd: &str, uid: u32) -> Option<PathBuf> {
    passwd.lines().find_map(|line| {
        if line.starts_with('#') {
            return None;
        }
        let fields: Vec<&str> = line.split(':').collect();
        let (Some(id), Some(home)) = (fields.get(2), fields.get(5)) else {
            return None;
        };
        (id.parse::<u32>().ok() == Some(uid) && home.starts_with('/')).then(|| PathBuf::from(home))
    })
}

/// `path`, canonicalized, or, for one that does not exist yet, its deepest
/// existing ancestor canonicalized with the rest after it. `None` for a
/// path whose remainder walks up with `..`, which names nothing judgeable.
#[must_use]
pub fn canonical(path: &Path) -> Option<PathBuf> {
    if let Ok(found) = std::fs::canonicalize(path) {
        return Some(found);
    }
    let mut rest = Vec::new();
    let mut current = path;
    loop {
        let name = current.file_name()?;
        rest.push(name.to_owned());
        current = current.parent()?;
        if let Ok(found) = std::fs::canonicalize(current) {
            let mut out = found;
            for name in rest.iter().rev() {
                out.push(name);
            }
            return Path::new(&out)
                .components()
                .all(|c| !matches!(c, Component::ParentDir | Component::CurDir))
                .then_some(out);
        }
    }
}

/// The most links followed on the way to a file: the kernel's own bound.
const MAX_LINKS: usize = 40;

/// Where `path`, an absolute one, is, and every link followed to get there,
/// each by the resolved path of the directory that holds it: what names it, so
/// that whoever may write any of them chooses what `path` is. What does not
/// exist yet is judged by where it would be.
fn way_to(path: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    if !path.is_absolute() {
        return out;
    }
    let mut at = PathBuf::from("/");
    let mut rest: Vec<PathBuf> = vec![path.to_path_buf()];
    let mut links = 0;
    while let Some(next) = rest.pop() {
        let mut components = next.components();
        let Some(first) = components.next() else {
            continue;
        };
        let remains = components.as_path().to_path_buf();
        if !remains.as_os_str().is_empty() {
            rest.push(remains);
        }
        match first {
            Component::RootDir | Component::Prefix(_) => at = PathBuf::from("/"),
            Component::CurDir => {}
            Component::ParentDir => {
                at.pop();
            }
            Component::Normal(name) => {
                let here = at.join(name);
                match std::fs::read_link(&here) {
                    Ok(target) if links < MAX_LINKS => {
                        links += 1;
                        out.push(here);
                        rest.push(target);
                    }
                    _ => at = here,
                }
            }
        }
    }
    out.push(at);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    // A program the host runs is reserved with every link on the way to it: a
    // folder holding the program, a link to it or a link to a directory it is
    // reached through is refused, since an agent that writes any of them chooses
    // what the host runs. A folder that is only read may hold a program, never
    // a secret.
    #[test]
    fn a_program_is_reserved_with_every_link_on_the_way_to_it() {
        let top = tempfile::tempdir().unwrap();
        let top = std::fs::canonicalize(top.path()).unwrap();
        let folder = |name: &str| {
            let path = top.join(name);
            std::fs::create_dir_all(&path).unwrap();
            path
        };
        let (held, linked, through, other) = (
            folder("held"),
            folder("linked"),
            folder("through"),
            folder("other"),
        );
        folder("held/bin");
        std::fs::write(held.join("bin/token"), "").unwrap();
        // through/dir -> held/bin, and linked/token -> ../through/dir/token.
        std::os::unix::fs::symlink(held.join("bin"), through.join("dir")).unwrap();
        std::os::unix::fs::symlink("../through/dir/token", linked.join("token")).unwrap();
        let none = || ReservedDirectories::with_homes([], std::iter::empty::<(PathBuf, &str)>());
        let program = none().reserving_program(&linked.join("token"), "a program");
        let secret = none().reserving_secret(&linked.join("token"), "a secret");
        for dirs in [&program, &secret] {
            for folder in [&held, &linked, &through, &held.join("bin")] {
                let refused = dirs.check_root(folder).unwrap_err();
                assert_eq!(refused.relation, Relation::Holds, "{refused}");
                assert!(dirs.check_binding(folder).is_err());
            }
            dirs.check_root(&other).unwrap();
        }
        assert!(program.for_reading().check_root(&held).is_ok());
        assert!(secret.for_reading().check_root(&held).is_err());
        // One not there yet is where it would be, and a loop ends.
        let absent = none().reserving_program(&other.join("not/yet"), "a program");
        assert!(absent.check_root(&other).is_err());
        std::os::unix::fs::symlink("loop", other.join("loop")).unwrap();
        let looped = none().reserving_program(&other.join("loop"), "a program");
        assert!(looped.check_root(&other).is_err());
    }

    // What the configuration is a link to is found wherever it is kept, each link on the way to it
    // too, through a directory of it that is a link; a folder holding any may be worked in, and
    // one that is a directory of it, or lies within one, may not.
    #[test]
    fn what_the_configuration_is_a_link_to_is_found_wherever_it_is_kept() {
        let top = tempfile::tempdir().unwrap();
        let top = std::fs::canonicalize(top.path()).unwrap();
        for dir in [
            "config/plugins/one",
            "dots/oath/policies/more",
            "dots/way",
            "far",
        ] {
            std::fs::create_dir_all(top.join(dir)).unwrap();
        }
        for file in [
            "config/own.toml",
            "dots/oath/config.toml",
            "dots/oath/notes.md",
            "far/plugin.toml",
            "far/rule.toml",
        ] {
            std::fs::write(top.join(file), "").unwrap();
        }
        let link = |to: &str, at: &str| {
            std::os::unix::fs::symlink(top.join(to), top.join(at)).unwrap();
        };
        link("dots/oath/config.toml", "dots/way/config.toml");
        link("dots/way/config.toml", "config/config.toml");
        link("dots/oath/policies", "config/policies");
        link("far/rule.toml", "dots/oath/policies/rule.toml");
        link("far/plugin.toml", "config/plugins/one/plugin.toml");
        link("dots/oath/gone.toml", "config/gone.toml");
        link("config/own.toml", "config/again.toml");
        let here = |relative: &str, directory| KeptHere {
            relative: relative.to_owned(),
            directory,
        };
        let none = ReservedDirectories::with_homes([], std::iter::empty::<(PathBuf, &str)>());
        assert!(none.linked_within(&top).is_empty(), "nothing is configured");
        let dirs = none.configured_in([top.join("config")]);
        assert_eq!(
            dirs.linked_within(&top.join("dots")),
            [
                here("oath/config.toml", false),
                here("oath/gone.toml", false),
                here("oath/policies", true),
                here("oath/policies/rule.toml", false),
                here("way/config.toml", false)
            ]
        );
        assert_eq!(
            dirs.linked_within(&top.join("far")),
            [here("plugin.toml", false), here("rule.toml", false)]
        );
        for folder in ["dots", "dots/oath", "far"] {
            dirs.check_root(&top.join(folder)).unwrap();
        }
        let refused = |folder: &str| dirs.check_root(&top.join(folder)).unwrap_err();
        assert_eq!(refused("dots/oath/policies").relation, Relation::Is);
        let within = refused("dots/oath/policies/more");
        assert_eq!(within.relation, Relation::Within);
        assert!(within.to_string().contains("configuration"), "{within}");
    }

    // The whole configuration a link to a folder kept elsewhere: the folder that holds it may be
    // worked in, and it, all in it and every program the host runs from it are kept there; it is
    // itself no session's folder, nor is one within it; and one no link leads to, or a secret kept
    // in it, still refuses the folder that holds it.
    #[test]
    fn a_configuration_wholly_kept_elsewhere_may_be_held_and_not_worked_in() {
        let top = tempfile::tempdir().unwrap();
        let top = std::fs::canonicalize(top.path()).unwrap();
        std::fs::create_dir_all(top.join("dots/oath/policies")).unwrap();
        std::fs::create_dir_all(top.join("home")).unwrap();
        std::fs::write(top.join("dots/oath/ring"), "").unwrap();
        std::os::unix::fs::symlink(top.join("dots/oath"), top.join("home/oath")).unwrap();
        let config = top.join("home/oath");
        let dirs = |folder: &Path| {
            reserved(
                &[],
                &[
                    (folder, "the configuration"),
                    (&folder.join("policies"), "policies"),
                ],
            )
            .configured_in([folder.to_path_buf(), folder.join("policies")])
            .reserving_program(&folder.join("ring"), "a program")
        };
        let linked = dirs(&config);
        for held in [
            linked.check_root(&top.join("dots")),
            linked.check_binding(&top.join("dots")),
        ] {
            held.unwrap();
        }
        let kept = linked.linked_within(&top.join("dots"));
        assert!(
            kept.contains(&KeptHere {
                relative: "oath".to_owned(),
                directory: true
            }),
            "{kept:?}"
        );
        for folder in ["dots/oath", "dots/oath/policies", "home"] {
            assert!(linked.check_root(&top.join(folder)).is_err(), "{folder}");
        }
        let plain = dirs(&top.join("dots/oath"));
        assert_eq!(
            plain.check_root(&top.join("dots")).unwrap_err().relation,
            Relation::Holds
        );
        let secret = linked.reserving_secret(&config.join("token"), "a token");
        assert!(secret.check_root(&top.join("dots")).is_err());
    }

    fn reserved(homes: &[&Path], host: &[(&Path, &str)]) -> ReservedDirectories {
        ReservedDirectories::with_homes(
            homes.iter().map(|h| h.to_path_buf()),
            host.iter().map(|(p, w)| (p.to_path_buf(), *w)),
        )
    }

    // The home refuses a folder that is or holds it, and leaves one within it;
    // the host's directories refuse all three.
    #[test]
    fn a_folder_is_refused_that_is_or_holds_a_reserved_directory_or_lies_within_the_hosts() {
        let top = tempfile::tempdir().unwrap();
        let home = top.path().join("home");
        let data = home.join(".local/share/oath");
        let project = home.join("projects/app");
        std::fs::create_dir_all(&data).unwrap();
        std::fs::create_dir_all(&project).unwrap();
        let dirs = reserved(&[&home], &[(&data, "the host's data directory")]);

        let refused = dirs.check_root(&home).unwrap_err();
        assert_eq!(refused.relation, Relation::Is);
        assert!(refused.to_string().contains("the home folder"), "{refused}");
        assert_eq!(
            dirs.check_root(top.path()).unwrap_err().relation,
            Relation::Holds
        );
        dirs.check_root(&project).unwrap();
        let within = dirs.check_root(&data.join("views")).unwrap_err();
        assert_eq!(within.relation, Relation::Within);
        assert!(within.to_string().contains("the host's data directory"));
        assert_eq!(
            dirs.check_root(&home.join(".local")).unwrap_err().relation,
            Relation::Holds
        );
        // At prepare, within the data directory is where a child's view is.
        dirs.check_binding(&data.join("views/abc")).unwrap();
        assert!(dirs.check_binding(&home).is_err());
        assert!(dirs.check_binding(&home.join(".local")).is_err());
    }

    // "each canonicalized", so a link to a reserved directory is that
    // directory, and a directory not yet made is judged where it would be.
    #[test]
    fn a_link_to_a_reserved_directory_and_one_not_yet_made_are_judged_where_they_are() {
        let top = tempfile::tempdir().unwrap();
        let home = top.path().join("home");
        std::fs::create_dir_all(&home).unwrap();
        let alias = top.path().join("alias");
        std::os::unix::fs::symlink(&home, &alias).unwrap();
        let state = top.path().join("state/oath");
        let dirs = reserved(&[&alias], &[(&state, "the host's state directory")]);
        assert_eq!(dirs.check_root(&home).unwrap_err().relation, Relation::Is);
        assert_eq!(dirs.check_root(&alias).unwrap_err().relation, Relation::Is);
        assert_eq!(
            dirs.check_root(&top.path().join("state"))
                .unwrap_err()
                .relation,
            Relation::Holds
        );
        std::fs::create_dir_all(top.path().join("elsewhere")).unwrap();
        dirs.check_root(&top.path().join("elsewhere")).unwrap();
    }

    // The home from `$HOME` and from passwd, either sufficing.
    #[test]
    fn the_home_is_read_from_passwd_by_the_users_id() {
        let passwd = "# comment\nroot:x:0:0:root:/root:/bin/sh\n\
                      alice:x:1000:1000:Alice:/home/alice:/bin/fish\n\
                      bob:x:1001:1001::relative:/bin/sh\n";
        assert_eq!(
            passwd_home(passwd, 1000),
            Some(PathBuf::from("/home/alice"))
        );
        assert_eq!(passwd_home(passwd, 0), Some(PathBuf::from("/root")));
        assert_eq!(passwd_home(passwd, 1001), None, "not absolute");
        assert_eq!(passwd_home(passwd, 4242), None);
    }

    #[test]
    fn a_root_home_or_a_relative_path_reserves_nothing() {
        let dirs = reserved(
            &[Path::new("/"), Path::new("relative")],
            &[(Path::new("relative/data"), "x")],
        );
        assert!(dirs.homes().is_empty());
        dirs.check_root(Path::new("/tmp")).unwrap();
    }

    #[test]
    fn this_hosts_home_is_always_reserved() {
        // Whoever builds the set, the home is in it: the backend's check does
        // not depend on its caller remembering it.
        let dirs = ReservedDirectories::default();
        if let Some(home) = std::env::var_os("HOME").filter(|h| !h.is_empty()) {
            let home = PathBuf::from(home);
            if home.is_dir() && home.parent().is_some() {
                assert!(dirs.check_binding(&home).is_err());
            }
        }
    }
}

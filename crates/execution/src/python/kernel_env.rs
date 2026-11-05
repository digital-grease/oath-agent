//! The packages a person adds for a folder's kernels.
//!
//! Made as an executable skill's environment is ([`super::skill_env`]), by the
//! same `uv`, run the same way, with the same staging and renaming: `uv` compiles
//! the person's requirements into a hash-locked list against the managed runtime's
//! interpreter, constrained by the runtime's own locked packages and leaving them
//! out, so what the kernel imports of them is what the list was resolved beside;
//! then installs the list with hashes required, nothing the list does not name
//! (`--no-deps`), and wheels only, so nothing is built from source, into a
//! directory under the data directory named by the digest of the runtime and the
//! list. It is never changed once made.
//!
//! **What the digest covers.** The runtime's CPython version and its locked
//! packages, which are what an environment is compiled against and resolved
//! beside, and the list; not the SDK's and the kernel's sources, which
//! change with every build and which nothing in an environment depends on.
//! An upgrade that changes the interpreter or the runtime's packages makes
//! every folder's environment one made for another runtime, which a person
//! makes again with `oath python add`.
//!
//! **Only at a person's command.** Nothing here runs unless a person's
//! `oath python add` or `remove` calls it: `uv` is the host's, outside every
//! sandbox, with an emptied environment and no user or project
//! configuration, and it is the only part of this that reaches the network. A
//! kernel only ever reads what was made, read-only, at
//! [`SANDBOX_KERNEL_ENVIRONMENT`], and still has no network.
//!
//! **Made again whole.** An environment found altered, its directory
//! holding another list than its digest names, or there without its
//! marker, is never mounted, and a person's next `oath python add` builds
//! it afresh and exchanges the new directory for the old in one step
//! (`renameat2`'s `RENAME_EXCHANGE`), so a kernel starting meanwhile finds
//! one or the other whole. The old one is set aside under a `.retired-`
//! name, never removed by the command: a kernel that mounted it before it
//! was altered still reads it through its mount, and removing it would
//! take its packages from under it. A host's start removes what was set
//! aside, once every sandbox a dead host left is ended
//! ([`KernelEnvironments::remove_retired`]). Made afresh means files of
//! its own: `uv` copies them out of its cache, never links them to it
//! (`provision::LINK_MODE_COPY`), so a file altered in place in one
//! environment is in no cache entry and no environment made after it.
//!
//! **After the runtime on the path.** A kernel's path gains the
//! environment's `site` at its end, after the runtime's `site` and the
//! standard library, so no package in it can stand in for `oath`, IPython,
//! or anything the runtime or the standard library holds. **Judgment:** the
//! directory is put on the path as it is, never through `site.addsitedir`,
//! so no `.pth` file in it runs at the kernel's start.
//!
//! An environment is built in a staging directory named by its builder's
//! pid and start time and renamed into place last, so a builder killed part
//! way leaves a staging directory, never an environment half there; a
//! host's start removes the staging directories of builders that are gone
//! ([`KernelEnvironments::remove_dead_builders`]).

use std::path::{Path, PathBuf};
use std::process::Command;

use oath_core::artifact::{ContentDigest, DigestAlgorithm};
use oath_core::kernel_environment::Requirement;

use super::provision::{
    LINK_MODE_COPY, ManagedPython, ProvisionError, Runtime, find_uv, run, uv_command,
};
use super::sources::{PYTHON_VERSION, REQUIREMENTS_LOCK};

/// Where a kernel's sandbox shows its folder's environment, read-only.
pub const SANDBOX_KERNEL_ENVIRONMENT: &str = "/opt/oath/kernel-env";

/// The directory of an environment holding its packages.
const SITE: &str = "site";

/// The list an environment was installed from, kept beside it.
const LOCK: &str = "requirements.lock";

/// The marker written last.
const COMPLETE: &str = "COMPLETE";

/// The prefix of a directory an environment is built in.
const STAGING: &str = ".staging-";

/// The prefix of an environment set aside when one made again took its
/// place.
const RETIRED: &str = ".retired-";

/// Where `uv` finds packages for a person's command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PackageSource {
    /// `uv`'s default index.
    Index,
    /// A directory of wheels a person named, and nothing else: no index is
    /// asked. **Judgment:** for a host with no network, or wheels a person
    /// built; a person's act, as the requirements are.
    Wheels(PathBuf),
}

impl PackageSource {
    fn apply(&self, command: &mut Command) {
        if let Self::Wheels(dir) = self {
            command.arg("--no-index").arg("--find-links").arg(dir);
        }
    }
}

/// An environment that is made.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KernelEnvironmentDir {
    /// Its digest.
    pub digest: ContentDigest,
    /// Where it is on the host.
    pub dir: PathBuf,
}

/// An environment made for a person's requirements.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Made {
    /// The hash-locked list `uv` compiled.
    pub lock: String,
    /// The environment.
    pub environment: KernelEnvironmentDir,
    /// Whether this call built it, rather than finding it made: true too
    /// when another builder placed the same environment first and this
    /// call's copy was dropped.
    pub newly: bool,
}

/// What a folder's recorded environment is on this host.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OnHost {
    /// Made for this runtime and holding the list it was recorded with:
    /// what a kernel mounts.
    Made(KernelEnvironmentDir),
    /// Its list was compiled against another runtime, an earlier CPython
    /// or other locked packages: a person makes it again for this one.
    OtherRuntime,
    /// Its directory is not there, or is there without its marker, never
    /// completed.
    Missing,
    /// Its directory holds another list than its digest names.
    Altered,
}

/// The environments under one data directory.
#[derive(Debug, Clone)]
pub struct KernelEnvironments {
    root: PathBuf,
    python: ManagedPython,
}

impl KernelEnvironments {
    /// The environments under `data_dir/kernel-environments`: beside the
    /// runtimes, not among them, so a runtime's directory holds what its
    /// digest names and nothing a person added.
    #[must_use]
    pub fn new(data_dir: &Path) -> Self {
        Self {
            root: data_dir.join("kernel-environments"),
            python: ManagedPython::new(data_dir),
        }
    }

    /// Where the environment `digest` names is, or would be.
    #[must_use]
    pub fn dir_of(&self, digest: &ContentDigest) -> PathBuf {
        self.root.join(super::skill_env::name_of(digest))
    }

    /// The digest of an environment holding `lock`, compiled against this
    /// build's runtime: its CPython version, its locked packages, and the
    /// list.
    #[must_use]
    pub fn digest_of(lock: &[u8]) -> ContentDigest {
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"oath kernel environment 1\0");
        hasher.update(PYTHON_VERSION.as_bytes());
        hasher.update(&[0]);
        hasher.update(blake3::hash(REQUIREMENTS_LOCK.as_bytes()).as_bytes());
        hasher.update(&[0]);
        hasher.update(lock);
        ContentDigest::new(
            DigestAlgorithm::Blake3,
            hasher.finalize().as_bytes().to_vec(),
        )
        .expect("a BLAKE3 digest is 32 bytes")
    }

    /// What the environment `digest` names, recorded with `lock`, is on
    /// this host.
    #[must_use]
    pub fn on_host(&self, digest: &ContentDigest, lock: &[u8]) -> OnHost {
        if Self::digest_of(lock) != *digest {
            return OnHost::OtherRuntime;
        }
        let dir = self.dir_of(digest);
        if !dir.join(COMPLETE).is_file() {
            return OnHost::Missing;
        }
        match std::fs::read(dir.join(LOCK)) {
            Ok(held) if held == lock => OnHost::Made(KernelEnvironmentDir {
                digest: digest.clone(),
                dir,
            }),
            _ => OnHost::Altered,
        }
    }

    /// Compile `requirements` against `runtime` into a hash-locked list,
    /// and make the environment it names, or find it made.
    ///
    /// Blocking: `uv` may download. Called only for a person's command.
    ///
    /// # Errors
    ///
    /// Returns [`ProvisionError::UvMissing`] without `uv`, and
    /// [`ProvisionError::Failed`] for a requirement `uv` cannot resolve or
    /// a package with no wheel for the runtime, with what `uv` said;
    /// nothing half-made is left in place.
    pub fn make(
        &self,
        runtime: &Runtime,
        requirements: &[Requirement],
        source: &PackageSource,
    ) -> Result<Made, ProvisionError> {
        let uv = find_uv().ok_or(ProvisionError::UvMissing)?;
        let io = |path: &Path| {
            let path = path.to_path_buf();
            move |source| ProvisionError::Io { path, source }
        };
        std::fs::create_dir_all(&self.root).map_err(io(&self.root))?;
        let staging = self.staging()?;
        let made = self.build(&uv, runtime, requirements, source, &staging);
        // On success `build` has placed or removed the staging directory,
        // or left it holding an environment it set aside, which only a
        // host's start may remove.
        if made.is_err() {
            let _ = std::fs::remove_dir_all(&staging);
        }
        made
    }

    fn build(
        &self,
        uv: &Path,
        runtime: &Runtime,
        requirements: &[Requirement],
        source: &PackageSource,
        staging: &Path,
    ) -> Result<Made, ProvisionError> {
        let io = |path: &Path| {
            let path = path.to_path_buf();
            move |source| ProvisionError::Io { path, source }
        };
        let runtime_dir = std::fs::canonicalize(&runtime.dir).map_err(io(&runtime.dir))?;
        let interpreter = runtime_dir.join(&runtime.interpreter);
        let cache = self.python.cache();
        let home = self.root.join(".home");
        std::fs::create_dir_all(&home).map_err(io(&home))?;

        let input = staging.join("requirements.in");
        let mut text = String::new();
        for requirement in requirements {
            text.push_str(requirement.as_str());
            text.push('\n');
        }
        std::fs::write(&input, text).map_err(io(&input))?;
        let lock_path = staging.join(LOCK);
        let mut compile = uv_command(uv, &home, &cache);
        compile
            .args([
                "pip",
                "compile",
                "--quiet",
                "--generate-hashes",
                "--no-header",
                "--no-annotate",
                "--only-binary",
                ":all:",
                "--python",
            ])
            .arg(&interpreter)
            // Resolved beside the runtime's packages, which the kernel
            // imports first, and leaving out those the runtime holds here.
            .arg("--constraint")
            .arg(runtime_dir.join("requirements.lock"));
        let runtime_site = runtime_dir.join(SITE);
        for name in runtime_packages(&runtime_site).map_err(io(&runtime_site))? {
            compile.arg("--no-emit-package").arg(name);
        }
        source.apply(&mut compile);
        compile.arg("--output-file").arg(&lock_path).arg(&input);
        run("resolving the folder's requirements", &mut compile)?;
        let lock = std::fs::read_to_string(&lock_path).map_err(io(&lock_path))?;
        std::fs::remove_file(&input).map_err(io(&input))?;
        let digest = Self::digest_of(lock.as_bytes());
        if let OnHost::Made(environment) = self.on_host(&digest, lock.as_bytes())
            && self.own(&environment.dir)
        {
            let _ = std::fs::remove_dir_all(staging);
            return Ok(Made {
                lock,
                environment,
                newly: false,
            });
        }

        let site = staging.join(SITE);
        if lock.lines().any(|line| {
            let line = line.trim();
            !line.is_empty() && !line.starts_with('#') && !line.starts_with("--")
        }) {
            let mut install = uv_command(uv, &home, &cache);
            install
                .args([
                    "pip",
                    "install",
                    "--quiet",
                    "--require-hashes",
                    "--no-deps",
                    "--only-binary",
                    ":all:",
                ])
                // Files of its own, never the cache's, so one altered in
                // place alters nothing made after it (`LINK_MODE_COPY`).
                .args(LINK_MODE_COPY)
                .arg("--python")
                .arg(&interpreter)
                .arg("--target")
                .arg(&site);
            source.apply(&mut install);
            install.arg("-r").arg(&lock_path);
            run("installing the folder's packages", &mut install)?;
        } else {
            std::fs::create_dir_all(&site).map_err(io(&site))?;
        }
        // Compiled now, because a kernel's view of its environment is
        // read-only, and recorded under the path it is seen at.
        // **Judgment:** a file that does not compile is not a reason to
        // refuse the environment: bytecode only saves time, and the file
        // could not be imported either way.
        if let Err(error) = run(
            "compiling the folder's packages",
            Command::new(&interpreter)
                .env_clear()
                .args(["-I", "-m", "compileall", "-q", "-s"])
                .arg(staging)
                .args(["-p", SANDBOX_KERNEL_ENVIRONMENT])
                .arg(&site),
        ) {
            tracing::warn!(%error, "some of the folder's packages could not be compiled");
        }
        // A person's `oath python add` killed here leaves this staging
        // directory and nothing recorded (fault row).
        oath_core::failpoint!("kernel_environment.installing");
        let complete = staging.join(COMPLETE);
        std::fs::write(&complete, "").map_err(io(&complete))?;
        let dir = self.dir_of(&digest);
        self.place(staging, &dir, &digest, lock.as_bytes())?;
        Ok(Made {
            lock,
            environment: KernelEnvironmentDir { digest, dir },
            newly: true,
        })
    }

    /// Put the environment built in `staging` at `dir`, last, so it is
    /// there whole or not at all.
    ///
    /// Another builder's copy of the same environment, made meanwhile, is
    /// as good, and `staging` is removed. Anything else at `dir`, an
    /// environment altered or one never completed, is exchanged for
    /// `staging` in one step and then set aside under a [`RETIRED`] name,
    /// never removed here: a running kernel may have it mounted (the
    /// module's "Made again whole").
    fn place(
        &self,
        staging: &Path,
        dir: &Path,
        digest: &ContentDigest,
        lock: &[u8],
    ) -> Result<(), ProvisionError> {
        let io = |path: &Path| {
            let path = path.to_path_buf();
            move |source| ProvisionError::Io { path, source }
        };
        let Err(refused) = std::fs::rename(staging, dir) else {
            return Ok(());
        };
        if std::fs::symlink_metadata(dir).is_err() {
            return Err(io(dir)(refused));
        }
        // As good only when its files are its own: one linked to `uv`'s
        // cache is made again, as one altered is.
        if let OnHost::Made(_) = self.on_host(digest, lock)
            && self.own(dir)
        {
            let _ = std::fs::remove_dir_all(staging);
            return Ok(());
        }
        // Named first, so nothing after the exchange can fail and leave the
        // old one where `make` would remove it.
        let retired = self.name_for(RETIRED)?;
        rustix::fs::renameat_with(
            rustix::fs::CWD,
            staging,
            rustix::fs::CWD,
            dir,
            rustix::fs::RenameFlags::EXCHANGE,
        )
        .map_err(|errno| io(dir)(errno.into()))?;
        // `staging` now holds what was at `dir`.
        if let Err(error) = std::fs::rename(staging, &retired) {
            // Left where it is, under the builder's staging name, which a
            // host's start removes once this command is gone.
            tracing::warn!(%error, directory = %staging.display(),
                "the folder's environment made again is in place, and the one it replaced \
                 could not be set aside");
        } else {
            tracing::info!(directory = %retired.display(),
                "the folder's environment was made again, and the one it replaced set aside");
        }
        Ok(())
    }

    /// Whether the environment at `dir` holds files of its own, none of them
    /// `uv`'s cache's ([`super::cache_links`]); one that could not be judged
    /// does not.
    fn own(&self, dir: &Path) -> bool {
        super::cache_links::to_make_again(dir, &self.python.cache()).is_none()
    }

    /// `made`, recorded with `lock`, as a kernel mounts it: made again
    /// first, whole, from what it holds, and put in place through
    /// `KernelEnvironments::place`, which sets the old one aside, when
    /// its files are found to be `uv`'s cache's own, as an environment made
    /// before every install copied may hold. Made from what it holds, never by
    /// `uv` again: a kernel's start reaches no network, and a package a person
    /// installed from a directory of wheels is in no index (the
    /// [`super::cache_links`] module's "Made again from what it holds").
    ///
    /// Blocking: it walks the environment, and copies it when it is made
    /// again.
    ///
    /// # Errors
    ///
    /// Returns [`ProvisionError::Io`] when one found linked could not be
    /// made again, and then it is not mounted.
    pub fn own_for_mount(
        &self,
        made: &KernelEnvironmentDir,
        lock: &[u8],
    ) -> Result<(), ProvisionError> {
        let Some(why) = super::cache_links::to_make_again(&made.dir, &self.python.cache()) else {
            return Ok(());
        };
        tracing::warn!(environment = %made.dir.display(), %why,
            "a folder's environment shares files with uv's cache; making it again");
        let staging = self.staging()?;
        if let Err(error) = super::cache_links::copy_whole(
            &made.dir,
            &staging,
            crate::isolation::walk::Bounds::HOST,
        ) {
            let _ = std::fs::remove_dir_all(&staging);
            return Err(ProvisionError::Io {
                path: made.dir.clone(),
                source: error,
            });
        }
        self.place(&staging, &made.dir, &made.digest, lock)
    }

    /// A name under the root beginning `prefix`, then this process's pid
    /// and start time, so a later host can tell a dead builder's from a
    /// live one's, and an attempt's number.
    fn name_for(&self, prefix: &str) -> Result<PathBuf, ProvisionError> {
        static ATTEMPTS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let start = crate::egress::own_start_time().ok_or_else(|| ProvisionError::Failed {
            step: "making the folder's environment",
            detail: "this process's start time cannot be read".to_owned(),
        })?;
        Ok(self.root.join(format!(
            "{prefix}{}-{start}-{}",
            std::process::id(),
            ATTEMPTS.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        )))
    }

    /// A fresh staging directory, named by [`KernelEnvironments::name_for`].
    fn staging(&self) -> Result<PathBuf, ProvisionError> {
        let staging = self.name_for(STAGING)?;
        if staging.exists() {
            std::fs::remove_dir_all(&staging).map_err(|source| ProvisionError::Io {
                path: staging.clone(),
                source,
            })?;
        }
        std::fs::create_dir_all(&staging).map_err(|source| ProvisionError::Io {
            path: staging.clone(),
            source,
        })?;
        Ok(staging)
    }

    /// The staging directories whose builder, by pid and start time, is
    /// gone: what a killed `oath python add` left.
    #[must_use]
    pub fn dead_builders(
        &self,
        processes: &dyn crate::sandbox::orphans::ProcessTable,
    ) -> Vec<PathBuf> {
        let Ok(entries) = std::fs::read_dir(&self.root) else {
            return Vec::new();
        };
        let mut found = Vec::new();
        for entry in entries.flatten() {
            let Some((pid, start)) = entry.file_name().to_str().and_then(builder_of) else {
                continue;
            };
            if !entry.file_type().is_ok_and(|kind| kind.is_dir()) {
                continue;
            }
            if processes.start_time(pid) != Some(start) {
                found.push(entry.path());
            }
        }
        found.sort();
        found
    }

    /// Remove what [`KernelEnvironments::dead_builders`] finds, returning
    /// what was removed and what could not be.
    #[must_use]
    pub fn remove_dead_builders(
        &self,
        processes: &dyn crate::sandbox::orphans::ProcessTable,
    ) -> (Vec<PathBuf>, Vec<String>) {
        let mut removed = Vec::new();
        let mut failures = Vec::new();
        for dir in self.dead_builders(processes) {
            match std::fs::remove_dir_all(&dir) {
                Ok(()) => removed.push(dir),
                Err(e) => failures.push(format!("{} could not be removed: {e}", dir.display())),
            }
        }
        (removed, failures)
    }
}

impl KernelEnvironments {
    /// The environments a person's `oath python add` set aside when one
    /// made again took their place.
    #[must_use]
    pub fn retired(&self) -> Vec<PathBuf> {
        let Ok(entries) = std::fs::read_dir(&self.root) else {
            return Vec::new();
        };
        let mut found: Vec<PathBuf> = entries
            .flatten()
            .filter(|entry| entry.file_name().to_string_lossy().starts_with(RETIRED))
            .map(|entry| entry.path())
            .collect();
        found.sort();
        found
    }

    /// Remove what [`KernelEnvironments::retired`] finds, returning what was
    /// removed and what could not be.
    ///
    /// Only at a host's start, once every sandbox a dead host left is
    /// ended: a kernel that mounted an environment before it was set aside
    /// reads it through its mount for as long as it runs, and no kernel
    /// runs then. A person's command never calls it.
    #[must_use]
    pub fn remove_retired(&self) -> (Vec<PathBuf>, Vec<String>) {
        let mut removed = Vec::new();
        let mut failures = Vec::new();
        for path in self.retired() {
            let gone = match std::fs::symlink_metadata(&path) {
                Ok(found) if found.is_dir() => std::fs::remove_dir_all(&path),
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
}

/// The pid and start time a staging directory's name gives.
fn builder_of(name: &str) -> Option<(u32, u64)> {
    let rest = name.strip_prefix(STAGING)?;
    let mut parts = rest.splitn(3, '-');
    let pid: u32 = parts.next()?.parse().ok()?;
    let start: u64 = parts.next()?.parse().ok()?;
    let _attempt: u64 = parts.next()?.parse().ok()?;
    (pid > 0).then_some((pid, start))
}

/// The names of the runtime's own locked packages that the runtime holds
/// on this host, in `site`, its packages' directory: what an environment
/// leaves out, since the kernel imports the runtime's first.
///
/// Only those installed: a locked package whose marker is false here, as
/// `colorama`'s is off Windows, is not in the runtime, so a requirement
/// that needs it gets it in the folder's environment like any other
/// dependency rather than nowhere.
fn runtime_packages(site: &Path) -> std::io::Result<Vec<String>> {
    let mut installed = std::collections::BTreeSet::new();
    for entry in std::fs::read_dir(site)? {
        let name = entry?.file_name();
        let name = name.to_string_lossy();
        if let Some(stem) = name.strip_suffix(".dist-info")
            && let Some((package, _version)) = stem.split_once('-')
        {
            installed.insert(oath_core::kernel_environment::normalized_name(package));
        }
    }
    Ok(REQUIREMENTS_LOCK
        .lines()
        .filter_map(|line| {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') || line.starts_with('-') {
                return None;
            }
            let end = line.find(|c: char| !(c.is_ascii_alphanumeric() || "._-".contains(c)))?;
            Some(oath_core::kernel_environment::normalized_name(&line[..end]))
        })
        .filter(|name| installed.contains(name))
        .collect())
}

/// A kernel's package fingerprint: its runtime's alone, or, with its
/// folder's environment mounted, a digest of both, so a kernel's record
/// says what it could import.
#[must_use]
pub fn package_fingerprint(runtime: &str, environment: Option<&ContentDigest>) -> String {
    match environment {
        None => runtime.to_owned(),
        Some(environment) => {
            let mut hasher = blake3::Hasher::new();
            hasher.update(runtime.as_bytes());
            hasher.update(&[0]);
            hasher.update(environment.to_string().as_bytes());
            format!("blake3:{}", hasher.finalize().to_hex())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // An environment is named by a digest of the runtime and the list, so
    // another list, or the same list resolved for another runtime, is another
    // environment, and one recorded for another runtime is never mounted as
    // this one's.
    #[test]
    fn an_environment_is_named_by_the_runtime_and_its_list_and_another_runtimes_is_not_this_ones() {
        let one = KernelEnvironments::digest_of(b"six==1.17.0 --hash=sha256:00\n");
        assert_eq!(
            one,
            KernelEnvironments::digest_of(b"six==1.17.0 --hash=sha256:00\n")
        );
        assert_ne!(
            one,
            KernelEnvironments::digest_of(b"six==1.16.0 --hash=sha256:11\n")
        );
        let dir = tempfile::tempdir().unwrap();
        let environments = KernelEnvironments::new(dir.path());
        let lock = b"six==1.17.0 --hash=sha256:00\n";
        // Recorded with a digest this runtime would not give the list.
        let other = ContentDigest::new(DigestAlgorithm::Blake3, vec![7; 32]).unwrap();
        assert_eq!(environments.on_host(&other, lock), OnHost::OtherRuntime);
        let digest = KernelEnvironments::digest_of(lock);
        assert_eq!(environments.on_host(&digest, lock), OnHost::Missing);
        let made = environments.dir_of(&digest);
        std::fs::create_dir_all(&made).unwrap();
        std::fs::write(made.join(LOCK), b"something else\n").unwrap();
        assert_eq!(
            environments.on_host(&digest, lock),
            OnHost::Missing,
            "no marker"
        );
        std::fs::write(made.join(COMPLETE), b"").unwrap();
        assert_eq!(environments.on_host(&digest, lock), OnHost::Altered);
        std::fs::write(made.join(LOCK), lock).unwrap();
        assert!(matches!(
            environments.on_host(&digest, lock),
            OnHost::Made(_)
        ));
    }

    // A kernel's fingerprint covers its runtime and its folder's environment,
    // so a changed environment changes it.
    #[test]
    fn a_kernels_fingerprint_covers_the_runtime_and_the_environment() {
        let runtime = "blake3:aa";
        assert_eq!(package_fingerprint(runtime, None), runtime);
        let one = ContentDigest::new(DigestAlgorithm::Blake3, vec![1; 32]).unwrap();
        let two = ContentDigest::new(DigestAlgorithm::Blake3, vec![2; 32]).unwrap();
        let with_one = package_fingerprint(runtime, Some(&one));
        assert_ne!(with_one, runtime);
        assert_ne!(with_one, package_fingerprint(runtime, Some(&two)));
        assert_ne!(with_one, package_fingerprint("blake3:bb", Some(&one)));
    }

    // What a killed builder left is found by its builder's pid and start time;
    // a live builder's is left alone.
    #[test]
    fn a_dead_builders_staging_is_found_and_a_live_ones_is_not() {
        struct Table;
        impl crate::sandbox::orphans::ProcessTable for Table {
            fn start_time(&self, pid: u32) -> Option<u64> {
                (pid == 10).then_some(99)
            }
        }
        let dir = tempfile::tempdir().unwrap();
        let environments = KernelEnvironments::new(dir.path());
        let root = dir.path().join("kernel-environments");
        for name in [
            ".staging-10-99-0",
            ".staging-11-5-0",
            ".staging-10-98-1",
            "abcd",
            ".staging-x",
        ] {
            std::fs::create_dir_all(root.join(name)).unwrap();
        }
        let dead = environments.dead_builders(&Table);
        assert_eq!(
            dead,
            vec![root.join(".staging-10-98-1"), root.join(".staging-11-5-0")]
        );
        let (removed, failures) = environments.remove_dead_builders(&Table);
        assert_eq!(removed.len(), 2);
        assert!(failures.is_empty());
        assert!(
            root.join(".staging-10-99-0").is_dir(),
            "a live builder's stays"
        );
        assert!(root.join("abcd").is_dir(), "an environment stays");
    }

    // Item 18 (Judgment): the runtime's own locked packages constrain a
    // folder's list and are left out of it (`--no-emit-package`), since the
    // kernel imports the runtime's first; but only those the runtime holds on
    // this host, so a locked package whose marker is false here is resolved
    // into the folder's environment rather than missing from both.
    #[test]
    fn only_the_runtimes_own_packages_installed_here_are_left_out_of_an_environment() {
        let site = tempfile::tempdir().unwrap();
        for name in [
            "ipython-9.17.1.dist-info",
            "prompt_toolkit-3.0.53.dist-info",
            "IPython",
            "unlocked-1.0.dist-info",
        ] {
            std::fs::create_dir(site.path().join(name)).unwrap();
        }
        let names = runtime_packages(site.path()).unwrap();
        assert_eq!(names, vec!["ipython", "prompt-toolkit"], "{names:?}");
        assert!(
            REQUIREMENTS_LOCK.contains("colorama=="),
            "the runtime locks a package for another platform"
        );
        assert!(!names.contains(&"colorama".to_owned()));
        assert!(runtime_packages(&site.path().join("absent")).is_err());
    }

    // An environment set aside is found by its prefix alone, and removed
    // whether a directory or not; an environment, a staging directory and the
    // home are left.
    #[test]
    fn what_was_set_aside_is_found_and_removed_and_nothing_else_is() {
        let dir = tempfile::tempdir().unwrap();
        let environments = KernelEnvironments::new(dir.path());
        let root = dir.path().join("kernel-environments");
        for name in [".retired-10-99-0", ".staging-10-99-1", ".home", "abcd"] {
            std::fs::create_dir_all(root.join(name).join("site")).unwrap();
        }
        std::fs::write(root.join(".retired-10-99-2"), b"a file").unwrap();
        assert_eq!(
            environments.retired(),
            vec![root.join(".retired-10-99-0"), root.join(".retired-10-99-2")]
        );
        let (removed, failures) = environments.remove_retired();
        assert_eq!(removed.len(), 2);
        assert!(failures.is_empty(), "{failures:?}");
        for name in [".staging-10-99-1", ".home", "abcd"] {
            assert!(root.join(name).is_dir(), "{name} stays");
        }
        assert!(environments.retired().is_empty());
    }
}

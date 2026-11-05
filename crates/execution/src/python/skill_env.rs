//! Executable skills' environments.
//!
//! Each is a virtual environment `uv` makes on the managed runtime, with a
//! skill's hash-locked `requirements.txt` installed into it: every package
//! pinned and hashed, nothing a requirement did not name (`--no-deps`), and
//! wheels only, so nothing is built from source. It is made under the
//! host's data directory in a directory named by the digest of the skill's
//! manifest and requirements, so two skills share one only when both are
//! identical, and it is never changed once made.
//!
//! An environment is made only on a person's install, by the host, outside
//! every sandbox, with `uv`'s emptied environment. It is made against the
//! runtime as a skill's sandbox shows it: its interpreter links and its
//! `pyvenv.cfg` name [`SANDBOX_RUNTIME`], and its bytecode is compiled under
//! [`SANDBOX_SKILL_ENVIRONMENT`], so inside the sandbox it is a working
//! environment, and on the host it runs nothing.
//!
//! Like a runtime, an environment is built in a staging directory and
//! renamed into place last.

use std::path::{Path, PathBuf};
use std::process::Command;

use oath_core::artifact::ContentDigest;

use super::provision::{ManagedPython, ProvisionError, Runtime, SANDBOX_RUNTIME, find_uv, run};
use super::sources::PYTHON_VERSION;

/// Where a skill's sandbox shows its package, read-only.
pub const SANDBOX_SKILL_PACKAGE: &str = "/opt/oath/skill";

/// Where a skill's sandbox shows its environment, read-only.
pub const SANDBOX_SKILL_ENVIRONMENT: &str = "/opt/oath/skill-env";

/// The environments under one data directory.
#[derive(Debug, Clone)]
pub struct SkillEnvironments {
    root: PathBuf,
    python: ManagedPython,
}

/// An environment that is made.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Environment {
    /// Where it is on the host.
    pub dir: PathBuf,
}

impl Environment {
    /// Its interpreter, as a skill's sandbox sees it.
    #[must_use]
    pub fn sandbox_interpreter() -> String {
        format!("{SANDBOX_SKILL_ENVIRONMENT}/bin/python")
    }
}

/// An environment's directory name: its digest's hex. Only the hex, so the
/// name is a path segment whatever algorithm tags the digest.
pub(crate) fn name_of(digest: &ContentDigest) -> String {
    digest
        .to_string()
        .rsplit(':')
        .next()
        .unwrap_or_default()
        .to_owned()
}

impl SkillEnvironments {
    /// The environments under `data_dir/extensions/environments`.
    #[must_use]
    pub fn new(data_dir: &Path) -> Self {
        Self {
            root: data_dir.join("extensions").join("environments"),
            python: ManagedPython::new(data_dir),
        }
    }

    /// The environment `digest` names, if it is made.
    #[must_use]
    pub fn installed(&self, digest: &ContentDigest) -> Option<Environment> {
        let dir = self.root.join(name_of(digest));
        dir.join("COMPLETE")
            .is_file()
            .then_some(Environment { dir })
    }

    /// The environment `digest` names, as a skill's runner is given it: made
    /// again first, whole, from what it holds, when its files are found to
    /// be `uv`'s cache's own ([`super::cache_links`]); `None` when it is not
    /// made.
    ///
    /// Blocking: it walks the environment, and copies it when it is made
    /// again.
    ///
    /// # Errors
    ///
    /// Returns [`ProvisionError::Io`] when one found linked could not be
    /// made again, and then it is not given.
    pub fn installed_own(
        &self,
        digest: &ContentDigest,
    ) -> Result<Option<Environment>, ProvisionError> {
        let Some(made) = self.installed(digest) else {
            return Ok(None);
        };
        if let Some(why) = super::cache_links::to_make_again(&made.dir, &self.python.cache()) {
            tracing::warn!(environment = %made.dir.display(), %why,
                "a skill's environment shares files with uv's cache; making it again");
            super::cache_links::make_again(&made.dir, &self.root)?;
        }
        Ok(Some(made))
    }

    /// Every environment made, by its name, its digest's hex, and where it
    /// is: what `oath doctor` judges.
    #[must_use]
    pub fn made(&self) -> Vec<(String, PathBuf)> {
        let Ok(entries) = std::fs::read_dir(&self.root) else {
            return Vec::new();
        };
        let mut found: Vec<(String, PathBuf)> = entries
            .flatten()
            .filter(|entry| !entry.file_name().to_string_lossy().starts_with('.'))
            .filter(|entry| entry.path().join("COMPLETE").is_file())
            .map(|entry| {
                (
                    entry.file_name().to_string_lossy().into_owned(),
                    entry.path(),
                )
            })
            .collect();
        found.sort();
        found
    }

    /// The directory environments are kept in, where one made again is set
    /// aside and its copy made.
    #[must_use]
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Make the environment `digest` names, holding `requirements`, on
    /// `runtime`; or return it if it is made. `digest` is the skill's
    /// environment digest, which covers `requirements`.
    ///
    /// Blocking: `uv` may download. A caller on an asynchronous runtime runs
    /// it on a blocking thread.
    ///
    /// # Errors
    ///
    /// Returns [`ProvisionError::UvMissing`] without `uv`, and
    /// [`ProvisionError::Failed`] or [`ProvisionError::Io`] for a step that
    /// failed; nothing half-made is left in place.
    pub fn install(
        &self,
        runtime: &Runtime,
        digest: &ContentDigest,
        requirements: &[u8],
    ) -> Result<Environment, ProvisionError> {
        if let Some(made) = self.installed(digest) {
            return Ok(made);
        }
        static MAKING: std::sync::Mutex<()> = std::sync::Mutex::new(());
        let _one = MAKING
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(made) = self.installed(digest) {
            return Ok(made);
        }
        let uv = find_uv().ok_or(ProvisionError::UvMissing)?;
        let io = |path: &Path| {
            let path = path.to_path_buf();
            move |source| ProvisionError::Io { path, source }
        };
        std::fs::create_dir_all(&self.root).map_err(io(&self.root))?;
        let name = name_of(digest);
        static ATTEMPTS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let staging = self.root.join(format!(
            ".staging-{name}-{}-{}",
            std::process::id(),
            ATTEMPTS.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        if staging.exists() {
            std::fs::remove_dir_all(&staging).map_err(io(&staging))?;
        }
        let built = self.build(&uv, runtime, &staging, requirements);
        if let Err(error) = built {
            let _ = std::fs::remove_dir_all(&staging);
            return Err(error);
        }
        let dir = self.root.join(&name);
        place(&staging, &dir, "COMPLETE")?;
        Ok(Environment { dir })
    }

    fn build(
        &self,
        uv: &Path,
        runtime: &Runtime,
        staging: &Path,
        requirements: &[u8],
    ) -> Result<(), ProvisionError> {
        let io = |path: &Path| {
            let path = path.to_path_buf();
            move |source| ProvisionError::Io { path, source }
        };
        // Canonical, so the links `uv` writes name the path rewritten below.
        let runtime_dir = std::fs::canonicalize(&runtime.dir).map_err(io(&runtime.dir))?;
        let host_interpreter = runtime_dir.join(&runtime.interpreter);
        let cache = self.python.cache();
        let home = self.root.join(".home");
        std::fs::create_dir_all(&home).map_err(io(&home))?;
        run(
            "making the skill's environment",
            super::provision::uv_command(uv, &home, &cache)
                .args(["venv", "--relocatable", "--no-project", "--python"])
                .arg(&host_interpreter)
                .arg(staging),
        )?;
        let lock = staging.join("requirements.txt");
        std::fs::write(&lock, requirements).map_err(io(&lock))?;
        if has_requirements(requirements) {
            run(
                "installing the skill's requirements",
                super::provision::uv_command(uv, &home, &cache)
                    .args([
                        "pip",
                        "install",
                        "--require-hashes",
                        "--no-deps",
                        "--only-binary",
                        ":all:",
                    ])
                    // Files of its own, never the cache's
                    // (`provision::LINK_MODE_COPY`).
                    .args(super::provision::LINK_MODE_COPY)
                    .arg("--python")
                    .arg(staging.join("bin").join("python"))
                    .arg("-r")
                    .arg(&lock),
            )?;
        }
        // Compiled now, because a skill's view of its environment is
        // read-only, and recorded under the path it is seen at.
        run(
            "compiling the skill's requirements",
            Command::new(&host_interpreter)
                .env_clear()
                .args(["-I", "-m", "compileall", "-q", "-s"])
                .arg(staging)
                .args(["-p", SANDBOX_SKILL_ENVIRONMENT])
                .arg(staging.join("lib")),
        )?;
        point_at_sandbox_runtime(staging, &runtime_dir)?;
        let complete = staging.join("COMPLETE");
        std::fs::write(&complete, "").map_err(io(&complete))
    }
}

/// Rename a made environment's `staging` directory into place at `dir`,
/// last, so an environment is there whole or not at all; another builder
/// that made the same one meanwhile, its `marker` written, is as good, and
/// `staging` is removed. A skill's environment is never checked against its
/// list once its marker is written, so one with the marker is taken as made; a
/// kernel's is, and is placed by its own `KernelEnvironments::place`, which
/// replaces one found altered.
///
/// # Errors
///
/// Returns [`ProvisionError::Io`] when the rename fails and nothing whole is
/// at `dir`; `staging` is removed either way.
fn place(staging: &Path, dir: &Path, marker: &str) -> Result<(), ProvisionError> {
    match std::fs::rename(staging, dir) {
        Ok(()) => Ok(()),
        // Another host made the same environment meanwhile.
        Err(_) if dir.join(marker).is_file() => {
            let _ = std::fs::remove_dir_all(staging);
            Ok(())
        }
        Err(source) => {
            let _ = std::fs::remove_dir_all(staging);
            Err(ProvisionError::Io {
                path: dir.to_path_buf(),
                source,
            })
        }
    }
}

/// Whether `requirements` names anything: an empty or comment-only file
/// installs nothing, and `uv` would refuse it.
fn has_requirements(requirements: &[u8]) -> bool {
    String::from_utf8_lossy(requirements).lines().any(|line| {
        let line = line.trim();
        !line.is_empty() && !line.starts_with('#')
    })
}

/// Make the environment's interpreter links and `pyvenv.cfg` name the
/// runtime where a skill's sandbox mounts it, [`SANDBOX_RUNTIME`], rather
/// than where it is on the host.
fn point_at_sandbox_runtime(staging: &Path, runtime_dir: &Path) -> Result<(), ProvisionError> {
    let io = |path: &Path| {
        let path = path.to_path_buf();
        move |source| ProvisionError::Io { path, source }
    };
    let host = runtime_dir.to_string_lossy().into_owned();
    let rewrite = |text: &str| text.replace(&host, SANDBOX_RUNTIME);
    let config = staging.join("pyvenv.cfg");
    let text = std::fs::read_to_string(&config).map_err(io(&config))?;
    std::fs::write(&config, rewrite(&text)).map_err(io(&config))?;
    let bin = staging.join("bin");
    for entry in std::fs::read_dir(&bin).map_err(io(&bin))?.flatten() {
        let path = entry.path();
        let Ok(target) = std::fs::read_link(&path) else {
            continue;
        };
        let target = target.to_string_lossy().into_owned();
        if target.starts_with(&host) {
            std::fs::remove_file(&path).map_err(io(&path))?;
            std::os::unix::fs::symlink(rewrite(&target), &path).map_err(io(&path))?;
        }
    }
    // The links by version name lead to `python`, which must now lie in
    // the runtime as mounted, or the environment would not run inside.
    let python = bin.join("python");
    let resolved = std::fs::read_link(&python).map_err(io(&python))?;
    if !resolved.starts_with(SANDBOX_RUNTIME) {
        return Err(ProvisionError::Failed {
            step: "making the skill's environment",
            detail: format!(
                "its interpreter does not lie in the managed runtime (CPython {PYTHON_VERSION})"
            ),
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_environment_is_named_by_its_digest_alone() {
        // Two skills share an environment only when their manifests and
        // requirements are identical, which is what the digest covers.
        let digest: ContentDigest =
            "blake3:00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"
                .parse()
                .unwrap();
        assert_eq!(
            name_of(&digest),
            "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"
        );
        let dir = tempfile::tempdir().unwrap();
        assert!(
            SkillEnvironments::new(dir.path())
                .installed(&digest)
                .is_none()
        );
    }

    #[test]
    fn a_file_of_comments_names_no_requirement() {
        assert!(!has_requirements(b"# nothing\n\n   \n"));
        assert!(has_requirements(b"six==1.17.0 --hash=sha256:00\n"));
    }
}

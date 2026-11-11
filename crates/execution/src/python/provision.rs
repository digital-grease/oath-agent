//! Provisioning the managed Python runtime (closing).
//!
//! `uv`, found in a system directory, installs a pinned CPython and the
//! hash-locked package list under the host's data directory, and the host
//! writes the `oath` SDK and kernel out of its own binary beside them. The
//! runtime's directory is named by a digest of all of it, so a different
//! version or package list is a different directory: an upgrade installs
//! beside what a running kernel uses, never under it.
//!
//! Provisioning is the host's act, outside every sandbox, and the only time the
//! host reaches the network for Python. `uv` runs with an emptied environment,
//! no user or project configuration, and its cache and installs under the data
//! directory, so nothing it does lands in the person's home.
//!
//! An install is built in a staging directory and renamed into place last, so
//! a crash leaves a staging directory, never a runtime that is half there.

use std::path::{Path, PathBuf};
use std::process::Command;

use super::sources::{PYTHON_VERSION, REQUIREMENTS_LOCK, SOURCES};

/// Where a kernel sees its runtime, read-only.
pub const SANDBOX_RUNTIME: &str = "/opt/oath/python";

/// The directories `uv` is looked for in, in order. System directories only:
/// never a `PATH` a workspace or a person's shell configures.
const UV_DIRECTORIES: &[&str] = &["/usr/bin", "/usr/local/bin", "/bin"];

/// How every `uv pip install` that fills a runtime's or an environment's
/// packages places a package's files: copied out of `uv`'s cache, never
/// linked to it, so the runtime and each environment hold files of their
/// own.
///
/// **Judgment.** `uv`'s default, `clone`, reflinks where the filesystem can,
/// and where it cannot, ext4 and tmpfs among them, falls back to `hardlink`,
/// not to `copy`: every file it installs is then the cache's own inode. A
/// file changed in place in one environment changes the cache, and every
/// environment made from it afterwards, another folder's or the same one
/// made again, holds the change; neither the lock nor `--require-hashes`
/// sees it, since both check the wheel and not what was unpacked from it.
/// That breaks what an environment found altered relies on, being made
/// again afresh (`kernel_env`'s "Made again whole"). `copy` is the one mode
/// that keeps an environment independent of the cache on every filesystem.
/// Its cost is the disk and the time a reflink would save on btrfs or XFS,
/// paid once per environment, at a person's command.
pub(crate) const LINK_MODE_COPY: [&str; 2] = ["--link-mode", "copy"];

/// The host environment `uv` may see, for reaching the network the way the
/// host does. Every other variable is cleared.
const PASSED_THROUGH: &[&str] = &[
    "HTTPS_PROXY",
    "HTTP_PROXY",
    "NO_PROXY",
    "https_proxy",
    "http_proxy",
    "no_proxy",
    "SSL_CERT_FILE",
    "SSL_CERT_DIR",
];

/// Why the runtime could not be provisioned.
#[derive(Debug, thiserror::Error)]
pub enum ProvisionError {
    /// `uv` is not installed in a system directory.
    #[error(
        "uv is not installed in a system directory ({}); install it to run Python",
        UV_DIRECTORIES.join(", ")
    )]
    UvMissing,
    /// A step failed, with the tail of what it said.
    #[error("provisioning failed at {step}: {detail}")]
    Failed {
        /// Which step.
        step: &'static str,
        /// What went wrong.
        detail: String,
    },
    /// The data directory could not be written.
    #[error("provisioning could not write {path}: {source}")]
    Io {
        /// Where.
        path: PathBuf,
        /// Why.
        source: std::io::Error,
    },
}

/// A provisioned runtime.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Runtime {
    /// The digest naming it.
    pub id: String,
    /// Where it is on the host.
    pub dir: PathBuf,
    /// Its CPython version.
    pub version: String,
    /// The digest of its locked packages and the host's Python sources.
    pub package_fingerprint: String,
    /// Its interpreter, relative to `dir`.
    pub interpreter: String,
}

impl Runtime {
    /// The interpreter as a kernel's sandbox sees it.
    #[must_use]
    pub fn sandbox_interpreter(&self) -> String {
        format!("{SANDBOX_RUNTIME}/{}", self.interpreter)
    }

    /// The arguments that start the kernel: isolated from any environment,
    /// writing no bytecode into the read-only runtime, with the runtime's
    /// packages first on the path.
    #[must_use]
    pub fn kernel_arguments() -> Vec<String> {
        vec![
            "-I".to_owned(),
            "-B".to_owned(),
            "-c".to_owned(),
            format!(
                "import sys, runpy; sys.path.insert(0, '{SANDBOX_RUNTIME}/site'); \
                 runpy.run_module('oath_kernel', run_name='__main__')"
            ),
        ]
    }
}

impl Runtime {
    /// The arguments that start a kernel whose folder has an environment: as
    /// [`Runtime::kernel_arguments`], with the environment's packages at the
    /// end of the path, after the runtime's and the standard library, so none
    /// of them can stand in for `oath`, IPython or anything the runtime holds.
    /// Put on the path as it is, so no `.pth` file in it runs.
    #[must_use]
    pub fn kernel_arguments_with_environment() -> Vec<String> {
        vec![
            "-I".to_owned(),
            "-B".to_owned(),
            "-c".to_owned(),
            format!(
                "import sys, runpy; sys.path.insert(0, '{SANDBOX_RUNTIME}/site'); \
                 sys.path.append('{}/site'); \
                 runpy.run_module('oath_kernel', run_name='__main__')",
                super::kernel_env::SANDBOX_KERNEL_ENVIRONMENT
            ),
        ]
    }
}

impl Runtime {
    /// The arguments that start a skill's runner, given to its environment's
    /// interpreter: isolated, writing no bytecode, with the SDK alone and the
    /// skill's package on the path before its environment's packages.
    #[must_use]
    pub fn skill_runner_arguments() -> Vec<String> {
        vec![
            "-I".to_owned(),
            "-B".to_owned(),
            "-c".to_owned(),
            format!(
                "import sys, runpy; sys.path[:0] = ['{SANDBOX_RUNTIME}/sdk', '{}']; \
                 runpy.run_module('oath.skill_runner', run_name='__main__')",
                super::skill_env::SANDBOX_SKILL_PACKAGE
            ),
        ]
    }
}

impl Runtime {
    /// The arguments that start a Python plugin, given to its environment's
    /// interpreter: isolated, writing no bytecode, with the SDK and the
    /// plugin's package on the path before its environment's packages, its
    /// module run as `__main__`. The module's path is an argument, never part
    /// of the code run, so no path can be read as Python.
    #[must_use]
    pub fn plugin_arguments(package: &str, module: &str) -> Vec<String> {
        vec![
            "-I".to_owned(),
            "-B".to_owned(),
            "-c".to_owned(),
            format!(
                "import sys, runpy; sys.path[:0] = ['{SANDBOX_RUNTIME}/sdk', sys.argv[1]]; \
                 sys.argv = sys.argv[2:]; runpy.run_path(sys.argv[0], run_name='__main__')"
            ),
            package.to_owned(),
            format!("{package}/{module}"),
        ]
    }
}

/// The managed runtimes under one data directory.
#[derive(Debug, Clone)]
pub struct ManagedPython {
    root: PathBuf,
}

impl ManagedPython {
    /// The runtimes under `data_dir/python`.
    #[must_use]
    pub fn new(data_dir: &Path) -> Self {
        Self {
            root: data_dir.join("python"),
        }
    }

    /// The digest of the locked packages and the host's Python sources.
    #[must_use]
    pub fn package_fingerprint() -> String {
        fingerprint_of(REQUIREMENTS_LOCK, SOURCES)
    }

    /// The digest naming the runtime this build provisions: its CPython
    /// version and its package fingerprint.
    #[must_use]
    pub fn runtime_id() -> String {
        runtime_id_of(PYTHON_VERSION, &Self::package_fingerprint())
    }

    fn dir_of(&self, id: &str) -> PathBuf {
        self.root.join(id)
    }

    /// This build's runtime, if it is installed.
    #[must_use]
    pub fn installed(&self) -> Option<Runtime> {
        let id = Self::runtime_id();
        let dir = self.dir_of(&id);
        if !dir.join("COMPLETE").is_file() {
            return None;
        }
        let manifest = std::fs::read_to_string(dir.join("MANIFEST")).ok()?;
        let interpreter = manifest
            .lines()
            .find_map(|line| line.strip_prefix("interpreter="))?
            .to_owned();
        Some(Runtime {
            id,
            dir,
            version: PYTHON_VERSION.to_owned(),
            package_fingerprint: Self::package_fingerprint(),
            interpreter,
        })
    }

    /// This build's runtime as a kernel or a skill's runner is given it:
    /// made again first, whole, from what it holds, when its files are
    /// found to be `uv`'s cache's own, as a runtime made before every
    /// install copied may hold ([`super::cache_links`]); `None` when it is not
    /// installed. Doctor reads [`ManagedPython::installed`] and changes
    /// nothing.
    ///
    /// Blocking: it walks the runtime, and copies it when it is made again.
    ///
    /// # Errors
    ///
    /// Returns [`ProvisionError::Io`] when a runtime found linked could not
    /// be made again, and then it is not given.
    pub fn installed_own(&self) -> Result<Option<Runtime>, ProvisionError> {
        let Some(runtime) = self.installed() else {
            return Ok(None);
        };
        if let Some(why) = super::cache_links::to_make_again(&runtime.dir, &self.cache()) {
            tracing::warn!(runtime = %runtime.id, %why,
                "the managed Python runtime shares files with uv's cache; making it again");
            super::cache_links::make_again(&runtime.dir, &self.root)?;
        }
        Ok(Some(runtime))
    }

    /// Where `uv`'s cache is kept, which every runtime and environment is
    /// installed from.
    #[must_use]
    pub fn cache(&self) -> PathBuf {
        self.root.join("cache")
    }

    /// Install this build's runtime, or return it if it is installed.
    ///
    /// Blocking: it runs `uv`, which downloads. A caller on an asynchronous
    /// runtime runs it on a blocking thread.
    ///
    /// # Errors
    ///
    /// Returns [`ProvisionError::UvMissing`] without `uv`, and
    /// [`ProvisionError::Failed`] or [`ProvisionError::Io`] for a step that
    /// failed; nothing half-installed is left in place.
    pub fn install(&self) -> Result<Runtime, ProvisionError> {
        if let Some(runtime) = self.installed() {
            return Ok(runtime);
        }
        // One install at a time in a process: two sessions starting kernels
        // together would otherwise download the same runtime twice. Another
        // process installing at once builds in its own staging directory, and
        // whichever renames second finds the first's (below).
        static INSTALLING: std::sync::Mutex<()> = std::sync::Mutex::new(());
        let _one = INSTALLING
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(runtime) = self.installed() {
            return Ok(runtime);
        }
        let uv = find_uv().ok_or(ProvisionError::UvMissing)?;
        let id = Self::runtime_id();
        let io = |path: &Path| {
            let path = path.to_path_buf();
            move |source| ProvisionError::Io { path, source }
        };
        std::fs::create_dir_all(&self.root).map_err(io(&self.root))?;
        static ATTEMPTS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let staging = self.root.join(format!(
            ".staging-{id}-{}-{}",
            std::process::id(),
            ATTEMPTS.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        if staging.exists() {
            std::fs::remove_dir_all(&staging).map_err(io(&staging))?;
        }
        std::fs::create_dir_all(&staging).map_err(io(&staging))?;
        let result = self.build(&uv, &staging);
        match result {
            Ok(interpreter) => {
                let final_dir = self.dir_of(&id);
                match std::fs::rename(&staging, &final_dir) {
                    Ok(()) => {}
                    // Another host installed the same runtime meanwhile.
                    Err(_) if final_dir.join("COMPLETE").is_file() => {
                        let _ = std::fs::remove_dir_all(&staging);
                    }
                    Err(source) => {
                        let _ = std::fs::remove_dir_all(&staging);
                        return Err(ProvisionError::Io {
                            path: final_dir,
                            source,
                        });
                    }
                }
                Ok(Runtime {
                    id,
                    dir: self.dir_of(&Self::runtime_id()),
                    version: PYTHON_VERSION.to_owned(),
                    package_fingerprint: Self::package_fingerprint(),
                    interpreter,
                })
            }
            Err(error) => {
                let _ = std::fs::remove_dir_all(&staging);
                Err(error)
            }
        }
    }

    /// Build a runtime in `staging`; returns its interpreter's relative path.
    fn build(&self, uv: &Path, staging: &Path) -> Result<String, ProvisionError> {
        let io = |path: &Path| {
            let path = path.to_path_buf();
            move |source| ProvisionError::Io { path, source }
        };
        let interpreters = staging.join("interpreters");
        run(
            "installing CPython",
            self.uv(uv, staging)
                .env("UV_PYTHON_INSTALL_DIR", &interpreters)
                .args(["python", "install", "--no-bin", PYTHON_VERSION]),
        )?;
        let interpreter = find_interpreter(&interpreters).ok_or(ProvisionError::Failed {
            step: "finding the installed interpreter",
            detail: format!(
                "no CPython {PYTHON_VERSION} under {}",
                interpreters.display()
            ),
        })?;
        let lock = staging.join("requirements.lock");
        std::fs::write(&lock, REQUIREMENTS_LOCK).map_err(io(&lock))?;
        let site = staging.join("site");
        run(
            "installing the locked packages",
            self.uv(uv, staging)
                .args([
                    "pip",
                    "install",
                    "--require-hashes",
                    "--no-deps",
                    "--only-binary",
                    ":all:",
                ])
                .args(LINK_MODE_COPY)
                .arg("--python")
                .arg(staging.join(&interpreter))
                .arg("--target")
                .arg(&site)
                .arg("-r")
                .arg(&lock),
        )?;
        // The SDK goes in twice: with the kernel's packages in `site`, and
        // alone in `sdk`, for a skill, whose path must hold its own packages
        // and none of the kernel's.
        let sdk = staging.join("sdk");
        for (relative, text) in SOURCES {
            let mut targets = vec![site.join(relative)];
            if relative.starts_with("oath/") {
                targets.push(sdk.join(relative));
            }
            for path in targets {
                if let Some(parent) = path.parent() {
                    std::fs::create_dir_all(parent).map_err(io(parent))?;
                }
                std::fs::write(&path, text).map_err(io(&path))?;
            }
        }
        // Compiled now, because the kernel's view of the runtime is read-only
        // and could write no bytecode itself.
        run(
            "compiling the packages",
            Command::new(staging.join(&interpreter))
                .env_clear()
                .args(["-I", "-m", "compileall", "-q", "-d"])
                .arg(format!("{SANDBOX_RUNTIME}/site"))
                .arg(&site),
        )?;
        run(
            "compiling the SDK",
            Command::new(staging.join(&interpreter))
                .env_clear()
                .args(["-I", "-m", "compileall", "-q", "-d"])
                .arg(format!("{SANDBOX_RUNTIME}/sdk"))
                .arg(&sdk),
        )?;
        let fingerprint = staging.join("FINGERPRINT");
        std::fs::write(&fingerprint, Self::package_fingerprint()).map_err(io(&fingerprint))?;
        let manifest = staging.join("MANIFEST");
        std::fs::write(
            &manifest,
            format!("version={PYTHON_VERSION}\ninterpreter={interpreter}\n"),
        )
        .map_err(io(&manifest))?;
        let complete = staging.join("COMPLETE");
        std::fs::write(&complete, "").map_err(io(&complete))?;
        Ok(interpreter)
    }

    /// `uv`, with nothing of the host's environment but how it reaches the
    /// network, and everything it keeps under the data directory.
    fn uv(&self, uv: &Path, staging: &Path) -> Command {
        let mut command = uv_command(uv, staging, &self.cache());
        command.env("UV_PYTHON_BIN_DIR", staging.join("bin"));
        command
    }
}

/// `uv` with an emptied environment: a system `PATH`, `home` as its home,
/// `cache` as its cache, no user or project configuration, and of the host's
/// variables only those that say how to reach the network.
pub(crate) fn uv_command(uv: &Path, home: &Path, cache: &Path) -> Command {
    let mut command = Command::new(uv);
    command
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("HOME", home)
        .env("UV_CACHE_DIR", cache)
        .env("UV_NO_CONFIG", "1")
        .env("UV_PYTHON_PREFERENCE", "only-managed")
        .env("UV_NO_PROGRESS", "1");
    for name in PASSED_THROUGH {
        if let Some(value) = std::env::var_os(name) {
            command.env(name, value);
        }
    }
    command
}

/// `uv`, found in a system directory.
#[must_use]
pub fn find_uv() -> Option<PathBuf> {
    find_uv_under(Path::new("/"))
}

/// `uv`, found in a system directory of the filesystem rooted at `root`,
/// named as the host names it: `oath doctor`'s lookup under a host a test
/// lays out.
#[must_use]
pub fn find_uv_under(root: &Path) -> Option<PathBuf> {
    UV_DIRECTORIES
        .iter()
        .map(|dir| Path::new(dir).join("uv"))
        .find(|path| root.join(path.strip_prefix("/").unwrap_or(path)).is_file())
}

/// The system directories `uv` is looked for in.
#[must_use]
pub fn uv_directories() -> &'static [&'static str] {
    UV_DIRECTORIES
}

/// The installed interpreter, relative to the runtime directory.
fn find_interpreter(interpreters: &Path) -> Option<String> {
    let entries = std::fs::read_dir(interpreters).ok()?;
    let mut found = None;
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        if name.starts_with(&format!("cpython-{PYTHON_VERSION}-")) {
            let candidate = entry.path().join("bin").join("python3");
            if candidate.exists() {
                found = Some(format!("interpreters/{name}/bin/python3"));
            }
        }
    }
    found
}

/// Run one step, keeping the tail of what it said for an error.
pub(crate) fn run(step: &'static str, command: &mut Command) -> Result<(), ProvisionError> {
    let output = command.output().map_err(|e| ProvisionError::Failed {
        step,
        detail: e.to_string(),
    })?;
    if output.status.success() {
        return Ok(());
    }
    let said = String::from_utf8_lossy(&output.stderr);
    let tail: String = said
        .lines()
        .rev()
        .take(8)
        .collect::<Vec<_>>()
        .into_iter()
        .rev()
        .collect::<Vec<_>>()
        .join("\n");
    Err(ProvisionError::Failed { step, detail: tail })
}

/// The package fingerprint of a lock and the sources written beside it:
/// every source's path and text, so changing any of them, the kernel's
/// display publisher among them, names another runtime, which a host then
/// provisions on first use.
fn fingerprint_of(lock: &str, sources: &[(&str, &str)]) -> String {
    let mut hasher = blake3::Hasher::new();
    hasher.update(lock.as_bytes());
    for (path, text) in sources {
        hasher.update(path.as_bytes());
        hasher.update(&[0]);
        hasher.update(text.as_bytes());
        hasher.update(&[0]);
    }
    format!("blake3:{}", hasher.finalize().to_hex())
}

/// The runtime's name from its CPython version and package fingerprint.
fn runtime_id_of(version: &str, fingerprint: &str) -> String {
    let mut hasher = blake3::Hasher::new();
    hasher.update(version.as_bytes());
    hasher.update(&[0]);
    hasher.update(fingerprint.as_bytes());
    hasher.finalize().to_hex()[..32].to_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    // The runtime's digest changes with its sources, the kernel's display
    // publisher among them, so a host whose installed runtime holds the sources
    // of an earlier build finds none installed and provisions again on first
    // use, never running a kernel without the publisher.
    #[test]
    fn changed_kernel_sources_name_another_runtime_which_is_provisioned_again() {
        let display = SOURCES
            .iter()
            .position(|(path, _)| *path == "oath_kernel/display.py")
            .expect("the display publisher is embedded and digested");
        let mut changed: Vec<(&str, String)> = SOURCES
            .iter()
            .map(|(path, text)| (*path, (*text).to_owned()))
            .collect();
        changed[display]
            .1
            .push_str("\n# an earlier build's publisher\n");
        let changed: Vec<(&str, &str)> = changed
            .iter()
            .map(|(path, text)| (*path, text.as_str()))
            .collect();
        let earlier = runtime_id_of(PYTHON_VERSION, &fingerprint_of(REQUIREMENTS_LOCK, &changed));
        assert_ne!(earlier, ManagedPython::runtime_id());
        assert_eq!(
            ManagedPython::runtime_id(),
            runtime_id_of(PYTHON_VERSION, &ManagedPython::package_fingerprint())
        );
        // A data directory holding only the earlier build's runtime, whole,
        // has none of this build's installed: `install` provisions it.
        let dir = tempfile::tempdir().unwrap();
        let installed = dir.path().join("python").join(&earlier);
        std::fs::create_dir_all(&installed).unwrap();
        std::fs::write(installed.join("COMPLETE"), "").unwrap();
        std::fs::write(
            installed.join("MANIFEST"),
            "interpreter=/opt/oath/python/bin/python3\n",
        )
        .unwrap();
        assert!(ManagedPython::new(dir.path()).installed().is_none());
    }

    #[test]
    fn a_runtime_is_named_by_everything_it_holds() {
        // A different version or package list is a different directory, so an
        // upgrade never installs under a running kernel.
        let id = ManagedPython::runtime_id();
        assert_eq!(id, ManagedPython::runtime_id(), "deterministic");
        assert_eq!(id.len(), 32);
        assert!(ManagedPython::package_fingerprint().starts_with("blake3:"));
    }

    #[test]
    fn nothing_is_installed_in_an_empty_data_directory() {
        let dir = tempfile::tempdir().unwrap();
        assert!(ManagedPython::new(dir.path()).installed().is_none());
    }

    // A kernel whose folder has packages puts them at the end of its path,
    // after the runtime's own and the standard library, by appending the
    // directory itself, never through `site`, so no `.pth` file in it runs.
    #[test]
    fn a_folders_packages_come_after_the_runtimes_on_the_kernels_path() {
        let arguments = Runtime::kernel_arguments_with_environment();
        assert_eq!(&arguments[..2], ["-I", "-B"]);
        let code = &arguments[3];
        let runtime = code
            .find(&format!("sys.path.insert(0, '{SANDBOX_RUNTIME}/site')"))
            .expect("the runtime's site first");
        let environment = code
            .find(&format!(
                "sys.path.append('{}/site')",
                super::super::kernel_env::SANDBOX_KERNEL_ENVIRONMENT
            ))
            .expect("the folder's packages last");
        let kernel = code.find("oath_kernel").unwrap();
        assert!(runtime < environment && environment < kernel, "{code}");
        assert!(!code.contains("addsitedir"), "{code}");
    }

    #[test]
    fn the_kernel_starts_isolated_and_writes_no_bytecode() {
        let arguments = Runtime::kernel_arguments();
        assert_eq!(&arguments[..2], ["-I", "-B"]);
        assert!(arguments[3].contains("oath_kernel"));
    }
}

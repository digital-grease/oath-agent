//! What a result ran on: hardware, operating system and kernel, filesystem, Rust
//! and Python versions, build profile, project commit, the benchmark's fixture
//! version, and the store's durability mode.
//!
//! Read from the host as it is, and `unknown` where a fact cannot be read,
//! never guessed. Two results are compared only when everything here but
//! the commit is the same ([`Environment::comparable`]): a difference in
//! hardware or build profile is not a regression.

use std::path::Path;

use serde::{Deserialize, Serialize};

use oath_core::eval::{BuildProfile, Durability};

/// What a result ran on.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Environment {
    /// The processor's model.
    pub cpu: String,
    /// Logical processors available.
    pub cores: u32,
    /// Memory, in bytes, when it could be read.
    pub memory_bytes: Option<u64>,
    /// The operating system's name.
    pub os: String,
    /// The kernel's release.
    pub kernel: String,
    /// The filesystem the benchmark's files were on.
    pub filesystem: String,
    /// The Rust compiler that built it.
    pub rust: String,
    /// The Python runtime, where the benchmark ran one.
    pub python: Option<String>,
    /// How it was built.
    pub build_profile: BuildProfile,
    /// The project commit, with `-dirty` when the tree had changes.
    pub commit: String,
    /// The benchmark's fixture version.
    pub fixture_version: u32,
    /// The store's durability mode.
    pub durability: Durability,
}

impl Environment {
    /// The environment as read now, for files under `scratch`.
    #[must_use]
    pub fn read(scratch: &Path, fixture_version: u32, python: Option<String>) -> Self {
        Self {
            cpu: cpuinfo("model name").unwrap_or_else(unknown),
            cores: std::thread::available_parallelism()
                .map_or(0, |n| u32::try_from(n.get()).unwrap_or(u32::MAX)),
            memory_bytes: meminfo_total(),
            os: os_release().unwrap_or_else(unknown),
            kernel: read_trimmed("/proc/sys/kernel/osrelease").unwrap_or_else(unknown),
            filesystem: filesystem_of(scratch).unwrap_or_else(unknown),
            rust: env!("OATH_BENCH_RUSTC").to_owned(),
            python,
            build_profile: if cfg!(debug_assertions) {
                BuildProfile::Debug
            } else {
                BuildProfile::Release
            },
            commit: commit().unwrap_or_else(unknown),
            fixture_version,
            durability: durability(),
        }
    }

    /// Everything but the commit, for finding a result to compare with.
    #[must_use]
    pub fn comparable(&self) -> Self {
        Self {
            commit: String::new(),
            ..self.clone()
        }
    }
}

fn unknown() -> String {
    "unknown".to_owned()
}

fn read_trimmed(path: &str) -> Option<String> {
    std::fs::read_to_string(path)
        .ok()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
}

fn cpuinfo(key: &str) -> Option<String> {
    let text = std::fs::read_to_string("/proc/cpuinfo").ok()?;
    text.lines()
        .find_map(|line| {
            let (k, v) = line.split_once(':')?;
            (k.trim() == key).then(|| v.trim().to_owned())
        })
        .filter(|v| !v.is_empty())
}

fn meminfo_total() -> Option<u64> {
    let text = std::fs::read_to_string("/proc/meminfo").ok()?;
    let line = text.lines().find(|l| l.starts_with("MemTotal:"))?;
    let kib: u64 = line.split_whitespace().nth(1)?.parse().ok()?;
    kib.checked_mul(1024)
}

fn os_release() -> Option<String> {
    let text = std::fs::read_to_string("/etc/os-release").ok()?;
    text.lines().find_map(|line| {
        line.strip_prefix("PRETTY_NAME=")
            .map(|v| v.trim_matches('"').to_owned())
    })
}

/// The type of the filesystem mounted deepest above `path`.
fn filesystem_of(path: &Path) -> Option<String> {
    let path = path.canonicalize().ok()?;
    let mounts = std::fs::read_to_string("/proc/mounts").ok()?;
    mounts
        .lines()
        .filter_map(|line| {
            let mut fields = line.split_whitespace();
            let (_, point, kind) = (fields.next()?, fields.next()?, fields.next()?);
            path.starts_with(point)
                .then(|| (point.len(), kind.to_owned()))
        })
        .max_by_key(|(depth, _)| *depth)
        .map(|(_, kind)| kind)
}

/// The commit of the tree this crate was built from, `-dirty` when it has
/// changes.
fn commit() -> Option<String> {
    let dir = env!("CARGO_MANIFEST_DIR");
    let git = |args: &[&str]| {
        std::process::Command::new("git")
            .args(["-C", dir])
            .args(args)
            .output()
            .ok()
            .filter(|o| o.status.success())
    };
    let head = String::from_utf8(git(&["rev-parse", "HEAD"])?.stdout)
        .ok()?
        .trim()
        .to_owned();
    let dirty = git(&["status", "--porcelain", "--untracked-files=no"])
        .is_some_and(|o| !o.stdout.is_empty());
    Some(if dirty { format!("{head}-dirty") } else { head })
}

/// The durability mode a store opens with when nothing says otherwise,
/// which every benchmark here uses.
fn durability() -> Durability {
    match oath_store::DatabaseConfig::new("unused.db").synchronous {
        oath_store::SynchronousMode::Full => Durability::Full,
        oath_store::SynchronousMode::Normal => Durability::Normal,
        oath_store::SynchronousMode::Off => Durability::Off,
    }
}

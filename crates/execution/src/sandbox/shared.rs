//! A loopback and a `/tmp` of one worker's own, that its commands share.
//!
//! Every sandbox has a network namespace of its own with loopback alone, so a
//! server one command starts is reached by nothing another command does, and a
//! `/tmp` of its own, so what one leaves there the next does not find. A
//! delegated worker's commands may be given one of each between them instead:
//! the same nothing, a namespace with loopback and no way out, and an empty
//! folder, joined by each of its sandboxes and by nobody else's. A test then
//! reaches the server started before it at `localhost`, or at a socket in
//! `/tmp`, and neither reaches the host or any other worker's.
//!
//! # Made once, joined by each launch
//!
//! The namespace is made by bubblewrap, which brings its loopback up, holding
//! nothing else, and is then let go of: what keeps it is the two descriptors
//! this host opened of it, of the user namespace that owns it and of the
//! network namespace itself. They go with this value, and the namespace with
//! them once no process is in it.
//!
//! A launch joins it with `nsenter`, before bubblewrap builds the sandbox in a
//! user namespace nested in the owning one. The sandbox's processes hold no
//! capability over either, may make no namespace of their own as ever, and
//! are given neither descriptor. Everything else a sandbox is, its other files,
//! processes, limits and filter, is each command's own.
//!
//! # The folder
//!
//! Its caller's to place and to remove, beside the view the worker works in. It
//! is a folder of the person's alone where nothing of theirs is, so nothing on
//! the host makes a socket there for a command to reach, and what a command
//! leaves in it the host never reads.
//!
//! # A site is still one command's
//!
//! A command granted a site speaks to its own gateway through a proxy on
//! loopback, which in a shared namespace every command could connect to. So
//! each such proxy listens at a loopback address of its own and serves only the
//! processes of its own sandbox: it finds the connection's other end among the
//! open descriptors of the processes it can see, which are its sandbox's and no
//! other's ([`crate::egress::forwarder`]).

use std::io;
use std::net::Ipv4Addr;
use std::os::fd::OwnedFd;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use super::ExtensionMount;

/// The descriptors each launch maps the two namespaces onto: one digit each,
/// which is what every `sh` can close.
pub(super) const USER_DESCRIPTOR: std::os::fd::RawFd = 7;
/// See [`USER_DESCRIPTOR`].
pub(super) const NETWORK_DESCRIPTOR: std::os::fd::RawFd = 8;

/// The program that joins a namespace. A system path, never looked up.
pub const NSENTER: &str = "/usr/bin/nsenter";

/// What `nsenter` runs: bubblewrap, with the namespaces' descriptors closed
/// first, so nothing in the sandbox is given either. A literal, every word a
/// positional parameter.
const CLOSE: &str = "exec \"$@\" 7<&- 8<&-";

/// How long making one may take. **Provisional**: a tenth of a second is
/// usual, on a loaded host a little more.
const MAKING: Duration = Duration::from_secs(20);

#[derive(Debug)]
struct Namespaces {
    user: OwnedFd,
    network: OwnedFd,
}

/// What one worker's commands share, a network and a folder, and the address
/// one of its launches is given for its proxy. Cloned, it is the same.
#[derive(Debug, Clone)]
pub struct Shared {
    namespaces: Arc<Namespaces>,
    tmp: Arc<Path>,
    proxy: Ipv4Addr,
    held: Arc<[String]>,
    shows: Arc<[ExtensionMount]>,
}

impl PartialEq for Shared {
    fn eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.namespaces, &other.namespaces)
            && self.tmp == other.tmp
            && self.proxy == other.proxy
            && self.held == other.held
            && self.shows == other.shows
    }
}

impl Eq for Shared {}

impl Shared {
    /// Make one, with the bubblewrap at `launcher`, whose `/tmp` is the folder
    /// at `tmp`, made if it is not there. Must be called within a Tokio
    /// runtime.
    ///
    /// # Errors
    ///
    /// Returns why it could not be made, a folder at `tmp` that is not this
    /// user's alone among the reasons; nothing is left running.
    pub async fn make(launcher: &Path, tmp: impl Into<PathBuf>) -> io::Result<Self> {
        use tokio::io::AsyncReadExt as _;
        let tmp: PathBuf = tmp.into();
        folder_of_its_own(&tmp)?;
        if !Path::new(NSENTER).is_file() {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                format!("{NSENTER} is not installed"),
            ));
        }
        let mut holder = tokio::process::Command::new(launcher)
            .args([
                "--unshare-user",
                "--unshare-net",
                "--die-with-parent",
                "--cap-drop",
                "ALL",
                "--clearenv",
                "--ro-bind",
                "/usr",
                "/usr",
                "--symlink",
                "usr/lib",
                "/lib",
                "--symlink",
                "usr/lib64",
                "/lib64",
                "--",
                "/usr/bin/cat",
            ])
            .env_clear()
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .kill_on_drop(true)
            .spawn()?;
        // It answers once its loopback is up and the command runs, and so
        // once its namespaces are the ones to open.
        let made = async {
            let (mut to, mut from) = (
                holder.stdin.take().ok_or(io::ErrorKind::BrokenPipe)?,
                holder.stdout.take().ok_or(io::ErrorKind::BrokenPipe)?,
            );
            tokio::io::AsyncWriteExt::write_all(&mut to, b"!").await?;
            let mut said = [0u8; 1];
            from.read_exact(&mut said).await?;
            let launched = holder.id().ok_or(io::ErrorKind::NotFound)?;
            let inside = super::bubblewrap::child_of(launched).ok_or(io::ErrorKind::NotFound)?;
            let open = |kind: &str| {
                std::fs::File::open(format!("/proc/{inside}/ns/{kind}")).map(OwnedFd::from)
            };
            io::Result::Ok(Namespaces {
                user: open("user")?,
                network: open("net")?,
            })
        };
        let made = tokio::time::timeout(MAKING, made)
            .await
            .unwrap_or_else(|_| Err(io::ErrorKind::TimedOut.into()));
        // Held by the descriptors from here on.
        let _ = holder.kill().await;
        let namespaces = match made {
            Ok(namespaces) => namespaces,
            Err(error) => {
                let mut why = String::new();
                if let Some(pipe) = holder.stderr.as_mut() {
                    let _ = pipe.take(2_000).read_to_string(&mut why).await;
                }
                return Err(io::Error::new(
                    error.kind(),
                    format!(
                        "a worker's shared network could not be made: {error} {}",
                        why.trim()
                    ),
                ));
            }
        };
        Ok(Self {
            tmp: tmp.into(),
            namespaces: Arc::new(namespaces),
            proxy: Ipv4Addr::LOCALHOST,
            held: Arc::new([]),
            shows: Arc::new([]),
        })
    }

    /// The same, `names` of the workspace held in place in each of its commands'
    /// sandboxes: what is in one is changed as ever, and it is not itself
    /// removed, renamed or replaced.
    ///
    /// For a worker whose own sandbox shows something in place of one. The two
    /// sandboxes show one folder, and the kernel lets go of what is mounted over
    /// a name in every one of them once the name is removed in any: a command
    /// that made such a folder anew would show the worker its own.
    #[must_use]
    pub fn holding(mut self, names: Vec<String>) -> Self {
        self.held = names.into();
        self
    }

    /// The same, `shows` in each of its commands' sandboxes, read-only.
    #[must_use]
    pub fn showing(mut self, shows: Vec<ExtensionMount>) -> Self {
        self.shows = shows.into();
        self
    }

    /// What each of its commands is shown beside the workspace.
    #[must_use]
    pub fn shows(&self) -> &[ExtensionMount] {
        &self.shows
    }

    /// What of the workspace is held in place, each by its path below it.
    #[must_use]
    pub fn held(&self) -> &[String] {
        &self.held
    }

    /// The same network, for the process `process`: its proxy, if it has one,
    /// at a loopback address made from the process's identity, so that two at
    /// once do not meet.
    #[must_use]
    pub fn for_process(&self, process: oath_core::ids::ProcessId) -> Self {
        let digest = blake3::hash(process.to_string().as_bytes());
        let [a, b, c, ..] = *digest.as_bytes();
        Self {
            tmp: Arc::clone(&self.tmp),
            namespaces: Arc::clone(&self.namespaces),
            held: Arc::clone(&self.held),
            shows: Arc::clone(&self.shows),
            // Never 127.0.x.x, where a command's own servers listen, nor an
            // address that ends in what some tools take for a broadcast.
            proxy: Ipv4Addr::new(127, a % 254 + 1, b, c % 254 + 1),
        }
    }

    /// Where its process's proxy listens.
    #[must_use]
    pub const fn proxy(&self) -> Ipv4Addr {
        self.proxy
    }

    /// The folder shown as `/tmp`, as it is on the host.
    #[must_use]
    pub fn tmp(&self) -> &Path {
        &self.tmp
    }

    /// The words before bubblewrap's own path that join it.
    pub(super) fn joining() -> Vec<std::ffi::OsString> {
        [
            NSENTER.to_owned(),
            // Its user is this process's already, and joining as the
            // namespace's own root would be refused.
            "--preserve-credentials".to_owned(),
            format!("--user=/proc/self/fd/{USER_DESCRIPTOR}"),
            format!("--net=/proc/self/fd/{NETWORK_DESCRIPTOR}"),
            "--".to_owned(),
            super::bubblewrap::TRAMPOLINE_SHELL.to_owned(),
            "-c".to_owned(),
            CLOSE.to_owned(),
            "oath-network".to_owned(),
        ]
        .map(Into::into)
        .to_vec()
    }

    /// The descriptors one launch is given.
    pub(super) fn descriptors(&self) -> io::Result<[(std::os::fd::RawFd, OwnedFd); 2]> {
        Ok([
            (USER_DESCRIPTOR, self.namespaces.user.try_clone()?),
            (NETWORK_DESCRIPTOR, self.namespaces.network.try_clone()?),
        ])
    }
}

/// The folder at `tmp`, made if it is not there: this user's alone, and no
/// link to another.
fn folder_of_its_own(tmp: &Path) -> io::Result<()> {
    use std::os::unix::fs::DirBuilderExt as _;
    match std::fs::DirBuilder::new().mode(0o700).create(tmp) {
        Ok(()) => {}
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
        Err(error) => return Err(error),
    }
    if private(tmp) {
        Ok(())
    } else {
        Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "the folder a worker's commands share as /tmp is not its person's alone",
        ))
    }
}

/// Whether `folder` is a folder, no link, that this process's user owns and
/// nobody else may enter.
pub(super) fn private(folder: &Path) -> bool {
    use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
    std::fs::symlink_metadata(folder).is_ok_and(|meta| {
        meta.is_dir()
            && meta.uid() == rustix::process::getuid().as_raw()
            && meta.permissions().mode() & 0o077 == 0
    })
}

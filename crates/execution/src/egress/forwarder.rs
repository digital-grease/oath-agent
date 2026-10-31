//! The forwarder a sandbox with network runs inside, before its command
//! ("Reaching it").
//!
//! The installed binary's own hidden subcommand, `oath __egress-forwarder`
//! (one installed executable), bound read-only into the sandbox at
//! [`super::FORWARDER_TARGET`], and this function its body, so a test can run
//! it from an executable of its own. It is convenience, not enforcement:
//! everything in the sandbox runs as the same user, so a process may end it and
//! speak to the gateway's socket itself, and the gateway checks every request
//! whoever sends it.
//!
//! # Two steps
//!
//! The backend's launch (`crate::sandbox::bubblewrap`, `EGRESS_SCRIPT`)
//! runs it with [`START`] last, inside the sandbox, under the syscall filter
//! and in the sandbox's cgroup, before the command, and waits for it:
//!
//! 1. **`start`** binds `127.0.0.1:`[`super::PROXY_PORT`], then runs itself
//!    again with [`SERVE`] in place of [`START`], the listening socket its
//!    standard input and nothing else open, prints [`READY`], and exits. The
//!    socket is listening before the command starts, so its first
//!    connection waits in the backlog rather than racing the forwarder; and
//!    since `start` exits, the server it started is the namespace init's
//!    child, never the command's, which can wait for its own children
//!    without meeting it.
//! 2. **`serve`** takes the socket from its standard input and relays each
//!    connection to [`super::SOCKET_TARGET`], until the sandbox ends: when
//!    the command exits, bubblewrap's init exits and the kernel ends every
//!    other process of the PID namespace.

use std::ffi::OsString;
use std::io::Write as _;
use std::net::Ipv4Addr;
use std::os::fd::{AsFd as _, OwnedFd};
use std::sync::Arc;

/// The last argument of the forwarder's first step.
pub const START: &str = "start";

/// The last argument of its second.
pub const SERVE: &str = "serve";

/// What the first step prints once its socket is listening.
pub const READY: &str = "oath-egress-forwarder: listening";

/// The installed binary's hidden subcommand that runs the forwarder.
pub const SUBCOMMAND: &str = "__egress-forwarder";

/// The executable a sandbox's launch runs as its forwarder, bound read-only
/// at [`super::FORWARDER_TARGET`], and the arguments it is given before its
/// step's name.
///
/// In a host, the installed binary and its hidden subcommand
/// ([`Forwarder::installed`]). A library's tests have no installed binary,
/// so they name an executable of their own that calls [`run`] with what it
/// was given; whatever it is, it runs inside the sandbox, under its filter
/// and in its cgroup, with no more authority than the command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Forwarder {
    executable: std::path::PathBuf,
    arguments: Vec<OsString>,
}

impl Forwarder {
    /// The installed binary at `executable`, run as `oath __egress-forwarder`.
    #[must_use]
    pub fn installed(executable: impl Into<std::path::PathBuf>) -> Self {
        Self::new(executable, vec![SUBCOMMAND.into()])
    }

    /// `executable`, given `arguments` and then its step's name.
    #[must_use]
    pub fn new(executable: impl Into<std::path::PathBuf>, arguments: Vec<OsString>) -> Self {
        Self {
            executable: executable.into(),
            arguments,
        }
    }

    /// Where it is on the host.
    #[must_use]
    pub fn executable(&self) -> &std::path::Path {
        &self.executable
    }

    /// Its argument vector inside the sandbox, its first step's: the bound
    /// executable, its arguments, and [`START`].
    #[must_use]
    pub fn start_command(&self) -> Vec<OsString> {
        let mut out = vec![OsString::from(super::FORWARDER_TARGET)];
        out.extend(self.arguments.iter().cloned());
        out.push(START.into());
        out
    }
}

/// The most connections relayed at once: more than the gateway's own
/// bound, which is the one that counts (**Provisional**).
const MAX_RELAYS: usize = 256;

/// Run the forwarder's step named by the last of `arguments`, the whole
/// argument vector it was started with, its program first. Returns the
/// process's exit status.
#[must_use]
pub fn run(arguments: &[OsString]) -> i32 {
    match arguments.last().and_then(|a| a.to_str()) {
        Some(START) if arguments.len() >= 2 => start(arguments),
        Some(SERVE) => serve(),
        _ => {
            let _ = writeln!(
                std::io::stderr(),
                "oath egress forwarder: run only by a sandbox's launch, as `{START}` or `{SERVE}`"
            );
            2
        }
    }
}

fn start(arguments: &[OsString]) -> i32 {
    let listener = match std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, super::PROXY_PORT)) {
        Ok(listener) => listener,
        Err(error) => {
            let _ = writeln!(
                std::io::stderr(),
                "oath egress forwarder: 127.0.0.1:{} could not be bound: {error}",
                super::PROXY_PORT
            );
            return 1;
        }
    };
    let mut again: Vec<OsString> = arguments[1..arguments.len() - 1].to_vec();
    again.push(SERVE.into());
    let socket: OwnedFd = listener.into();
    let spawned = std::process::Command::new(&arguments[0])
        .args(again)
        .stdin(std::process::Stdio::from(socket))
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn();
    match spawned {
        // Not waited for: once this step exits, the namespace's init is its
        // parent, and the namespace's end is its end.
        Ok(_server) => {
            let _ = writeln!(std::io::stdout(), "{READY}");
            0
        }
        Err(error) => {
            let _ = writeln!(
                std::io::stderr(),
                "oath egress forwarder: its server could not be started: {error}"
            );
            1
        }
    }
}

fn serve() -> i32 {
    let socket = match std::io::stdin().as_fd().try_clone_to_owned() {
        Ok(socket) => socket,
        Err(_) => return 1,
    };
    let listener = std::net::TcpListener::from(socket);
    // Run by hand, standard input is no socket, and nothing is served.
    if listener.local_addr().is_err() || listener.set_nonblocking(true).is_err() {
        return 1;
    }
    let Ok(runtime) = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    else {
        return 1;
    };
    runtime.block_on(async move {
        let Ok(listener) = tokio::net::TcpListener::from_std(listener) else {
            return 1;
        };
        let relays = Arc::new(tokio::sync::Semaphore::new(MAX_RELAYS));
        loop {
            let Ok((mut tcp, _)) = listener.accept().await else {
                // Out of descriptors, or a connection gone before it was
                // taken: the next may be taken.
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
                continue;
            };
            let Ok(permit) = Arc::clone(&relays).try_acquire_owned() else {
                continue;
            };
            tokio::spawn(async move {
                let _permit = permit;
                if let Ok(mut unix) = tokio::net::UnixStream::connect(super::SOCKET_TARGET).await {
                    let _ = tokio::io::copy_bidirectional(&mut tcp, &mut unix).await;
                }
            });
        }
    })
}

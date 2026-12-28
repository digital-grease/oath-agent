//! What an agent program starts to reach this host's tools.
//!
//! The program takes a server of tools as a command it runs beside itself and
//! speaks to over that command's standard streams. The tools are the host's:
//! they run commands in sandboxes, ask people and read the ledger, none of
//! which is in the program's sandbox. So the command is the installed binary's
//! hidden subcommand, `oath __program-tools` (one installed executable), bound
//! read-only at [`TARGET`], and all it does is pass bytes between its streams
//! and one socket, [`SOCKET_TARGET`], which the host listens at for that task
//! alone. It holds nothing and decides nothing: whatever in that sandbox speaks
//! to the socket itself is answered the same.

use std::ffi::OsString;
use std::io::{Read, Write};
use std::path::PathBuf;

use crate::sandbox::executable::HostExecutable;

/// The installed binary's hidden subcommand that runs it.
pub const SUBCOMMAND: &str = "__program-tools";

/// Where its executable is in the program's sandbox, read-only.
pub const TARGET: &str = "/opt/oath/bin/oath-tools";

/// Where the host's socket is in the program's sandbox.
pub const SOCKET_TARGET: &str = "/run/oath/tools.sock";

/// The executable an agent program starts to reach the host's tools, bound
/// read-only at [`TARGET`], and the arguments it is given.
///
/// In a host, the installed binary and its hidden subcommand
/// ([`ToolsLink::installed`]). A library's tests name one of their own that
/// calls [`run`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ToolsLink {
    executable: HostExecutable,
    arguments: Vec<OsString>,
    browser: Vec<OsString>,
}

impl ToolsLink {
    /// The installed binary, `executable`, run as `oath __program-tools`: in a
    /// host, its own, held by the descriptor it opened at its start
    /// ([`HostExecutable::own`]).
    #[must_use]
    pub fn installed(executable: impl Into<HostExecutable>) -> Self {
        Self::new(
            executable,
            vec![SUBCOMMAND.into()],
            vec![super::browser::SUBCOMMAND.into()],
        )
    }

    /// `executable`, given `arguments` to reach the tools, and `browser` and a
    /// page's address to ask for it in its person's browser
    /// ([`super::browser`]).
    #[must_use]
    pub fn new(
        executable: impl Into<HostExecutable>,
        arguments: Vec<OsString>,
        browser: Vec<OsString>,
    ) -> Self {
        Self {
            executable: executable.into(),
            arguments,
            browser,
        }
    }

    /// The executable a launch binds, by its descriptor or its path.
    #[must_use]
    pub const fn host_executable(&self) -> &HostExecutable {
        &self.executable
    }

    /// What the program is told to start, in its sandbox.
    #[must_use]
    pub fn command(&self) -> Vec<String> {
        in_the_sandbox(&self.arguments)
    }

    /// What it opens a page with there, given the page's address.
    #[must_use]
    pub fn browser(&self) -> Vec<String> {
        in_the_sandbox(&self.browser)
    }
}

fn in_the_sandbox(arguments: &[OsString]) -> Vec<String> {
    std::iter::once(TARGET.to_owned())
        .chain(
            arguments
                .iter()
                .map(|argument| argument.to_string_lossy().into_owned()),
        )
        .collect()
}

/// The host's tools for one task, as its program's sandbox is given them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ToolsBinding {
    /// The socket the host listens at for this task, in its own runtime
    /// directory.
    pub socket: PathBuf,
    /// What the program starts to reach it.
    pub link: ToolsLink,
}

/// The folder a run's socket is in, private; removed when this is let go.
#[derive(Debug)]
pub struct SocketFolder(tempfile::TempDir);

impl SocketFolder {
    /// A new one below `within`, the host's private runtime directory.
    ///
    /// # Errors
    ///
    /// Returns the I/O error that stopped it being made.
    pub fn new(within: &std::path::Path) -> std::io::Result<Self> {
        use std::os::unix::fs::PermissionsExt as _;
        tempfile::Builder::new()
            .prefix("t-")
            .rand_bytes(6)
            .permissions(std::fs::Permissions::from_mode(0o700))
            .tempdir_in(within)
            .map(Self)
    }

    /// Where the socket is made in it.
    #[must_use]
    pub fn socket(&self) -> PathBuf {
        self.0.path().join("s")
    }

    /// Listen at it. A socket is made by a name of about a hundred bytes at
    /// most, and a runtime directory's may be longer, so it is made by the
    /// folder's own descriptor; its sandbox is shown it at a short name.
    ///
    /// # Errors
    ///
    /// Returns the I/O error that stopped it.
    pub fn listen(&self) -> std::io::Result<tokio::net::UnixListener> {
        use std::os::fd::AsRawFd as _;
        let folder = std::fs::File::open(self.0.path())?;
        tokio::net::UnixListener::bind(format!("/proc/self/fd/{}/s", folder.as_raw_fd()))
    }
}

/// Pass bytes between this process's standard streams and the host's socket
/// until the host closes it, and return the status to exit with.
#[must_use]
pub fn run() -> i32 {
    let connected = std::os::unix::net::UnixStream::connect(SOCKET_TARGET)
        .and_then(|socket| socket.try_clone().map(|reading| (socket, reading)));
    let (mut to_host, mut from_host) = match connected {
        Ok(halves) => halves,
        Err(error) => {
            let _ = writeln!(
                std::io::stderr(),
                "the host's tools could not be reached: {error}"
            );
            return 1;
        }
    };
    // What the program says, until it says no more: the host is told so and
    // may still answer what it was asked.
    std::thread::spawn(move || {
        let _ = pass(&mut std::io::stdin().lock(), &mut to_host);
        let _ = to_host.shutdown(std::net::Shutdown::Write);
    });
    match pass(&mut from_host, &mut std::io::stdout().lock()) {
        Ok(()) => 0,
        Err(_) => 1,
    }
}

/// Copy until `from` ends, each piece passed on as it comes.
pub(super) fn pass(from: &mut impl Read, to: &mut impl Write) -> std::io::Result<()> {
    let mut piece = vec![0u8; 64 * 1024];
    loop {
        let read = match from.read(&mut piece) {
            Ok(0) => return Ok(()),
            Ok(read) => read,
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(error),
        };
        to.write_all(&piece[..read])?;
        to.flush()?;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_program_is_told_to_start_what_its_sandbox_shows_it() {
        let link = ToolsLink::installed(PathBuf::from("/usr/bin/oath"));
        assert_eq!(link.command(), [TARGET, SUBCOMMAND]);
        assert_eq!(
            link.host_executable().path(),
            std::path::Path::new("/usr/bin/oath")
        );
    }

    #[test]
    fn every_byte_is_passed_on_as_it_comes() {
        let said: Vec<u8> = (0..200_000u32).flat_map(u32::to_le_bytes).collect();
        let mut heard = Vec::new();
        pass(&mut said.as_slice(), &mut heard).unwrap();
        assert_eq!(heard, said);
    }
}

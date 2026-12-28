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
//!    connection to [`super::SOCKET_TARGET`], in a loopback its sandbox shares
//!    only those of its own sandbox's processes, until the sandbox ends: when
//!    the command exits, bubblewrap's init exits and the kernel ends every
//!    other process of the PID namespace.
//!
//! # Each connection
//!
//! Relayed each way on its own (`relay`): what the gateway sends reaches
//! the client whatever became of the other way, so a gateway's answer is
//! passed on though it no longer takes what the client sends; and once the
//! gateway takes nothing more, what the client still sends is read and
//! dropped, for a bounded time and number of bytes (`LINGER`), before the
//! connection is closed, so the client's end is not reset before it reads
//! the answer ("a refusal's lingering close").

use std::ffi::OsString;
use std::io::Write as _;
use std::net::{Ipv4Addr, SocketAddr};
use std::os::fd::{AsFd as _, OwnedFd};
use std::sync::Arc;

/// The last argument of the forwarder's first step.
pub const START: &str = "start";

/// The last argument of its second.
pub const SERVE: &str = "serve";

/// The word before the address a forwarder listens at in a loopback its
/// sandbox shares.
pub const AT: &str = "at";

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
    executable: crate::sandbox::executable::HostExecutable,
    arguments: Vec<OsString>,
}

impl Forwarder {
    /// The installed binary, `executable`, run as `oath __egress-forwarder`:
    /// in a host, its own, held by the descriptor it opened at its start
    /// ([`crate::sandbox::executable::HostExecutable::own`]).
    #[must_use]
    pub fn installed(executable: impl Into<crate::sandbox::executable::HostExecutable>) -> Self {
        Self::new(executable, vec![SUBCOMMAND.into()])
    }

    /// `executable`, given `arguments` and then its step's name.
    #[must_use]
    pub fn new(
        executable: impl Into<crate::sandbox::executable::HostExecutable>,
        arguments: Vec<OsString>,
    ) -> Self {
        Self {
            executable: executable.into(),
            arguments,
        }
    }

    /// Where it is on the host, or was when the host opened it.
    #[must_use]
    pub fn executable(&self) -> &std::path::Path {
        self.executable.path()
    }

    /// The executable a launch binds, by its descriptor or its path.
    #[must_use]
    pub const fn host_executable(&self) -> &crate::sandbox::executable::HostExecutable {
        &self.executable
    }

    /// Its argument vector inside the sandbox, its first step's: the bound
    /// executable, its arguments, where it listens when its sandbox shares its
    /// loopback, after [`AT`], and [`START`].
    #[must_use]
    pub fn start_command(&self, shared: Option<Ipv4Addr>) -> Vec<OsString> {
        let mut out = vec![OsString::from(super::FORWARDER_TARGET)];
        out.extend(self.arguments.iter().cloned());
        if let Some(address) = shared {
            out.extend([AT.into(), address.to_string().into()]);
        }
        out.push(START.into());
        out
    }
}

/// The most connections relayed at once: more than the gateway's own
/// bound, which is the one that counts (**Provisional**).
const MAX_RELAYS: usize = 256;

/// How long, and for how many bytes, a client is read on once its gateway
/// takes nothing more: the gateway's own bounds ([`super::LIMITS`]'s
/// `linger` and `linger_bytes`, **Provisional** there and for the same
/// reason), since the forwarder passes on the close the gateway made.
const LINGER: Linger = Linger {
    time: super::LIMITS.linger,
    bytes: super::LIMITS.linger_bytes,
};

/// A lingering close's bounds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Linger {
    /// How long the client is read on, at most.
    time: std::time::Duration,
    /// How many bytes, at most.
    bytes: usize,
}

/// Run the forwarder's step named by the last of `arguments`, the whole
/// argument vector it was started with, its program first. Returns the
/// process's exit status.
#[must_use]
pub fn run(arguments: &[OsString]) -> i32 {
    match arguments.last().and_then(|a| a.to_str()) {
        Some(START) if arguments.len() >= 2 => start(arguments),
        Some(SERVE) => serve(shared_at(arguments)),
        _ => {
            let _ = writeln!(
                std::io::stderr(),
                "oath egress forwarder: run only by a sandbox's launch, as `{START}` or `{SERVE}`"
            );
            2
        }
    }
}

/// Where a forwarder whose sandbox shares its loopback listens, as its
/// arguments say; `None` for one whose loopback is its sandbox's own.
fn shared_at(arguments: &[OsString]) -> Option<Ipv4Addr> {
    let [.., word, address, _] = arguments else {
        return None;
    };
    (word == AT)
        .then(|| address.to_str()?.parse().ok())
        .flatten()
}

/// Whether the socket at the other end of a connection from `client` to
/// `server`, both on loopback, is one a process of this sandbox holds open.
///
/// A shared loopback has other sandboxes' processes on it, which a site granted
/// to this one's is not for. The kernel's table of connections, which is the
/// network's, names the other end's socket, and only a process of this
/// sandbox's own is to be seen in its `/proc`: so a socket no process there
/// holds is somebody else's. Anything that cannot be read is no.
fn from_this_sandbox(client: SocketAddr, server: SocketAddr) -> bool {
    let (SocketAddr::V4(client), SocketAddr::V4(server)) = (client, server) else {
        return false;
    };
    // The kernel writes an address as its bytes read as one number.
    let written = |at: std::net::SocketAddrV4| {
        format!(
            "{:08X}:{:04X}",
            u32::from_ne_bytes(at.ip().octets()),
            at.port()
        )
    };
    let (theirs, ours) = (written(client), written(server));
    let Ok(table) = std::fs::read_to_string("/proc/self/net/tcp") else {
        return false;
    };
    let Some(inode) = table.lines().skip(1).find_map(|line| {
        let fields: Vec<&str> = line.split_whitespace().collect();
        (fields.get(1) == Some(&theirs.as_str()) && fields.get(2) == Some(&ours.as_str()))
            .then(|| fields.get(9).map(|inode| (*inode).to_owned()))
            .flatten()
    }) else {
        return false;
    };
    let wanted = format!("socket:[{inode}]");
    let Ok(processes) = std::fs::read_dir("/proc") else {
        return false;
    };
    processes
        .flatten()
        .filter(|entry| {
            entry
                .file_name()
                .to_str()
                .is_some_and(|name| name.bytes().all(|b| b.is_ascii_digit()))
        })
        .filter_map(|process| std::fs::read_dir(process.path().join("fd")).ok())
        .flat_map(|descriptors| descriptors.flatten())
        .any(|descriptor| {
            std::fs::read_link(descriptor.path())
                .is_ok_and(|open| open.as_os_str() == wanted.as_str())
        })
}

fn start(arguments: &[OsString]) -> i32 {
    let address = shared_at(arguments).unwrap_or(Ipv4Addr::LOCALHOST);
    let listener = match std::net::TcpListener::bind((address, super::PROXY_PORT)) {
        Ok(listener) => listener,
        Err(error) => {
            let _ = writeln!(
                std::io::stderr(),
                "oath egress forwarder: {address}:{} could not be bound: {error}",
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

fn serve(shared: Option<Ipv4Addr>) -> i32 {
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
            let Ok((mut tcp, client)) = listener.accept().await else {
                // Out of descriptors, or a connection gone before it was
                // taken: the next may be taken.
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
                continue;
            };
            let Ok(permit) = Arc::clone(&relays).try_acquire_owned() else {
                continue;
            };
            let ours = shared.is_none()
                || tcp
                    .local_addr()
                    .is_ok_and(|server| from_this_sandbox(client, server));
            if !ours {
                // Another sandbox's: closed, and nothing said to it.
                continue;
            }
            tokio::spawn(async move {
                let _permit = permit;
                if let Ok(unix) = tokio::net::UnixStream::connect(super::SOCKET_TARGET).await {
                    relay(&mut tcp, unix, LINGER).await;
                }
            });
        }
    })
}

/// Relay one connection, `client` the TCP one, `gateway` its connection to
/// the gateway, until each way has ended.
///
/// Each way runs on its own, never ended by the other's failure: the
/// gateway's way until the gateway closes or fails, then the client's side
/// shut; the client's way until the client closes, its side to the gateway
/// then shut, or until the gateway takes nothing more. In that last case
/// the client is read on and what it sends dropped, for `linger` at most,
/// once the gateway's way has ended, so a close of the client with bytes
/// unread, which sends it a reset, does not discard an answer it has not
/// read yet.
async fn relay(
    client: &mut tokio::net::TcpStream,
    mut gateway: tokio::net::UnixStream,
    linger: Linger,
) {
    use tokio::io::AsyncWriteExt as _;
    let (mut from_client, mut to_client) = client.split();
    let (mut from_gateway, mut to_gateway) = gateway.split();
    let up = async {
        let copied = tokio::io::copy(&mut from_client, &mut to_gateway).await;
        let _ = to_gateway.shutdown().await;
        // Ended by the client's close, or by the gateway taking nothing.
        copied.is_ok()
    };
    let down = async {
        let _ = tokio::io::copy(&mut from_gateway, &mut to_client).await;
        let _ = to_client.shutdown().await;
    };
    let (client_closed, ()) = tokio::join!(up, down);
    if !client_closed {
        let _ =
            tokio::time::timeout(linger.time, super::drain(&mut from_client, linger.bytes)).await;
    }
}

#[cfg(test)]
mod tests {
    use std::io::{Read as _, Write as _};
    use std::sync::mpsc;
    use std::time::Duration;

    use super::{Linger, relay};

    /// What the stand-in gateway answers.
    const ANSWER: &[u8] = b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n";

    /// Relay one connection to a stand-in gateway that takes the first
    /// 1,024 bytes it is sent and then nothing more, says so on the
    /// channel `client` is given, and answers [`ANSWER`] a moment later, as
    /// a gateway closing on bytes unread past its own bounds does; `client`
    /// speaks to the forwarder over TCP.
    fn relayed(linger: Linger, client: impl FnOnce(std::net::TcpStream, mpsc::Receiver<()>)) {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("gateway.sock");
        let listener = std::os::unix::net::UnixListener::bind(&path).unwrap();
        let (stopped, told) = mpsc::channel();
        let gateway = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut first = [0u8; 1024];
            stream.read_exact(&mut first).unwrap();
            stream.shutdown(std::net::Shutdown::Read).unwrap();
            stopped.send(()).unwrap();
            std::thread::sleep(Duration::from_millis(300));
            let _ = stream.write_all(ANSWER);
        });
        let tcp = std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).unwrap();
        let address = tcp.local_addr().unwrap();
        let forwarder = std::thread::spawn(move || {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            runtime.block_on(async move {
                tcp.set_nonblocking(true).unwrap();
                let tcp = tokio::net::TcpListener::from_std(tcp).unwrap();
                let (mut client, _) = tcp.accept().await.unwrap();
                let gateway = tokio::net::UnixStream::connect(&path).await.unwrap();
                relay(&mut client, gateway, linger).await;
            });
        });
        let stream = std::net::TcpStream::connect(address).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(20)))
            .unwrap();
        client(stream, told);
        gateway.join().unwrap();
        forwarder.join().unwrap();
    }

    /// Its head, then, once the gateway takes nothing more, more bytes.
    fn send_past_the_gateway(stream: &mut std::net::TcpStream, told: &mpsc::Receiver<()>) {
        stream.write_all(&[b'a'; 2048]).unwrap();
        told.recv().unwrap();
        stream.write_all(&[b'a'; 64 * 1024]).unwrap();
    }

    // The forwarder reads a client on for as long, and for as many bytes, as
    // the gateway it passes on does.
    #[test]
    fn the_forwarders_lingering_bounds_are_the_gateways() {
        let gateway = crate::egress::LIMITS;
        assert_eq!(super::LINGER.time, gateway.linger);
        assert_eq!(super::LINGER.bytes, gateway.linger_bytes);
        assert!(gateway.linger > Duration::ZERO && gateway.linger_bytes > 0);
    }

    // The gateway's answer reaches the client though the gateway took nothing
    // more of what the client sent, and its end, never a reset: its way to the
    // gateway failing ends neither the other way nor, at once, the connection,
    // whose bytes still unread are read on.
    #[test]
    fn the_gateways_answer_reaches_a_client_whose_bytes_it_no_longer_takes() {
        let linger = Linger {
            time: Duration::from_secs(10),
            bytes: 1 << 20,
        };
        relayed(linger, |mut stream, told| {
            send_past_the_gateway(&mut stream, &told);
            // Its answer, ended while the forwarder still reads it on.
            stream
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            let mut answer = Vec::new();
            stream
                .read_to_end(&mut answer)
                .expect("the answer ended, not reset or left open");
            assert_eq!(answer, ANSWER, "{}", String::from_utf8_lossy(&answer));
            // Still read on, not closed with its bytes unread, which would
            // have reset it and failed this write.
            std::thread::sleep(Duration::from_millis(200));
            stream.write_all(b"more").expect("read on, not reset");
            stream.shutdown(std::net::Shutdown::Write).unwrap();
        });
    }

    // The forwarder's reading on is bounded in bytes. A client that sends on
    // without end is closed once the bound is read, its writes then failing,
    // and its answer is still there to read.
    #[test]
    fn a_client_that_sends_on_is_closed_past_the_lingering_bytes() {
        let linger = Linger {
            time: Duration::from_secs(60),
            bytes: 64 * 1024,
        };
        relayed(linger, |mut stream, told| {
            send_past_the_gateway(&mut stream, &told);
            let chunk = [b'a'; 64 * 1024];
            let mut sent = 0usize;
            while sent < 256 << 20 {
                if stream.write_all(&chunk).is_err() {
                    break;
                }
                sent += chunk.len();
            }
            assert!(sent < 64 << 20, "read on past its bound: {sent} bytes");
            let mut answer = vec![0u8; ANSWER.len()];
            stream.read_exact(&mut answer).unwrap();
            assert_eq!(answer, ANSWER);
        });
    }

    // The forwarder's reading on is bounded in time. A client that trickles
    // bytes on, never reaching the bound in bytes, is closed once the time is
    // up.
    #[test]
    fn a_client_that_trickles_on_is_closed_past_the_lingering_time() {
        let linger = Linger {
            time: Duration::from_millis(300),
            bytes: 1 << 30,
        };
        relayed(linger, |mut stream, told| {
            send_past_the_gateway(&mut stream, &told);
            let until = std::time::Instant::now() + Duration::from_secs(10);
            let mut closed = false;
            while std::time::Instant::now() < until {
                if stream.write_all(b"a").is_err() {
                    closed = true;
                    break;
                }
                std::thread::sleep(Duration::from_millis(20));
            }
            assert!(closed, "read on past its time");
        });
    }
}

//! Where the client protocol is spoken, and how a frame is delimited.
//!
//! Name the local transports:
//!
//! ```text
//! Unix    → Unix domain socket
//! Windows → named pipe
//! ```
//!
//! with stdio available for adapters, tests, and SSH bridges, and no public TCP
//! listener by default. [`Endpoint`] is that list. It carries the variant for
//! every platform rather than only the one this build can serve, because a
//! platform gap that cannot be *named* is a gap a caller discovers as a type
//! error on someone else's machine. Asking for a transport this platform does
//! not have is [`TransportError::Unsupported`], which is
//! "clearly surfaced".
//!
//! # Framing
//!
//! The design leaves framing to the transport: "newline-delimited or length-prefixed
//! depending transport".
//!
//! **Provisional:** newline-delimited JSON on every transport. The design offers the
//! choice per transport and this build makes the same choice for all of them, because
//! one framing means a person can `socat` the socket and read what is going past,
//! which is the same argument makes for SQLite for JSON. A transport that later wants
//! length prefixes can have them without the other transports changing; that is what
//! leaves open.
//!
//! A JSON value is written on one line: `serde_json` emits no bare newline
//! inside a compact value, so the delimiter cannot appear inside a frame.

use std::path::{Path, PathBuf};

use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

/// Where a client and a server meet.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Endpoint {
    /// A Unix domain socket at this path.
    ///
    /// The default on Unix. Permissions restrict it to the user account, which
    /// is the whole of local authorization at this milestone.
    UnixSocket(PathBuf),
    /// A Windows named pipe of this name.
    ///
    /// Declared, not served: Linux the complete implementation first. Asking
    /// for one on a platform that has none is [`TransportError::Unsupported`].
    NamedPipe(String),
    /// The process's own standard input and output.
    ///
    /// "stdio is available for adapters, tests, and SSH bridges". Makes it the
    /// initial remote path, under SSH.
    Stdio,
}

impl Endpoint {
    /// A Unix socket at `path`.
    pub fn unix(path: impl Into<PathBuf>) -> Self {
        Self::UnixSocket(path.into())
    }

    /// How to name this endpoint to a person.
    #[must_use]
    pub fn describe(&self) -> String {
        match self {
            Self::UnixSocket(path) => path.display().to_string(),
            Self::NamedPipe(name) => format!(r"\\.\pipe\{name}"),
            Self::Stdio => "stdio".to_owned(),
        }
    }
}

/// Why a transport operation failed.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum TransportError {
    /// This platform has no implementation of the requested transport.
    #[error("{transport} is not available on this platform")]
    Unsupported {
        /// Which transport was asked for.
        transport: &'static str,
    },

    /// The endpoint could not be listened on or connected to.
    #[error("{what}: {source}")]
    Io {
        /// What was being attempted.
        what: String,
        /// The underlying failure.
        #[source]
        source: std::io::Error,
    },

    /// A frame was not valid JSON, or not the expected shape.
    #[error("malformed frame: {0}")]
    Malformed(#[from] serde_json::Error),

    /// A frame exceeded [`MAX_FRAME_BYTES`].
    #[error("a frame exceeded the {MAX_FRAME_BYTES} byte limit")]
    FrameTooLarge,

    /// The peer closed the connection.
    #[error("the peer closed the connection")]
    Closed,
}

impl TransportError {
    fn io(what: impl Into<String>, source: std::io::Error) -> Self {
        Self::Io {
            what: what.into(),
            source,
        }
    }
}

/// The largest frame either side will read.
///
/// **Provisional.** The design keeps bulk content out of events and payloads
/// entirely: an event payload is bounded at 64 KiB by the writer, and anything
/// larger travels as an artifact id. A megabyte therefore holds any legitimate
/// frame with an order of magnitude to spare, while stopping a peer from making
/// the other side allocate without bound. The number is here rather than in the
/// specification because the framing and no size.
pub const MAX_FRAME_BYTES: usize = 1024 * 1024;

/// One side of an open connection, speaking newline-delimited JSON.
///
/// Split into a reader and a writer half so a server can push event frames while
/// a request is in flight: the two halves are owned by different tasks, and
/// neither waits on the other.
pub struct FrameReader<R> {
    inner: BufReader<R>,
    /// Bytes, not text. A frame is decoded once it is whole: a character can
    /// straddle two reads, and decoding each piece as it arrives would replace
    /// both halves with a replacement character.
    line: Vec<u8>,
}

// Written out rather than derived: the halves are routinely boxed as
// `Box<dyn AsyncRead + Send + Unpin>`, which is not `Debug`, and the workspace
// lint requires every public type to be.
impl<R> std::fmt::Debug for FrameReader<R> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FrameReader")
            .field("buffered", &self.line.len())
            .finish_non_exhaustive()
    }
}

impl<R: tokio::io::AsyncRead + Unpin> FrameReader<R> {
    /// Wrap a readable half.
    pub fn new(inner: R) -> Self {
        Self {
            inner: BufReader::new(inner),
            line: Vec::new(),
        }
    }

    /// Read the next frame, or `None` at end of stream.
    ///
    /// # Errors
    ///
    /// Returns [`TransportError::FrameTooLarge`] if a line exceeds
    /// [`MAX_FRAME_BYTES`], [`TransportError::Malformed`] if it is not the
    /// expected JSON shape, and [`TransportError::Io`] for a read failure.
    pub async fn read<T: serde::de::DeserializeOwned>(
        &mut self,
    ) -> Result<Option<T>, TransportError> {
        loop {
            self.line.clear();
            let mut total = 0usize;
            let mut ended = false;
            // Read through the buffer rather than with `read_until`, which
            // appends until the delimiter *or end of stream*: a peer that never
            // sends a newline would make this side allocate without bound, and
            // the cap would be checked only after the damage. Here it is checked
            // against what has been consumed so far, so a peer holding the
            // delimiter back is refused at the limit rather than at exhaustion.
            while !ended {
                let available = self
                    .inner
                    .fill_buf()
                    .await
                    .map_err(|e| TransportError::io("reading a frame", e))?;
                if available.is_empty() {
                    if total == 0 {
                        return Ok(None);
                    }
                    break;
                }
                let take = match available.iter().position(|byte| *byte == b'\n') {
                    Some(at) => {
                        ended = true;
                        at + 1
                    }
                    None => available.len(),
                };
                let content = if ended {
                    &available[..take - 1]
                } else {
                    &available[..take]
                };
                total += take;
                if total > MAX_FRAME_BYTES {
                    self.inner.consume(take);
                    return Err(TransportError::FrameTooLarge);
                }
                self.line.extend_from_slice(content);
                self.inner.consume(take);
            }
            if !self.line.iter().all(u8::is_ascii_whitespace) {
                // Decoded whole, so a character split across two reads is one
                // character rather than two replacements.
                return Ok(Some(serde_json::from_slice(&self.line)?));
            }
            if !ended {
                // Whitespace, then end of stream.
                return Ok(None);
            }
            // A blank line is not a frame. Looping rather than recursing: a peer
            // sending nothing but newlines would otherwise nest a poll chain
            // until the stack gave out, which aborts the process rather than
            // ending one connection.
        }
    }
}

/// The writable half of a connection.
pub struct FrameWriter<W> {
    inner: W,
}

impl<W> std::fmt::Debug for FrameWriter<W> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FrameWriter").finish_non_exhaustive()
    }
}

impl<W: tokio::io::AsyncWrite + Unpin> FrameWriter<W> {
    /// Wrap a writable half.
    pub const fn new(inner: W) -> Self {
        Self { inner }
    }

    /// Write one frame, followed by the delimiter.
    ///
    /// # Errors
    ///
    /// Returns [`TransportError::FrameTooLarge`] if the serialized frame exceeds
    /// [`MAX_FRAME_BYTES`], and [`TransportError::Io`] for a write failure.
    pub async fn write<T: serde::Serialize>(&mut self, frame: &T) -> Result<(), TransportError> {
        let mut bytes = serde_json::to_vec(frame)?;
        if bytes.len() >= MAX_FRAME_BYTES {
            return Err(TransportError::FrameTooLarge);
        }
        bytes.push(b'\n');
        self.inner
            .write_all(&bytes)
            .await
            .map_err(|e| TransportError::io("writing a frame", e))?;
        self.inner
            .flush()
            .await
            .map_err(|e| TransportError::io("flushing a frame", e))
    }

    /// Close the underlying stream.
    ///
    /// # Errors
    ///
    /// Returns [`TransportError::Io`] if the shutdown fails.
    pub async fn close(&mut self) -> Result<(), TransportError> {
        self.inner
            .shutdown()
            .await
            .map_err(|e| TransportError::io("closing the connection", e))
    }
}

/// A server socket accepting client connections.
#[derive(Debug)]
#[non_exhaustive]
pub enum Listener {
    /// A bound Unix domain socket, and the path to remove when it closes.
    #[cfg(unix)]
    Unix(tokio::net::UnixListener, PathBuf),
    /// This process's own standard input and output, served once.
    ///
    /// Puts a stdio transport first in the initial implementation, makes it the
    /// remote path under SSH: the far side runs the host with its stdio wired
    /// to the connection. There is exactly one client, so the first accept
    /// yields it and later ones wait forever rather than handing out a second
    /// view of the same pipes.
    Stdio(std::sync::Mutex<Option<Halves>>),
}

/// Who is on the other end of an accepted connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Peer {
    /// The same operating-system user as the host: the local user.
    LocalUser,
    /// Another operating-system user. The host refuses it.
    OtherUser {
        /// The peer's user id, for the host's log.
        uid: u32,
    },
    /// A transport with no peer identity of its own, such as stdio. It
    /// identifies no principal and may send no command that acts on
    /// authority.
    Unidentified,
}

impl Peer {
    /// Who a Unix peer is: the local user when its user id, which the kernel
    /// reports, is the host's own, and another user otherwise.
    #[must_use]
    pub const fn of_uid(peer_uid: u32, host_uid: u32) -> Self {
        if peer_uid == host_uid {
            Self::LocalUser
        } else {
            Self::OtherUser { uid: peer_uid }
        }
    }
}

/// An accepted connection, as its two halves.
pub type Halves = (
    FrameReader<Box<dyn tokio::io::AsyncRead + Send + Unpin>>,
    FrameWriter<Box<dyn tokio::io::AsyncWrite + Send + Unpin>>,
);

impl Listener {
    /// Accept one connection.
    ///
    /// # Errors
    ///
    /// Returns [`TransportError::Io`] if the accept fails.
    pub async fn accept(&self) -> Result<Halves, TransportError> {
        self.accept_with_peer().await.map(|(halves, _)| halves)
    }

    /// Accept one connection, and say who is on the other end.
    ///
    /// On a Unix socket the peer's user id is read from the socket itself,
    /// which the kernel vouches for, and compared with the owner of the socket
    /// file, which is the user the host bound it as. Nothing the client sends
    /// takes part.
    ///
    /// # Errors
    ///
    /// Returns [`TransportError::Io`] if the accept, or reading the peer's
    /// credentials, fails.
    pub async fn accept_with_peer(&self) -> Result<(Halves, Peer), TransportError> {
        match self {
            #[cfg(unix)]
            Self::Unix(listener, path) => {
                use std::os::unix::fs::MetadataExt as _;
                let (stream, _peer) = listener
                    .accept()
                    .await
                    .map_err(|e| TransportError::io("accepting a connection", e))?;
                let peer_uid = stream
                    .peer_cred()
                    .map_err(|e| TransportError::io("reading the peer's credentials", e))?
                    .uid();
                let host_uid = std::fs::metadata(path)
                    .map_err(|e| TransportError::io("reading the socket's owner", e))?
                    .uid();
                let peer = Peer::of_uid(peer_uid, host_uid);
                let (read, write) = stream.into_split();
                Ok((
                    (
                        FrameReader::new(
                            Box::new(read) as Box<dyn tokio::io::AsyncRead + Send + Unpin>
                        ),
                        FrameWriter::new(
                            Box::new(write) as Box<dyn tokio::io::AsyncWrite + Send + Unpin>
                        ),
                    ),
                    peer,
                ))
            }
            Self::Stdio(once) => {
                let taken = once
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .take();
                match taken {
                    Some(halves) => Ok((halves, Peer::Unidentified)),
                    // One client, already served. Pending rather than an error:
                    // an accept loop treats an error as something to log and
                    // retry, and there is nothing here to retry.
                    None => std::future::pending().await,
                }
            }
            #[cfg(not(unix))]
            _ => Err(TransportError::Unsupported {
                transport: "a local socket",
            }),
        }
    }

    /// Where this listener is bound, for a person to read.
    #[must_use]
    pub fn describe(&self) -> String {
        match self {
            #[cfg(unix)]
            Self::Unix(_, path) => path.display().to_string(),
            Self::Stdio(_) => "stdio".to_owned(),
            #[cfg(not(unix))]
            _ => String::new(),
        }
    }
}

#[cfg(unix)]
impl Drop for Listener {
    fn drop(&mut self) {
        // A stale socket file makes the next start fail with "address in use",
        // and the daemon is expected to be restarted by hand often.
        if let Self::Unix(_, path) = self {
            let _ = std::fs::remove_file(path);
        }
    }
}

/// Bind a listener on `endpoint`.
///
/// On Unix the socket's directory is created with owner-only permissions first,
/// and the socket inside it is then set to `0600`. The directory is what closes
/// the window: `bind` creates the socket node with the process umask, so between
/// bind and the mode change the node itself may be permissive, and only the
/// `0700` directory makes it unreachable in that gap. A socket moved to a shared
/// directory would need a different mechanism, such as binding under a private
/// umask.
///
/// # Errors
///
/// Returns [`TransportError::Unsupported`] for a transport this platform does
/// not serve, and [`TransportError::Io`] if the socket cannot be bound.
pub fn listen(endpoint: &Endpoint) -> Result<Listener, TransportError> {
    match endpoint {
        #[cfg(unix)]
        Endpoint::UnixSocket(path) => {
            prepare_socket_directory(path)?;
            // Binding fails on an existing path, and a socket file outlives the
            // process that made it. Removing a *stale* one is ordinary; removing
            // a live one is not, so a connectable socket is left alone and the
            // bind error is what the caller sees.
            if path.exists() && std::os::unix::net::UnixStream::connect(path).is_err() {
                std::fs::remove_file(path)
                    .map_err(|e| TransportError::io("removing a stale socket", e))?;
            }
            let listener = tokio::net::UnixListener::bind(path)
                .map_err(|e| TransportError::io(format!("binding {}", path.display()), e))?;
            restrict_to_owner(path)?;
            Ok(Listener::Unix(listener, path.clone()))
        }
        #[cfg(not(unix))]
        Endpoint::UnixSocket(_) => Err(TransportError::Unsupported {
            transport: "a Unix domain socket",
        }),
        Endpoint::NamedPipe(_) => Err(TransportError::Unsupported {
            transport: "a Windows named pipe",
        }),
        Endpoint::Stdio => Ok(Listener::Stdio(std::sync::Mutex::new(Some((
            FrameReader::new(
                Box::new(tokio::io::stdin()) as Box<dyn tokio::io::AsyncRead + Send + Unpin>
            ),
            FrameWriter::new(
                Box::new(tokio::io::stdout()) as Box<dyn tokio::io::AsyncWrite + Send + Unpin>
            ),
        ))))),
    }
}

/// Connect to a server at `endpoint`.
///
/// # Errors
///
/// Returns [`TransportError::Unsupported`] for a transport this platform does
/// not speak, and [`TransportError::Io`] if the connection fails.
pub async fn connect(endpoint: &Endpoint) -> Result<Halves, TransportError> {
    match endpoint {
        #[cfg(unix)]
        Endpoint::UnixSocket(path) => {
            let stream = tokio::net::UnixStream::connect(path)
                .await
                .map_err(|e| TransportError::io(format!("connecting to {}", path.display()), e))?;
            let (read, write) = stream.into_split();
            Ok((
                FrameReader::new(Box::new(read) as Box<dyn tokio::io::AsyncRead + Send + Unpin>),
                FrameWriter::new(Box::new(write) as Box<dyn tokio::io::AsyncWrite + Send + Unpin>),
            ))
        }
        #[cfg(not(unix))]
        Endpoint::UnixSocket(_) => Err(TransportError::Unsupported {
            transport: "a Unix domain socket",
        }),
        Endpoint::NamedPipe(_) => Err(TransportError::Unsupported {
            transport: "a Windows named pipe",
        }),
        Endpoint::Stdio => Ok((
            FrameReader::new(
                Box::new(tokio::io::stdin()) as Box<dyn tokio::io::AsyncRead + Send + Unpin>
            ),
            FrameWriter::new(
                Box::new(tokio::io::stdout()) as Box<dyn tokio::io::AsyncWrite + Send + Unpin>
            ),
        )),
    }
}

/// The socket's directory, the host's runtime directory by default, made
/// its user's alone: made `0700` where it is not there, refused where it is
/// a link or another user's, and tightened to `0700` where it is this
/// user's, its mode set on the directory found and never through a link.
#[cfg(unix)]
fn prepare_socket_directory(path: &Path) -> Result<(), TransportError> {
    use std::os::unix::fs::{DirBuilderExt as _, MetadataExt as _, PermissionsExt as _};
    let Some(directory) = path.parent() else {
        return Ok(());
    };
    if let Some(parent) = directory.parent().filter(|p| !p.as_os_str().is_empty()) {
        std::fs::create_dir_all(parent)
            .map_err(|e| TransportError::io(format!("creating {}", parent.display()), e))?;
    }
    match std::fs::DirBuilder::new().mode(0o700).create(directory) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
        Err(e) => {
            return Err(TransportError::io(
                format!("creating {}", directory.display()),
                e,
            ));
        }
    }
    let refused = |why: &str| {
        TransportError::io(
            format!("securing {}", directory.display()),
            std::io::Error::new(std::io::ErrorKind::PermissionDenied, why.to_owned()),
        )
    };
    let found = std::fs::symlink_metadata(directory)
        .map_err(|e| TransportError::io(format!("securing {}", directory.display()), e))?;
    if found.file_type().is_symlink() {
        return Err(refused("it is a link"));
    }
    if !found.is_dir() {
        return Err(refused("it is not a directory"));
    }
    if found.uid() != own_uid() {
        return Err(refused("it is another user's"));
    }
    if found.permissions().mode() & 0o777 != 0o700 {
        std::fs::set_permissions(directory, std::fs::Permissions::from_mode(0o700))
            .map_err(|e| TransportError::io(format!("securing {}", directory.display()), e))?;
    }
    Ok(())
}

/// This process's effective user, whom a directory it made belongs to.
#[cfg(unix)]
fn own_uid() -> u32 {
    rustix::process::geteuid().as_raw()
}

#[cfg(unix)]
fn restrict_to_owner(path: &Path) -> Result<(), TransportError> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
        .map_err(|e| TransportError::io(format!("securing {}", path.display()), e))
}

#[cfg(not(unix))]
#[allow(clippy::missing_const_for_fn, reason = "mirrors the unix signature")]
fn prepare_socket_directory(_: &Path) -> Result<(), TransportError> {
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde::{Deserialize, Serialize};

    #[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
    struct Probe {
        n: u64,
        text: String,
    }

    // The client socket's directory, the host's runtime directory by default,
    // is made 0700, tightened where it was open to others, and refused where it
    // is a link, whose target is then left as it was.
    #[cfg(unix)]
    #[test]
    fn the_sockets_directory_is_its_users_alone_and_a_link_is_refused() {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = |path: &Path| {
            std::fs::symlink_metadata(path)
                .unwrap()
                .permissions()
                .mode()
                & 0o777
        };
        let dir = tempfile::tempdir().unwrap();
        let fresh = dir.path().join("run/oath");
        prepare_socket_directory(&fresh.join("oath.sock")).unwrap();
        assert_eq!(mode(&fresh), 0o700);
        let open = dir.path().join("open");
        std::fs::create_dir(&open).unwrap();
        std::fs::set_permissions(&open, std::fs::Permissions::from_mode(0o755)).unwrap();
        prepare_socket_directory(&open.join("oath.sock")).unwrap();
        assert_eq!(mode(&open), 0o700, "tightened");
        let target = dir.path().join("target");
        std::fs::create_dir(&target).unwrap();
        std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o755)).unwrap();
        let link = dir.path().join("link");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        let refused = prepare_socket_directory(&link.join("oath.sock")).unwrap_err();
        assert!(refused.to_string().contains("is a link"), "{refused}");
        assert_eq!(mode(&target), 0o755, "its target is left as it was");
    }

    #[test]
    fn a_peer_of_another_user_is_never_the_local_user() {
        // Only the host's own user is the local user; any other uid is another
        // user, which the host refuses, root included.
        assert_eq!(Peer::of_uid(1000, 1000), Peer::LocalUser);
        assert_eq!(Peer::of_uid(1001, 1000), Peer::OtherUser { uid: 1001 });
        assert_eq!(Peer::of_uid(0, 1000), Peer::OtherUser { uid: 0 });
        assert_eq!(Peer::of_uid(1000, 0), Peer::OtherUser { uid: 1000 });
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_unix_peer_is_identified_by_the_kernel_not_by_what_it_sends() {
        // The connecting process is this test's, the same user that bound the
        // socket, so it is the local user before it has sent a byte.
        let dir = tempfile::tempdir().unwrap();
        let endpoint = Endpoint::unix(dir.path().join("s"));
        let listener = listen(&endpoint).unwrap();
        let connecting = tokio::spawn({
            let endpoint = endpoint.clone();
            async move { connect(&endpoint).await.unwrap() }
        });
        let (_halves, peer) = listener.accept_with_peer().await.unwrap();
        let _client = connecting.await.unwrap();
        assert_eq!(peer, Peer::LocalUser);
    }

    #[tokio::test]
    async fn frames_round_trip_over_a_pipe() {
        let (client, server) = tokio::io::duplex(4096);
        let (read, _) = tokio::io::split(server);
        let (_, write) = tokio::io::split(client);
        let mut writer = FrameWriter::new(write);
        let mut reader = FrameReader::new(read);

        let first = Probe {
            n: 1,
            text: "one".into(),
        };
        let second = Probe {
            n: 2,
            text: "two\nwith an escaped newline".into(),
        };
        writer.write(&first).await.unwrap();
        writer.write(&second).await.unwrap();

        assert_eq!(reader.read::<Probe>().await.unwrap(), Some(first));
        assert_eq!(
            reader.read::<Probe>().await.unwrap(),
            Some(second),
            "a newline inside a string is escaped by JSON and does not split a frame"
        );
    }

    #[tokio::test]
    async fn end_of_stream_is_none_rather_than_an_error() {
        let (client, server) = tokio::io::duplex(64);
        drop(client);
        let (read, _) = tokio::io::split(server);
        let mut reader = FrameReader::new(read);
        assert!(reader.read::<Probe>().await.unwrap().is_none());
    }

    #[tokio::test]
    async fn an_oversized_frame_is_refused_rather_than_allocated() {
        // A peer must not be able to make this side allocate without bound.
        let (client, server) = tokio::io::duplex(MAX_FRAME_BYTES * 2);
        let (read, _) = tokio::io::split(server);
        let (_, mut write) = tokio::io::split(client);
        tokio::spawn(async move {
            let huge = vec![b'x'; MAX_FRAME_BYTES + 1024];
            let _ = write.write_all(&huge).await;
        });
        let mut reader = FrameReader::new(read);
        assert!(matches!(
            reader.read::<Probe>().await,
            Err(TransportError::FrameTooLarge)
        ));
    }

    #[tokio::test]
    async fn a_peer_that_never_sends_a_delimiter_is_refused_at_the_limit() {
        // The case the test above does not reach: a peer that keeps writing and
        // never ends the line. Reading until the delimiter *or end of stream*
        // would buffer everything it sent, so the limit has to apply to what has
        // been consumed rather than to a completed line. The writer here never
        // stops and never closes, which is what a hostile client looks like.
        let (client, server) = tokio::io::duplex(64 * 1024);
        let (read, _) = tokio::io::split(server);
        let (_, mut write) = tokio::io::split(client);
        let writer = tokio::spawn(async move {
            let chunk = vec![b'x'; 64 * 1024];
            loop {
                if write.write_all(&chunk).await.is_err() {
                    return;
                }
            }
        });
        let mut reader = FrameReader::new(read);
        let refused =
            tokio::time::timeout(std::time::Duration::from_secs(20), reader.read::<Probe>())
                .await
                .expect("the read returns rather than growing until the host gives out");
        assert!(matches!(refused, Err(TransportError::FrameTooLarge)));
        writer.abort();
    }

    #[tokio::test]
    async fn a_character_split_across_two_reads_survives() {
        // A one-byte pipe forces every byte to arrive on its own, so the frame
        // below is split inside its multi-byte characters. Decoding each piece as
        // it landed would turn each half into a replacement character and the
        // text would come back mangled.
        let (client, server) = tokio::io::duplex(1);
        let (read, _) = tokio::io::split(server);
        let (_, mut write) = tokio::io::split(client);
        let sent = Probe {
            n: 1,
            text: "naïve — 日本語 — café".into(),
        };
        let bytes = {
            let mut bytes = serde_json::to_vec(&sent).unwrap();
            bytes.push(b'\n');
            bytes
        };
        let writer = tokio::spawn(async move {
            let _ = write.write_all(&bytes).await;
        });
        let mut reader = FrameReader::new(read);
        let received = reader.read::<Probe>().await.unwrap().unwrap();
        assert_eq!(received, sent);
        writer.await.unwrap();
    }

    #[tokio::test]
    async fn a_stream_of_blank_lines_does_not_end_the_process() {
        // Skipping a blank line by recursing nests a poll chain that never
        // unwinds while the buffer stays full, and a stack overflow aborts the
        // whole process rather than one connection.
        let (client, server) = tokio::io::duplex(64 * 1024);
        let (read, _) = tokio::io::split(server);
        let (_, mut write) = tokio::io::split(client);
        let writer = tokio::spawn(async move {
            let blanks = vec![b'\n'; 32 * 1024];
            for _ in 0..64 {
                if write.write_all(&blanks).await.is_err() {
                    return;
                }
            }
            let _ = write
                .write_all(b"{\"n\":7,\"text\":\"after the blanks\"}\n")
                .await;
        });
        let mut reader = FrameReader::new(read);
        let frame =
            tokio::time::timeout(std::time::Duration::from_secs(20), reader.read::<Probe>())
                .await
                .expect("blank lines are skipped without recursing")
                .expect("no read error")
                .expect("the frame after them arrives");
        assert_eq!(frame.n, 7);
        writer.abort();
    }

    #[tokio::test]
    async fn stdio_is_served_once_and_then_waits() {
        // Puts a stdio transport first, makes it the remote path under SSH.
        // There is one client on it by construction.
        let listener = listen(&Endpoint::Stdio).expect("stdio is servable");
        assert_eq!(listener.describe(), "stdio");
        listener.accept().await.expect("the one client");
        let again =
            tokio::time::timeout(std::time::Duration::from_millis(200), listener.accept()).await;
        assert!(
            again.is_err(),
            "a second accept waits rather than handing out the same pipes twice"
        );
    }

    #[test]
    fn a_named_pipe_is_named_but_not_served_here() {
        // The abstraction carries every platform's transport; asking for one
        // this build has no implementation of is an error a caller can read,
        // not a compile-time absence on someone else's machine (92).
        let error = listen(&Endpoint::NamedPipe("oath".into())).unwrap_err();
        assert!(matches!(error, TransportError::Unsupported { .. }));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_socket_is_reachable_only_by_its_owner() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("nested").join("oath.sock");
        let listener = listen(&Endpoint::unix(&path)).unwrap();

        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "the socket is restricted to the user");
        let directory = std::fs::metadata(path.parent().unwrap())
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(directory, 0o700);
        drop(listener);
        assert!(!path.exists(), "a closed listener leaves no stale socket");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_stale_socket_file_does_not_block_a_restart() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("oath.sock");
        std::fs::write(&path, b"not a socket").unwrap();
        let listener = listen(&Endpoint::unix(&path));
        assert!(listener.is_ok(), "a dead socket file is replaced");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_live_socket_is_not_stolen_by_a_second_listener() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("oath.sock");
        let _first = listen(&Endpoint::unix(&path)).unwrap();
        let second = listen(&Endpoint::unix(&path));
        assert!(
            second.is_err(),
            "a running daemon's socket must not be removed by a second start"
        );
    }
}

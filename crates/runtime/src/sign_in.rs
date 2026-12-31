//! What every sign-in the host keeps does alike, on the host's side of the
//! shared OAuth client:
//!
//! - the loopback listener a browser comes back to, and its bounds
//!   ([`listen`], [`wait_for_callback`]);
//! - renewal's discipline: access renewed [`RENEW_BEFORE_SECONDS`] before it
//!   expires, under the sign-in's lock, the sign-in read again once the lock
//!   is held, so a second process finds the first's renewal rather than
//!   spending a rotated refresh token ([`read_again_under_lock`]);
//! - a token the server refused marked expired under the lock, so the next
//!   use renews it first, one already replaced left alone
//!   ([`mark_refused`]);
//! - signing out under the lock, so a renewal in another process cannot
//!   write back a session it ended ([`sign_out`]);
//! - a renewal run to its end though its caller stops waiting for it
//!   ([`to_its_end`]).
//!
//! A ChatGPT account uses each ([`crate::accounts`]), with what is OpenAI's
//! alone kept there, and so does a remote MCP server's sign-in
//! ([`crate::mcp_sign_in`]). The protocol is `oath_inference::oauth`'s, and
//! the keeping `oath_execution::account`'s.

use std::time::Duration;

use oath_core::secret::Secret;
use oath_core::time::Timestamp;
use oath_execution::account::{
    LOCK_WAIT, SignInLock, SignInRecord, SignInStore, SignInTokens, StoreError,
};

/// How long before its access expires a sign-in is renewed. **Provisional**: a
/// token need only be valid when a request reaches its server, so this covers
/// the clocks of this host and the issuer disagreeing and the request's time in
/// flight, and is a small part of the hour an access token commonly lives.
pub const RENEW_BEFORE_SECONDS: i64 = 5 * 60;

/// How long a sign-in waits for the browser to come back. **Provisional**: time
/// to sign in, with a second factor, and consent.
pub const SIGN_IN_WAIT: Duration = Duration::from_secs(10 * 60);

/// The most of a callback request read. **Provisional**: a callback's line is a
/// few hundred bytes; a browser's headers fit easily.
pub const MAX_CALLBACK_BYTES: usize = 8 * 1024;

/// How long the listener waits for one connection's request before it
/// answers it with nothing and takes the next. **Provisional**: a browser sends
/// a callback at once; this only keeps a connection that sends nothing from
/// holding the listener.
pub const CALLBACK_READ_WAIT: Duration = Duration::from_secs(10);

/// `at` in whole Unix seconds.
pub(crate) fn unix_seconds(at: Timestamp) -> i64 {
    i64::try_from(at.unix_nanos() / 1_000_000_000).unwrap_or(i64::MAX)
}

/// Whether access that expires at `expires_at` is due for renewal at `now`,
/// both in Unix seconds: within [`RENEW_BEFORE_SECONDS`] of expiring, or
/// with no expiry known.
#[must_use]
pub fn renewal_due(expires_at: Option<i64>, now: i64) -> bool {
    expires_at.is_none_or(|at| at - now <= RENEW_BEFORE_SECONDS)
}

/// A listener on `127.0.0.1`, on `preferred` when it is given and free, and
/// otherwise on a port the system assigns. The caller reads which from the
/// listener.
///
/// # Errors
///
/// Returns the operating system's error when no port can be bound.
pub async fn listen(preferred: Option<u16>) -> std::io::Result<tokio::net::TcpListener> {
    if let Some(port) = preferred
        && let Ok(listener) = tokio::net::TcpListener::bind(("127.0.0.1", port)).await
    {
        return Ok(listener);
    }
    tokio::net::TcpListener::bind(("127.0.0.1", 0)).await
}

/// The page a request to the callback's path that is not this sign-in's is
/// answered with, while the wait goes on.
const NOT_THIS_SIGN_IN: &str = "<!doctype html><title>oath-agent</title><p>This is not the \
    sign-in oath-agent is waiting for, so nothing was done with it. oath-agent is still \
    waiting for its own.</p>";

/// Read requests on `listener` until `read` finds one to be a callback
/// that `ours` takes for this sign-in's, answering each: this sign-in's
/// callback with a page saying the window may be closed; a callback that is
/// not this sign-in's, one without the attempt's `state` or with another,
/// with a short page saying so, the wait going on, so a request any local
/// process can send never ends a sign-in; and anything else with nothing.
/// `read` is given the request's path and query. Every sign-in the host keeps,
/// a ChatGPT account's and a remote MCP server's, waits through this one loop.
///
/// # Errors
///
/// Returns the operating system's error when the listener fails.
pub async fn wait_for_callback<T>(
    listener: &tokio::net::TcpListener,
    read: impl Fn(&str) -> Option<T>,
    ours: impl Fn(&T) -> bool,
) -> std::io::Result<T> {
    wait_from(listener, None, read, ours).await
}

/// Where a browser on this machine begins a sign-in whose address says who is signing in: a
/// page of this listener's that sends it on, so that address is on no command line, where
/// another person of the machine could read it.
#[derive(Debug)]
pub struct Start {
    path: String,
    /// Where anyone is sent.
    plain: Secret,
    /// Where this person's own browser is.
    theirs: Secret,
}

impl Start {
    /// A page that sends this person's own processes on to `theirs` and any other to `plain`.
    ///
    /// # Errors
    ///
    /// Returns the random source's error.
    pub fn new(plain: Secret, theirs: Secret) -> std::io::Result<Self> {
        let mut bytes = [0_u8; 16];
        getrandom(&mut bytes)?;
        let name: String = bytes.iter().map(|byte| format!("{byte:02x}")).collect();
        Ok(Self {
            path: format!("/start/{name}"),
            plain,
            theirs,
        })
    }

    /// Its address, on the listener's `port`.
    #[must_use]
    pub fn address(&self, port: u16) -> String {
        format!("http://127.0.0.1:{port}{}", self.path)
    }

    /// Where whoever asks for `target` over `stream` is sent, where it is this page.
    fn sends(&self, target: &str, stream: &tokio::net::TcpStream) -> Option<&Secret> {
        if target != self.path {
            return None;
        }
        let owner = stream
            .peer_addr()
            .ok()
            .zip(stream.local_addr().ok())
            .and_then(|(theirs, ours)| {
                let table = std::fs::read_to_string("/proc/net/tcp").ok()?;
                owner_in(&table, theirs, ours)
            });
        let me = oath_execution::account::this_person();
        Some(if owner == Some(me) {
            &self.theirs
        } else {
            &self.plain
        })
    }
}

fn getrandom(bytes: &mut [u8]) -> std::io::Result<()> {
    use std::io::Read as _;
    std::fs::File::open("/dev/urandom")?.read_exact(bytes)
}

/// Whose process holds the end `theirs` of the connection to `ours`, as the kernel's `table` of
/// connections says; nothing where no row is that end, which this process's own end is not.
fn owner_in(table: &str, theirs: std::net::SocketAddr, ours: std::net::SocketAddr) -> Option<u32> {
    let written = |at: std::net::SocketAddr| {
        let std::net::IpAddr::V4(ip) = at.ip() else {
            return None;
        };
        Some(format!(
            "{:08X}:{:04X}",
            u32::from_ne_bytes(ip.octets()),
            at.port()
        ))
    };
    let (theirs, ours) = (written(theirs)?, written(ours)?);
    table.lines().skip(1).find_map(|row| {
        let columns: Vec<&str> = row.split_whitespace().collect();
        let is_theirs =
            columns.get(1) == Some(&theirs.as_str()) && columns.get(2) == Some(&ours.as_str());
        is_theirs.then(|| columns.get(7)?.parse().ok()).flatten()
    })
}

/// As [`wait_for_callback`], a browser that asks for `start`'s page sent on to sign in.
///
/// # Errors
///
/// As [`wait_for_callback`].
pub async fn wait_from<T>(
    listener: &tokio::net::TcpListener,
    start: Option<&Start>,
    read: impl Fn(&str) -> Option<T>,
    ours: impl Fn(&T) -> bool,
) -> std::io::Result<T> {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    loop {
        let (mut stream, _) = listener.accept().await?;
        let mut buffer = Vec::new();
        let mut chunk = [0u8; 1024];
        let read_all = tokio::time::timeout(CALLBACK_READ_WAIT, async {
            while buffer.len() < MAX_CALLBACK_BYTES && !buffer.windows(4).any(|w| w == b"\r\n\r\n")
            {
                // Never past the bound, however the request arrives.
                let room = (MAX_CALLBACK_BYTES - buffer.len()).min(chunk.len());
                let n = stream.read(&mut chunk[..room]).await?;
                if n == 0 {
                    break;
                }
                buffer.extend_from_slice(&chunk[..n]);
            }
            Ok::<_, std::io::Error>(())
        })
        .await;
        let line = String::from_utf8_lossy(&buffer);
        let target = line
            .lines()
            .next()
            .and_then(|l| l.strip_prefix("GET "))
            .and_then(|l| l.split(' ').next());
        if let (Ok(Ok(())), Some(sent)) = (
            &read_all,
            start
                .zip(target)
                .and_then(|(start, target)| start.sends(target, &stream)),
        ) {
            let response = format!(
                "HTTP/1.1 302 Found\r\nLocation: {}\r\nContent-Length: 0\r\n\
                 Cache-Control: no-store\r\nReferrer-Policy: no-referrer\r\n\
                 Connection: close\r\n\r\n",
                sent.expose_to_send()
            );
            let _ = stream.write_all(response.as_bytes()).await;
            let _ = stream.shutdown().await;
            continue;
        }
        let callback = match read_all {
            Ok(Ok(())) => target.and_then(&read),
            _ => None,
        };
        let callback = match callback {
            Some(callback) if ours(&callback) => Ok(callback),
            Some(_) => Err(true),
            None => Err(false),
        };
        let (status, body) = match &callback {
            Ok(_) => (
                "200 OK",
                "<!doctype html><title>oath-agent</title><p>The sign-in is back with \
                 oath-agent. You can close this window.</p>",
            ),
            Err(true) => ("400 Bad Request", NOT_THIS_SIGN_IN),
            Err(false) => ("404 Not Found", ""),
        };
        let response = format!(
            "HTTP/1.1 {status}\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\n\
             Cache-Control: no-store\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        let _ = stream.write_all(response.as_bytes()).await;
        let _ = stream.shutdown().await;
        if let Ok(callback) = callback {
            return Ok(callback);
        }
    }
}

/// Run `work` to its end though the caller stops waiting for it.
///
/// A turn cancelled while its call waits drops the call. Dropped with it, a
/// renewal its issuer has already answered would be lost before it is written,
/// and what it spent, a rotated refresh token or an identity token exchanged
/// once, with it.
///
/// # Errors
///
/// Says why `work` did not end: it panicked, or the host is stopping.
pub async fn to_its_end<T: Send + 'static>(
    work: impl Future<Output = T> + Send + 'static,
) -> Result<T, String> {
    tokio::spawn(work).await.map_err(|e| e.to_string())
}

/// Hold `name`'s lock in `store`, waiting at most [`LOCK_WAIT`], off the
/// async threads.
///
/// # Errors
///
/// Returns [`StoreError::Busy`] after the wait, and [`StoreError`] for a
/// lock that cannot be opened.
pub async fn hold(store: &SignInStore, name: &str) -> Result<SignInLock, StoreError> {
    hold_within(store, name, LOCK_WAIT).await
}

/// As [`hold`], waiting at most `wait`.
///
/// # Errors
///
/// As [`hold`].
pub async fn hold_within(
    store: &SignInStore,
    name: &str,
    wait: Duration,
) -> Result<SignInLock, StoreError> {
    let store = store.clone();
    let name = name.to_owned();
    let named = name.clone();
    tokio::task::spawn_blocking(move || store.lock(&name, wait))
        .await
        .map_err(|e| StoreError::Busy(format!("{named}: {e}")))?
}

/// The record and tokens of `name` in `store`, off the async threads.
///
/// # Errors
///
/// Returns [`StoreError::Unknown`] for a sign-in not kept,
/// [`StoreError::SignedOut`] for one with no tokens, and [`StoreError`]
/// when either cannot be read.
pub async fn read<R, T>(store: &SignInStore, name: &str) -> Result<(R, T), StoreError>
where
    R: SignInRecord + Send + 'static,
    T: SignInTokens + Send + 'static,
{
    let store = store.clone();
    let name = name.to_owned();
    let named = name.clone();
    tokio::task::spawn_blocking(move || {
        let record: R = store
            .read(&name)?
            .ok_or_else(|| StoreError::Unknown(name.clone()))?;
        let tokens: T = store.read_tokens(&record)?;
        Ok((record, tokens))
    })
    .await
    .map_err(|e| StoreError::Busy(format!("{named}: {e}")))?
}

/// What holding a sign-in's lock and reading it again found.
#[derive(Debug)]
pub enum ReadAgain<R, T> {
    /// It is no longer due: another holder renewed it while this one
    /// waited. Its current tokens.
    Current(T),
    /// It is still due: renew it, and write the renewal before the lock is
    /// dropped.
    Due {
        /// Its record, as read under the lock.
        record: R,
        /// Its tokens, as read under the lock.
        tokens: T,
        /// The lock, held until the renewal is written.
        lock: SignInLock,
    },
}

/// Renewal's discipline: hold `name`'s lock, read the sign-in again, and
/// find it still `due` or renewed by another holder meanwhile.
///
/// # Errors
///
/// As [`hold`] and [`read`].
pub async fn read_again_under_lock<R, T>(
    store: &SignInStore,
    name: &str,
    due: impl FnOnce(&R) -> bool,
) -> Result<ReadAgain<R, T>, StoreError>
where
    R: SignInRecord + Send + 'static,
    T: SignInTokens + Send + 'static,
{
    let lock = hold(store, name).await?;
    let (record, tokens) = read::<R, T>(store, name).await?;
    if !due(&record) {
        return Ok(ReadAgain::Current(tokens));
    }
    Ok(ReadAgain::Due {
        record,
        tokens,
        lock,
    })
}

/// The server refused `refused` as a credential: under `name`'s lock, mark
/// its access expired at `now_unix`, so the next use renews it before
/// sending anything. A token another call or process has already replaced
/// is left alone.
///
/// # Errors
///
/// As [`hold`] and [`read`], and [`StoreError`] when the mark cannot be
/// written.
pub async fn mark_refused<R, T>(
    store: &SignInStore,
    name: &str,
    refused: Secret,
    now_unix: i64,
) -> Result<(), StoreError>
where
    R: SignInRecord + Send + 'static,
    T: SignInTokens + Send + 'static,
{
    let _lock = hold(store, name).await?;
    let (mut record, tokens) = read::<R, T>(store, name).await?;
    if tokens.access().expose_to_send() != refused.expose_to_send() {
        // Already renewed by another call or process.
        return Ok(());
    }
    record.set_access_expires_at(Some(now_unix));
    let store = store.clone();
    let named = name.to_owned();
    tokio::task::spawn_blocking(move || store.save(&record, &tokens.to_secret()))
        .await
        .map_err(|e| StoreError::Busy(format!("{named}: {e}")))?
}

/// What signing out did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignedOut {
    /// The session was ended at the issuer and forgotten here.
    Revoked,
    /// It was forgotten here, but the issuer could not be told: the person
    /// ends the session at the server.
    ForgottenOnly,
    /// It had no session to end.
    AlreadySignedOut,
}

/// Sign `name` out: under its lock, so a renewal in another process cannot
/// write back a session this one ended, ask `revoke` to end its session at
/// the issuer, then forget its tokens here, keeping its record as
/// [`SignInRecord::sign_out`] leaves it. `revoke` is given the record and
/// the tokens read under the lock, and says whether the issuer was told; it
/// is not asked when the tokens cannot be read.
///
/// # Errors
///
/// Returns [`StoreError::Unknown`] for a sign-in not kept, and
/// [`StoreError`] when its tokens cannot be removed.
pub async fn sign_out<R, T, F, Fut>(
    store: &SignInStore,
    name: &str,
    revoke: F,
) -> Result<SignedOut, StoreError>
where
    R: SignInRecord + Send + 'static,
    T: SignInTokens + Send + 'static,
    F: FnOnce(R, T) -> Fut,
    Fut: Future<Output = bool>,
{
    let _lock = hold(store, name).await?;
    let record: R = store
        .read(name)?
        .ok_or_else(|| StoreError::Unknown(name.to_owned()))?;
    if record.tokens().is_none() {
        return Ok(SignedOut::AlreadySignedOut);
    }
    let revoked = match store.read_tokens::<R, T>(&record) {
        Ok(tokens) => revoke(record, tokens).await,
        Err(_) => false,
    };
    store.sign_out::<R>(name)?;
    Ok(if revoked {
        SignedOut::Revoked
    } else {
        SignedOut::ForgottenOnly
    })
}

#[cfg(test)]
mod tests;

//! Bytes between a process's connection and the server it reached, counted
//! each way against its process's budget, and ended when idle
//! ("Limits").
//!
//! Generic over both ends, so a connection the gateway terminates is relayed by
//! the same code as a tunnel.

use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _};

/// Which way bytes go.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Direction {
    /// From the process to the server.
    Sent,
    /// From the server to the process.
    Received,
}

/// A process's bytes each way, across all its connections, against one
/// bound each way.
#[derive(Debug)]
pub struct Budget {
    sent: AtomicU64,
    received: AtomicU64,
    each_way: u64,
}

impl Budget {
    /// A budget of `each_way` bytes each way.
    #[must_use]
    pub const fn new(each_way: u64) -> Self {
        Self {
            sent: AtomicU64::new(0),
            received: AtomicU64::new(0),
            each_way,
        }
    }

    fn counter(&self, direction: Direction) -> &AtomicU64 {
        match direction {
            Direction::Sent => &self.sent,
            Direction::Received => &self.received,
        }
    }

    /// Spend `n` bytes `direction`: whether they fit. Once one does not,
    /// none does again that way.
    pub fn take(&self, direction: Direction, n: u64) -> bool {
        let before = self.counter(direction).fetch_add(n, Ordering::SeqCst);
        before.saturating_add(n) <= self.each_way
    }

    /// Whether either way is spent.
    #[must_use]
    pub fn exhausted(&self) -> bool {
        self.sent.load(Ordering::SeqCst) >= self.each_way
            || self.received.load(Ordering::SeqCst) >= self.each_way
    }
}

/// How a relay ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ended {
    /// Both ends closed, or one failed.
    Closed,
    /// Nothing moved either way for the idle bound.
    Idle,
    /// The process's budget that way was spent.
    Exhausted(Direction),
}

/// How much to read at once.
const CHUNK: usize = 16 * 1024;

enum Pumped {
    Eof,
    Failed,
    Exhausted(Direction),
}

async fn pump<R, W>(
    mut from: R,
    mut to: W,
    direction: Direction,
    budget: &Budget,
    activity: &AtomicU64,
    started: tokio::time::Instant,
    counted: &(dyn Fn(Direction, u64) + Send + Sync),
) -> Pumped
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut buffer = vec![0u8; CHUNK];
    loop {
        let read = match from.read(&mut buffer).await {
            Ok(0) => {
                let _ = to.shutdown().await;
                return Pumped::Eof;
            }
            Ok(read) => read,
            Err(_) => return Pumped::Failed,
        };
        if !budget.take(direction, read as u64) {
            return Pumped::Exhausted(direction);
        }
        // What speaks TLS keeps some of it until it is told that there is no more for now.
        if to.write_all(&buffer[..read]).await.is_err() || to.flush().await.is_err() {
            return Pumped::Failed;
        }
        counted(direction, read as u64);
        activity.store(
            u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
            Ordering::SeqCst,
        );
    }
}

/// Relay between `client` and `server` until both close, one fails, the
/// budget is spent, or nothing moves for `idle`. Each chunk is counted by
/// `counted` once it is written.
pub async fn relay<C, S>(
    client: C,
    server: S,
    budget: &Budget,
    idle: Duration,
    counted: &(dyn Fn(Direction, u64) + Send + Sync),
) -> Ended
where
    C: AsyncRead + AsyncWrite + Unpin,
    S: AsyncRead + AsyncWrite + Unpin,
{
    let (client_read, client_write) = tokio::io::split(client);
    let (server_read, server_write) = tokio::io::split(server);
    let started = tokio::time::Instant::now();
    let activity = AtomicU64::new(0);
    let up = pump(
        client_read,
        server_write,
        Direction::Sent,
        budget,
        &activity,
        started,
        counted,
    );
    let down = pump(
        server_read,
        client_write,
        Direction::Received,
        budget,
        &activity,
        started,
        counted,
    );
    let watchdog = async {
        loop {
            let last = Duration::from_millis(activity.load(Ordering::SeqCst));
            let deadline = started + last + idle;
            tokio::time::sleep_until(deadline).await;
            if Duration::from_millis(activity.load(Ordering::SeqCst)) == last {
                return;
            }
        }
    };
    tokio::pin!(up, down, watchdog);
    let (mut up_done, mut down_done) = (false, false);
    loop {
        tokio::select! {
            pumped = &mut up, if !up_done => match pumped {
                Pumped::Eof => up_done = true,
                Pumped::Failed => return Ended::Closed,
                Pumped::Exhausted(direction) => return Ended::Exhausted(direction),
            },
            pumped = &mut down, if !down_done => match pumped {
                Pumped::Eof => down_done = true,
                Pumped::Failed => return Ended::Closed,
                Pumped::Exhausted(direction) => return Ended::Exhausted(direction),
            },
            () = &mut watchdog => return Ended::Idle,
        }
        if up_done && down_done {
            return Ended::Closed;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_budget_refuses_the_chunk_that_passes_it_and_every_one_after() {
        let budget = Budget::new(10);
        assert!(budget.take(Direction::Sent, 6));
        assert!(!budget.exhausted());
        assert!(budget.take(Direction::Sent, 4));
        assert!(budget.exhausted(), "spent to its bound");
        assert!(!budget.take(Direction::Sent, 1));
        assert!(budget.take(Direction::Received, 10), "each way its own");
        assert!(!budget.take(Direction::Received, 1));
    }

    #[tokio::test]
    async fn bytes_go_both_ways_and_are_counted_and_an_idle_relay_ends() {
        let (client, mut process) = tokio::io::duplex(64);
        let (server, mut far) = tokio::io::duplex(64);
        let budget = Budget::new(1 << 20);
        let counted = std::sync::Mutex::new((0u64, 0u64));
        let count = |direction: Direction, n: u64| {
            let mut c = counted.lock().unwrap();
            match direction {
                Direction::Sent => c.0 += n,
                Direction::Received => c.1 += n,
            }
        };
        let relayed = relay(client, server, &budget, Duration::from_millis(200), &count);
        let talk = async {
            process.write_all(b"hello").await.unwrap();
            let mut got = [0u8; 5];
            far.read_exact(&mut got).await.unwrap();
            assert_eq!(&got, b"hello");
            far.write_all(b"world!").await.unwrap();
            let mut back = [0u8; 6];
            process.read_exact(&mut back).await.unwrap();
            assert_eq!(&back, b"world!");
        };
        let (ended, ()) = tokio::join!(relayed, talk);
        assert_eq!(ended, Ended::Idle);
        assert_eq!(*counted.lock().unwrap(), (5, 6));
    }

    #[tokio::test]
    async fn a_relay_past_its_budget_ends_and_says_which_way() {
        let (client, mut process) = tokio::io::duplex(1 << 16);
        let (server, mut far) = tokio::io::duplex(1 << 16);
        let budget = Budget::new(8);
        let relayed = relay(client, server, &budget, Duration::from_secs(5), &|_, _| {});
        let talk = async {
            process.write_all(b"0123456789abcdef").await.unwrap();
            let mut sink = Vec::new();
            let _ = far.read_to_end(&mut sink).await;
            sink
        };
        let (ended, reached) = tokio::join!(relayed, talk);
        assert_eq!(ended, Ended::Exhausted(Direction::Sent));
        assert!(reached.len() <= 8, "{reached:?}");
    }
}

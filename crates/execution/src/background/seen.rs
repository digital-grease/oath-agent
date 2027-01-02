//! What the person whose agent keeps a program running sees of it: both streams as they came to
//! the host, and that it was they who stopped it.

use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use super::{Stream, lock};

/// The most kept of both streams together while the program runs, the latest bytes.
///
/// **Provisional**: some forty thousand lines, more than a terminal keeps to scroll back to.
pub const KEPT_BYTES: usize = 4 * 1024 * 1024;

/// And once it has ended for a while, for as long as its host holds it: what it said last. Each
/// stream's own is an artifact by then.
const KEPT_ENDED_BYTES: usize = 64 * 1024;

/// How long all of it is kept once it has ended, for whoever follows it and is behind.
///
/// **Provisional**: a follower reads what is kept in a second or two.
pub(super) const KEPT_WHOLE_FOR: Duration = Duration::from_secs(60);

/// How soon after a signal that it may survive, a program's end is taken for what the signal did.
///
/// **Provisional**: as long as one asked to end is given to.
const ENDED_BY_A_SIGNAL: Duration = Duration::from_secs(5);

/// What a look at a program returned.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Look {
    /// Where the text begins, counted from the first byte the program printed.
    pub from: u64,
    /// Where it ends: where the next look begins.
    pub to: u64,
    /// What it printed there, whole characters alone.
    pub text: String,
    /// Bytes from where the look was to begin that are kept no longer.
    pub skipped: u64,
    /// Every byte it has printed so far.
    pub total: u64,
}

/// Both streams of one program, each let go by its own scrubber, in the order they came.
#[derive(Debug)]
pub(super) struct Both {
    stream: Mutex<Stream>,
    /// How much came, and whether no more will.
    came: tokio::sync::watch::Sender<(u64, bool)>,
}

impl Default for Both {
    fn default() -> Self {
        Self {
            stream: Mutex::new(Stream::of(KEPT_BYTES)),
            came: tokio::sync::watch::Sender::new((0, false)),
        }
    }
}

impl Both {
    pub(super) fn push(&self, bytes: &[u8]) {
        if bytes.is_empty() {
            return;
        }
        let total = {
            let mut stream = lock(&self.stream);
            stream.push(bytes);
            stream.total
        };
        self.came.send_modify(|came| came.0 = total);
    }

    /// It has ended, and no more will come: whoever waits for more is told.
    pub(super) fn over(&self) {
        self.came.send_modify(|came| came.1 = true);
    }

    /// Keep its last words alone.
    pub(super) fn let_go(&self) {
        lock(&self.stream).keep_only(KEPT_ENDED_BYTES);
    }

    /// From the byte `from` on, or the end where none is named, `limit` bytes at the most.
    pub(super) fn look(&self, from: Option<u64>, limit: usize) -> Look {
        let over = self.came.borrow().1;
        let stream = lock(&self.stream);
        let from = from.unwrap_or_else(|| stream.total.saturating_sub(limit as u64));
        stream.whole_characters(from, limit, over)
    }

    /// The last line that holds anything, where it begins within what is looked through.
    pub(super) fn last_line(&self) -> String {
        /// How much is looked through: **Provisional**, a long line and what follows it.
        const WITHIN: usize = 4 * 1024;
        let text = self.look(None, WITHIN).text;
        text.lines()
            .rev()
            .map(str::trim)
            .find(|line| !line.is_empty())
            .unwrap_or_default()
            .to_owned()
    }

    /// Wait until more than `seen` bytes came, or no more will.
    pub(super) async fn more_than(&self, seen: u64) {
        let mut came = self.came.subscribe();
        let _ = came.wait_for(|(total, over)| *total > seen || *over).await;
    }
}

/// Who asked for an end.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum By {
    /// The person whose session it is.
    Person,
    /// Its agent, or its host.
    Another,
}

/// What is known of a program's end before it is recorded.
#[derive(Debug, Default)]
struct Ends {
    /// Its host has seen it exit.
    seen: bool,
    /// Who asked first for an end it does not survive.
    asked: Option<By>,
    /// Who last sent a signal it may survive, and when.
    signalled: Option<(By, Instant)>,
}

/// Who stopped a program, decided under one lock with the seeing of its end, so that one that
/// crashed as its person reached for it is not said to be stopped by them.
#[derive(Debug, Clone, Default)]
pub(super) struct Stopping(Arc<Mutex<Ends>>);

impl Stopping {
    /// `by` asks it to end, and it will: nothing where it has exited, or another asked before.
    pub(super) fn asked(&self, by: By) {
        let mut ends = lock(&self.0);
        if !ends.seen {
            ends.asked.get_or_insert(by);
        }
    }

    /// `by` has `send` send it a signal it may survive: held against its end where it was sent,
    /// which is known before its exit can be.
    pub(super) fn signalled<E>(
        &self,
        by: By,
        send: impl FnOnce() -> Result<(), E>,
    ) -> Result<(), E> {
        let mut ends = lock(&self.0);
        send()?;
        if !ends.seen {
            ends.signalled = Some((by, Instant::now()));
        }
        Ok(())
    }

    /// Its host sees it exit: one that outlived a signal was not ended by it.
    pub(super) fn exited(&self) {
        let mut ends = lock(&self.0);
        ends.signalled = ends
            .signalled
            .filter(|(_, at)| at.elapsed() < ENDED_BY_A_SIGNAL);
        ends.seen = true;
    }

    /// Whether its person stopped it: once its end is known, whoever asked for it, and else
    /// whoever's signal it ended of.
    pub(super) fn by_person(&self) -> bool {
        let ends = lock(&self.0);
        let of_a_signal = ends.signalled.filter(|_| ends.seen).map(|(by, _)| by);
        ends.asked.or(of_a_signal) == Some(By::Person)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // What is shown ends and begins with whole characters, each look going on from the last; a
    // character cut off by the end is shown as it is once no more will come.
    #[test]
    fn a_look_cuts_no_character_and_the_next_goes_on_from_it() {
        let both = Both::default();
        both.push("caf\u{e9}".as_bytes().split_last().unwrap().1);
        let first = both.look(Some(0), 100);
        assert_eq!((first.text.as_str(), first.to, first.total), ("caf", 3, 4));
        both.push(&"\u{e9}".as_bytes()[1..]);
        both.push(b" au lait\n");
        let next = both.look(Some(first.to), 100);
        assert_eq!(next.text, "\u{e9} au lait\n");
        assert_eq!(both.look(Some(4), 100).text, " au lait\n");
        both.push(&[0xe2, 0x82]);
        assert_eq!(both.look(Some(next.to), 100).text, "");
        both.over();
        assert_eq!(both.look(Some(next.to), 100).text, "\u{fffd}");
    }

    // What is dropped from the front is counted, for whoever was still to read it, and one that
    // has ended keeps its last words alone.
    #[test]
    fn what_is_kept_is_bounded_and_what_is_not_is_counted() {
        let both = Both::default();
        both.push(&vec![b'a'; KEPT_BYTES]);
        both.push(b"bbb\n\n");
        let look = both.look(Some(0), 10);
        assert_eq!((look.skipped, look.from, look.to), (5, 5, 15));
        assert_eq!(both.look(None, 5).text, "bbb\n\n");
        assert!(both.last_line().ends_with("abbb"));
        // Whoever is behind as it ends still reads all of it, for a while.
        both.over();
        assert_eq!(both.look(Some(0), 10).skipped, 5);
        both.let_go();
        let look = both.look(Some(0), 10);
        assert_eq!(look.from, look.total - KEPT_ENDED_BYTES as u64);
    }

    // The first who asked is who stopped it, and nobody did where it had ended by then. A signal it
    // may survive stopped it only where it ended soon after, whoever's that was, and never hides
    // who ended it in the end.
    #[test]
    fn who_stopped_it_is_who_asked_first_while_it_ran() {
        let who = |does: fn(&Stopping)| {
            let stopping = Stopping::default();
            does(&stopping);
            stopping.by_person()
        };
        assert!(who(|s| {
            s.asked(By::Person);
            s.asked(By::Another);
            s.exited();
        }));
        assert!(!who(|s| {
            s.asked(By::Another);
            s.asked(By::Person);
            s.exited();
        }));
        assert!(!who(|s| {
            s.exited();
            s.asked(By::Person);
            s.signalled(By::Person, || Ok::<(), ()>(())).unwrap();
        }));
        assert!(who(|s| {
            s.signalled(By::Person, || Ok::<(), ()>(())).unwrap();
            s.exited();
        }));
        // An agent's signal it outlived is not who stopped it.
        assert!(who(|s| {
            s.signalled(By::Another, || Ok::<(), ()>(())).unwrap();
            s.asked(By::Person);
            s.exited();
        }));
        assert!(!who(|s| {
            s.signalled(By::Person, || Ok::<(), ()>(())).unwrap();
            s.signalled(By::Another, || Ok::<(), ()>(())).unwrap();
            s.exited();
        }));
        // One that was not sent, and one it has not ended of, stop nothing.
        assert!(!who(|s| {
            s.signalled(By::Person, || Err(())).unwrap_err();
            s.exited();
        }));
        assert!(!who(|s| {
            s.signalled(By::Person, || Ok::<(), ()>(())).unwrap();
        }));
    }

    // Whoever waits is told as more comes, and as no more will.
    #[tokio::test]
    async fn a_wait_for_more_ends_with_more_or_with_the_end() {
        let both = Arc::new(Both::default());
        both.push(b"one");
        both.more_than(0).await;
        let waits = tokio::spawn({
            let both = Arc::clone(&both);
            async move { both.more_than(3).await }
        });
        tokio::task::yield_now().await;
        assert!(!waits.is_finished());
        both.push(b"two");
        waits.await.unwrap();
        both.over();
        both.more_than(6).await;
    }
}

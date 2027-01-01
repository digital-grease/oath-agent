//! What a command, or the code of an execution, prints, told to whoever watches as it does.
//!
//! The last of it each time and not what is new of it, so that one who missed some is no worse off with the next. Nothing
//! waits for it and nothing is kept of it: what ran comes to a result, which says it all.

use std::convert::Infallible;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use oath_execution::capability::dispatch::Printing;
use tokio::time::Instant;

/// How much of the last that was printed is told at once.
///
/// **Provisional**: two screens of it.
const TOLD_BYTES: usize = 4 * 1024;

/// How soon what something printed is looked at again, one that has run for `so_far`: four times a second at first,
/// and less often the longer it runs, since each time it is told whole.
///
/// **Provisional**: nobody reads faster than the first, and a build of an hour is told of every two seconds.
fn looked_again(so_far: Duration) -> Duration {
    (so_far / 40).clamp(Duration::from_millis(250), Duration::from_secs(2))
}

/// Where what runs says what it prints, once it does, for whoever asks.
#[derive(Debug, Clone, Default)]
pub(crate) struct Printed(Arc<Mutex<Option<Printing>>>);

impl Printed {
    /// It is under way, and prints `printing`.
    pub(crate) fn is(&self, printing: Printing) {
        *self.0.lock().unwrap_or_else(PoisonError::into_inner) = Some(printing);
    }

    /// The last of it, at most about `bytes`; nothing where nothing has run.
    pub(crate) fn latest(&self, bytes: usize) -> String {
        let printing = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        (printing.as_ref())
            .map(|printing| printing.latest(bytes))
            .unwrap_or_default()
    }

    /// `work`, what it prints given to `tell` as it does, each time it is another. Nothing is told once it is done.
    pub(crate) async fn told<T>(&self, tell: impl Fn(String), work: impl Future<Output = T>) -> T {
        tokio::select! {
            biased;
            done = work => done,
            never = self.tells(tell) => match never {},
        }
    }

    async fn tells(&self, tell: impl Fn(String)) -> Infallible {
        let began = Instant::now();
        let mut told = String::new();
        loop {
            tokio::time::sleep(looked_again(began.elapsed())).await;
            let now = drawn(&self.latest(TOLD_BYTES));
            if now != told && !now.trim().is_empty() {
                told.clone_from(&now);
                tell(now);
            }
        }
    }
}

/// `text` as a terminal is left with it: of a line that was written over, a progress bar's, the last that was.
fn drawn(text: &str) -> String {
    let last = |line: &str| -> String {
        let written = line.trim_end_matches('\r').rsplit('\r').next();
        written.unwrap_or_default().to_owned()
    };
    let lines: Vec<String> = text.split('\n').map(last).collect();
    lines.join("\n")
}

#[cfg(test)]
mod tests {
    use super::*;

    // The last of it is told each time it is another and not otherwise, less often the longer it runs; nothing where
    // nothing was printed, and nothing once it is done.
    #[tokio::test(start_paused = true)]
    async fn what_is_printed_is_told_as_it_is_another_until_it_is_done() {
        let (printed, told) = (Printed::default(), Mutex::new(Vec::new()));
        let so_far = Arc::new(Mutex::new(String::new()));
        let prints = |text: &str| so_far.lock().unwrap().push_str(text);
        let began = Instant::now();
        let work = async {
            tokio::time::sleep(Duration::from_secs(1)).await;
            let latest = Arc::clone(&so_far);
            printed.is(Printing::new(move |bytes| {
                let latest = latest.lock().unwrap();
                latest[latest.len().saturating_sub(bytes)..].to_owned()
            }));
            tokio::time::sleep(Duration::from_secs(1)).await;
            prints("one\n");
            tokio::time::sleep(Duration::from_secs(1)).await;
            // An hour in, it is looked at every two seconds.
            tokio::time::sleep(Duration::from_secs(3_600)).await;
            for _ in 0..20 {
                prints("more\n");
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
            prints("last");
            "done"
        };
        let tell = |text| told.lock().unwrap().push((began.elapsed(), text));
        assert_eq!(printed.told(tell, work).await, "done");
        let told = told.into_inner().unwrap();
        assert_eq!(told[0].1, "one\n");
        assert!(told[0].0 <= Duration::from_millis(2_250), "{told:?}");
        assert_eq!(told.len(), 2, "{told:?}");
        assert!(!told[1].1.contains("last"));
        assert_eq!(printed.latest(4), "last");
        // More than is told at once: the end of it.
        prints(&"x".repeat(TOLD_BYTES * 2));
        assert_eq!(printed.latest(TOLD_BYTES).len(), TOLD_BYTES);
    }

    // Of what was written over, what was written last is told, and a line ended both ways is one.
    #[test]
    fn a_line_written_over_is_told_as_it_was_left() {
        assert_eq!(drawn("one\r\n10%\r20%\r\ntwo"), "one\n20%\ntwo");
        assert_eq!(drawn("\r 5%\r 6%"), " 6%");
        assert_eq!(drawn("plain\n"), "plain\n");
    }
}

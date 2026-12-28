//! What a program that holds no conversation came to: its exit, and what it
//! printed, which is its answer.
//!
//! An answer is an assertion and is not taken at its word: an exit that is not
//! 0, a signal, silence and an answer too large to read are each told, in this
//! host's own words, beside whatever the program says. What it changed is
//! never read from here: the host reads that from the view it worked in.

/// How a program's process ended and what it printed.
#[derive(Debug, Clone, Copy)]
pub struct Ran<'a> {
    /// Its exit code; `None` for one a signal ended.
    pub code: Option<i32>,
    /// What was kept of its standard output.
    pub stdout: &'a [u8],
    /// How many bytes of it there were.
    pub produced: u64,
    /// What was kept of its standard error.
    pub stderr: &'a [u8],
}

/// What it came to, as this host reads it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Answered {
    /// Whether it ended by itself with an answer that could be read. Not that
    /// the work is done.
    pub finished: bool,
    /// Its answer, in its words; empty when it gave none.
    pub words: String,
    /// What is left unresolved, each a line of this host's own, quoting no
    /// more of the program than a line.
    pub unresolved: Vec<String>,
}

/// The longest line of a program's quoted in one of this host's.
/// **Provisional**: a sentence or two.
const MAX_QUOTED_CHARS: usize = 300;

/// Read what it came to.
#[must_use]
pub fn read(ran: Ran<'_>) -> Answered {
    let mut unresolved = Vec::new();
    let whole = ran.produced <= ran.stdout.len() as u64;
    if !whole {
        unresolved.push("its answer was too large to read".to_owned());
    }
    match ran.code {
        Some(0) => {}
        Some(code) => unresolved.push(format!("it ended with exit code {code}")),
        None => unresolved.push("a signal ended it".to_owned()),
    }
    let finished = unresolved.is_empty();
    let words = if whole {
        String::from_utf8_lossy(ran.stdout).trim().to_owned()
    } else {
        String::new()
    };
    if words.is_empty() && finished {
        unresolved.push("it said nothing of what it did".to_owned());
    }
    // Its last complaint, where nothing else says what went wrong.
    if let Some(line) = last_line(ran.stderr)
        && (!finished || words.is_empty())
    {
        unresolved.push(format!("it complained: {}", quoted(line)));
    }
    Answered {
        finished,
        words,
        unresolved,
    }
}

fn last_line(bytes: &[u8]) -> Option<String> {
    String::from_utf8_lossy(bytes)
        .lines()
        .rev()
        .map(str::trim)
        .find(|line| !line.is_empty())
        .map(str::to_owned)
}

/// The first line of `text`, cut, with nothing in it a person cannot see: what
/// one of this host's lines may quote of a program.
#[must_use]
pub fn quoted(text: impl AsRef<str>) -> String {
    let line = text.as_ref().trim().lines().next().unwrap_or_default();
    let shown = oath_core::text::reveal(line);
    let mut out: String = shown.chars().take(MAX_QUOTED_CHARS).collect();
    if shown.chars().count() > MAX_QUOTED_CHARS {
        out.push_str(" ...");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ran(code: Option<i32>, stdout: &str, stderr: &str) -> Answered {
        read(Ran {
            code,
            stdout: stdout.as_bytes(),
            produced: stdout.len() as u64,
            stderr: stderr.as_bytes(),
        })
    }

    #[test]
    fn what_it_prints_is_its_answer_and_a_complaint_beside_one_is_not_told() {
        let answered = ran(Some(0), "\nFixed the parser.\n", "warning: slow\n");
        assert!(answered.finished);
        assert_eq!(answered.words, "Fixed the parser.");
        assert_eq!(answered.unresolved, Vec::<String>::new());
    }

    #[test]
    fn silence_a_failure_and_a_signal_are_each_told() {
        for (code, stdout, finished, unresolved) in [
            (
                Some(0),
                "",
                true,
                ["it said nothing of what it did", "it complained: no key"],
            ),
            (
                Some(3),
                "partly",
                false,
                ["it ended with exit code 3", "it complained: no key"],
            ),
            (
                None,
                "partly",
                false,
                ["a signal ended it", "it complained: no key"],
            ),
        ] {
            let answered = ran(code, stdout, "first\nno key\n\n");
            assert_eq!(answered.finished, finished, "{code:?}");
            assert_eq!(answered.words, stdout);
            assert_eq!(answered.unresolved, unresolved, "{code:?}");
        }
    }

    #[test]
    fn an_answer_past_what_was_kept_is_not_half_an_answer() {
        let answered = read(Ran {
            code: Some(0),
            stdout: b"the first part",
            produced: 1 << 30,
            stderr: b"",
        });
        assert!(!answered.finished);
        assert_eq!(answered.words, "");
        assert_eq!(answered.unresolved, ["its answer was too large to read"]);
    }

    #[test]
    fn what_is_quoted_of_a_program_is_a_line_with_nothing_hidden() {
        let quoted = quoted(format!("a\u{202e}b{}\nmore", "x".repeat(400)));
        assert!(!quoted.contains('\u{202e}'));
        assert!(!quoted.contains("more"));
        assert!(quoted.ends_with(" ..."));
    }
}

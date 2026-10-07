//! The one extractor every tool's output goes through.
//!
//! Deterministic and generic: no tool has a parser of its own, and no model
//! writes a gist. It finds the lines that look like failures, keeps a little
//! context around each, and keeps the tail, which is where a process usually
//! says how it ended. What it reads is the whole output, not the head an
//! observation used to quote, so a failure at line 9,000 of a test log is found.

/// Words that mark a failure across languages and tools, matched ignoring case.
///
/// **Provisional**, and deliberately generic: a list tuned to one test runner
/// would go stale as that runner changed its output.
pub const FAILURE_WORDS: &[&str] = &[
    "error",
    "fail",
    "panic",
    "exception",
    "traceback",
    "fatal",
    "assert",
];

/// Lines of context kept on each side of a failure-looking line.
///
/// **Provisional**: enough to show what led to a failure and what followed it,
/// few enough that several failures fit one observation.
pub const FAILURE_CONTEXT_LINES: usize = 2;

/// The longest a line of a bounded rendering may be, in bytes.
///
/// **Provisional**: one minified or progress-bar line can be megabytes, and
/// must not fill an observation by itself.
pub const LINE_BYTES: usize = 240;

/// The most lines the failure section keeps. **Provisional**.
pub const MAX_FAILURE_LINES: usize = 40;

/// Lines kept from the end of the output. **Provisional**.
pub const TAIL_LINES: usize = 10;

/// What the extractor found in one output.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Extract {
    /// How many lines the output had.
    pub line_count: usize,
    /// How many bytes.
    pub byte_count: usize,
    /// How many lines looked like failures.
    pub failure_count: usize,
    /// The failure-looking lines with their context, numbered from 1, in
    /// order, at most [`MAX_FAILURE_LINES`]; a gap between runs is a `None`.
    pub failures: Vec<Option<(usize, String)>>,
    /// The last [`TAIL_LINES`] lines, numbered.
    pub tail: Vec<(usize, String)>,
}

impl Extract {
    /// The first failure-looking line, if any.
    #[must_use]
    pub fn first_failure(&self) -> Option<&str> {
        self.failures
            .iter()
            .flatten()
            .find(|(_, line)| looks_like_failure(line))
            .map(|(_, line)| line.as_str())
    }

    /// The failure section and the tail, as lines of text: what a `RELEVANT`
    /// rendering shows.
    #[must_use]
    pub fn relevant_lines(&self) -> String {
        let mut out = String::new();
        if !self.failures.is_empty() {
            out.push_str(&format!(
                "{} failure-looking line(s):\n",
                self.failure_count
            ));
            for entry in &self.failures {
                match entry {
                    Some((number, line)) => out.push_str(&format!("{number:>6}  {line}\n")),
                    None => out.push_str("     …\n"),
                }
            }
        }
        if !self.tail.is_empty() {
            out.push_str("last lines:\n");
            for (number, line) in &self.tail {
                out.push_str(&format!("{number:>6}  {line}\n"));
            }
        }
        out
    }
}

impl Extract {
    /// The failure section and the tail within `budget` bytes: the tail
    /// first, since it says how the run ended, then as many failure lines as
    /// still fit, in order, each line clipped at [`LINE_BYTES`], saying how
    /// many were left out.
    #[must_use]
    pub fn relevant_within(&self, budget: usize) -> String {
        let mut tail = String::new();
        if !self.tail.is_empty() {
            let mut lines: Vec<String> = self
                .tail
                .iter()
                .map(|(number, line)| format!("{number:>6}  {}\n", clip(line)))
                .collect();
            let header = "last lines:\n";
            while !lines.is_empty()
                && header.len() + lines.iter().map(String::len).sum::<usize>() > budget
            {
                lines.remove(0);
            }
            if !lines.is_empty() {
                tail.push_str(header);
                tail.extend(lines);
            }
        }
        let room = budget.saturating_sub(tail.len());
        let mut failures = String::new();
        if !self.failures.is_empty() {
            let header = format!("{} failure-looking line(s):\n", self.failure_count);
            if header.len() < room {
                failures.push_str(&header);
                let mut shown = 0;
                for entry in &self.failures {
                    let line = match entry {
                        Some((number, line)) => format!("{number:>6}  {}\n", clip(line)),
                        None => "     …\n".to_owned(),
                    };
                    // Room for the line, and for saying more were left out.
                    if failures.len() + line.len() + 32 > room {
                        let left = self.failures.iter().flatten().count() - shown;
                        failures.push_str(&format!("     … {left} more line(s)\n"));
                        break;
                    }
                    if entry.is_some() {
                        shown += 1;
                    }
                    failures.push_str(&line);
                }
            }
        }
        failures + &tail
    }
}

fn clip(line: &str) -> String {
    if line.len() <= LINE_BYTES {
        return line.to_owned();
    }
    let mut end = LINE_BYTES;
    while !line.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}…", &line[..end])
}

/// Whether a line looks like a failure.
#[must_use]
pub fn looks_like_failure(line: &str) -> bool {
    let lower = line.to_lowercase();
    FAILURE_WORDS.iter().any(|word| lower.contains(word))
}

/// Read an output for its failures and its tail.
#[must_use]
pub fn extract(text: &str) -> Extract {
    let lines: Vec<&str> = text.lines().collect();
    let failing: Vec<usize> = lines
        .iter()
        .enumerate()
        .filter(|(_, line)| looks_like_failure(line))
        .map(|(index, _)| index)
        .collect();

    // The failure lines with their context, merged where runs overlap, cut at
    // the bound.
    let mut keep: Vec<usize> = Vec::new();
    for &index in &failing {
        let from = index.saturating_sub(FAILURE_CONTEXT_LINES);
        let to = (index + FAILURE_CONTEXT_LINES).min(lines.len().saturating_sub(1));
        for line in from..=to {
            if keep.last().is_none_or(|&last| line > last) {
                keep.push(line);
            }
        }
    }
    let mut failures = Vec::new();
    let mut previous: Option<usize> = None;
    for index in keep.into_iter().take(MAX_FAILURE_LINES) {
        if previous.is_some_and(|p| index > p + 1) {
            failures.push(None);
        }
        failures.push(Some((index + 1, lines[index].to_owned())));
        previous = Some(index);
    }

    let tail_from = lines.len().saturating_sub(TAIL_LINES);
    Extract {
        line_count: lines.len(),
        byte_count: text.len(),
        failure_count: failing.len(),
        failures,
        tail: lines[tail_from..]
            .iter()
            .enumerate()
            .map(|(offset, line)| (tail_from + offset + 1, (*line).to_owned()))
            .collect(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // A failure deep in a long log is found, with its context, and the tail
    // says how the run ended.
    #[test]
    fn a_failure_deep_in_a_long_log_is_found_with_its_context_and_the_tail() {
        let mut log: Vec<String> = (1..=9_000)
            .map(|i| format!("test case_{i} ... ok"))
            .collect();
        log[8_499] = "test case_8500 ... FAILED".to_owned();
        log.push("test result: FAILED. 8999 passed; 1 failed".to_owned());
        let extract = extract(&log.join("\n"));

        assert_eq!(extract.line_count, 9_001);
        assert_eq!(extract.failure_count, 2);
        assert_eq!(extract.first_failure(), Some("test case_8500 ... FAILED"));
        let numbers: Vec<usize> = extract.failures.iter().flatten().map(|(n, _)| *n).collect();
        assert_eq!(
            numbers,
            vec![8_498, 8_499, 8_500, 8_501, 8_502, 8_999, 9_000, 9_001]
        );
        assert!(
            extract.failures.contains(&None),
            "a gap between the two runs"
        );
        assert_eq!(extract.tail.len(), TAIL_LINES);
        assert_eq!(extract.tail.last().unwrap().0, 9_001);
        let relevant = extract.relevant_lines();
        assert!(relevant.contains("case_8500 ... FAILED"), "{relevant}");
        assert!(!relevant.contains("case_17 "), "{relevant}");
    }

    // The failure section is bounded however many lines fail.
    #[test]
    fn the_failure_section_is_bounded() {
        let log: String = (0..1_000).map(|i| format!("error {i}\n")).collect();
        let extract = extract(&log);
        assert_eq!(extract.failure_count, 1_000);
        assert_eq!(extract.failures.iter().flatten().count(), MAX_FAILURE_LINES);
    }

    // Within a budget the tail is kept first and failure lines fill what is
    // left, saying how many were left out; a giant line is clipped.
    #[test]
    fn a_bounded_rendering_keeps_the_tail_and_says_what_it_left_out() {
        let mut log: Vec<String> = (1..=3_000).map(|i| format!("line {i} ok")).collect();
        for i in (100..2_900).step_by(100) {
            log[i] = format!(
                "error[E0308]: mismatched types in module_{i} {}",
                "x".repeat(80)
            );
        }
        log.push(format!("progress {}", "#".repeat(10_000)));
        log.push("error: could not compile `app`".to_owned());
        let extract = extract(&log.join("\n"));
        let rendered = extract.relevant_within(1_200);
        assert!(rendered.len() <= 1_200, "{}", rendered.len());
        assert!(rendered.contains("could not compile"), "{rendered}");
        assert!(rendered.contains("more line(s)"), "{rendered}");
        assert!(
            !rendered.contains(&"#".repeat(LINE_BYTES + 1)),
            "a giant line is clipped"
        );
    }

    // Output with nothing failing has no failure section, only its tail.
    #[test]
    fn a_clean_output_has_only_its_tail() {
        let extract = extract("compiling\nlinking\ndone");
        assert_eq!(extract.failure_count, 0);
        assert!(extract.failures.is_empty());
        assert_eq!(extract.first_failure(), None);
        assert_eq!(extract.tail.len(), 3);
        assert!(extract.relevant_lines().starts_with("last lines:"));
    }
}

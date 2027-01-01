//! A small deterministic unified diff.
//!
//! The design gives a patch response a `diff_artifact`, so a patch has to be
//! able to produce a real diff rather than a before-and-after pair called one.
//!
//! Deliberately not a dependency, and deliberately bounded. The algorithm is
//! common-prefix/suffix trimming followed by a longest-common-subsequence table
//! over what remains. That table is O(n·m), which is fine for the middles that
//! survive trimming and catastrophic for the ones that do not — so
//! [`MAX_LCS_LINES`] caps it, and beyond the cap the diff degrades to a single
//! replace-everything hunk rather than allocating a table the size of the file
//! squared. A tool that aborts the process on a large file is worse than one
//! that reports a coarse diff.

use std::fmt::Write as _;

/// The largest changed region compared line by line.
///
/// **Provisional.** The design fixes the rule (a patch produces a diff) and not
/// the number. 4096 lines each side is a 16-million-cell table, roughly 64 MiB
/// at four bytes a cell, which is the point where the cost stops being worth a
/// prettier diff for an edit nobody will read line by line.
pub const MAX_LCS_LINES: usize = 4096;

/// One contiguous run of changed lines, one-based and inclusive.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct LineRange {
    /// First line, one-based.
    pub first: u64,
    /// Last line, one-based and inclusive.
    pub last: u64,
}

/// A unified diff of `before` and `after`, plus the ranges that changed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Diff {
    /// The rendered unified diff.
    pub text: String,
    /// The runs of `after` that differ from `before`.
    ///
    /// Empty when only deletions happened, since a deleted line occupies no
    /// range in the new file.
    pub changed_ranges: Vec<LineRange>,
    /// Whether the diff was produced by the coarse path.
    pub coarse: bool,
}

/// Diff two texts.
///
/// Empty exactly where they are the same to the byte. A last line that nothing ends says so in the
/// line after it, as such a diff has it; and where the lines changed do not all end alike, a
/// carriage return that ends one is written with it, so that a change of ending is not shown as a
/// line changed into itself.
#[must_use]
pub fn unified(path: &str, before: &str, after: &str) -> Diff {
    let old: Vec<&str> = before.split_inclusive('\n').collect();
    let new: Vec<&str> = after.split_inclusive('\n').collect();

    let prefix = old
        .iter()
        .zip(new.iter())
        .take_while(|(a, b)| a == b)
        .count();
    let suffix = old[prefix..]
        .iter()
        .rev()
        .zip(new[prefix..].iter().rev())
        .take_while(|(a, b)| a == b)
        .count();

    let old_mid = &old[prefix..old.len() - suffix];
    let new_mid = &new[prefix..new.len() - suffix];

    if old_mid.is_empty() && new_mid.is_empty() {
        return Diff {
            text: String::new(),
            changed_ranges: Vec::new(),
            coarse: false,
        };
    }

    let coarse = old_mid.len() > MAX_LCS_LINES || new_mid.len() > MAX_LCS_LINES;
    let ops = if coarse {
        let mut ops: Vec<Op<'_>> = old_mid.iter().map(|l| Op::Remove(l)).collect();
        ops.extend(new_mid.iter().map(|l| Op::Add(l)));
        ops
    } else {
        lcs_ops(old_mid, new_mid)
    };

    // A name may hold a line feed, and a raw one would end the header and
    // let the rest of the name read as a header of another file: each control
    // character is written escaped, so a header is always one line.
    let path = header_path(path);
    let mut text = String::new();
    let _ = writeln!(text, "--- a/{path}");
    let _ = writeln!(text, "+++ b/{path}");
    let _ = writeln!(
        text,
        "@@ -{},{} +{},{} @@",
        prefix + 1,
        old_mid.len(),
        prefix + 1,
        new_mid.len()
    );
    let returns = |line: &&&str| line.ends_with("\r\n");
    let changed = || old_mid.iter().chain(new_mid);
    let mixed = changed().any(|line| returns(&line)) && !changed().all(|line| returns(&line));
    for op in &ops {
        let (sign, line) = match op {
            Op::Keep(line) => (' ', line),
            Op::Remove(line) => ('-', line),
            Op::Add(line) => ('+', line),
        };
        let words = line.strip_suffix('\n').unwrap_or(line);
        let words = match words.strip_suffix('\r') {
            Some(words) if !mixed && line.ends_with('\n') => words,
            _ => words,
        };
        let _ = writeln!(text, "{sign}{words}");
        if !line.ends_with('\n') {
            let _ = writeln!(text, "{UNENDED}");
        }
    }

    Diff {
        text,
        changed_ranges: added_ranges(&ops, prefix as u64),
        coarse,
    }
}

/// What is said after a last line that nothing ends.
const UNENDED: &str = "\\ No newline at end of file";

/// `path` with each control character escaped, for a header line.
fn header_path(path: &str) -> String {
    path.chars()
        .map(|c| {
            if c.is_control() {
                c.escape_default().to_string()
            } else {
                c.to_string()
            }
        })
        .collect()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Op<'a> {
    Keep(&'a str),
    Remove(&'a str),
    Add(&'a str),
}

/// The runs of new-file lines the operation list adds or changes.
fn added_ranges(ops: &[Op<'_>], offset: u64) -> Vec<LineRange> {
    let mut ranges: Vec<LineRange> = Vec::new();
    let mut line = offset;
    for op in ops {
        match op {
            Op::Remove(_) => {}
            Op::Keep(_) => line += 1,
            Op::Add(_) => {
                line += 1;
                match ranges.last_mut() {
                    Some(last) if last.last + 1 == line => last.last = line,
                    _ => ranges.push(LineRange {
                        first: line,
                        last: line,
                    }),
                }
            }
        }
    }
    ranges
}

/// Longest-common-subsequence edit script.
///
/// The table is `u32`, so a file with more than `u32::MAX` common lines would
/// overflow — [`MAX_LCS_LINES`] keeps the largest reachable value at 4096.
fn lcs_ops<'a>(old: &[&'a str], new: &[&'a str]) -> Vec<Op<'a>> {
    let (n, m) = (old.len(), new.len());
    let mut table = vec![0u32; (n + 1) * (m + 1)];
    let at = |i: usize, j: usize| i * (m + 1) + j;
    for i in (0..n).rev() {
        for j in (0..m).rev() {
            table[at(i, j)] = if old[i] == new[j] {
                table[at(i + 1, j + 1)] + 1
            } else {
                table[at(i + 1, j)].max(table[at(i, j + 1)])
            };
        }
    }

    let mut ops = Vec::with_capacity(n + m);
    let (mut i, mut j) = (0usize, 0usize);
    while i < n && j < m {
        if old[i] == new[j] {
            ops.push(Op::Keep(old[i]));
            i += 1;
            j += 1;
        } else if table[at(i + 1, j)] >= table[at(i, j + 1)] {
            ops.push(Op::Remove(old[i]));
            i += 1;
        } else {
            ops.push(Op::Add(new[j]));
            j += 1;
        }
    }
    ops.extend(old[i..].iter().map(|l| Op::Remove(l)));
    ops.extend(new[j..].iter().map(|l| Op::Add(l)));
    ops
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_unchanged_file_produces_no_diff() {
        let diff = unified("src/lib.rs", "a\nb\nc\n", "a\nb\nc\n");
        assert!(diff.text.is_empty());
        assert!(diff.changed_ranges.is_empty());
    }

    // Two texts that differ in what ends a line and in nothing else differ, and the difference says
    // how: nothing is left out of it that would be written.
    #[test]
    fn a_change_of_what_ends_a_line_is_a_change() {
        assert_eq!(
            unified("f", "a\nb", "a\nb\n").text,
            "--- a/f\n+++ b/f\n@@ -2,1 +2,1 @@\n-b\n\\ No newline at end of file\n+b\n"
        );
        assert_eq!(
            unified("f", "a\nb\n", "a\nc").text,
            "--- a/f\n+++ b/f\n@@ -2,1 +2,1 @@\n-b\n+c\n\\ No newline at end of file\n"
        );
        let returned = unified("f", "a\nb\n", "a\r\nb\n");
        assert!(returned.text.ends_with("-a\n+a\r\n"), "{:?}", returned.text);
        assert_eq!(returned.changed_ranges, [LineRange { first: 1, last: 1 }]);
        // Where every line changed ends so, nothing of it is news.
        let all = unified("f", "a\r\nb\r\n", "a\r\nB\r\n");
        assert!(all.text.ends_with("-b\n+B\n"), "{:?}", all.text);
    }

    #[test]
    fn a_one_line_change_touches_one_line() {
        let diff = unified("src/lib.rs", "a\nb\nc\n", "a\nB\nc\n");
        assert!(diff.text.contains("-b"));
        assert!(diff.text.contains("+B"));
        assert!(
            !diff.text.contains(" a\n") || diff.text.contains("@@"),
            "context is trimmed, so the hunk header carries the offset"
        );
        assert_eq!(
            diff.changed_ranges,
            vec![LineRange { first: 2, last: 2 }],
            "the changed range is one-based and names the new file's line"
        );
    }

    #[test]
    fn adjacent_additions_merge_into_one_range() {
        let diff = unified("f", "a\nz\n", "a\nb\nc\nz\n");
        assert_eq!(diff.changed_ranges, vec![LineRange { first: 2, last: 3 }]);
    }

    #[test]
    fn separated_additions_stay_separate() {
        let diff = unified("f", "a\nb\nc\n", "a\nX\nb\nc\nY\n");
        assert_eq!(
            diff.changed_ranges,
            vec![
                LineRange { first: 2, last: 2 },
                LineRange { first: 5, last: 5 }
            ]
        );
    }

    #[test]
    fn a_deletion_produces_a_diff_and_no_new_range() {
        let diff = unified("f", "a\nb\nc\n", "a\nc\n");
        assert!(diff.text.contains("-b"));
        assert!(
            diff.changed_ranges.is_empty(),
            "a deleted line occupies no range in the new file"
        );
    }

    #[test]
    fn a_file_created_from_nothing_is_all_additions() {
        let diff = unified("f", "", "a\nb\n");
        assert!(diff.text.contains("+a"));
        assert!(diff.text.contains("+b"));
        assert_eq!(diff.changed_ranges, vec![LineRange { first: 1, last: 2 }]);
    }

    #[test]
    fn a_large_change_degrades_rather_than_allocating_a_huge_table() {
        // The reason the cap exists. Without it the table for these two would be
        // (2*MAX)^2 cells; with it the diff is coarse and the process survives.
        let before: String = (0..MAX_LCS_LINES * 2)
            .map(|i| format!("old {i}\n"))
            .collect();
        let after: String = (0..MAX_LCS_LINES * 2)
            .map(|i| format!("new {i}\n"))
            .collect();
        let diff = unified("big", &before, &after);
        assert!(diff.coarse);
        assert!(diff.text.contains("-old 0"));
        assert!(diff.text.contains("+new 0"));
        assert_eq!(
            diff.changed_ranges,
            vec![LineRange {
                first: 1,
                last: (MAX_LCS_LINES * 2) as u64
            }]
        );
    }

    #[test]
    fn a_name_holding_a_line_feed_writes_one_header_line_each_side() {
        let diff = unified("a\n+++ b/forged.txt", "old\n", "new\n");
        let headers: Vec<&str> = diff
            .text
            .lines()
            .filter(|l| l.starts_with("--- ") || l.starts_with("+++ "))
            .collect();
        assert_eq!(
            headers,
            ["--- a/a\\n+++ b/forged.txt", "+++ b/a\\n+++ b/forged.txt"]
        );
    }

    #[test]
    fn the_diff_is_deterministic() {
        let a = "one\ntwo\nthree\nfour\n";
        let b = "one\nTWO\nthree\nfour\nfive\n";
        let first = unified("f", a, b);
        for _ in 0..4 {
            assert_eq!(unified("f", a, b), first);
        }
    }
}

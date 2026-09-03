//! A small path-glob matcher.
//!
//! The design gives search an optional `glob`, so one is needed to implement
//! `inspect.search` as specified. This is the smallest matcher that covers the
//! patterns a caller actually writes:
//!
//! ```text
//! *.rs              every Rust file in one directory
//! src/*.rs          the same, rooted
//! **/*.rs           every Rust file at any depth
//! src/**/mod.rs     every module file under src
//! test_?.rs         a single-character wildcard
//! ```
//!
//! Deliberately not a dependency. A glob crate would bring an engine an order of
//! magnitude larger than the feature, and matching `*` against a segment is the
//! whole of what the design asks for.
//!
//! Semantics, stated because they are the part people disagree about:
//!
//! * matching is per path segment, on `/`-separated workspace-relative paths;
//! * `*` matches any run of characters **within one segment**, including none;
//! * `?` matches exactly one character within one segment;
//! * `**` as a whole segment matches any number of segments, including none;
//! * `**` anywhere else is treated as `*`, because a pattern like `a**b` has no
//!   agreed meaning and guessing one would be worse than being predictable;
//! * a pattern with no `/` matches against the file name alone, so `*.rs`
//!   behaves the way every caller expects it to.

/// Whether `path` matches `pattern`.
#[must_use]
pub fn matches(pattern: &str, path: &str) -> bool {
    if pattern.is_empty() {
        return false;
    }
    if !pattern.contains('/') {
        let name = path.rsplit('/').next().unwrap_or(path);
        return match_segments(&pattern.split('/').collect::<Vec<_>>(), &[name]);
    }
    match_segments(
        &pattern.split('/').collect::<Vec<_>>(),
        &path.split('/').collect::<Vec<_>>(),
    )
}

/// Whether `pattern` matches `path`, segment by segment.
///
/// Memoized on `(pattern index, path index)`. Without that, every `**` multiplies
/// the search: *n* `**` segments against a path of depth *d* cost `C(d + n, n)`
/// when the tail does not match, and a 48-byte glob took ninety-six seconds. The
/// pair is a *position*, and there are only `pattern.len() * path.len()` of them,
/// so remembering which have already failed turns the binomial into a product.
///
/// This matters beyond tidiness. A glob is model-controlled input, the search
/// that uses it is synchronous, and the runtime driving it is single-threaded —
/// an unbounded matcher is a way to wedge the process from a prompt, and
/// cancellation cannot preempt it because it is only checked at loop boundaries.
fn match_segments(pattern: &[&str], path: &[&str]) -> bool {
    // `failed[p][s]` records that `(pattern[p..], path[s..])` was tried and did
    // not match. Only failures are recorded: a success returns immediately, so
    // there is nothing to remember about it.
    let mut failed = vec![vec![false; path.len() + 1]; pattern.len() + 1];
    match_from(pattern, path, 0, 0, &mut failed)
}

fn match_from(
    pattern: &[&str],
    path: &[&str],
    p: usize,
    s: usize,
    failed: &mut Vec<Vec<bool>>,
) -> bool {
    if failed[p][s] {
        return false;
    }
    let matched = match pattern.get(p) {
        None => s == path.len(),
        Some(&"**") => {
            // `**` consumes zero or more segments; try each split point.
            (s..=path.len()).any(|skip| match_from(pattern, path, p + 1, skip, failed))
        }
        Some(head) => match path.get(s) {
            Some(segment) if match_one(head, segment) => {
                match_from(pattern, path, p + 1, s + 1, failed)
            }
            _ => false,
        },
    };
    if !matched {
        failed[p][s] = true;
    }
    matched
}

/// Whether one path segment matches one pattern segment.
fn match_one(pattern: &str, segment: &str) -> bool {
    let pattern: Vec<char> = pattern.chars().collect();
    let segment: Vec<char> = segment.chars().collect();

    // Iterative backtracking rather than recursion: a pathological pattern of
    // many `*` would otherwise be a stack-depth question, and a tool argument is
    // attacker-adjacent input even when the attacker is a confused model.
    let (mut p, mut s) = (0usize, 0usize);
    let (mut star, mut resume) = (None, 0usize);
    while s < segment.len() {
        if p < pattern.len() && (pattern[p] == '?' || pattern[p] == segment[s]) {
            p += 1;
            s += 1;
        } else if p < pattern.len() && pattern[p] == '*' {
            star = Some(p);
            resume = s;
            p += 1;
        } else if let Some(star_at) = star {
            p = star_at + 1;
            resume += 1;
            s = resume;
        } else {
            return false;
        }
    }
    while p < pattern.len() && pattern[p] == '*' {
        p += 1;
    }
    p == pattern.len()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_bare_pattern_matches_the_file_name_at_any_depth() {
        assert!(matches("*.rs", "src/deep/lib.rs"));
        assert!(matches("*.rs", "lib.rs"));
        assert!(!matches("*.rs", "src/lib.toml"));
    }

    #[test]
    fn a_rooted_pattern_matches_the_whole_path() {
        assert!(matches("src/*.rs", "src/lib.rs"));
        assert!(
            !matches("src/*.rs", "src/deep/lib.rs"),
            "a single star does not cross a separator"
        );
        assert!(!matches("src/*.rs", "tests/lib.rs"));
    }

    #[test]
    fn a_double_star_crosses_any_number_of_separators() {
        assert!(matches("**/*.rs", "lib.rs"), "including none");
        assert!(matches("**/*.rs", "src/lib.rs"));
        assert!(matches("**/*.rs", "a/b/c/lib.rs"));
        assert!(matches("src/**/mod.rs", "src/mod.rs"));
        assert!(matches("src/**/mod.rs", "src/a/b/mod.rs"));
        assert!(!matches("src/**/mod.rs", "tests/a/mod.rs"));
    }

    #[test]
    fn a_question_mark_matches_exactly_one_character() {
        assert!(matches("test_?.rs", "test_1.rs"));
        assert!(!matches("test_?.rs", "test_.rs"));
        assert!(!matches("test_?.rs", "test_12.rs"));
    }

    #[test]
    fn a_star_may_match_nothing() {
        assert!(matches("lib*.rs", "lib.rs"));
        assert!(matches("*", "anything"));
    }

    #[test]
    fn many_double_stars_do_not_take_exponential_time() {
        // The reason `match_segments` memoizes. Unmemoized, fourteen `**`
        // segments against a deep path took over a minute; a glob is
        // model-controlled input and the search that uses it is synchronous.
        let pattern = "**/".repeat(16) + "zzz.rs";
        let path = (0..16).map(|i| format!("d{i}/")).collect::<String>() + "lib.rs";
        let started = std::time::Instant::now();
        assert!(!matches(&pattern, &path));
        assert!(
            started.elapsed() < std::time::Duration::from_secs(1),
            "took {:?}",
            started.elapsed()
        );
    }

    #[test]
    fn many_stars_do_not_blow_the_stack() {
        // The reason match_one backtracks iteratively. A tool argument is
        // attacker-adjacent input, and a matcher that can be made to recurse
        // deeply is a way to take the process down from a prompt.
        let pattern = "*".repeat(2000) + "b";
        let subject = "a".repeat(4000);
        assert!(!matches(&pattern, &subject));
        assert!(matches(&pattern, &(subject + "b")));
    }

    #[test]
    fn an_empty_pattern_matches_nothing() {
        assert!(!matches("", "lib.rs"));
    }
}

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
    matches_by(pattern, path, match_one)
}

/// Whether `path` matches `pattern` in any case, each segment of the path
/// also matching by the 8.3 short name a filesystem that keeps one would
/// give a name the pattern matches (`GIT~1` for `.git`), as the file tools
/// match a protected name: a secret glob's matcher, since a root on a
/// filesystem that folds case, or keeps short names, opens `.ENV` or `ENV~1` as
/// the `.env` beside it.
///
/// A short name matches when some name the pattern's segment matches could
/// have been shortened to it: its stem a beginning of the long name's,
/// that name's dots and spaces left out, and its extension a beginning of
/// the long name's last one. Judged from the pattern alone, so it says yes
/// for a short name of any such name, a `.env.example` as well as a
/// `.env.local`: it can be wrong only by asking.
#[must_use]
pub fn matches_folded(pattern: &str, path: &str) -> bool {
    matches_by(&pattern.to_lowercase(), &path.to_lowercase(), |p, s| {
        match_one(p, s) || short_name_matches(p, s)
    })
}

/// Whether `path` matches `pattern` in any case, never by a short name: a
/// secret exemption's matcher, which a short name, standing for more than
/// one long name, does not satisfy.
#[must_use]
pub fn matches_any_case(pattern: &str, path: &str) -> bool {
    matches_by(&pattern.to_lowercase(), &path.to_lowercase(), match_one)
}

/// As [`matches_folded`], or as [`matches_any_case`] without
/// `short_names`, for a pattern and a path already in one case: for a
/// caller matching many paths against the same patterns.
pub(crate) fn matches_lowered(pattern: &str, path: &str, short_names: bool) -> bool {
    if short_names {
        matches_by(pattern, path, |p, s| {
            match_one(p, s) || short_name_matches(p, s)
        })
    } else {
        matches_by(pattern, path, match_one)
    }
}

fn matches_by(pattern: &str, path: &str, one: fn(&str, &str) -> bool) -> bool {
    if pattern.is_empty() {
        return false;
    }
    if !pattern.contains('/') {
        // One segment, against the name alone: `**` matches any.
        let name = path.rsplit('/').next().unwrap_or(path);
        return pattern == "**" || one(pattern, name);
    }
    let segments: Vec<&str> = pattern.split('/').collect();
    // Without `**` but at its start, a pattern matches as many of the
    // path's last segments as it has, so a deep path costs no more than a
    // shallow one; with none at all, the path has as many as it has.
    let (leading, rest) = match segments.split_first() {
        Some((&"**", rest)) => (true, rest),
        _ => (false, segments.as_slice()),
    };
    if !rest.contains(&"**") {
        let mut tail = path.rsplitn(rest.len() + 1, '/');
        let mut matched = rest
            .iter()
            .rev()
            .all(|p| tail.next().is_some_and(|s| one(p, s)));
        matched &= leading || tail.next().is_none();
        return matched;
    }
    match_segments(&segments, &path.split('/').collect::<Vec<_>>(), one)
}

/// The stem and the extension of `segment` when it has an 8.3 short name's
/// form: up to eight characters of stem, `~` and digits, then a dot and up
/// to three characters, or nothing.
fn short_name(segment: &str) -> Option<(&str, Option<&str>)> {
    let (base, extension) = match segment.split_once('.') {
        Some((base, extension)) => (base, Some(extension)),
        None => (segment, None),
    };
    if extension.is_some_and(|e| e.is_empty() || e.chars().count() > 3 || e.contains('.')) {
        return None;
    }
    let (stem, digits) = base.rsplit_once('~')?;
    if stem.is_empty()
        || digits.is_empty()
        || !digits.bytes().all(|b| b.is_ascii_digit())
        || base.chars().count() > 8
    {
        return None;
    }
    Some((stem, extension))
}

/// Whether `segment`, an 8.3 short name, could be the short name of a name
/// the pattern segment `pattern` matches, both already in one case.
fn short_name_matches(pattern: &str, segment: &str) -> bool {
    let Some((stem, extension)) = short_name(segment) else {
        return false;
    };
    // A short name's basis leaves out a long name's leading dots, and its
    // other dots and spaces but the last dot, which begins its extension.
    let long = pattern.trim_start_matches('.');
    let (base, long_extension) = match long.rfind('.') {
        Some(at) => (&long[..at], Some(&long[at + 1..])),
        None => (long, None),
    };
    let mut base: String = base.chars().filter(|c| !matches!(c, '.' | ' ')).collect();
    // A star in the extension may hold the long name's last dot, so its
    // basis may run on past what the pattern names before it; one in the
    // basis may hold it too, so its extension may be anything.
    if long_extension.is_some_and(|e| e.contains('*')) {
        base.push('*');
    }
    if !prefix_matches(&base, stem) {
        return false;
    }
    match (extension, long_extension) {
        (None, None) => true,
        (None, Some(_)) => false,
        (Some(extension), Some(long_extension)) => {
            prefix_matches(long_extension, extension) || long_extension.contains('*')
        }
        (Some(_), None) => base.contains('*'),
    }
}

/// Whether `text` begins some string the one-segment `pattern` matches:
/// what is left of a pattern can always be matched, so it is whether every
/// character of `text` can be consumed.
fn prefix_matches(pattern: &str, text: &str) -> bool {
    let pattern: Vec<char> = pattern.chars().collect();
    let close = |states: &mut Vec<bool>| {
        for i in 0..pattern.len() {
            if states[i] && pattern[i] == '*' {
                states[i + 1] = true;
            }
        }
    };
    let mut states = vec![false; pattern.len() + 1];
    states[0] = true;
    close(&mut states);
    for c in text.chars() {
        let mut next = vec![false; pattern.len() + 1];
        for i in 0..pattern.len() {
            if !states[i] {
                continue;
            }
            match pattern[i] {
                '*' => next[i] = true,
                '?' => next[i + 1] = true,
                literal if literal == c => next[i + 1] = true,
                _ => {}
            }
        }
        close(&mut next);
        if !next.contains(&true) {
            return false;
        }
        states = next;
    }
    true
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
fn match_segments(pattern: &[&str], path: &[&str], one: fn(&str, &str) -> bool) -> bool {
    // `failed[p][s]` records that `(pattern[p..], path[s..])` was tried and did
    // not match. Only failures are recorded: a success returns immediately, so
    // there is nothing to remember about it.
    let mut failed = vec![vec![false; path.len() + 1]; pattern.len() + 1];
    match_from(pattern, path, 0, 0, &mut failed, one)
}

fn match_from(
    pattern: &[&str],
    path: &[&str],
    p: usize,
    s: usize,
    failed: &mut Vec<Vec<bool>>,
    one: fn(&str, &str) -> bool,
) -> bool {
    if failed[p][s] {
        return false;
    }
    let matched = match pattern.get(p) {
        None => s == path.len(),
        Some(&"**") => {
            // `**` consumes zero or more segments; try each split point.
            (s..=path.len()).any(|skip| match_from(pattern, path, p + 1, skip, failed, one))
        }
        Some(head) => match path.get(s) {
            Some(segment) if one(head, segment) => {
                match_from(pattern, path, p + 1, s + 1, failed, one)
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
        assert!(
            !matches("src/*.rs", "app/src/lib.rs"),
            "a rooted pattern is not matched by a path's last segments alone"
        );
        assert!(matches("**/src/*.rs", "app/src/lib.rs"));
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

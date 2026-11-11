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
/// `short_names`, for a pattern and a path already in one case: the
/// reference [`Lowered`] is held to.
#[cfg(test)]
pub(crate) fn matches_lowered(pattern: &str, path: &str, short_names: bool) -> bool {
    if short_names {
        matches_by(pattern, path, |p, s| {
            match_one(p, s) || short_name_matches(p, s)
        })
    } else {
        matches_by(pattern, path, match_one)
    }
}

/// A pattern already in one case, compiled once for a caller matching many
/// paths against it, as the secret rules match every path a walk meets
/// (`crate::secret_paths`): its segments split and each segment's characters
/// read once, and a path given as its segments, already split, so judging one
/// allocates nothing for a path of ASCII names.
///
/// It answers exactly as [`matches_folded`] and [`matches_any_case`] answer
/// for the same pattern and path in one case, by the same rules in the same
/// order (`matches_by`, `match_segments`, `match_one`, `short_name_matches`):
/// a test holds the two equal over a varied corpus of patterns and paths.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Lowered {
    shape: Shape,
}

/// How a compiled pattern matches, as `matches_by` decides it.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Shape {
    /// The empty pattern, which matches nothing.
    Never,
    /// One segment, `**`, which matches any name.
    Any,
    /// One segment, matched against a path's name alone.
    Name(Segment),
    /// Segments with no `**` but perhaps a leading one: matched against as
    /// many of the path's last segments as it has, and, without the
    /// leading `**`, only a path of exactly as many.
    Tail { leading: bool, rest: Vec<Segment> },
    /// Segments with a `**` past the first: matched segment by segment.
    General(Vec<Segment>),
}

/// One segment of a compiled pattern.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Segment {
    /// As written, for the short-name matcher.
    text: String,
    /// Its characters, read once.
    chars: Vec<char>,
    /// How `match_one` reads it, judged once.
    form: Form,
}

/// The forms of a segment `match_one` reads without backtracking, each
/// answering exactly as it does: a literal matches itself alone; a star
/// then a literal, a name ending in the literal; a literal then a star, a
/// name beginning with it. Any other, a `?` or a second star among them,
/// is matched by `match_one`'s own backtracking.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Form {
    Literal,
    EndsWith(String),
    BeginsWith(String),
    Backtracking,
}

impl Form {
    fn of(text: &str) -> Self {
        let wild = |c: char| c == '*' || c == '?';
        if !text.contains(wild) {
            Self::Literal
        } else if let Some(rest) = text.strip_prefix('*')
            && !rest.contains(wild)
        {
            Self::EndsWith(rest.to_owned())
        } else if let Some(rest) = text.strip_suffix('*')
            && !rest.contains(wild)
        {
            Self::BeginsWith(rest.to_owned())
        } else {
            Self::Backtracking
        }
    }
}

impl Segment {
    fn of(text: &str) -> Self {
        Self {
            text: text.to_owned(),
            chars: text.chars().collect(),
            form: Form::of(text),
        }
    }

    fn is_double_star(&self) -> bool {
        self.text == "**"
    }

    /// Whether the path segment `segment` matches it, by a short name too
    /// where `short_names`, as `matches_lowered`'s `one` decides. A short
    /// name holds a `~`, without which `short_name_matches` says no.
    fn matches(&self, segment: &str, short_names: bool) -> bool {
        let matched = match &self.form {
            Form::Literal => self.text == segment,
            Form::EndsWith(literal) => segment.ends_with(literal.as_str()),
            Form::BeginsWith(literal) => segment.starts_with(literal.as_str()),
            Form::Backtracking => match_one_compiled(&self.chars, segment),
        };
        matched || (short_names && segment.contains('~') && short_name_matches(&self.text, segment))
    }
}

impl Lowered {
    /// `pattern`, already in one case, compiled.
    pub(crate) fn new(pattern: &str) -> Self {
        let shape = if pattern.is_empty() {
            Shape::Never
        } else if !pattern.contains('/') {
            if pattern == "**" {
                Shape::Any
            } else {
                Shape::Name(Segment::of(pattern))
            }
        } else {
            let segments: Vec<Segment> = pattern.split('/').map(Segment::of).collect();
            let leading = segments.first().is_some_and(Segment::is_double_star);
            let rest = if leading {
                &segments[1..]
            } else {
                &segments[..]
            };
            if rest.iter().any(Segment::is_double_star) {
                Shape::General(segments)
            } else {
                Shape::Tail {
                    leading,
                    rest: rest.to_vec(),
                }
            }
        };
        Self { shape }
    }

    /// Whether it reads the path's name alone: a pattern of one segment,
    /// which matches a path exactly when it matches the path's last
    /// segment ([`Self::matches`]).
    pub(crate) const fn reads_name_alone(&self) -> bool {
        matches!(self.shape, Shape::Never | Shape::Any | Shape::Name(_))
    }

    /// Whether the path whose segments, in one case, are `path` matches,
    /// by a short name too where `short_names`: as
    /// `matches_lowered(pattern, &path.join("/"), short_names)`.
    pub(crate) fn matches(&self, path: &[&str], short_names: bool) -> bool {
        match &self.shape {
            Shape::Never => false,
            Shape::Any => true,
            Shape::Name(segment) => {
                let name = path.last().copied().unwrap_or("");
                segment.matches(name, short_names)
            }
            Shape::Tail { leading, rest } => {
                // As many of the path's last segments as the pattern has,
                // each matching; and, without a leading `**`, no more.
                // A path of fewer segments than the pattern has meets a
                // missing one, which nothing matches.
                if path.len() < rest.len() {
                    return false;
                }
                let tail = &path[path.len() - rest.len()..];
                rest.iter()
                    .zip(tail)
                    .all(|(pattern, segment)| pattern.matches(segment, short_names))
                    && (*leading || path.len() == rest.len())
            }
            Shape::General(segments) => match_compiled(segments, path, short_names),
        }
    }
}

/// [`match_segments`] over compiled segments.
fn match_compiled(pattern: &[Segment], path: &[&str], short_names: bool) -> bool {
    let mut failed = vec![vec![false; path.len() + 1]; pattern.len() + 1];
    match_compiled_from(pattern, path, 0, 0, &mut failed, short_names)
}

fn match_compiled_from(
    pattern: &[Segment],
    path: &[&str],
    p: usize,
    s: usize,
    failed: &mut Vec<Vec<bool>>,
    short_names: bool,
) -> bool {
    if failed[p][s] {
        return false;
    }
    let matched = match pattern.get(p) {
        None => s == path.len(),
        Some(head) if head.is_double_star() => (s..=path.len())
            .any(|skip| match_compiled_from(pattern, path, p + 1, skip, failed, short_names)),
        Some(head) => match path.get(s) {
            Some(segment) if head.matches(segment, short_names) => {
                match_compiled_from(pattern, path, p + 1, s + 1, failed, short_names)
            }
            _ => false,
        },
    };
    if !matched {
        failed[p][s] = true;
    }
    matched
}

/// [`match_one`], the pattern's characters read already and the segment's
/// read in place where it is ASCII, each of its bytes then one character.
fn match_one_compiled(pattern: &[char], segment: &str) -> bool {
    if segment.is_ascii() {
        let bytes = segment.as_bytes();
        match_chars(pattern, bytes.len(), |i| char::from(bytes[i]))
    } else {
        let chars: Vec<char> = segment.chars().collect();
        match_chars(pattern, chars.len(), |i| chars[i])
    }
}

/// `match_one`'s iterative backtracking, over a segment of `len`
/// characters read by `at`.
fn match_chars(pattern: &[char], len: usize, at: impl Fn(usize) -> char) -> bool {
    let (mut p, mut s) = (0usize, 0usize);
    let (mut star, mut resume) = (None, 0usize);
    while s < len {
        if p < pattern.len() && (pattern[p] == '?' || pattern[p] == at(s)) {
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
pub(crate) mod tests {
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

    /// A varied corpus of patterns and of paths, in one case, for holding
    /// [`Lowered`] to the matcher it compiles: literals, stars and question
    /// marks, `**` at the start, in the middle and at the end, an empty
    /// segment, a pattern of `**` alone and an empty one, 8.3 short names,
    /// names that are not ASCII, and paths of one to six segments, some empty.
    pub(crate) fn corpus() -> (Vec<String>, Vec<String>) {
        let patterns = [
            "",
            "**",
            "*",
            "?",
            ".env",
            ".env.*",
            "*.pem",
            "id_rsa.*",
            "credentials",
            "**/.aws/credentials",
            "**/.kube/config",
            "vault",
            "**/deep/config",
            "config/*.json",
            "src/**/mod.rs",
            "**/*.rs",
            "a**b",
            "**/**/x",
            "*/*/z",
            "x?y.*",
            "fixtures/**",
            "**/test*",
            "docs/*.key",
            "a//b",
            "/abs",
            "trailing/",
            "ключ*",
            "**/ключ/*.txt",
            "*.tfstate",
            "src/**",
            "**/a/**/b/*",
            "?*?",
            "**/.git-credentials",
            "*~1",
        ];
        let segments = [
            "",
            ".env",
            ".ENV",
            "env~1",
            "env~1.loc",
            "creden~1.jso",
            "credentials",
            ".aws",
            "aws~1",
            ".kube",
            "config",
            "config.json",
            ".docker",
            "a",
            "b",
            "x",
            "z",
            "src",
            "mod.rs",
            "lib.rs",
            "vault",
            "deep",
            "fixtures",
            "test_x",
            "docs",
            "tls.key",
            "server.pem",
            "id_rsa",
            "id_rsa.pub",
            "ключ",
            "ключ.txt",
            "x1y.z",
            "xy.",
            "ab",
            "aab",
            "prod.tfstate",
            "terraf~1.tfs",
            "~1",
            "netrc~1",
            "old_id_rsa.bak",
            "the_ключ",
            "x_.env.local",
        ];
        // A fixed sequence, so the corpus is the same on every run.
        let mut seed: u64 = 0x2022_0013;
        let mut next = |bound: usize| {
            seed = seed
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            usize::try_from(seed >> 33).unwrap_or(0) % bound
        };
        let mut paths: Vec<String> = segments.iter().map(|s| (*s).to_owned()).collect();
        for _ in 0..6_000 {
            let depth = 1 + next(6);
            let path: Vec<&str> = (0..depth).map(|_| segments[next(segments.len())]).collect();
            paths.push(path.join("/"));
        }
        (patterns.iter().map(|p| (*p).to_owned()).collect(), paths)
    }

    // A compiled pattern answers exactly as the matcher it stands for, with
    // short names and without, for every pattern and path of a varied corpus;
    // the secret rules judge every path a walk meets through it.
    #[test]
    fn a_compiled_pattern_answers_as_the_matcher_it_compiles() {
        let (patterns, paths) = corpus();
        for pattern in &patterns {
            let compiled = Lowered::new(pattern);
            for path in &paths {
                let parts: Vec<&str> = path.split('/').collect();
                for short_names in [true, false] {
                    assert_eq!(
                        compiled.matches(&parts, short_names),
                        matches_lowered(pattern, path, short_names),
                        "{pattern:?} against {path:?}, short names {short_names}"
                    );
                }
            }
        }
    }

    #[test]
    fn an_empty_pattern_matches_nothing() {
        assert!(!matches("", "lib.rs"));
    }
}

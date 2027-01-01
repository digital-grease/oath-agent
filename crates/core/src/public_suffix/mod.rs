//! The public suffix list, and whether a domain is a public suffix.
//!
//! A public suffix is a domain beneath which anyone may register a name of
//! their own: `co.uk`, and from the list's private section `github.io`,
//! `s3.amazonaws.com` or `workers.dev`. A wildcard destination on one,
//! `*.github.io:443`, would reach every site anyone registers beneath it,
//! so [`crate::egress`] refuses it wherever a destination is parsed and
//! never honours one stored before it did.
//!
//! # The list
//!
//! `public_suffix_list.dat`, beside this file, is the list as fetched from
//! [`SOURCE`], its ICANN section and its private section both, unchanged.
//! `public_suffix_list.toml` beside it records where it came from, the day
//! it was fetched, the version and commit its own header names, its SHA-256
//! and its licence, MPL-2.0: a file-level licence, which the file keeps in
//! its header, compatible with the project's.
//!
//! It is refreshed by hand, `just public-suffix-list`, which runs `python3
//! scripts/refresh_public_suffix_list.py`; nothing fetches it at run time.
//! `just public-suffix-check`, which CI runs, checks the record against the
//! file offline: its SHA-256, and its version and commit as its header
//! names them.
//! It is embedded when this crate is compiled and read once, lazily, the
//! first time a name is judged, so this module does no I/O.
//!
//! # The matcher
//!
//! The list's own algorithm (<https://publicsuffix.org/list/>): each line is
//! read up to its first whitespace, a line beginning `//` is a comment, a
//! rule's `*` label matches any one label, and a rule beginning `!` is an
//! exception. Of the rules a name matches, label by label from the right,
//! an exception prevails, and its public suffix is the exception less its
//! leftmost label; otherwise the rule with the most labels prevails, and
//! with none the implicit rule `*`, so a name the list does not know has
//! its last label for its public suffix. A name is a public suffix when it
//! is its own.
//!
//! Matching is case-insensitive, and a name's one trailing dot is ignored.
//! The list writes an internationalized rule in Unicode (`公司.cn`); a
//! [`crate::egress::HostName`] holds only the A-label form, punycode behind
//! `xn--` (`xn--55qx5d.cn`), so each Unicode label of a rule is encoded to
//! its A-label as the list is read, and a Unicode label of a name asked
//! about is encoded the same way: either form of a name is judged alike.
//! The encoding is RFC 3492's of the label as the list writes it, which the
//! list keeps lowercase and normalized; no other IDNA mapping is applied.

mod punycode;

use std::collections::HashMap;
use std::sync::LazyLock;

/// Where the vendored list was fetched from, the one URL its maintainers
/// ask it be pulled from.
pub const SOURCE: &str = "https://publicsuffix.org/list/public_suffix_list.dat";

/// The list, as fetched.
const LIST_TEXT: &str = include_str!("public_suffix_list.dat");

/// The list, read once, the first time a name is judged.
static LIST: LazyLock<List> = LazyLock::new(|| List::read(LIST_TEXT));

/// Whether `name` is a public suffix by the vendored list: `co.uk`,
/// `github.io`, `s3.amazonaws.com`, and any name of one label; not
/// `example.co.uk` or `example.github.io`, which are registered beneath
/// one.
///
/// A name that is not a domain at all, empty or with an empty label, or
/// with a label that does not encode, is judged one, so that a wildcard on
/// it is refused rather than honoured: the matcher fails closed.
#[must_use]
pub fn is_public_suffix(name: &str) -> bool {
    labels(name, false).is_none_or(|labels| LIST.suffix_length(&labels) >= labels.len())
}

/// The public suffix of `name` by the vendored list, in A-label form and
/// lowercase: `co.uk` for `www.example.co.uk`, `github.io` for
/// `example.github.io`, `com` for `example.com`. `None` for a name that is
/// not a domain.
#[must_use]
pub fn public_suffix(name: &str) -> Option<String> {
    let labels = labels(name, false)?;
    let length = LIST.suffix_length(&labels);
    Some(labels[labels.len() - length..].join("."))
}

/// The version the vendored list's own header names, `VERSION:` and the
/// moment it was published, as `public_suffix_list.toml` records it.
#[must_use]
pub fn list_version() -> Option<&'static str> {
    LIST_TEXT
        .lines()
        .take_while(|line| !line.contains("===BEGIN"))
        .find_map(|line| line.strip_prefix("// VERSION: "))
        .map(str::trim)
}

/// `name`'s labels, lowercase and each in A-label form, its one trailing
/// dot dropped; `None` for no name, an empty label, a label that does not
/// encode, or a `*` outside a rule. A rule's `*` label is kept as it is.
fn labels(name: &str, rule: bool) -> Option<Vec<String>> {
    let name = name.strip_suffix('.').unwrap_or(name);
    name.split('.')
        .map(|label| {
            if label.is_empty() || (label.contains('*') && !(rule && label == "*")) {
                None
            } else if label.is_ascii() {
                Some(label.to_ascii_lowercase())
            } else {
                let lower: String = label.chars().flat_map(char::to_lowercase).collect();
                punycode::encode(&lower).map(|encoded| format!("{}{encoded}", punycode::ACE_PREFIX))
            }
        })
        .collect()
}

/// `name` as it is looked up, in ASCII alone, and whether it was written otherwise: a letter of
/// another alphabet that looks like one of these is told from it, `g\u{430}te.example` being
/// `xn--gte-6cd.example`. `None` for what is no name.
#[must_use]
pub fn in_ascii(name: &str) -> Option<(String, bool)> {
    Some((labels(name, false)?.join("."), !name.is_ascii()))
}

/// The list's rules, as a tree of labels from the right: `co.uk` is the
/// node `uk` → `co`, marked a rule; `*.ck` the node `ck` → `*`; `!www.ck`
/// the node `ck` → `www`, marked an exception.
#[derive(Debug, Default)]
struct Node {
    children: HashMap<Box<str>, Node>,
    rule: bool,
    exception: bool,
}

#[derive(Debug, Default)]
struct List {
    root: Node,
    /// How many rules were read, which a test holds to the file's count.
    rules: usize,
}

/// What the rules a name matches say: the most labels of a rule, and of an
/// exception, each 0 for none.
#[derive(Debug, Default)]
struct Matched {
    rule: usize,
    exception: usize,
}

impl List {
    fn read(text: &str) -> Self {
        let mut list = Self::default();
        for line in text.lines() {
            let Some(rule) = line.split_whitespace().next() else {
                continue;
            };
            if rule.starts_with("//") {
                continue;
            }
            let (exception, rule) = match rule.strip_prefix('!') {
                Some(rule) => (true, rule),
                None => (false, rule),
            };
            let Some(labels) = labels(rule, true) else {
                continue;
            };
            let mut node = &mut list.root;
            for label in labels.iter().rev() {
                node = node.children.entry(label.as_str().into()).or_default();
            }
            if exception {
                node.exception = true;
            } else {
                node.rule = true;
            }
            list.rules += 1;
        }
        list
    }

    /// How many of `labels`' rightmost labels its public suffix is, by the
    /// rule that prevails: at least one, the implicit rule `*`'s.
    fn suffix_length(&self, labels: &[String]) -> usize {
        let mut matched = Matched::default();
        let reversed: Vec<&str> = labels.iter().rev().map(String::as_str).collect();
        self.root.walk(&reversed, 0, &mut matched);
        if matched.exception > 0 {
            // An exception prevails, less its leftmost label.
            (matched.exception - 1).max(1)
        } else {
            matched.rule.max(1)
        }
    }
}

impl Node {
    /// Note every rule `reversed`, a name's labels from the right, matches
    /// below this node, `depth` labels in: an exact label and a `*` both.
    fn walk(&self, reversed: &[&str], depth: usize, matched: &mut Matched) {
        if self.rule {
            matched.rule = matched.rule.max(depth);
        }
        if self.exception {
            matched.exception = matched.exception.max(depth);
        }
        let Some((label, rest)) = reversed.split_first() else {
            return;
        };
        if let Some(child) = self.children.get(*label) {
            child.walk(rest, depth + 1, matched);
        }
        if let Some(child) = self.children.get("*") {
            child.walk(rest, depth + 1, matched);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // The list's ICANN section and its private section both, the second holding
    // the domains anyone may register beneath.
    #[test]
    fn a_public_suffix_of_either_section_is_one_and_a_name_beneath_it_is_not() {
        for suffix in [
            "uk",
            "co.uk",
            "com",
            "github.io",
            "s3.amazonaws.com",
            "workers.dev",
            "vercel.app",
        ] {
            assert!(is_public_suffix(suffix), "{suffix}");
        }
        for name in [
            "example.co.uk",
            "example.github.io",
            "example.com",
            "github.com",
            "amazonaws.com",
            "bucket.s3.amazonaws.com",
        ] {
            assert!(!is_public_suffix(name), "{name}");
        }
        assert_eq!(public_suffix("www.example.co.uk").as_deref(), Some("co.uk"));
        assert_eq!(
            public_suffix("example.github.io").as_deref(),
            Some("github.io")
        );
        assert_eq!(public_suffix("api.example.com").as_deref(), Some("com"));
    }

    // The list's algorithm: a `*` label matches any one label, so every
    // name directly beneath `ck` is a public suffix; an exception rule
    // prevails over it, `!www.ck` making `www.ck` a name registered beneath
    // `ck` rather than a suffix of its own.
    #[test]
    fn a_wildcard_rule_matches_any_label_and_an_exception_prevails_over_it() {
        assert!(is_public_suffix("ck"));
        assert!(is_public_suffix("anything.ck"));
        assert_eq!(
            public_suffix("a.anything.ck").as_deref(),
            Some("anything.ck")
        );
        assert!(!is_public_suffix("www.ck"));
        assert_eq!(public_suffix("www.ck").as_deref(), Some("ck"));
        assert_eq!(public_suffix("a.www.ck").as_deref(), Some("ck"));
        // The same shape, three labels deep: `*.kawasaki.jp` and
        // `!city.kawasaki.jp`.
        assert!(is_public_suffix("anything.kawasaki.jp"));
        assert!(!is_public_suffix("city.kawasaki.jp"));
        assert_eq!(
            public_suffix("www.city.kawasaki.jp").as_deref(),
            Some("kawasaki.jp")
        );
    }

    // The list's algorithm: a name no rule names has its last label for its
    // public suffix, the implicit rule `*`.
    #[test]
    fn a_name_the_list_does_not_know_has_its_last_label_for_its_suffix() {
        assert!(is_public_suffix("unlisted"));
        assert!(!is_public_suffix("example.unlisted"));
        assert_eq!(
            public_suffix("a.example.unlisted").as_deref(),
            Some("unlisted")
        );
    }

    // The list's algorithm: case-insensitive, and a trailing dot handled.
    #[test]
    fn a_name_is_judged_in_any_case_and_with_its_trailing_dot() {
        for name in ["CO.UK", "Github.IO", "co.uk.", "GITHUB.IO."] {
            assert!(is_public_suffix(name), "{name}");
        }
        assert!(!is_public_suffix("Example.Co.UK."));
        assert_eq!(
            public_suffix("WWW.Example.CO.uk.").as_deref(),
            Some("co.uk")
        );
    }

    // The list writes an internationalized rule in Unicode; a `HostName`
    // holds the A-label. Each form of a name is judged alike.
    #[test]
    fn an_internationalized_rule_matches_its_a_label_and_its_unicode_form() {
        // `公司.cn` and the top-level `香港` are rules of the list.
        assert!(is_public_suffix("xn--55qx5d.cn"));
        assert!(is_public_suffix("公司.cn"));
        assert!(is_public_suffix("xn--j6w193g"));
        assert!(!is_public_suffix("example.xn--55qx5d.cn"));
        assert!(!is_public_suffix("example.公司.cn"));
        // A Unicode label is lowercased before it is encoded: the list's
        // `aéroport.ci`, written in capitals.
        assert!(is_public_suffix("AÉROPORT.CI"));
        assert!(is_public_suffix("xn--aroport-bya.ci"));
        assert_eq!(
            public_suffix("example.公司.cn").as_deref(),
            Some("xn--55qx5d.cn")
        );
    }

    // The list's algorithm over rules of its own shape, read as the vendored
    // list is: a wildcard in any position matches one label; of several
    // rules a name matches, the one with the most labels prevails; an
    // exception prevails over all of them, less its leftmost label, and
    // never leaves less than one label; a line is read to its first
    // whitespace, and a comment line is no rule.
    #[test]
    fn the_algorithm_prevails_as_the_list_documents_it() {
        let list = List::read(
            "// a comment
             tld
             a.*.tld   anything after whitespace is ignored
             deep.a.b.tld
             b.tld
             *.wild
             !free.wild
             !top
",
        );
        assert_eq!(list.rules, 7);
        let length = |name: &str| list.suffix_length(&labels(name, false).unwrap());
        assert_eq!(length("x.a.anything.tld"), 3, "a wildcard in the middle");
        assert_eq!(length("x.b.tld"), 2);
        assert_eq!(length("x.deep.a.b.tld"), 4, "the rule with the most labels");
        assert_eq!(length("x.y.tld"), 1);
        assert_eq!(length("x.y.wild"), 2);
        assert_eq!(
            length("x.free.wild"),
            1,
            "an exception, less its leftmost label"
        );
        assert_eq!(length("x.top"), 1, "an exception leaves one label at least");
        assert_eq!(length("comment"), 1, "a comment is no rule");
    }

    // Fail closed: what is not a domain is judged a public suffix, so a
    // wildcard on it is refused.
    #[test]
    fn what_is_not_a_domain_is_judged_a_public_suffix() {
        for name in ["", ".", "a..example.com", "*.example.com", "ex*mple.com"] {
            assert!(is_public_suffix(name), "{name:?}");
            assert_eq!(public_suffix(name), None, "{name:?}");
        }
    }

    // Every rule line of the vendored file is read into the matcher, none
    // skipped as unreadable, so the list judged is the list vendored.
    #[test]
    fn every_rule_of_the_vendored_list_is_read() {
        let lines = LIST_TEXT
            .lines()
            .filter_map(|line| line.split_whitespace().next())
            .filter(|rule| !rule.starts_with("//"))
            .count();
        assert!(lines > 9_000, "{lines}");
        assert_eq!(LIST.rules, lines);
        assert!(LIST_TEXT.contains("// ===BEGIN ICANN DOMAINS==="));
        assert!(LIST_TEXT.contains("// ===BEGIN PRIVATE DOMAINS==="));
    }

    // The record beside the list names its source, its version as the file's
    // own header states it, and its licence, which the file's header carries.
    #[test]
    fn the_record_beside_the_list_names_its_source_version_and_licence() {
        let record = include_str!("public_suffix_list.toml");
        let field = |key: &str| {
            record.lines().find_map(|line| {
                line.strip_prefix(key)
                    .and_then(|rest| rest.trim().strip_prefix('='))
                    .map(|value| value.trim().trim_matches('"'))
            })
        };
        assert_eq!(field("source"), Some(SOURCE));
        assert_eq!(field("version"), list_version());
        assert!(list_version().is_some_and(|v| v.ends_with("_UTC")));
        assert_eq!(field("licence"), Some("MPL-2.0"));
        assert!(
            LIST_TEXT.starts_with(
                "// This Source Code Form is subject to the terms of the Mozilla Public\n\
                 // License, v. 2.0."
            ),
            "the file keeps its licence header"
        );
    }

    #[test]
    fn a_name_is_said_in_ascii_and_whether_it_was_written_so() {
        let said = |name: &str| in_ascii(name);
        assert_eq!(
            said("Example.COM."),
            Some(("example.com".to_owned(), false))
        );
        assert_eq!(
            said("g\u{430}te.example"),
            Some(("xn--gte-6cd.example".to_owned(), true))
        );
        assert_eq!(said("a..b"), None);
    }
}

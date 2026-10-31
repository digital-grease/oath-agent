//! Packages a person adds for a folder's kernels.
//!
//! A person adds requirements for a folder with `oath python add`, at their
//! terminal; the host compiles them with `uv` into a hash-locked list
//! against the managed runtime's interpreter, installs that list, wheels
//! only, into an environment named by its digest, and records a
//! [`KernelEnvironment`]: the folder, the requirements as the person gave
//! them, the lock's artifact, the digest, who and when. Every kernel working
//! in the folder sees the environment read-only, after the runtime's own
//! packages on its path.
//!
//! Never an agent's act and never a repository's file's alone (invariant 13):
//! no tool, SDK method or client method adds one, and a requirements file
//! installs something only when a person points `oath python add -r` at it.
//!
//! What is here is pure: what a requirement may be, read from a person's
//! words or a file they name, and how a folder's list changes when they
//! add or remove. The environment is made by the execution crate and
//! recorded by the runtime.

use serde::{Deserialize, Serialize};

use crate::artifact::ContentDigest;
use crate::error::DomainError;
use crate::ids::{ArtifactId, KernelEnvironmentId, PrincipalId, WorkspaceId};
use crate::time::Timestamp;

/// The most requirements one folder's environment holds.
///
/// **Provisional.** A kernel's packages are a person's chosen few, not a
/// project's whole dependency tree, which `uv` resolves from them; 64 is
/// past any list a person types, and keeps the record's event inside its
/// payload bound at [`MAX_REQUIREMENT_BYTES`] each.
pub const MAX_REQUIREMENTS: usize = 64;

/// The most bytes one requirement may take.
///
/// **Provisional.** A name, its extras, its versions and a marker fit in far
/// less; the bound keeps the event's list small.
pub const MAX_REQUIREMENT_BYTES: usize = 256;

/// Why a requirement is refused, a closed list.
///
/// A folder's packages come from an index, locked by hash and installed as
/// wheels, so a requirement names a package by its name, its extras, its
/// versions and a marker, and nothing else: a URL, a path or a repository would
/// install what no index's hash locks, and an option would let a requirement
/// change how `uv` runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, thiserror::Error)]
pub enum RequirementRefusal {
    /// Nothing was given.
    #[error("it is empty")]
    Empty,
    /// Longer than [`MAX_REQUIREMENT_BYTES`].
    #[error("it is longer than {MAX_REQUIREMENT_BYTES} bytes")]
    TooLong,
    /// An option such as `-e`, `--index-url` or `-r`, which would change how
    /// `uv` runs rather than name a package.
    #[error(
        "it is an option, not a requirement: a requirement is a package's name, with its \
         extras, versions and markers"
    )]
    Option,
    /// A URL, or a direct reference to one (`name @ https://...`).
    #[error(
        "it names a URL: a folder's packages come from an index, each locked by its hash, \
         never from a URL"
    )]
    Url,
    /// A local file or directory, a wheel or an archive among them.
    #[error(
        "it names a path: a folder's packages come from an index, each locked by its hash, \
         never from a file or a directory"
    )]
    Path,
    /// A version-control repository (`git+`, `hg+`, `svn+`, `bzr+`).
    #[error(
        "it names a version-control repository: a folder's packages come from an index as \
         wheels, never built from a repository"
    )]
    Vcs,
    /// Not a requirement at all, with what was wrong.
    #[error("it is not a requirement: {0}")]
    Malformed(&'static str),
}

impl RequirementRefusal {
    /// The refusal's stable name, lists it.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Empty => "EMPTY",
            Self::TooLong => "TOO_LONG",
            Self::Option => "OPTION",
            Self::Url => "URL",
            Self::Path => "PATH",
            Self::Vcs => "VCS",
            Self::Malformed(_) => "MALFORMED",
        }
    }

    /// Every refusal, for exhaustive vocabulary checks.
    #[must_use]
    pub const fn all() -> [Self; 7] {
        [
            Self::Empty,
            Self::TooLong,
            Self::Option,
            Self::Url,
            Self::Path,
            Self::Vcs,
            Self::Malformed(""),
        ]
    }
}

/// One requirement a person gave, checked: a package by its name, with its
/// extras, versions and marker, as PEP 508 writes them, and nothing that
/// names where to fetch it from.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Requirement {
    text: String,
    name: String,
}

impl Requirement {
    /// Check `given`, trimmed.
    ///
    /// # Errors
    ///
    /// Returns the [`RequirementRefusal`] that names why it is not one.
    pub fn parse(given: &str) -> Result<Self, RequirementRefusal> {
        let text = given.trim();
        if text.is_empty() {
            return Err(RequirementRefusal::Empty);
        }
        if text.len() > MAX_REQUIREMENT_BYTES {
            return Err(RequirementRefusal::TooLong);
        }
        if text.chars().any(char::is_control) {
            return Err(RequirementRefusal::Malformed(
                "it holds a control character",
            ));
        }
        if text.starts_with('-') {
            return Err(RequirementRefusal::Option);
        }
        let lower = text.to_ascii_lowercase();
        // A direct reference names where the package is, after its name.
        let reference = lower.split_once('@').map(|(_, after)| after.trim());
        let location = reference.unwrap_or(&lower);
        if ["git+", "hg+", "svn+", "bzr+"]
            .iter()
            .any(|scheme| location.starts_with(scheme))
        {
            return Err(RequirementRefusal::Vcs);
        }
        if location.contains("://") || location.starts_with("file:") {
            return Err(RequirementRefusal::Url);
        }
        if reference.is_some() {
            // `name @ ./here` and `name @ /there` alike; PEP 508 admits a
            // reference only as a URL, which is refused above.
            return Err(if location.contains('/') || location.starts_with('.') {
                RequirementRefusal::Path
            } else {
                RequirementRefusal::Url
            });
        }
        if lower.starts_with('.')
            || lower.starts_with('~')
            || lower.contains('/')
            || lower.contains('\\')
            || [".whl", ".tar.gz", ".tgz", ".tar.bz2", ".zip"]
                .iter()
                .any(|end| lower.ends_with(end))
        {
            return Err(RequirementRefusal::Path);
        }
        let name = grammar(text)?;
        Ok(Self {
            text: text.to_owned(),
            name: normalized_name(name),
        })
    }

    /// The requirement as the person gave it, trimmed.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.text
    }

    /// The package it names, normalized as PEP 503 normalizes a name: lower
    /// case, each run of `-`, `_` and `.` one `-`.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }
}

/// A package's name normalized as PEP 503 does: lower case, each run of
/// `-`, `_` and `.` one `-`. How `oath python remove` matches a name.
#[must_use]
pub fn normalized_name(name: &str) -> String {
    let mut out = String::with_capacity(name.len());
    let mut separator = false;
    for c in name.trim().chars() {
        if matches!(c, '-' | '_' | '.') {
            separator = true;
            continue;
        }
        if separator && !out.is_empty() {
            out.push('-');
        }
        separator = false;
        out.push(c.to_ascii_lowercase());
    }
    out
}

/// PEP 508's shape for a requirement that names no location: a name,
/// optional extras, optional versions, an optional marker. Returns the name.
fn grammar(text: &str) -> Result<&str, RequirementRefusal> {
    let malformed = RequirementRefusal::Malformed;
    let bytes = text.as_bytes();
    let mut at = 0;
    let name_char = |b: u8| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-');
    while at < bytes.len() && name_char(bytes[at]) {
        at += 1;
    }
    let name = &text[..at];
    let alnum = |b: Option<&u8>| b.is_some_and(u8::is_ascii_alphanumeric);
    if name.is_empty() || !alnum(name.as_bytes().first()) || !alnum(name.as_bytes().last()) {
        return Err(malformed(
            "a requirement starts with a package's name, letters and digits joined by `.`, \
             `_` or `-`",
        ));
    }
    let skip = |at: &mut usize| {
        while *at < bytes.len() && bytes[*at] == b' ' {
            *at += 1;
        }
    };
    skip(&mut at);
    if bytes.get(at) == Some(&b'[') {
        let end = text[at..]
            .find(']')
            .map(|i| at + i)
            .ok_or(malformed("its extras are not closed with `]`"))?;
        for extra in text[at + 1..end].split(',') {
            let extra = extra.trim();
            if extra.is_empty()
                || !extra.bytes().all(name_char)
                || !alnum(extra.as_bytes().first())
                || !alnum(extra.as_bytes().last())
            {
                return Err(malformed("an extra is a name, as a package's is"));
            }
        }
        at = end + 1;
        skip(&mut at);
    }
    // The versions run to a marker or the end.
    let rest = &text[at..];
    let (versions, marker) = match rest.split_once(';') {
        Some((versions, marker)) => (versions, Some(marker)),
        None => (rest, None),
    };
    let versions = versions.trim();
    let versions = match versions.strip_prefix('(').and_then(|v| v.strip_suffix(')')) {
        Some(inner) => inner.trim(),
        None => versions,
    };
    if !versions.is_empty() {
        for clause in versions.split(',') {
            let clause = clause.trim();
            let operator = ["===", "~=", "==", "!=", "<=", ">=", "<", ">"]
                .into_iter()
                .find(|op| clause.starts_with(op))
                .ok_or(malformed(
                    "after a name come its extras in `[]`, its versions such as `>=1.2`, or a \
                     marker after `;`",
                ))?;
            let version = clause[operator.len()..].trim();
            if version.is_empty()
                || !version.bytes().all(|b| {
                    b.is_ascii_alphanumeric()
                        || matches!(b, b'.' | b'*' | b'+' | b'!' | b'_' | b'-')
                })
            {
                return Err(malformed("a version is letters, digits and `.*+!_-`"));
            }
        }
    }
    if let Some(marker) = marker
        && !is_marker(marker.trim())
    {
        return Err(malformed(
            "a marker after `;` compares PEP 508's environment names with quoted values",
        ));
    }
    Ok(name)
}

/// PEP 508's environment markers: the names it defines, quoted values,
/// comparisons, `and`, `or`, `not`, `in` and parentheses, and nothing else.
fn is_marker(marker: &str) -> bool {
    const NAMES: &[&str] = &[
        "python_version",
        "python_full_version",
        "os_name",
        "sys_platform",
        "platform_release",
        "platform_system",
        "platform_version",
        "platform_machine",
        "platform_python_implementation",
        "implementation_name",
        "implementation_version",
        "extra",
        "and",
        "or",
        "not",
        "in",
    ];
    if marker.is_empty() {
        return false;
    }
    let mut chars = marker.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '\'' | '"' => {
                // A quoted value: anything a version or a platform's name
                // holds, up to its closing quote.
                let mut closed = false;
                for inner in chars.by_ref() {
                    if inner == c {
                        closed = true;
                        break;
                    }
                    if !(inner.is_ascii_alphanumeric() || " ._-+*!~".contains(inner)) {
                        return false;
                    }
                }
                if !closed {
                    return false;
                }
            }
            c if c.is_ascii_alphabetic() || c == '_' => {
                let mut word = String::from(c);
                while let Some(&next) = chars.peek() {
                    if next.is_ascii_alphanumeric() || next == '_' {
                        word.push(next);
                        chars.next();
                    } else {
                        break;
                    }
                }
                if !NAMES.contains(&word.as_str()) {
                    return false;
                }
            }
            ' ' | '(' | ')' | '<' | '>' | '=' | '!' | '~' => {}
            _ => return false,
        }
    }
    true
}

/// A line of a requirements file that could not be taken, and why.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("line {line} ({text}): {refusal}")]
pub struct FileRefusal {
    /// The line, from 1; a continued line is named by its first.
    pub line: usize,
    /// The line's text, cut to 80 characters.
    pub text: String,
    /// Why.
    pub refusal: RequirementRefusal,
}

/// The requirements in a file a person named with `oath python add -r`.
///
/// Read as `pip` writes one: blank lines and comments skipped, a line ending
/// in `\` continued on the next. **Judgment:** a requirement's `--hash`
/// options are dropped, since the host locks every hash itself and a file
/// `uv` or `pip` compiled carries them; every other option, `-r`, `-e` and
/// `--index-url` among them, refuses its line, so a file can neither name
/// another file nor change where packages come from.
///
/// # Errors
///
/// Returns the first line that is not a requirement, with why.
pub fn parse_requirements_file(text: &str) -> Result<Vec<Requirement>, FileRefusal> {
    let mut found = Vec::new();
    let mut pending: Option<(usize, String)> = None;
    for (index, raw) in text.lines().enumerate() {
        let (first, mut joined) = pending.take().unwrap_or((index + 1, String::new()));
        let line = raw.strip_suffix('\r').unwrap_or(raw);
        if let Some(continued) = line.strip_suffix('\\') {
            joined.push_str(continued);
            joined.push(' ');
            pending = Some((first, joined));
            continue;
        }
        joined.push_str(line);
        take_line(first, &joined, &mut found)?;
    }
    if let Some((first, joined)) = pending {
        take_line(first, &joined, &mut found)?;
    }
    Ok(found)
}

fn take_line(line: usize, text: &str, found: &mut Vec<Requirement>) -> Result<(), FileRefusal> {
    // A comment starts a line, or follows whitespace.
    let without_comment = match text.find('#') {
        Some(0) => "",
        Some(i) if text[..i].ends_with([' ', '\t']) => &text[..i],
        _ => text,
    };
    let trimmed = without_comment.trim();
    if trimmed.is_empty() {
        return Ok(());
    }
    let refuse = |refusal| FileRefusal {
        line,
        text: trimmed.chars().take(80).collect(),
        refusal,
    };
    // A requirement, then its options; only `--hash` is taken, and dropped.
    let (requirement, options) = match trimmed.find(" -") {
        Some(i) if !trimmed.starts_with('-') => (&trimmed[..i], &trimmed[i..]),
        _ => (trimmed, ""),
    };
    let mut words = options.split_whitespace().peekable();
    while let Some(word) = words.next() {
        if word.starts_with("--hash=") {
            continue;
        }
        if word == "--hash" && words.next().is_some() {
            continue;
        }
        return Err(refuse(RequirementRefusal::Option));
    }
    found.push(Requirement::parse(requirement).map_err(refuse)?);
    Ok(())
}

/// `current` with `added` taken in: one naming a package `current` names
/// replaces it where it stands, the rest follow in the order given, and of
/// two in `added` naming one package the later is kept.
#[must_use]
pub fn with_added(current: &[Requirement], added: &[Requirement]) -> Vec<Requirement> {
    let mut out: Vec<Requirement> = current.to_vec();
    for requirement in added {
        match out.iter_mut().find(|r| r.name == requirement.name) {
            Some(existing) => *existing = requirement.clone(),
            None => out.push(requirement.clone()),
        }
    }
    out
}

/// `current` without the packages `names` names, matched as PEP 503
/// normalizes a name.
///
/// # Errors
///
/// Returns each name `current` has no requirement for, so nothing is
/// removed when a person named something the folder never had.
pub fn without(current: &[Requirement], names: &[String]) -> Result<Vec<Requirement>, Vec<String>> {
    let wanted: Vec<String> = names.iter().map(|n| normalized_name(n)).collect();
    let unknown: Vec<String> = names
        .iter()
        .zip(&wanted)
        .filter(|(_, normalized)| !current.iter().any(|r| &r.name == *normalized))
        .map(|(given, _)| given.clone())
        .collect();
    if !unknown.is_empty() {
        return Err(unknown);
    }
    Ok(current
        .iter()
        .filter(|r| !wanted.contains(&r.name))
        .cloned()
        .collect())
}

/// The packages a person added for one folder's kernels, as of one act of
/// theirs.
///
/// Each `oath python add` or `remove` records a new one, which replaces the
/// folder's last: the folder's current environment is the one not replaced.
/// A record with no requirements says the folder's kernels have none, and
/// then has no lock and no digest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct KernelEnvironment {
    /// Stable identity.
    pub id: KernelEnvironmentId,
    /// The folder, by its root workspace, whose every kernel sees the
    /// environment.
    pub workspace_id: WorkspaceId,
    /// The requirements as the person gave them, each checked
    /// ([`Requirement`]), in order.
    pub requirements: Vec<String>,
    /// The hash-locked list `uv` compiled from them, as a `BLOB` artifact,
    /// `text/plain`. Present exactly when there are requirements.
    pub lock_artifact_id: Option<ArtifactId>,
    /// The digest of the runtime it was compiled against and the lock,
    /// naming the environment's directory. Present exactly when there are
    /// requirements.
    pub digest: Option<ContentDigest>,
    /// The CPython version it was compiled against.
    pub runtime_version: String,
    /// The folder's record this one replaced, if it had one.
    pub replaces: Option<KernelEnvironmentId>,
    /// Who added or removed them: always a person, at their terminal.
    pub recorded_by: PrincipalId,
    /// When.
    pub recorded_at: Timestamp,
    /// When a later record for the folder replaced this one. Current state,
    /// set by the later record's commit; absent while it is the folder's.
    pub replaced_at: Option<Timestamp>,
}

impl KernelEnvironment {
    /// Check the shape.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError::Malformed`] for a requirement that is not one,
    /// too many, or a lock and digest not present exactly when there are
    /// requirements, and [`DomainError::Empty`] for no runtime version.
    pub fn validate(&self) -> Result<(), DomainError> {
        if self.requirements.len() > MAX_REQUIREMENTS {
            return Err(DomainError::Malformed {
                field: "KernelEnvironment.requirements",
                reason: "a folder's environment holds at most 64 requirements",
            });
        }
        let mut names = std::collections::BTreeSet::new();
        for requirement in &self.requirements {
            let parsed = Requirement::parse(requirement).map_err(|_| DomainError::Malformed {
                field: "KernelEnvironment.requirements",
                reason: "each is a package's name, extras, versions and marker, and nothing else",
            })?;
            if parsed.as_str() != requirement || !names.insert(parsed.name) {
                return Err(DomainError::Malformed {
                    field: "KernelEnvironment.requirements",
                    reason: "each is given trimmed, and names a package no other does",
                });
            }
        }
        let some = !self.requirements.is_empty();
        if some != self.lock_artifact_id.is_some() || some != self.digest.is_some() {
            return Err(DomainError::Malformed {
                field: "KernelEnvironment.digest",
                reason: "a lock and its digest are present exactly when there are requirements",
            });
        }
        if self.runtime_version.is_empty() {
            return Err(DomainError::Empty {
                field: "runtime_version",
            });
        }
        Ok(())
    }

    /// The requirements, checked.
    ///
    /// # Errors
    ///
    /// As [`KernelEnvironment::validate`].
    pub fn parsed(&self) -> Result<Vec<Requirement>, DomainError> {
        self.validate()?;
        Ok(self
            .requirements
            .iter()
            .filter_map(|r| Requirement::parse(r).ok())
            .collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn refused(text: &str) -> RequirementRefusal {
        Requirement::parse(text).expect_err(text)
    }

    // Wheels only and hash-locked imply packages from an index, so a
    // requirement names a package and never where to fetch it from; a refused
    // requirement names why.
    #[test]
    fn a_requirement_names_a_package_and_never_where_it_comes_from() {
        for good in [
            "numpy",
            "NumPy==2.1.3",
            "pandas[excel, performance]>=2.2,<3",
            "matplotlib (>=3.9)",
            "requests ; python_version >= '3.8'",
            "zope.interface~=7.0",
            "a",
        ] {
            assert!(Requirement::parse(good).is_ok(), "{good}");
        }
        assert_eq!(
            refused("https://example.com/x.whl"),
            RequirementRefusal::Url
        );
        assert_eq!(
            refused("x @ https://example.com/x.whl"),
            RequirementRefusal::Url
        );
        assert_eq!(refused("x @ file:///tmp/x"), RequirementRefusal::Url);
        assert_eq!(
            refused("git+https://example.com/x"),
            RequirementRefusal::Vcs
        );
        assert_eq!(
            refused("x @ git+https://example.com/x"),
            RequirementRefusal::Vcs
        );
        assert_eq!(
            refused("./wheels/x-1.0-py3-none-any.whl"),
            RequirementRefusal::Path
        );
        assert_eq!(refused("/abs/x"), RequirementRefusal::Path);
        assert_eq!(refused("x-1.0.tar.gz"), RequirementRefusal::Path);
        assert_eq!(refused("."), RequirementRefusal::Path);
        assert_eq!(refused("-e ."), RequirementRefusal::Option);
        assert_eq!(refused("--index-url=https://x"), RequirementRefusal::Option);
        assert_eq!(refused("   "), RequirementRefusal::Empty);
        assert_eq!(refused(&"a".repeat(300)), RequirementRefusal::TooLong);
        assert!(matches!(
            refused("x\u{1b}[2J"),
            RequirementRefusal::Malformed(_)
        ));
        assert!(matches!(refused("x y"), RequirementRefusal::Malformed(_)));
        assert!(matches!(refused("x[a"), RequirementRefusal::Malformed(_)));
        assert!(matches!(
            refused("x==$(id)"),
            RequirementRefusal::Malformed(_)
        ));
        assert!(matches!(
            refused("x; os.system('id')"),
            RequirementRefusal::Malformed(_)
        ));
        // Every refusal says why.
        for refusal in RequirementRefusal::all() {
            assert!(!refusal.to_string().is_empty());
        }
    }

    // A package is matched by its PEP 503 name, so `NumPy` and `numpy` are one
    // package, and the text the person wrote is kept.
    #[test]
    fn a_name_is_matched_as_pep_503_normalizes_it() {
        assert_eq!(normalized_name("Zope.Interface"), "zope-interface");
        assert_eq!(normalized_name("a__b-.c"), "a-b-c");
        let numpy = Requirement::parse("NumPy>=2").unwrap();
        assert_eq!(numpy.name(), "numpy");
        assert_eq!(numpy.as_str(), "NumPy>=2");
    }

    // A person may point `-r` at a file; it is read as pip writes one, its
    // hashes dropped, and an option that would name another file or another
    // index refuses its line.
    #[test]
    fn a_requirements_file_is_read_line_by_line_and_an_option_refuses_its_line() {
        let text = "# a comment\n\nnumpy==2.1.3 \\\n    --hash=sha256:00 \\\n    --hash=sha256:11\npandas  # inline\n";
        let found = parse_requirements_file(text).unwrap();
        let texts: Vec<&str> = found.iter().map(Requirement::as_str).collect();
        assert_eq!(texts, ["numpy==2.1.3", "pandas"]);
        for (file, line, refusal) in [
            ("numpy\n-r other.txt\n", 2, RequirementRefusal::Option),
            (
                "--index-url https://evil\nnumpy\n",
                1,
                RequirementRefusal::Option,
            ),
            ("numpy\n-e .\n", 2, RequirementRefusal::Option),
            ("x @ https://e/x.whl\n", 1, RequirementRefusal::Url),
            ("numpy --no-binary :all:\n", 1, RequirementRefusal::Option),
        ] {
            let refused = parse_requirements_file(file).expect_err(file);
            assert_eq!((refused.line, refused.refusal), (line, refusal), "{file}");
        }
    }

    // Adding replaces a package where it stands, and removing a name the folder
    // does not have is refused, naming it, and removes nothing.
    #[test]
    fn adding_replaces_a_package_where_it_stands_and_removing_refuses_an_unknown_name() {
        let parse = |t: &str| Requirement::parse(t).unwrap();
        let current = vec![parse("numpy"), parse("pandas")];
        let merged = with_added(
            &current,
            &[parse("NumPy==2.1"), parse("six"), parse("six==1.17")],
        );
        let texts: Vec<&str> = merged.iter().map(Requirement::as_str).collect();
        assert_eq!(texts, ["NumPy==2.1", "pandas", "six==1.17"]);
        let fewer = without(&merged, &["Pandas".to_owned()]).unwrap();
        assert_eq!(fewer.len(), 2);
        assert_eq!(
            without(&merged, &["scipy".to_owned(), "six".to_owned()]),
            Err(vec!["scipy".to_owned()])
        );
    }

    // A record has a lock and a digest exactly when it has requirements; one
    // with none says the folder's kernels have none.
    #[test]
    fn a_record_has_a_lock_and_a_digest_exactly_when_it_has_requirements() {
        let digest =
            ContentDigest::new(crate::artifact::DigestAlgorithm::Blake3, vec![1; 32]).unwrap();
        let mut record = KernelEnvironment {
            id: KernelEnvironmentId::generate(),
            workspace_id: WorkspaceId::generate(),
            requirements: vec!["numpy".into()],
            lock_artifact_id: Some(ArtifactId::generate()),
            digest: Some(digest),
            runtime_version: "3.13.15".into(),
            replaces: None,
            recorded_by: PrincipalId::generate(),
            recorded_at: Timestamp::from_unix_nanos(0).unwrap(),
            replaced_at: None,
        };
        record.validate().unwrap();
        record.digest = None;
        assert!(record.validate().is_err());
        record.requirements.clear();
        record.lock_artifact_id = None;
        record.validate().unwrap();
        record.requirements = vec!["numpy".into(), "NumPy==2".into()];
        assert!(record.validate().is_err(), "one package twice");
        record.requirements = vec!["https://x/y.whl".into()];
        assert!(record.validate().is_err());
    }
}

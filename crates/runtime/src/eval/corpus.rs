//! The case corpus: TOML case files in a directory.
//!
//! ```text
//! <corpus>/search/**/<case>.toml     search cases
//! <corpus>/heldout/**/<case>.toml    sealed held-out cases
//! ```
//!
//! The project's own corpus is `tests/evals/`, reviewed like code and owned by
//! its maintainers. A case's set is where its file is: a case may say which
//! set it is in, and one that says otherwise is refused, so moving a file is
//! the only way to move a case. Subdirectories are free to group cases.
//!
//! Every case is checked as a lab would check it ([`EvalCase::validate`]),
//! and two files for one id and version are refused. A link is refused rather
//! than followed: a corpus is repository data, and a link could make a file
//! outside it a case.
//!
//! Reading a held-out file here reads held-out material. The loader is the
//! evaluation runner's, which holds that authority; what it returns for a
//! held-out case goes nowhere but a lab run under the run-scoped token, and a
//! listing names a held-out case's id and nothing of its content.
//!
//! # A private held-out corpus
//!
//! A case in the repository is readable by anyone working on it, an agent
//! improving the harness included, so a held-out score from one shows
//! nothing about cases the harness was never tuned against. The person keeps
//! their held-out cases in a directory of their own, outside the repository,
//! which `eval.toml`'s `[corpus] held_out` names
//! ([`super::mining::held_out_corpus`]), laid out as a corpus with only
//! `heldout/`: [`load_corpora`] reads it beside the project's. The project's
//! corpus holds search cases; its own `heldout/` still reads, for a corpus that
//! keeps one, and the harness's tests keep theirs as fixtures.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use oath_telemetry::eval::{CaseSet, EvalCase};

use super::EvalError;

/// The largest case file read. **Provisional**: a case carries its fixture
/// and its scripted model inline, and a mebibyte holds a generous one while
/// keeping a stray file from being read whole.
pub const MAX_CASE_FILE_BYTES: u64 = 1024 * 1024;

/// One case and the file it came from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CorpusCase {
    /// The file, under the corpus.
    pub path: PathBuf,
    /// The case.
    pub case: EvalCase,
}

/// Every case in the corpus at `root`, ordered by id and version.
///
/// A corpus without a `search/` or `heldout/` directory has no cases there.
///
/// # Errors
///
/// Returns [`EvalError::Case`] for a file that is not a case, a case in the
/// wrong set, a duplicate, a link, or a case file outside both sets, naming
/// the file, and [`EvalError::Io`] if the corpus cannot be read.
pub fn load_corpus(root: &Path) -> Result<Vec<CorpusCase>, EvalError> {
    let mut files = Vec::new();
    walk(root, root, &mut files)?;
    let mut out = Vec::new();
    let mut seen = BTreeSet::new();
    for path in files {
        let relative = path.strip_prefix(root).unwrap_or(&path);
        let set = match relative.components().next() {
            Some(c) if c.as_os_str() == "search" => CaseSet::Search,
            Some(c) if c.as_os_str() == "heldout" => CaseSet::HeldOut,
            _ => {
                return Err(EvalError::Case(format!(
                    "{}: a case file belongs under search/ or heldout/",
                    relative.display()
                )));
            }
        };
        let case = read_case(&path, relative, set)?;
        if !seen.insert((case.id.clone(), case.version)) {
            return Err(EvalError::Case(format!(
                "{}: another file is already case {}@{}",
                relative.display(),
                case.id,
                case.version
            )));
        }
        out.push(CorpusCase {
            path: relative.to_path_buf(),
            case,
        });
    }
    out.sort_by(|a, b| (&a.case.id, a.case.version).cmp(&(&b.case.id, b.case.version)));
    Ok(out)
}

/// The cases of the project's corpus at `project` and of the private
/// held-out corpus at `held_out`, if one is named (module documentation):
/// the project's as [`load_corpus`] reads them, and the private one's, each
/// under its `heldout/`. A private corpus that holds a `search/` is
/// refused, since a search case is the project's, reviewed like code; so is
/// one inside the project's corpus or inside `working_in`, the folder the
/// command works in, which an agent working there could read; and so is a
/// case of the same id and version in both.
///
/// # Errors
///
/// [`EvalError::Case`] naming why, and as [`load_corpus`].
pub fn load_corpora(
    project: &Path,
    held_out: Option<&Path>,
    working_in: &Path,
) -> Result<Vec<CorpusCase>, EvalError> {
    let Some(held_out) = held_out else {
        return load_corpus(project);
    };
    // Where it is, before anything is read of either.
    let canonical = |p: &Path| std::fs::canonicalize(p).map_err(|e| io(p, e));
    let root = canonical(held_out)?;
    for (inside, what) in [
        (canonical(project)?, "the project's corpus"),
        (canonical(working_in)?, "the folder this command works in"),
    ] {
        if root.starts_with(&inside) || inside.starts_with(&root) {
            return Err(EvalError::Case(format!(
                "the private held-out corpus {} is within {what}, where an agent working there \
                 could read it; keep it outside",
                held_out.display()
            )));
        }
    }
    if held_out.join("search").exists() {
        return Err(EvalError::Case(format!(
            "the private held-out corpus {} holds search/: a search case is the project's, \
             reviewed like code",
            held_out.display()
        )));
    }
    let mut cases = load_corpus(project)?;
    let private = load_corpus(held_out)?;
    for found in private {
        if cases
            .iter()
            .any(|c| c.case.id == found.case.id && c.case.version == found.case.version)
        {
            return Err(EvalError::Case(format!(
                "case {}@{} is in both the project's corpus and the private held-out corpus",
                found.case.id, found.case.version
            )));
        }
        cases.push(CorpusCase {
            path: Path::new("private").join(&found.path),
            case: found.case,
        });
    }
    cases.sort_by(|a, b| (&a.case.id, a.case.version).cmp(&(&b.case.id, b.case.version)));
    Ok(cases)
}

fn read_case(path: &Path, relative: &Path, set: CaseSet) -> Result<EvalCase, EvalError> {
    let refused = |why: String| EvalError::Case(format!("{}: {why}", relative.display()));
    let size = std::fs::symlink_metadata(path)
        .map_err(|e| io(path, e))?
        .len();
    if size > MAX_CASE_FILE_BYTES {
        return Err(refused(format!("larger than {MAX_CASE_FILE_BYTES} bytes")));
    }
    let text = std::fs::read_to_string(path).map_err(|e| io(path, e))?;
    // What refuses it placed in the file, quoting no value.
    let placed = |e: &toml::de::Error| {
        EvalError::Case(
            oath_core::config_error::ConfigError::in_file(
                path,
                None,
                &text,
                oath_core::config_error::ConfigFault::from_toml(&text, e),
            )
            .to_string(),
        )
    };
    let mut table: toml::Table = text.parse().map_err(|e: toml::de::Error| placed(&e))?;
    let wanted = match set {
        CaseSet::Search => "SEARCH",
        CaseSet::HeldOut => "HELD_OUT",
    };
    match table.get("set").and_then(toml::Value::as_str) {
        Some(said) if said != wanted => {
            return Err(refused(format!(
                "says it is a {said} case, and its file is in the {wanted} set"
            )));
        }
        _ => {}
    }
    table.insert("set".to_owned(), toml::Value::String(wanted.to_owned()));
    let case: EvalCase = toml::Value::Table(table)
        .try_into()
        .map_err(|e: toml::de::Error| placed(&e))?;
    case.validate().map_err(refused)?;
    Ok(case)
}

fn walk(root: &Path, dir: &Path, out: &mut Vec<PathBuf>) -> Result<(), EvalError> {
    let entries = match std::fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound && dir == root => return Ok(()),
        Err(e) => return Err(io(dir, e)),
    };
    let mut paths = Vec::new();
    for entry in entries {
        paths.push(entry.map_err(|e| io(dir, e))?.path());
    }
    paths.sort();
    for path in paths {
        let kind = std::fs::symlink_metadata(&path)
            .map_err(|e| io(&path, e))?
            .file_type();
        if kind.is_symlink() {
            return Err(EvalError::Case(format!(
                "{}: a link in a corpus is refused, never followed",
                path.strip_prefix(root).unwrap_or(&path).display()
            )));
        }
        if kind.is_dir() {
            walk(root, &path, out)?;
        } else if path.extension().is_some_and(|e| e == "toml") {
            out.push(path);
        }
    }
    Ok(())
}

fn io(path: &Path, source: std::io::Error) -> EvalError {
    EvalError::Io {
        path: path.display().to_string(),
        source,
    }
}

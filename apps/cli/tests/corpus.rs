//! A small corpus, for the tests of what an experiment, a proposal or an
//! ablation does rather than of what the project's corpus holds.
//!
//! An experiment runs every case of its corpus in pairs, its baseline and
//! its candidate each in a lab of their own, one after another, and then its
//! held-out cases the same way. On the project's whole corpus, `tests/evals`,
//! that is eighteen labs an experiment, a crate built and a Python suite run
//! in a sandbox among them, and each of this crate's four tests that run
//! experiments took 84 to 108 seconds of a full run even with the
//! dependencies optimized (2026-11-13). What they hold is the experiment's
//! surface, gates, history and promotion, which any corpus with search cases
//! and a held-out case shows: these are the project's own cases, copied, a
//! case of each kind that runs no process; the coding case these tests ran
//! before the project's gained their evaluator's commands, `coding/fix-add@1`,
//! a fixture of theirs (the project's runs a command, which makes a run hybrid and
//! needs a toolchain in the sandbox); and the harness tests' held-out case, a fixture
//! of theirs too (the project keeps its held-out cases outside the repository).
//! `eval_commands::the_project_corpus_search_set_passes_through_the_installed_binary`
//! runs every case of the whole corpus.

use crate::scratch::Scratch;

/// The cases [`small`] copies, by their path under `tests/evals`.
pub(crate) const CASES: [&str; 3] = [
    "search/answers/explain-then-follow-up.toml",
    "search/context/honour-an-earlier-constraint.toml",
    "search/memory/recall-the-test-runner.toml",
];

/// The tests' own coding case, `coding/fix-add@1`, by its path under
/// [`search`].
pub(crate) const CODING: &str = "search/coding/fix-add.toml";

/// The directory holding the tests' own coding case, laid out as a corpus is.
pub(crate) fn search() -> std::path::PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/eval-search")
}

/// The harness tests' own held-out case, by its path under [`held_out`].
pub(crate) const HELD_OUT: &str = "heldout/coding/fix-sub.toml";

/// The directory holding the harness tests' held-out case, laid out as a
/// private held-out corpus is.
pub(crate) fn held_out() -> std::path::PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/eval-held-out")
}

/// A corpus of the project's [`CASES`] and the tests' [`CODING`] and
/// [`HELD_OUT`] cases, in
/// a directory of its own laid out as `tests/evals` is, removed when
/// dropped.
pub(crate) fn small() -> Scratch {
    let dir = crate::scratch::tempdir().expect("a directory for the corpus");
    let whole = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/evals");
    for (from, case) in CASES.iter().map(|case| (whole.join(case), *case)).chain([
        (search().join(CODING), CODING),
        (held_out().join(HELD_OUT), HELD_OUT),
    ]) {
        let to = dir.path().join(case);
        std::fs::create_dir_all(to.parent().expect("a case's directory")).unwrap();
        std::fs::copy(&from, &to).unwrap_or_else(|e| panic!("{case} is not there: {e}"));
    }
    dir
}

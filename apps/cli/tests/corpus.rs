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
//! case of each kind that runs no process, and its held-out case.
//! `eval_commands::the_project_corpus_search_set_passes_through_the_installed_binary`
//! runs every case of the whole corpus.

use crate::scratch::Scratch;

/// The cases [`small`] copies, by their path under `tests/evals`.
pub(crate) const CASES: [&str; 5] = [
    "search/answers/explain-then-follow-up.toml",
    "search/coding/fix-add.toml",
    "search/context/honour-an-earlier-constraint.toml",
    "search/memory/recall-the-test-runner.toml",
    "heldout/coding/fix-mul.toml",
];

/// A corpus of the project's [`CASES`] alone, in a directory of its own
/// laid out as `tests/evals` is, removed when dropped.
pub(crate) fn small() -> Scratch {
    let dir = crate::scratch::tempdir().expect("a directory for the corpus");
    let whole = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/evals");
    for case in CASES {
        let to = dir.path().join(case);
        std::fs::create_dir_all(to.parent().expect("a case's directory")).unwrap();
        std::fs::copy(whole.join(case), &to)
            .unwrap_or_else(|e| panic!("{case} is not in the project's corpus: {e}"));
    }
    dir
}

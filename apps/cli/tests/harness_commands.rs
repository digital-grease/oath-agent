//! The harness policy through the installed binary: `oath eval policy` saying
//! what is in effect and why a file was set aside, an experiment trying one
//! table of a harness file, and `oath eval promote` writing it into the
//! person's own `harness.toml` once every release gate passed.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn oath(data: &Path, config: &Path, arguments: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_oath"))
        .arg("--data-dir")
        .arg(data)
        .args(arguments)
        .env("XDG_CONFIG_HOME", config)
        .output()
        .expect("oath runs")
}

fn ok(output: &Output) -> String {
    assert!(
        output.status.success(),
        "stdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8_lossy(&output.stdout).into_owned()
}

fn corpus() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/evals")
}

fn experiment_id(stdout: &str) -> String {
    stdout
        .lines()
        .find_map(|l| l.strip_prefix("experiment "))
        .expect("the report names its experiment")
        .to_owned()
}

const SMALLER_BUDGET: &str = "schema_version = 1\n\
    [context]\noptional_cap_tokens = 12000\noptional_share = 0.5\n\
    transcript_tail_messages = 20\n";

#[test]
fn the_policy_in_effect_is_shown_with_its_bounds_and_a_bad_file_is_set_aside() {
    let data = crate::scratch::tempdir().unwrap();
    let config = crate::scratch::tempdir().unwrap();
    let shown = ok(&oath(data.path(), config.path(), &["eval", "policy"]));
    assert!(shown.starts_with("harness policy version 1"), "{shown}");
    assert!(shown.contains("built in"), "{shown}");
    assert!(
        shown.contains("context.optional_cap_tokens = 24000  (1000 to 200000)"),
        "{shown}"
    );
    assert!(
        shown.contains("ranking.weights.exact = 0.25  (0 to 1)"),
        "{shown}"
    );

    // The whole policy as harness.toml writes it reads back.
    let written = ok(&oath(
        data.path(),
        config.path(),
        &["eval", "policy", "--toml"],
    ));
    let file = config.path().join("oath/harness.toml");
    std::fs::create_dir_all(file.parent().unwrap()).unwrap();
    std::fs::write(&file, written.replace("\nversion = 1\n", "\nversion = 2\n")).unwrap();
    let shown = ok(&oath(data.path(), config.path(), &["eval", "policy"]));
    assert!(shown.starts_with("harness policy version 2"), "{shown}");
    assert!(shown.contains("yours"), "{shown}");

    // Out of its bounds: set aside, the built-in policy still in effect.
    std::fs::write(
        &file,
        "schema_version = 1\nversion = 2\n[tools]\nmax_selected_tools = 99\n\
         search_results = 4\nselected_order = \"MOST_RECENTLY_USED_FIRST\"\n",
    )
    .unwrap();
    let shown = ok(&oath(data.path(), config.path(), &["eval", "policy"]));
    assert!(shown.starts_with("harness policy version 1"), "{shown}");
    assert!(
        shown.contains("set aside:") && shown.contains("tools.max_selected_tools: 99"),
        "{shown}"
    );
}

// An experiment tries one table of a harness file; it is promoted only after
// its held-out set ran and every gate passed, and then a host reads the
// person's file.
#[test]
fn a_tried_table_is_promoted_into_the_persons_harness_file() {
    let data = crate::scratch::tempdir().unwrap();
    let config = crate::scratch::tempdir().unwrap();
    let corpus = corpus();
    let corpus = corpus.to_str().unwrap();
    let tried = data.path().join("smaller-budget.toml");
    std::fs::write(&tried, SMALLER_BUDGET).unwrap();

    let out = ok(&oath(
        data.path(),
        config.path(),
        &[
            "eval",
            "experiment",
            "run",
            "--corpus",
            corpus,
            "--harness",
            tried.to_str().unwrap(),
            "--seed",
            "5",
        ],
    ));
    assert!(
        out.contains("surface CONTEXT_BUDGET: default -> default-with-smaller-budget"),
        "{out}"
    );
    let id = experiment_id(&out);
    let blocked = oath(data.path(), config.path(), &["eval", "promote", &id]);
    assert!(!blocked.status.success());
    assert!(
        String::from_utf8_lossy(&blocked.stderr).contains("HeldOutNoRegression"),
        "{}",
        String::from_utf8_lossy(&blocked.stderr)
    );

    ok(&oath(
        data.path(),
        config.path(),
        &[
            "eval",
            "experiment",
            "held-out",
            &id,
            "--corpus",
            corpus,
            "--purpose",
            "release check",
        ],
    ));
    let promoted = ok(&oath(data.path(), config.path(), &["eval", "promote", &id]));
    assert!(promoted.contains("promoted harness@2"), "{promoted}");
    let shown = ok(&oath(data.path(), config.path(), &["eval", "policy"]));
    assert!(shown.starts_with("harness policy version 2"), "{shown}");
    assert!(
        shown.contains("context.optional_cap_tokens = 12000"),
        "{shown}"
    );

    // Two tables at once is two mechanisms: refused before anything runs.
    std::fs::write(
        &tried,
        format!(
            "{SMALLER_BUDGET}[tools]\nmax_selected_tools = 8\nsearch_results = 4\n\
             selected_order = \"MOST_RECENTLY_USED_FIRST\"\n"
        ),
    )
    .unwrap();
    let two = oath(
        data.path(),
        config.path(),
        &[
            "eval",
            "experiment",
            "run",
            "--corpus",
            corpus,
            "--harness",
            tried.to_str().unwrap(),
        ],
    );
    assert!(!two.status.success());
    assert!(
        String::from_utf8_lossy(&two.stderr).contains("exactly one"),
        "{}",
        String::from_utf8_lossy(&two.stderr)
    );
}

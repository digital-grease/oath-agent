//! `oath eval` through the installed binary: the project's corpus runs sealed
//! and passes, a held-out case runs only for a named purpose and is listed to
//! no one, the same seed makes the same records, and runs are shown, compared
//! and scored from the evaluation store.

use std::path::{Path, PathBuf};
use std::process::Output;

/// `oath` over the data directory `data`, configured as [`declaring_rust`]
/// configures a directory under it: the person's toolchain the Rust these
/// tests are built with, and nothing else of a person's.
fn oath(data: &Path, arguments: &[&str]) -> Output {
    let config = data.join(".config");
    declaring_rust(&config);
    crate::scratch::oath_command()
        .arg("--data-dir")
        .arg(data)
        .args(arguments)
        .env("XDG_CONFIG_HOME", config)
        .output()
        .expect("oath runs")
}

/// The Rust toolchain these tests are built with, by its sysroot, as
/// `rustc --print sysroot` names it here.
fn rust_sysroot() -> &'static Path {
    static SYSROOT: std::sync::OnceLock<PathBuf> = std::sync::OnceLock::new();
    SYSROOT.get_or_init(|| {
        let out = std::process::Command::new("rustc")
            .args(["--print", "sysroot"])
            .output()
            .expect("rustc runs");
        assert!(out.status.success(), "rustc --print sysroot");
        PathBuf::from(String::from_utf8(out.stdout).unwrap().trim())
    })
}

/// Declare, in the configuration directory `config`, the Rust toolchain
/// these tests are built with as the person's (`[sandbox] toolchains` and
/// `path`), its sysroot and its `bin`: the project's coding cases require
/// `rustc` and `cc` of an evaluation's sandbox, which shows a person's
/// toolchain as a session's does.
fn declaring_rust(config: &Path) {
    let sysroot = rust_sysroot().display().to_string();
    std::fs::create_dir_all(config.join("oath")).unwrap();
    std::fs::write(
        config.join("oath/config.toml"),
        format!(
            "schema_version = 1\n\n[sandbox]\ntoolchains = [\"{sysroot}\"]\n\
             path = [\"{sysroot}/bin\"]\n"
        ),
    )
    .unwrap();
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

/// The project's corpus, `tests/evals`.
fn corpus() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/evals")
}

fn run_ids(stdout: &str) -> Vec<String> {
    stdout
        .lines()
        .filter_map(|l| l.split_whitespace().next())
        .filter(|w| w.starts_with("eval-run_"))
        .map(str::to_owned)
        .collect()
}

// Acceptance 6: the project's own search cases run sealed against their
// scripted models, and every one passes. A case added to the corpus that does
// not is a regression this test reports.
#[test]
fn the_project_corpus_search_set_passes_through_the_installed_binary() {
    let data = crate::scratch::tempdir().unwrap();
    let corpus = corpus();
    let listed = ok(&oath(
        data.path(),
        &["eval", "cases", "--corpus", corpus.to_str().unwrap()],
    ));
    assert!(listed.contains("coding/fix-add@3  SEARCH"));
    // The project keeps no held-out case in the repository.
    assert!(listed.contains("coding/fix-mul@3  SEARCH"));
    assert!(!listed.contains("HELD_OUT"), "{listed}");

    let out = ok(&oath(
        data.path(),
        &[
            "eval",
            "run",
            "--corpus",
            corpus.to_str().unwrap(),
            "--seed",
            "11",
        ],
    ));
    assert!(out.contains("0 not passed"), "{out}");
    // Each coding case decided by its test, run by the evaluator with the
    // person's toolchain.
    for case in [
        "coding/fix-add@3",
        "coding/fix-mul@3",
        "coding/fix-line-320-of-400@3",
        "coding/patch-three-ops-as-read@3",
    ] {
        assert!(out.contains(&format!("{case}  PASS")), "{case}: {out}");
    }
    assert!(!out.contains("held-out case(s) not run"), "{out}");
}

/// A configuration directory whose `eval.toml` names `held_out` as the
/// person's private held-out corpus, declaring the Rust toolchain as
/// [`declaring_rust`] does.
fn naming_held_out(held_out: &Path) -> crate::scratch::Scratch {
    let config = crate::scratch::tempdir().unwrap();
    declaring_rust(config.path());
    std::fs::write(
        config.path().join("oath/eval.toml"),
        format!(
            "schema_version = 1\n[corpus]\nheld_out = \"{}\"\n",
            held_out.display()
        ),
    )
    .unwrap();
    config
}

// A held-out case runs only when a purpose is named, and its run is
// indistinguishable from nothing to a reader without the run-scoped token.
#[test]
fn a_held_out_case_runs_only_for_a_named_purpose_and_is_listed_to_no_one() {
    // The held-out case is the person's, in a private corpus their eval.toml
    // names, read beside the project's.
    let data = crate::scratch::tempdir().unwrap();
    let corpus = corpus();
    let private = crate::scratch::tempdir().unwrap();
    let case = private.path().join(crate::corpus::HELD_OUT);
    std::fs::create_dir_all(case.parent().unwrap()).unwrap();
    std::fs::copy(
        crate::corpus::held_out().join(crate::corpus::HELD_OUT),
        &case,
    )
    .unwrap();
    let config = naming_held_out(private.path());
    let listed = ok(&oath_configured(
        data.path(),
        config.path(),
        &["eval", "cases", "--corpus", corpus.to_str().unwrap()],
    ));
    assert!(listed.contains("coding/fix-sub@2  HELD_OUT"), "{listed}");
    let unnamed = ok(&oath_configured(
        data.path(),
        config.path(),
        &[
            "eval",
            "run",
            "--corpus",
            corpus.to_str().unwrap(),
            "--seed",
            "5",
        ],
    ));
    assert!(
        unnamed.contains("1 held-out case(s) not run"),
        "a held-out case runs only for a named purpose: {unnamed}"
    );
    assert!(!unnamed.contains("fix-sub"), "{unnamed}");
    let out = ok(&oath_configured(
        data.path(),
        config.path(),
        &[
            "eval",
            "run",
            "--corpus",
            corpus.to_str().unwrap(),
            "--case",
            "coding/fix-sub",
            "--seed",
            "5",
            "--held-out",
            "release check",
        ],
    ));
    let held = run_ids(&out);
    assert_eq!(held.len(), 1, "{out}");
    assert!(out.contains("coding/fix-sub@2  PASS"), "{out}");

    let listed = ok(&oath(data.path(), &["eval", "list"]));
    assert!(!listed.contains(&held[0]), "{listed}");
    let shown = oath(data.path(), &["eval", "show", &held[0]]);
    assert!(!shown.status.success());
    assert!(String::from_utf8_lossy(&shown.stderr).contains("no eval run"));
}

// The same seed over the same corpus makes the same records, and a second lab
// is opened rather than the first reused.
#[test]
fn the_same_seed_makes_the_same_runs_in_a_new_lab() {
    let data = crate::scratch::tempdir().unwrap();
    let corpus = corpus();
    let args = [
        "eval",
        "run",
        "--corpus",
        corpus.to_str().unwrap(),
        "--case",
        "coding/fix-add",
        "--seed",
        "9",
    ];
    let first = ok(&oath(data.path(), &args));
    let second = ok(&oath(data.path(), &args));
    assert_eq!(run_ids(&first), run_ids(&second));
    assert!(first.contains("lab 0000000000000009,"));
    assert!(second.contains("lab 0000000000000009-2,"));
}

// A run is shown at the reader's level, compared across labs, and a rubric is
// scored by the person, whose latest score decides it for a reader at FULL.
#[test]
fn runs_are_shown_compared_and_scored_from_the_evaluation_store() {
    let data = crate::scratch::tempdir().unwrap();
    let corpus = crate::scratch::tempdir().unwrap();
    std::fs::create_dir_all(corpus.path().join("search")).unwrap();
    std::fs::write(
        corpus.path().join("search/rubric.toml"),
        r##"format_version = 2
id = "rubric"
version = 1
category = "answers"
prompt = "say hello"

[fixture.files]
"README.md" = "# fixture\n"

[setup]
objective = "greet"

[model]
kind = "SCRIPTED"
script = '{"turns": [{"kind": "RESPOND", "items": [{"kind": "ASSISTANT_TEXT", "text": "hello"}]}]}'

[[oracles]]
kind = "TURN_OUTCOME"
outcome = "TURN_COMPLETE"

[[oracles]]
kind = "HUMAN_RUBRIC"
dimension = "warmth"
rubric = "Is the greeting warm?"
"##,
    )
    .unwrap();
    let corpus = corpus.path().to_str().unwrap();
    let a = run_ids(&ok(&oath(
        data.path(),
        &["eval", "run", "--corpus", corpus, "--seed", "1"],
    )));
    let b = run_ids(&ok(&oath(
        data.path(),
        &[
            "eval",
            "run",
            "--corpus",
            corpus,
            "--seed",
            "2",
            "--measured",
        ],
    )));
    assert_eq!((a.len(), b.len()), (1, 1));

    let shown = ok(&oath(data.path(), &["eval", "show", &a[0]]));
    assert!(shown.contains("oracle 1 HumanRubric"), "{shown}");
    assert!(shown.contains("UNKNOWN"), "undecided until scored: {shown}");

    ok(&oath(data.path(), &["eval", "score", &a[0], "1", "pass"]));
    let refused = oath(data.path(), &["eval", "score", &a[0], "0", "pass"]);
    assert!(!refused.status.success(), "oracle 0 is not a rubric");

    let full = ok(&oath(data.path(), &["eval", "show", &a[0], "--json"]));
    let record: serde_json::Value = serde_json::from_str(&full).unwrap();
    assert_eq!(record["oracle_results"][1]["verdict"], "PASS");
    let metadata = ok(&oath(
        data.path(),
        &["eval", "show", &a[0], "--json", "--level", "metadata"],
    ));
    let record: serde_json::Value = serde_json::from_str(&metadata).unwrap();
    assert_eq!(record["oracle_results"][1]["verdict"], "UNKNOWN");

    // Two labs' runs are compared, each read from the store of the lab that
    // made it, and the comparison is recorded.
    let compared = ok(&oath(
        data.path(),
        &["eval", "compare", &a[0], &b[0], "--json"],
    ));
    let comparison: serde_json::Value = serde_json::from_str(&compared).unwrap();
    assert_eq!(
        comparison["sides"]["baseline"]["eval_run_id"],
        a[0].as_str()
    );
    assert_eq!(
        comparison["sides"]["candidate"]["eval_run_id"],
        b[0].as_str()
    );

    let listed = ok(&oath(data.path(), &["eval", "list", "--case", "rubric"]));
    assert_eq!(run_ids(&listed).len(), 2, "{listed}");
}

fn experiment_id(stdout: &str) -> String {
    stdout
        .lines()
        .find_map(|l| l.strip_prefix("experiment "))
        .expect("the report names its experiment")
        .to_owned()
}

// An ablation of the project's corpus runs in pairs through the installed
// binary, is blocked until its frozen candidate has run on the sealed held-out
// set once, and then is the person's to decide; switching off what a lab lacks
// is refused.
#[test]
fn an_ablation_runs_in_pairs_and_waits_for_its_held_out_set() {
    let data = crate::scratch::tempdir().unwrap();
    // What an experiment does, on a small corpus (`crate::corpus`).
    let corpus = crate::corpus::small();
    let corpus = corpus.path().to_str().unwrap();
    let out = ok(&oath(
        data.path(),
        &[
            "eval",
            "experiment",
            "run",
            "--corpus",
            corpus,
            "--off",
            "memory",
            "--seed",
            "3",
        ],
    ));
    assert!(
        out.contains("surface MEMORY: default -> default-without-memory"),
        "{out}"
    );
    assert!(out.contains("gate HardGates: PASS"), "{out}");
    assert!(out.contains("gate HeldOutNoRegression: UNKNOWN"), "{out}");
    assert!(out.contains("promotion BLOCKED"), "{out}");
    assert!(
        !out.contains("fix-sub"),
        "a sealed case is named nowhere: {out}"
    );
    let id = experiment_id(&out);

    let listed = ok(&oath(data.path(), &["eval", "experiment", "list"]));
    assert!(listed.contains(&id), "{listed}");

    let held = ok(&oath(
        data.path(),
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
    assert!(held.contains("gate HeldOutNoRegression: PASS"), "{held}");
    assert!(held.contains("promotion ADVISORY_ONLY"), "{held}");
    let again = oath(
        data.path(),
        &[
            "eval",
            "experiment",
            "held-out",
            &id,
            "--corpus",
            corpus,
            "--purpose",
            "again",
        ],
    );
    assert!(!again.status.success());

    let shown = ok(&oath(
        data.path(),
        &["eval", "experiment", "show", &id, "--json"],
    ));
    let report: serde_json::Value = serde_json::from_str(&shown).unwrap();
    assert_eq!(report["promotion"], "ADVISORY_ONLY");
    assert!(
        report["cases"]
            .as_array()
            .unwrap()
            .iter()
            .all(|c| c["set"] == "SEARCH"),
        "{report}"
    );

    let refused = oath(
        data.path(),
        &[
            "eval",
            "experiment",
            "run",
            "--corpus",
            corpus,
            "--off",
            "python",
            "--seed",
            "3",
        ],
    );
    assert!(!refused.status.success());
    assert!(
        String::from_utf8_lossy(&refused.stderr).contains("the lab runs no Python"),
        "{}",
        String::from_utf8_lossy(&refused.stderr)
    );
}

/// `oath` reading its configuration from `config`.
fn oath_configured(data: &Path, config: &Path, arguments: &[&str]) -> Output {
    crate::scratch::oath_command()
        .arg("--data-dir")
        .arg(data)
        .args(arguments)
        .env("XDG_CONFIG_HOME", config)
        .output()
        .expect("oath runs")
}

// A live run goes to the person's configured deployments, held to the one
// named, within the most it may spend; a routed run's choice is weighed against
// the other eligible route, and the study is listed.
#[test]
fn a_live_run_and_its_routing_regret_through_the_installed_binary() {
    let data = crate::scratch::tempdir().unwrap();
    let config = crate::scratch::tempdir().unwrap();
    let oath_dir = config.path().join("oath");
    std::fs::create_dir_all(&oath_dir).unwrap();
    let script = |name: &str, text: &str| {
        let path = oath_dir.join(format!("{name}.json"));
        std::fs::write(
            &path,
            format!(
                r#"{{"turns": [{{"kind": "RESPOND", "items": [{{"kind": "ASSISTANT_TEXT", "text": "{text}"}}]}}]}}"#
            ),
        )
        .unwrap();
        path
    };
    let (plain, better) = (script("plain", "hello"), script("better", "goodbye"));
    std::fs::write(
        oath_dir.join("models.toml"),
        format!(
            "schema_version = 1\n\
             [models.plain]\nfamily = \"scripted\"\nversion = \"1\"\ncontext_limit = 128000\n\
             output_limit = 8192\ntools = true\n\
             [models.better]\nfamily = \"scripted\"\nversion = \"2\"\ncontext_limit = 128000\n\
             output_limit = 8192\ntools = true\nquality = {{ AGENT_FOREGROUND = 900 }}\n\
             [deployments.plain]\nmodel = \"plain\"\nprovider = \"scripted\"\nscript = \"{}\"\n\
             [deployments.better]\nmodel = \"better\"\nprovider = \"scripted\"\nscript = \"{}\"\n",
            plain.display(),
            better.display()
        ),
    )
    .unwrap();
    let corpus = crate::scratch::tempdir().unwrap();
    std::fs::create_dir_all(corpus.path().join("search")).unwrap();
    std::fs::write(
        corpus.path().join("search/greet.toml"),
        r##"format_version = 2
id = "greet"
version = 1
category = "answers"
prompt = "greet me"

[fixture.files]
"README.md" = "# fixture\n"

[setup]
objective = "greet"

[model]
kind = "SCRIPTED"
script = '{"turns": [{"kind": "RESPOND", "items": [{"kind": "ASSISTANT_TEXT", "text": "hello"}]}]}'

[[oracles]]
kind = "REFERENCE_EVIDENCE"
cite = ["hello"]
"##,
    )
    .unwrap();
    let corpus = corpus.path().to_str().unwrap();

    let held = ok(&oath_configured(
        data.path(),
        config.path(),
        &[
            "eval",
            "run",
            "--corpus",
            corpus,
            "--seed",
            "4",
            "--live",
            "--deployment",
            "plain",
            "--max-cost",
            "0",
        ],
    ));
    assert!(held.contains("live on plain"), "{held}");
    assert!(held.contains("greet@1  PASS"), "{held}");

    // A variant leaving routing to the router: it prefers `better`, which
    // says goodbye.
    let variant = data.path().join("routed.toml");
    std::fs::write(
        &variant,
        "name = \"routed\"\ngranted_capabilities = [\"filesystem.read\"]\n",
    )
    .unwrap();
    let routed = ok(&oath_configured(
        data.path(),
        config.path(),
        &[
            "eval",
            "run",
            "--corpus",
            corpus,
            "--seed",
            "5",
            "--live",
            "--deployment",
            "plain",
            "--max-cost",
            "0",
            "--variant",
            variant.to_str().unwrap(),
        ],
    ));
    assert!(routed.contains("greet@1  FAIL"), "{routed}");
    let run = run_ids(&routed).remove(0);

    let regret = ok(&oath_configured(
        data.path(),
        config.path(),
        &["eval", "regret", &run, "--max-cost", "0"],
    ));
    assert!(
        regret.contains("chosen better, best plain, regret 1.000000"),
        "{regret}"
    );
    let listed = ok(&oath_configured(
        data.path(),
        config.path(),
        &["eval", "regrets"],
    ));
    assert!(listed.contains(&run), "{listed}");
}

// A person forgets a lab: its own store goes, and every word its runs held with
// it; the runs stay as metadata in the index, and reading one in full finds its
// source removed.
#[test]
fn a_forgotten_lab_keeps_its_runs_as_metadata_and_nothing_they_said() {
    let data = crate::scratch::tempdir().unwrap();
    let corpus = corpus();
    let ran = ok(&oath(
        data.path(),
        &[
            "eval",
            "run",
            "--corpus",
            corpus.to_str().unwrap(),
            "--case",
            "coding/fix-add",
            "--seed",
            "8",
        ],
    ));
    let run = run_ids(&ran).remove(0);
    let listed = ok(&oath(data.path(), &["eval", "list"]));
    let lab = listed
        .lines()
        .find(|l| l.starts_with(&run))
        .and_then(|l| l.split_whitespace().nth(4))
        .unwrap()
        .to_owned();
    assert!(lab.starts_with("labs/"), "{listed}");
    let shown = ok(&oath(data.path(), &["eval", "show", &run]));
    assert!(shown.contains("coding/fix-add"), "{shown}");

    ok(&oath(data.path(), &["eval", "forget", "--lab", &lab]));
    assert!(!data.path().join("eval").join(&lab).exists());
    let listed = ok(&oath(data.path(), &["eval", "list"]));
    assert!(listed.contains(&run), "kept as metadata: {listed}");
    let gone = oath(data.path(), &["eval", "show", &run]);
    assert!(!gone.status.success(), "its words are gone");
    let again = oath(data.path(), &["eval", "forget", "--lab", &lab]);
    assert!(!again.status.success());
    let outside = oath(data.path(), &["eval", "forget", "--lab", "../elsewhere"]);
    assert!(!outside.status.success());
    let everything = oath(data.path(), &["eval", "forget", "--everything"]);
    assert!(!everything.status.success(), "asks for --yes");
    ok(&oath(
        data.path(),
        &["eval", "forget", "--everything", "--yes"],
    ));
    assert!(!data.path().join("eval").exists());
}

/// A case file of format 3 answering once, its oracles `oracles` and what it
/// requires `requires`, TOML lines each.
fn answering_case(id: &str, requires: &str, oracles: &str) -> String {
    format!(
        r#"format_version = 3
id = "{id}"
version = 1
category = "coding"
prompt = "say what it defines"
{requires}

[fixture.files]
"src/lib.rs" = "pub fn one() -> u8 {{ 1 }}\n"

[setup]
objective = "say what it defines"

[model]
kind = "SCRIPTED"
script = '{{"turns": [{{"kind": "RESPOND", "items": [{{"kind": "ASSISTANT_TEXT", "text": "one"}}]}}]}}'

{oracles}
"#
    )
}

// `oath eval run` shows its lab's runs the person's toolchain as their
// `config.toml` declares it; and a corpus one of whose cases requires a program
// this host's sandbox cannot run is refused before any case of it runs, naming
// the program, so nothing is spent on a corpus that cannot be run whole.
#[test]
fn an_eval_run_shows_the_persons_toolchain_and_refuses_a_corpus_it_cannot_run_before_any_runs() {
    use std::os::unix::fs::PermissionsExt as _;
    let data = crate::scratch::tempdir().unwrap();
    let corpus = crate::scratch::tempdir().unwrap();
    let config = crate::scratch::tempdir().unwrap();
    let home = crate::scratch::tempdir().unwrap();
    let write = |relative: &str, text: &str| {
        let path = corpus.path().join(relative);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, text).unwrap();
    };
    // Read first, and passing wherever it runs.
    write(
        "search/answers/plain.toml",
        &answering_case(
            "answers/plain",
            "",
            "[[oracles]]\nkind = \"TURN_OUTCOME\"\noutcome = \"TURN_COMPLETE\"",
        ),
    );
    write(
        "search/tools/probe.toml",
        &answering_case(
            "tools/probe",
            "requires = { programs = [\"oath-probe\"] }",
            // The person's own secret paths are masked in the toolchain an
            // evaluation shows, as in a session's.
            "[[oracles]]\nkind = \"COMMAND_EXIT\"\ncommand = [\"sh\", \"-c\", \"oath-probe | grep -q 'probe ran' && test ! -s /home/agent/tc/registry-token\"]",
        ),
    );
    let run = || {
        crate::scratch::oath_command()
            .arg("--data-dir")
            .arg(data.path())
            .args(["eval", "run", "--corpus"])
            .arg(corpus.path())
            .args(["--seed", "3"])
            .env("XDG_CONFIG_HOME", config.path())
            .env("HOME", home.path())
            .output()
            .expect("oath runs")
    };

    let refused = run();
    let stdout = String::from_utf8_lossy(&refused.stdout);
    let stderr = String::from_utf8_lossy(&refused.stderr);
    assert!(!refused.status.success(), "{stdout}\n{stderr}");
    assert!(
        stderr.contains("tools/probe@1 requires oath-probe")
            && stderr.contains("[sandbox] toolchains"),
        "{stderr}"
    );
    assert!(run_ids(&stdout).is_empty(), "no case ran: {stdout}");
    // Refused before a lab is opened, so nothing is left behind.
    assert!(
        std::fs::read_dir(data.path().join("eval/labs")).map_or(true, |mut d| d.next().is_none()),
        "no lab is left behind"
    );

    let bin = home.path().join("tc/bin");
    std::fs::create_dir_all(&bin).unwrap();
    std::fs::write(bin.join("oath-probe"), "#!/bin/sh\necho probe ran\n").unwrap();
    std::fs::set_permissions(
        bin.join("oath-probe"),
        std::fs::Permissions::from_mode(0o755),
    )
    .unwrap();
    std::fs::write(home.path().join("tc/registry-token"), "PERSONS-SECRET\n").unwrap();
    std::fs::create_dir_all(config.path().join("oath/policies")).unwrap();
    std::fs::write(
        config.path().join("oath/policies/secrets.toml"),
        "schema_version = 1\nsecret_paths = [\"registry-token\"]\n",
    )
    .unwrap();
    std::fs::write(
        config.path().join("oath/config.toml"),
        "schema_version = 1\n\n[sandbox]\ntoolchains = [\"~/tc\"]\npath = [\"~/tc/bin\"]\n",
    )
    .unwrap();
    let out = ok(&run());
    assert!(out.contains("tools/probe@1  PASS"), "{out}");
    assert!(out.contains("2 run, 0 not passed"), "{out}");
}

/// An executable `oath-probe` in `bin`, which says it ran.
fn probe_program(bin: &Path) {
    use std::os::unix::fs::PermissionsExt as _;
    std::fs::create_dir_all(bin).unwrap();
    std::fs::write(bin.join("oath-probe"), "#!/bin/sh\necho probe ran\n").unwrap();
    std::fs::set_permissions(
        bin.join("oath-probe"),
        std::fs::Permissions::from_mode(0o755),
    )
    .unwrap();
}

/// A corpus at `root` of one search case requiring `oath-probe`.
fn probing_corpus(root: &Path) {
    let path = root.join("search/tools/probe.toml");
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(
        path,
        answering_case(
            "tools/probe",
            "requires = { programs = [\"oath-probe\"] }",
            "[[oracles]]\nkind = \"COMMAND_EXIT\"\ncommand = [\"oath-probe\"]",
        ),
    )
    .unwrap();
}

// A corpus or a data directory named relative to the folder the command works
// in is reserved where it lies, as one named absolutely is, so a toolchain
// folder that is it is left out of every sandbox and a case requiring a program
// of it is refused; the same folder, when it is neither, is shown. Each
// toolchain folder lies beside the project's corpus the command would read by
// default, `tests/evals` there, so only the relative name reserves it.
#[test]
fn a_relative_corpus_or_data_directory_is_never_shown_to_a_run_through_the_toolchain() {
    let home = crate::scratch::tempdir().unwrap();
    let elsewhere = crate::scratch::tempdir().unwrap();
    let project = home.path().join("proj");
    let other_data = elsewhere.path().join("data");
    let other_corpus = elsewhere.path().join("corpus");
    probing_corpus(&other_corpus);
    let run = |toolchain: &str, cwd: &Path, data: &str, corpus: &str| {
        let config = home
            .path()
            .join(format!(".config-{}", toolchain.replace('/', "-")));
        std::fs::create_dir_all(config.join("oath")).unwrap();
        std::fs::write(
            config.join("oath/config.toml"),
            format!(
                "schema_version = 1\n\n[sandbox]\ntoolchains = [\"~/{toolchain}\"]\n\
                 path = [\"~/{toolchain}/bin\"]\n"
            ),
        )
        .unwrap();
        crate::scratch::oath_command()
            .current_dir(cwd)
            .args([
                "--data-dir",
                data,
                "eval",
                "run",
                "--corpus",
                corpus,
                "--seed",
                "4",
            ])
            .env("XDG_CONFIG_HOME", &config)
            .env("HOME", home.path())
            .output()
            .expect("oath runs")
    };
    // The corpus, named relative: its folder is the toolchain's.
    probe_program(&project.join("corpus/bin"));
    probing_corpus(&project.join("corpus"));
    // The data directory, named relative: its folder is the toolchain's.
    probe_program(&project.join("data/bin"));
    for (what, toolchain, data, corpus) in [
        (
            "a relative corpus",
            "proj/corpus",
            other_data.to_str().unwrap(),
            "corpus",
        ),
        (
            "a relative data directory",
            "proj/data",
            "data",
            other_corpus.to_str().unwrap(),
        ),
    ] {
        let refused = run(toolchain, &project, data, corpus);
        let stderr = String::from_utf8_lossy(&refused.stderr);
        assert!(
            !refused.status.success() && stderr.contains("tools/probe@1 requires oath-probe"),
            "{what}: {stderr}"
        );
        // Named by neither, the same folder is shown.
        let shown = ok(&run(
            toolchain,
            elsewhere.path(),
            other_data.to_str().unwrap(),
            other_corpus.to_str().unwrap(),
        ));
        assert!(shown.contains("tools/probe@1  PASS"), "{what}: {shown}");
    }
}

// An experiment asks what every case it holds needs of the sandbox, its sealed
// held-out cases' among them, before its search phase, so one whose held-out
// case could not run here is refused before anything is spent or kept.
#[test]
fn an_experiment_whose_held_out_case_cannot_run_here_is_refused_before_its_search() {
    let data = crate::scratch::tempdir().unwrap();
    let corpus = crate::scratch::tempdir().unwrap();
    let write = |relative: &str, text: &str| {
        let path = corpus.path().join(relative);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, text).unwrap();
    };
    write(
        "search/answers/plain.toml",
        &answering_case(
            "answers/plain",
            "",
            "[[oracles]]\nkind = \"TURN_OUTCOME\"\noutcome = \"TURN_COMPLETE\"",
        ),
    );
    write(
        "heldout/tools/absent.toml",
        &answering_case(
            "tools/absent",
            "requires = { programs = [\"oath-probe-absent\"] }",
            "[[oracles]]\nkind = \"TURN_OUTCOME\"\noutcome = \"TURN_COMPLETE\"",
        ),
    );
    let refused = oath(
        data.path(),
        &[
            "eval",
            "experiment",
            "run",
            "--corpus",
            corpus.path().to_str().unwrap(),
            "--off",
            "memory",
            "--seed",
            "3",
        ],
    );
    let stderr = String::from_utf8_lossy(&refused.stderr);
    assert!(
        !refused.status.success() && stderr.contains("requires oath-probe-absent"),
        "{stderr}"
    );
    assert!(
        std::fs::read_dir(data.path().join("eval/labs")).map_or(true, |mut d| d.next().is_none()),
        "no trial ran"
    );
    let listed = ok(&oath(data.path(), &["eval", "experiment", "list"]));
    assert!(!listed.contains("experiment_"), "none kept: {listed}");
}

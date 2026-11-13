//! Proposals and experiment history through the installed binary: a person's
//! proposal tried on the search set and then once on the sealed held-out set,
//! one out of bounds refused and kept with why, the history searched by what
//! was proposed and said, and a person's rejection kept for the next proposer.

use std::path::Path;
use std::process::Output;

fn oath(data: &Path, config: &Path, arguments: &[&str]) -> Output {
    crate::scratch::oath_command()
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

fn proposal(evidence: &str, share: f64) -> String {
    serde_json::json!({
        "observed_failure": "contexts carry more optional material than answers need",
        "hypothesis": {
            "failure_trace_refs": [evidence],
            "mechanism": "a smaller optional budget drops rarely used material",
            "proposed_change": "cap the optional budget at 12,000 tokens",
            "expected_improvement": "context waste falls",
            "possible_regressions": ["critical context recall"],
            "falsifiers": ["a critical item goes undelivered"]
        },
        "change": {
            "surface": "CONTEXT_BUDGET",
            "context": {
                "optional_cap_tokens": 12000,
                "optional_share": share,
                "transcript_tail_messages": 20
            }
        }
    })
    .to_string()
}

fn field<'a>(stdout: &'a str, prefix: &str) -> &'a str {
    stdout
        .lines()
        .find_map(|l| l.strip_prefix(prefix))
        .and_then(|rest| rest.split_whitespace().next())
        .unwrap_or_else(|| panic!("no `{prefix}` in {stdout}"))
}

#[test]
fn a_persons_proposal_is_tried_searched_and_rejected_with_why() {
    let data = crate::scratch::tempdir().unwrap();
    let config = crate::scratch::tempdir().unwrap();
    // What an experiment does, on a small corpus (`crate::corpus`).
    let corpus = crate::corpus::small();
    let corpus = corpus.path().to_str().unwrap();
    let ran = ok(&oath(
        data.path(),
        config.path(),
        &["eval", "run", "--corpus", corpus, "--seed", "3"],
    ));
    let evidence = ran
        .lines()
        .flat_map(str::split_whitespace)
        .find(|w| w.starts_with("eval-run_"))
        .unwrap()
        .to_owned();

    let file = data.path().join("proposal.json");
    std::fs::write(&file, proposal(&evidence, 0.5)).unwrap();
    let tried = ok(&oath(
        data.path(),
        config.path(),
        &[
            "eval",
            "propose",
            "--corpus",
            corpus,
            "--from",
            file.to_str().unwrap(),
            "--seed",
            "5",
        ],
    ));
    assert!(tried.contains("CONTEXT_BUDGET"), "{tried}");
    assert!(tried.contains("gate HeldOutNoRegression: PASS"), "{tried}");
    let id = field(&tried, "proposal ").to_owned();

    assert!(!tried.contains("no longer held out"), "{tried}");
    // A second proposal tried against the same sealed set exposes it.
    std::fs::write(&file, proposal(&evidence, 0.4)).unwrap();
    let second = ok(&oath(
        data.path(),
        config.path(),
        &[
            "eval",
            "propose",
            "--corpus",
            corpus,
            "--from",
            file.to_str().unwrap(),
            "--seed",
            "6",
        ],
    ));
    assert!(
        second.contains("held-out set has now run for 2 experiments"),
        "{second}"
    );

    std::fs::write(&file, proposal(&evidence, 0.95)).unwrap();
    let refused = ok(&oath(
        data.path(),
        config.path(),
        &[
            "eval",
            "propose",
            "--corpus",
            corpus,
            "--from",
            file.to_str().unwrap(),
        ],
    ));
    assert!(
        refused.contains("refused: context.optional_share"),
        "{refused}"
    );

    let listed = ok(&oath(
        data.path(),
        config.path(),
        &["eval", "proposals", "list"],
    ));
    assert!(
        listed.contains(&format!(
            "{id}  CONTEXT_BUDGET  PERSON  TRIED in experiment_"
        )),
        "{listed}"
    );
    assert!(
        listed.contains("REFUSED: context.optional_share"),
        "{listed}"
    );

    let found = ok(&oath(
        data.path(),
        config.path(),
        &[
            "eval",
            "experiment",
            "list",
            "--proposed",
            "--text",
            "optional budget",
        ],
    ));
    assert_eq!(found.lines().count(), 2, "{found}");
    let found = ok(&oath(
        data.path(),
        config.path(),
        &["eval", "experiment", "list", "--text", "no such words here"],
    ));
    assert!(found.trim().is_empty(), "{found}");
    let none = ok(&oath(
        data.path(),
        config.path(),
        &["eval", "experiment", "list", "--promoted"],
    ));
    assert!(none.trim().is_empty(), "{none}");

    ok(&oath(
        data.path(),
        config.path(),
        &[
            "eval",
            "proposals",
            "reject",
            &id,
            "--reason",
            "waste fell but answers got shorter",
        ],
    ));
    let listed = ok(&oath(
        data.path(),
        config.path(),
        &["eval", "proposals", "list"],
    ));
    assert!(
        listed.contains("REJECTED: waste fell but answers got shorter"),
        "{listed}"
    );
    let shown = ok(&oath(
        data.path(),
        config.path(),
        &["eval", "proposals", "show", &id],
    ));
    assert!(shown.contains("\"mechanism\""), "{shown}");
}

// A profile experiment's baseline is the person's harness as it runs, their
// adopted profiles included, so a version proposed over the root they adopted
// is measured against it and can be promoted; measured against the built-in
// root instead, promotion would be refused, since that is not what they run.
#[test]
fn a_profile_proposal_is_measured_against_the_profile_the_person_runs() {
    let data = crate::scratch::tempdir().unwrap();
    let config = crate::scratch::tempdir().unwrap();
    // What an experiment does, on a small corpus (`crate::corpus`).
    let corpus = crate::corpus::small();
    let corpus = corpus.path().to_str().unwrap();
    let theirs = data.path().join("root.toml");
    std::fs::write(
        &theirs,
        "schema_version = 1\nname = \"root\"\nversion = 2\n\
         role = \"Works one task in one workspace\"\nepistemic_role = \"IMPLEMENTER\"\n\
         instructions = \"Answer briefly.\"\n",
    )
    .unwrap();
    ok(&oath(
        data.path(),
        config.path(),
        &["profile", "adopt", theirs.to_str().unwrap()],
    ));
    let ran = ok(&oath(
        data.path(),
        config.path(),
        &["eval", "run", "--corpus", corpus, "--seed", "3"],
    ));
    let evidence = ran
        .lines()
        .flat_map(str::split_whitespace)
        .find(|w| w.starts_with("eval-run_"))
        .unwrap()
        .to_owned();
    let file = data.path().join("proposal.json");
    std::fs::write(
        &file,
        serde_json::json!({
            "observed_failure": "files are read again for what was already read",
            "hypothesis": {
                "failure_trace_refs": [evidence],
                "mechanism": "a standing rule to reuse what was read prevents rereading",
                "proposed_change": "give the root a working rule",
                "expected_improvement": "tool calls fall",
                "possible_regressions": [],
                "falsifiers": ["tool calls do not fall"]
            },
            "change": {
                "surface": "PROFILE",
                "profile": {
                    "name": "root",
                    "version": 3,
                    "role": "Works one task in one workspace",
                    "epistemic_role": "IMPLEMENTER",
                    "instructions": "Answer briefly. Read a file once; reuse what you read."
                }
            }
        })
        .to_string(),
    )
    .unwrap();
    let tried = ok(&oath(
        data.path(),
        config.path(),
        &[
            "eval",
            "propose",
            "--corpus",
            corpus,
            "--from",
            file.to_str().unwrap(),
            "--seed",
            "5",
        ],
    ));
    let experiment = tried
        .split_whitespace()
        .find(|w| w.starts_with("experiment_"))
        .unwrap_or_else(|| panic!("{tried}"))
        .trim_end_matches(|c: char| !c.is_ascii_alphanumeric())
        .to_owned();
    let promoted = ok(&oath(
        data.path(),
        config.path(),
        &["eval", "promote", &experiment],
    ));
    assert!(promoted.contains("root@3"), "{promoted}");
    let shown = ok(&oath(
        data.path(),
        config.path(),
        &["profile", "show", "root"],
    ));
    assert!(shown.contains("root@3"), "{shown}");
}

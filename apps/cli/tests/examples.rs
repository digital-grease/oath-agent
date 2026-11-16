//! The example files in `examples/`: each is read by the host's own reader, as a
//! person's file in their configuration directory, and none is refused or warns, so
//! an example cannot drift from what the host reads.

use std::path::{Path, PathBuf};
use std::process::Output;

/// The repository's `examples/`.
fn examples() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../examples")
}

/// Every file under `dir` but the README, relative to it.
fn files(dir: &Path, under: &Path, out: &mut Vec<PathBuf>) {
    for entry in std::fs::read_dir(dir).unwrap().flatten() {
        let path = entry.path();
        if path.is_dir() {
            files(&path, under, out);
        } else if path.file_name().is_some_and(|n| n != "README.md")
            // A theme is the full-screen client's, read by its own reader:
            // the test below holds each to it.
            && !path.starts_with(examples().join("themes"))
        {
            out.push(path.strip_prefix(under).unwrap().to_path_buf());
        }
    }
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

// Every example, copied where a person keeps it, is found by the host's own
// reader with no refusal and no warning, `oath config validate` passes, and the
// inspection lists each one it reads.
#[test]
fn every_example_file_is_read_by_the_hosts_own_reader_without_a_notice() {
    let dir = crate::scratch::tempdir().unwrap();
    let config = dir.path().join("config/oath");
    for sub in ["home", "state", "run", "data", "work"] {
        std::fs::create_dir_all(dir.path().join(sub)).unwrap();
    }
    let mut copied = Vec::new();
    files(&examples(), &examples(), &mut copied);
    assert!(copied.len() >= 8, "{copied:?}");
    for file in &copied {
        let to = config.join(file);
        std::fs::create_dir_all(to.parent().unwrap()).unwrap();
        std::fs::copy(examples().join(file), &to).unwrap();
    }
    let oath = |arguments: &[&str]| {
        crate::scratch::oath_command()
            .current_dir(dir.path().join("work"))
            .arg("--data-dir")
            .arg(dir.path().join("data"))
            .env("HOME", dir.path().join("home"))
            .env("XDG_CONFIG_HOME", dir.path().join("config"))
            .env("XDG_STATE_HOME", dir.path().join("state"))
            .env("XDG_RUNTIME_DIR", dir.path().join("run"))
            .args(arguments)
            .output()
            .expect("run oath")
    };
    let validated = oath(&["config", "validate"]);
    let said = format!(
        "{}{}",
        String::from_utf8_lossy(&validated.stdout),
        String::from_utf8_lossy(&validated.stderr)
    );
    assert!(validated.status.success(), "{said}");
    assert!(!said.contains("warning"), "{said}");

    let shown: serde_json::Value =
        serde_json::from_str(&ok(&oath(&["config", "show", "--json"]))).unwrap();
    let listed = shown["files"].as_array().expect("files");
    let ours: Vec<&serde_json::Value> = listed
        .iter()
        .filter(|f| {
            f["path"]
                .as_str()
                .is_some_and(|p| p.starts_with(config.to_str().unwrap()))
        })
        .collect();
    for file in &ours {
        assert_ne!(file["state"], "SET_ASIDE", "{file}");
        assert!(
            file["reasons"].as_array().is_none_or(Vec::is_empty),
            "an example warns: {file}"
        );
        assert_ne!(file["refuses_start"], true, "{file}");
    }
    for file in copied
        .iter()
        .filter(|f| f.extension().is_some_and(|e| e == "toml"))
    {
        let path = config.join(file);
        let read = ours
            .iter()
            .find(|f| f["path"] == path.to_str().unwrap())
            .unwrap_or_else(|| panic!("{} was not read: {ours:?}", file.display()));
        assert_eq!(read["state"], "FOUND", "{read}");
    }
    // The daily settings each example sets are in effect, from it.
    let values = shown["values"].as_array().expect("values");
    for key in [
        "python.max_kernels",
        "sandbox.cache",
        "shell.history",
        "grants.default",
    ] {
        let value = values
            .iter()
            .find(|v| v["key"] == key)
            .unwrap_or_else(|| panic!("{key} is not shown"));
        assert!(
            value["layers"]
                .as_array()
                .is_some_and(|l| l.iter().any(|l| l["source"] == "PERSON")),
            "{key}: {value}"
        );
    }
}

// Every example theme, copied where a person keeps it, is read by the client's
// own reader with no notice, listed with no refusal, and taken at every depth.
#[test]
fn every_example_theme_is_listed_unrefused_and_taken_at_every_depth() {
    let dir = crate::scratch::tempdir().unwrap();
    let themes = dir.path().join("config/oath/themes");
    std::fs::create_dir_all(&themes).unwrap();
    std::fs::create_dir_all(dir.path().join("home")).unwrap();
    let mut names = Vec::new();
    for entry in std::fs::read_dir(examples().join("themes"))
        .unwrap()
        .flatten()
    {
        let path = entry.path();
        std::fs::copy(&path, themes.join(path.file_name().unwrap())).unwrap();
        names.push(path.file_stem().unwrap().to_string_lossy().into_owned());
    }
    assert!(!names.is_empty());
    let oath = |arguments: &[&str]| {
        crate::scratch::oath_command()
            .env("HOME", dir.path().join("home"))
            .env("XDG_CONFIG_HOME", dir.path().join("config"))
            .args(arguments)
            .output()
            .expect("run oath")
    };
    let listed = ok(&oath(&["theme", "list"]));
    assert!(
        !listed.contains("refused") && !listed.contains("not read"),
        "{listed}"
    );
    for name in &names {
        assert!(
            listed
                .lines()
                .any(|line| line.starts_with(&format!("{name}  (yours"))),
            "{listed}"
        );
        let path = themes.join(format!("{name}.toml"));
        let checked = ok(&oath(&["theme", "check", path.to_str().unwrap()]));
        assert!(
            checked.contains("the client takes it at every depth"),
            "{checked}"
        );
        assert!(!checked.contains("not read"), "{checked}");
        let shown = ok(&oath(&["theme", "show", name]));
        assert!(!shown.contains('\u{1b}'), "{shown}");
    }
}

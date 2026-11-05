//! `oath profile` through the installed binary: the profiles in effect, and a
//! person adopting a version into their own configuration, refused at a version
//! no higher than the one in effect or beyond a higher layer's ceiling.

use std::path::Path;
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

fn stdout(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).into_owned()
}

fn ok(output: &Output) -> String {
    assert!(
        output.status.success(),
        "stdout:\n{}\nstderr:\n{}",
        stdout(output),
        String::from_utf8_lossy(&output.stderr)
    );
    stdout(output)
}

const REVIEWER: &str = "schema_version = 1\nname = \"reviewer\"\nversion = 1\n\
    role = \"Reviews a change\"\nepistemic_role = \"REVIEWER\"\n\
    capability_ceiling = [\"filesystem.read\"]\n\
    instructions = \"Cite the line.\"\n";

#[test]
fn a_person_adopts_a_profile_version_into_their_own_configuration() {
    let data = crate::scratch::tempdir().unwrap();
    let config = crate::scratch::tempdir().unwrap();
    let listed = ok(&oath(data.path(), config.path(), &["profile", "list"]));
    assert!(
        listed.contains("explorer@2  Explorer  built in"),
        "{listed}"
    );
    assert!(listed.contains("root@1"), "{listed}");

    let proposed = data.path().join("reviewer.toml");
    std::fs::write(&proposed, REVIEWER).unwrap();
    let adopted = ok(&oath(
        data.path(),
        config.path(),
        &["profile", "adopt", proposed.to_str().unwrap()],
    ));
    assert!(adopted.contains("adopted reviewer@1"), "{adopted}");
    assert!(config.path().join("oath/profiles/reviewer.toml").exists());
    let listed = ok(&oath(data.path(), config.path(), &["profile", "list"]));
    assert!(listed.contains("reviewer@1  Reviewer  yours"), "{listed}");
    let shown = ok(&oath(
        data.path(),
        config.path(),
        &["profile", "show", "reviewer"],
    ));
    assert!(shown.contains("Cite the line."), "{shown}");

    // The same version again, now in effect, is no higher.
    let again = oath(
        data.path(),
        config.path(),
        &["profile", "adopt", proposed.to_str().unwrap()],
    );
    assert!(!again.status.success());

    // A built-in name at its own version, and one reaching past the
    // built-in's ceiling, are refused.
    let implementer = data.path().join("implementer.toml");
    std::fs::write(
        &implementer,
        "schema_version = 1\nname = \"implementer\"\nversion = 2\nrole = \"Changes files\"\n\
         epistemic_role = \"IMPLEMENTER\"\n",
    )
    .unwrap();
    assert!(
        !oath(
            data.path(),
            config.path(),
            &["profile", "adopt", implementer.to_str().unwrap()]
        )
        .status
        .success()
    );
    std::fs::write(
        &implementer,
        "schema_version = 1\nname = \"implementer\"\nversion = 3\nrole = \"Changes files\"\n\
         epistemic_role = \"IMPLEMENTER\"\ncapability_ceiling = [\"filesystem.read\", \
         \"network.connect\"]\n",
    )
    .unwrap();
    let wider = oath(
        data.path(),
        config.path(),
        &["profile", "adopt", implementer.to_str().unwrap()],
    );
    assert!(!wider.status.success());
    assert!(
        String::from_utf8_lossy(&wider.stderr).contains("beyond a higher layer's ceiling"),
        "{}",
        String::from_utf8_lossy(&wider.stderr)
    );
}

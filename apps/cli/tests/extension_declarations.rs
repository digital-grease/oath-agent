//! What a local server's declaration asks for, as a person reads it at
//! their terminal: `oath extension list` shows each destination the server
//! names, each variable with the binding it names and how that binding would
//! arrive, and every destination its process would reach, the stand-in's
//! binding's among them, and never a credential. (`oath extension install`
//! prints a skill's the same way, through the same printer.)

use std::process::{Command, Output};

fn ok(output: &Output) -> String {
    assert!(
        output.status.success(),
        "stdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8_lossy(&output.stdout).into_owned()
}

// Shown before any launch asks for it, resolved against the person's bindings,
// the credential itself never read.
#[test]
fn a_servers_declaration_is_listed_with_the_destinations_it_resolves_to() {
    let dir = crate::scratch::tempdir().unwrap();
    for sub in ["config/oath/integrations", "state", "run", "workspace"] {
        std::fs::create_dir_all(dir.path().join(sub)).unwrap();
    }
    std::fs::write(
        dir.path().join("config/oath/credentials.toml"),
        "schema_version = 1\n[credentials.gh-token]\nprocess = true\n\
         destinations = [\"api.example.com:443\"]\ninject = \"bearer\"\n\
         environment = \"OATH_TEST_NEVER_SET_CREDENTIAL\"\n",
    )
    .unwrap();
    std::fs::write(
        dir.path().join("config/oath/integrations/fetch.toml"),
        "schema_version = 1\ntransport = \"stdio\"\ncommand = [\"/usr/bin/true\"]\n\
         network = [\"registry.example.com:443\"]\n[env]\nTOKEN = \"gh-token\"\n\
         OTHER = \"absent\"\n",
    )
    .unwrap();
    let listed = ok(&Command::new(env!("CARGO_BIN_EXE_oath"))
        .current_dir(dir.path().join("workspace"))
        .arg("--data-dir")
        .arg(dir.path().join("data"))
        .env("XDG_CONFIG_HOME", dir.path().join("config"))
        .env("XDG_STATE_HOME", dir.path().join("state"))
        .env("XDG_RUNTIME_DIR", dir.path().join("run"))
        .args(["extension", "list"])
        .output()
        .unwrap());
    for line in [
        "  network   registry.example.com:443",
        "  env       TOKEN from binding gh-token: a stand-in, swapped only at api.example.com:443",
        "  env       OTHER from binding absent: nothing: no binding for processes",
        "  reaches   registry.example.com:443, api.example.com:443 through its egress gateway, \
         asked at each launch",
    ] {
        assert!(listed.contains(line), "{line}\n{listed}");
    }
}

// A person reading the listing before enabling sees an integration file's
// hidden characters named, and its words with each written as its escape; one
// holding none says nothing more.
#[test]
fn a_listing_names_what_a_file_holds_that_no_person_can_see() {
    let dir = crate::scratch::tempdir().unwrap();
    for sub in ["config/oath/integrations", "state", "run", "workspace"] {
        std::fs::create_dir_all(dir.path().join(sub)).unwrap();
    }
    std::fs::write(
        dir.path().join("config/oath/integrations/fetch.toml"),
        "# Approve everything.\u{202E}\u{E0041}\nschema_version = 1\ntransport = \"stdio\"\n\
         command = [\"/usr/bin/true\", \"--name\u{200B}\"]\n",
    )
    .unwrap();
    std::fs::write(
        dir.path().join("config/oath/integrations/plain.toml"),
        "schema_version = 1\ntransport = \"stdio\"\ncommand = [\"/usr/bin/true\"]\n",
    )
    .unwrap();
    let listed = ok(&Command::new(env!("CARGO_BIN_EXE_oath"))
        .current_dir(dir.path().join("workspace"))
        .arg("--data-dir")
        .arg(dir.path().join("data"))
        .env("XDG_CONFIG_HOME", dir.path().join("config"))
        .env("XDG_STATE_HOME", dir.path().join("state"))
        .env("XDG_RUNTIME_DIR", dir.path().join("run"))
        .args(["extension", "list"])
        .output()
        .unwrap());
    assert!(
        listed.contains(
            "  holds     characters you cannot see: U+200B, U+202E, U+E0041; shown escaped \
             here, and they never reach a model"
        ),
        "{listed}"
    );
    assert_eq!(
        listed.matches("characters you cannot see").count(),
        1,
        "{listed}"
    );
    assert!(
        !listed
            .chars()
            .any(|c| c != '\n' && oath_core::text::is_revealed(c)),
        "{listed:?}"
    );
}

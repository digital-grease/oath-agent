//! What a person saves while an agent's program runs, through the installed `oath`: hidden from the
//! program again, told to them, and never the end of a program that does nothing wrong.

use std::process::Stdio;

use oath_core::event::{DomainEvent, SandboxCoverChanged};
use oath_core::sandbox::{CoverKind, CoverOutcome};

use crate::hardening_acceptance::{Person, shell, text, until};

/// What an agent's program does until `done` is there: at each `look`, read what it was never to
/// and write where it may not, noting whatever came of it.
const LOOKS: &str = r#"while [ ! -e done ]; do
  if [ -e look ]; then
    cat .env keys/a.pem .git/config >> seen 2>/dev/null
    (echo x > .git/hooks/post-checkout) 2>/dev/null && echo WROTE >> seen
    rm look
  fi
  : > ready; sleep 0.02
done; echo it ended by itself"#;

fn changed(person: &Person, session: oath_core::ids::SessionId) -> Vec<SandboxCoverChanged> {
    person
        .events(session)
        .into_iter()
        .filter_map(|event| match event.payload {
            DomainEvent::SandboxCoverChanged(changed) => Some(changed),
            _ => None,
        })
        .collect()
}

// A person's program of an agent's runs on while they save their secrets, switch their branch and put
// a password in their repository's settings: it reads none of it, writes no hook, ends by itself, and
// they are told of each at their terminal.
#[test]
fn what_a_person_saves_while_a_program_runs_is_hidden_from_it_and_told_to_them() {
    let person = Person::new();
    for (file, content) in [
        (".env", "OLD_SECRET\n"),
        ("keys/a.pem", "OLD_SECRET\n"),
        (".git/HEAD", "ref: refs/heads/main\n"),
        (".git/config", "url = https://example.com/x\n"),
        (".git/hooks/README", "\n"),
        (".vscode/settings.json", "{}\n"),
    ] {
        person.write(file, content);
    }
    let session = person.session();
    let script = person.script(&[shell(LOOKS, 120_000), text("done watching")]);
    let named = session.to_string();
    let running = person
        .command(&[
            "session",
            "prompt",
            &named,
            "go on",
            "--workspace",
            &person.folder(),
            "--model-script",
            &script,
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let folder = person.path("project");
    until("the program never ran", || folder.join("ready").exists());
    let heard = std::cell::Cell::new(0);
    let outside = |script: &str| {
        let done = std::process::Command::new("/bin/sh")
            .args(["-ec", script])
            .current_dir(&folder)
            .status()
            .unwrap();
        assert!(done.success(), "{script}");
        // Looked at once it was covered again: in between, one that reads the moment it is there
        // may see it.
        let told = heard.get();
        until(&format!("nothing was told of {script}"), || {
            changed(&person, session).len() > told
        });
        std::fs::write(folder.join("look"), "").unwrap();
        until("the program looks no more", || {
            !folder.join("look").exists()
        });
        heard.set(changed(&person, session).len());
    };
    outside("echo NEW_SECRET > .new; mv .new .env");
    outside("rm -r keys; mkdir keys; echo NEW_SECRET > keys/a.pem");
    outside("echo 'url = https://me:NEW_SECRET@example.com/x' > .new; mv .new .git/config");
    outside(
        "mkdir -p .git.new/hooks; echo 'ref: refs/heads/other' > .git.new/HEAD; \
         echo 'url = https://me:NEW_SECRET@example.com/y' > .git.new/config; \
         rm -rf .git; mv .git.new .git",
    );
    outside(
        "mkdir .new; echo '{\"mine\": 1}' > .new/settings.json; rm -r .vscode; mv .new .vscode",
    );
    outside("echo A_NEW_FILE > other.key");
    std::fs::write(folder.join("done"), "").unwrap();
    let said = running.wait_with_output().unwrap();
    let printed = format!(
        "{}{}",
        String::from_utf8_lossy(&said.stdout),
        String::from_utf8_lossy(&said.stderr)
    );
    assert!(said.status.success(), "{printed}");
    let ran = person
        .ended(session, "exec")
        .remove(0)
        .expect("it ended by itself");
    assert!(ran.contains("it ended by itself"), "{ran}");

    let seen = std::fs::read_to_string(folder.join("seen")).unwrap();
    assert!(
        !seen.contains("SECRET") && !seen.contains("WROTE"),
        "{seen}"
    );
    assert!(seen.contains("https://me@example.com/y"), "{seen}");
    // What they saved is theirs, untouched.
    let kept = std::fs::read_to_string(folder.join(".env")).unwrap();
    assert_eq!(kept, "NEW_SECRET\n");

    let changed = changed(&person, session);
    let of = |path: &str, kind: CoverKind, outcome: CoverOutcome| {
        changed.iter().any(|changed| {
            changed.outcome == outcome
                && (changed.covers.iter()).any(|c| c.path == path && c.kind == kind)
        })
    };
    assert!(
        of(".env", CoverKind::Secret, CoverOutcome::LaidAgain),
        "{changed:#?}"
    );
    assert!(
        of("keys/a.pem", CoverKind::Secret, CoverOutcome::LaidAgain),
        "{changed:#?}"
    );
    assert!(
        of(".git/config", CoverKind::Credential, CoverOutcome::Hidden),
        "{changed:#?}"
    );
    assert!(
        of(".git", CoverKind::ReadOnly, CoverOutcome::LaidAgain),
        "{changed:#?}"
    );
    assert!(
        of("other.key", CoverKind::Secret, CoverOutcome::LeftReadable),
        "{changed:#?}"
    );
    // What they put in place of something no program may change is set aside once it has ended,
    // since the program may have been first; where it is, they are told.
    let set_aside = changed
        .iter()
        .find(|changed| changed.outcome == CoverOutcome::SetAside)
        .unwrap_or_else(|| panic!("{changed:#?}"));
    assert_eq!(set_aside.covers[0].path, ".vscode");
    let kept = std::path::PathBuf::from(set_aside.kept_in.clone().unwrap());
    assert!(!folder.join(".vscode").exists());
    let mine = std::fs::read_to_string(kept.join("1/.vscode/settings.json")).unwrap();
    assert_eq!(mine, "{\"mine\": 1}\n");
    let recorded = serde_json::to_string(&changed).unwrap();
    assert!(!recorded.contains("NEW_SECRET"), "{recorded}");
    assert!(printed.contains("`.env` was replaced while"), "{printed}");
    assert!(printed.contains("`other.key` was made while"), "{printed}");
    assert!(printed.contains(&*kept.to_string_lossy()), "{printed}");
}

// A folder of a person's toolchain that holds nothing to hide as a command begins is watched all the
// same: the first sign-in to a tool while it runs is hidden from it.
#[test]
fn a_first_sign_in_to_a_tool_is_hidden_from_a_command_that_runs() {
    let person = Person::new();
    let tool = person.path("outside/tool");
    std::fs::create_dir_all(tool.join("bin")).unwrap();
    std::fs::write(
        person.path("config/oath/config.toml"),
        "schema_version = 1\n[sandbox]\ntoolchains = [\"~/tool\"]\n",
    )
    .unwrap();
    let session = person.session();
    // It is there for it to read, and what is in it is not.
    let looks = "ls ~/tool > seen; while [ ! -e done ]; do if [ -e look ]; then \
                 cat ~/tool/credentials.toml >> seen 2>&1; echo looked >> seen; rm look; fi; \
                 : > ready; sleep 0.02; done";
    let script = person.script(&[shell(looks, 120_000), text("done")]);
    let named = session.to_string();
    let mut running = person
        .command(&[
            "session",
            "prompt",
            &named,
            "go on",
            "--workspace",
            &person.folder(),
        ])
        .args(["--model-script", &script])
        .env("HOME", person.path("outside"))
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let folder = person.path("project");
    until("the program never ran", || folder.join("ready").exists());
    std::fs::write(tool.join("credentials.toml"), "token = \"A_NEW_TOKEN\"\n").unwrap();
    until("nothing was told of it", || {
        !changed(&person, session).is_empty()
    });
    std::fs::write(folder.join("look"), "").unwrap();
    until("it never looked", || !folder.join("look").exists());
    std::fs::write(folder.join("done"), "").unwrap();
    assert!(running.wait().unwrap().success());
    let seen = std::fs::read_to_string(folder.join("seen")).unwrap();
    assert_eq!(seen, "bin\nlooked\n");
    assert_eq!(changed(&person, session)[0].outcome, CoverOutcome::Hidden);
}

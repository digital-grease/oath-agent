//! `oath backup` and `oath restore` through the installed executable: a backup
//! taken while a daemon serves a turn that waits restores into a store `oath
//! doctor` finds no defect in; it holds no token, key or keyring value unless
//! asked, and says so; a restore onto a store with data asks and keeps what it
//! replaced; and a backup with no manifest, or one from a newer schema, is
//! refused.

use std::io::Write as _;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

/// A protected key file's material, looked for in every byte a backup
/// writes.
const KEY: &str = "sk-ant-api03-backup-test-key-material-0123456789";

/// An account's token, the same.
const TOKEN: &str = "plan-access-token-for-the-backup-test-0123456789";

/// One machine: its data, configuration and state directories, and a
/// folder; a second machine is another `Machine`.
struct Machine {
    dir: crate::scratch::Scratch,
}

impl Machine {
    fn new() -> Self {
        let dir = crate::scratch::tempdir().unwrap();
        for sub in ["repo", "run", "config/oath/policies"] {
            std::fs::create_dir_all(dir.path().join(sub)).unwrap();
        }
        // The person's own rule, so a turn's command waits on them.
        std::fs::write(
            dir.path().join("config/oath/policies/ask.toml"),
            "schema_version = 1\n[[rule]]\neffect = \"require_approval\"\n\
             capability = \"process.exec\"\n",
        )
        .unwrap();
        std::fs::write(dir.path().join("repo/notes.txt"), "the folder\n").unwrap();
        Self { dir }
    }

    fn path(&self, sub: &str) -> PathBuf {
        self.dir.path().join(sub)
    }

    fn data(&self) -> PathBuf {
        self.path("data")
    }

    fn command(&self, arguments: &[&str]) -> Command {
        let mut command = crate::scratch::oath_command();
        command
            .arg("--data-dir")
            .arg(self.data())
            .env("XDG_CONFIG_HOME", self.path("config"))
            .env("XDG_RUNTIME_DIR", self.path("run"))
            .env("XDG_STATE_HOME", self.path("state"))
            .env("XDG_CACHE_HOME", self.path("cache"))
            .env_remove("DBUS_SESSION_BUS_ADDRESS")
            .stdin(Stdio::null())
            .args(arguments);
        command
    }

    fn oath(&self, arguments: &[&str]) -> Output {
        self.command(arguments).output().expect("run oath")
    }

    fn succeed(&self, arguments: &[&str]) -> String {
        let output = self.oath(arguments);
        assert!(
            output.status.success(),
            "{arguments:?} failed:\nstdout: {}\nstderr: {}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        String::from_utf8_lossy(&output.stdout).into_owned()
    }

    /// `oath restore` with `answer` on its standard input.
    fn restore(&self, arguments: &[&str], answer: &str) -> Output {
        let mut child = self
            .command(&[&["restore"], arguments].concat())
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(answer.as_bytes())
            .unwrap();
        child.wait_with_output().unwrap()
    }

    fn repo(&self) -> String {
        self.path("repo").display().to_string()
    }

    /// A session whose turn waits on its person's answer to a command.
    fn a_waiting_session(&self) -> String {
        let script = self.path("exec.json");
        let exec = serde_json::json!({
            "kind": "RESPOND", "finish_reason": "TOOL_CALL",
            "items": [{ "kind": "TOOL_CALL", "call_id": "1", "name": "exec",
                        "arguments": serde_json::json!({ "argv": ["true"] }).to_string() }]
        });
        std::fs::write(&script, serde_json::json!({ "turns": [exec] }).to_string()).unwrap();
        let repo = self.repo();
        let session = self
            .succeed(&[
                "session",
                "new",
                "--objective",
                "run it",
                "--workspace",
                &repo,
            ])
            .trim()
            .to_owned();
        let waited = self.succeed(&[
            "session",
            "prompt",
            &session,
            "run it",
            "--workspace",
            &repo,
            "--model-script",
            &script.display().to_string(),
        ]);
        assert!(waited.contains("Waiting"), "{waited}");
        session
    }

    /// A protected key file and an account's tokens in the state directory,
    /// and the host's own identity beside them.
    fn credentials(&self) {
        for (dir, file, material) in [
            ("keys", "anthropic.key", KEY),
            ("accounts", "work.tokens.json", TOKEN),
        ] {
            let dir = self.path("state/oath").join(dir);
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
            std::fs::write(dir.join(file), material).unwrap();
            std::fs::set_permissions(dir.join(file), std::fs::Permissions::from_mode(0o600))
                .unwrap();
        }
        std::fs::write(self.path("state/oath/host-id"), "host-of-the-first-machine").unwrap();
        std::fs::write(self.path("state/oath/accounts/work.lock"), "").unwrap();
    }

    /// A daemon serving this machine's data directory at its default
    /// socket, where a command looks for one.
    fn daemon(&self) -> crate::scratch::Started {
        let socket = self.path("run/oath/oath.sock");
        let started = crate::scratch::Started::new(
            self.command(&["daemon", "run", "--workspace"])
                .arg(self.path("repo"))
                .arg("--model-script")
                .arg(self.path("exec.json"))
                .stdout(Stdio::null())
                .stderr(std::fs::File::create(self.path("daemon.err")).unwrap())
                .spawn()
                .unwrap(),
        );
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
        while std::os::unix::net::UnixStream::connect(&socket).is_err() {
            assert!(
                std::time::Instant::now() < deadline,
                "the daemon never served: {}",
                std::fs::read_to_string(self.path("daemon.err")).unwrap_or_default()
            );
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        started
    }
}

/// Every file below `dir` and its bytes.
fn files(dir: &Path) -> Vec<(PathBuf, Vec<u8>)> {
    let mut out = Vec::new();
    let mut stack = vec![dir.to_path_buf()];
    while let Some(next) = stack.pop() {
        let Ok(entries) = std::fs::read_dir(&next) else {
            continue;
        };
        for entry in entries.flatten() {
            let kind = entry.file_type().unwrap();
            if kind.is_dir() {
                stack.push(entry.path());
            } else if kind.is_file() {
                out.push((entry.path(), std::fs::read(entry.path()).unwrap()));
            }
        }
    }
    out.sort();
    out
}

/// Every path below `dir`, directories among them, and each file's bytes:
/// what a refused command must leave as it found it.
fn everything(dir: &Path) -> Vec<(PathBuf, Option<Vec<u8>>)> {
    let mut out = Vec::new();
    let mut stack = vec![dir.to_path_buf()];
    while let Some(next) = stack.pop() {
        let Ok(entries) = std::fs::read_dir(&next) else {
            continue;
        };
        for entry in entries.flatten() {
            let kind = entry.file_type().unwrap();
            if kind.is_dir() {
                stack.push(entry.path());
                out.push((entry.path(), None));
            } else {
                out.push((entry.path(), std::fs::read(entry.path()).ok()));
            }
        }
    }
    out.sort();
    out
}

fn holds(bytes: &[u8], needle: &str) -> bool {
    bytes.windows(needle.len()).any(|w| w == needle.as_bytes())
}

/// Every directory below `dir` `0700`, and every file `0600` but a
/// content hard-linked to the store's own, which keeps the store's mode:
/// read back from the disk (the security review's finding).
fn private_throughout(dir: &Path) {
    use std::os::unix::fs::MetadataExt as _;
    let mut stack = vec![dir.to_path_buf()];
    let mut seen = 0;
    while let Some(next) = stack.pop() {
        assert_eq!(mode(&next), 0o700, "{}", next.display());
        for entry in std::fs::read_dir(&next).unwrap().flatten() {
            let found = std::fs::symlink_metadata(entry.path()).unwrap();
            if found.is_dir() {
                stack.push(entry.path());
            } else if found.nlink() == 1 {
                assert_eq!(found.mode() & 0o7777, 0o600, "{}", entry.path().display());
                seen += 1;
            }
        }
    }
    assert!(seen > 0, "a file was read back");
    assert_eq!(mode(&dir.join("state.db")), 0o600);
    assert_eq!(mode(&dir.join("backup.toml")), 0o600);
}

fn mode(path: &Path) -> u32 {
    std::fs::metadata(path).unwrap().permissions().mode() & 0o7777
}

// A backup taken while a daemon serves a turn that waits on its person
// restores, onto another machine, into a store `oath doctor` finds no defect
// in, the session and its question whole; the backup holds no token, key or
// keyring value, says so first, and its manifest names what it left out.
#[test]
fn a_backup_taken_while_a_turn_runs_restores_to_a_store_doctor_finds_clean() {
    let first = Machine::new();
    first.credentials();
    let session = first.a_waiting_session();
    let daemon = first.daemon();
    let backup = first.path("backup");
    let taken = first.succeed(&["backup", &backup.display().to_string()]);
    // A restore needs no host working in the data directory.
    let refused = first.restore(&[&backup.display().to_string(), "--yes"], "");
    assert!(!refused.status.success());
    assert!(
        String::from_utf8_lossy(&refused.stderr).contains("a daemon is already serving"),
        "{refused:?}"
    );
    drop(daemon);
    assert!(
        taken
            .lines()
            .next()
            .unwrap()
            .contains("holds no token, key or keyring value"),
        "said first: {taken}"
    );
    assert_eq!(mode(&backup), 0o700);
    assert!(!taken.contains("content   0 artifact"), "{taken}");
    private_throughout(&backup);
    let manifest = std::fs::read_to_string(backup.join("backup.toml")).unwrap();
    for named in [
        "every token, key and keyring value",
        "restore points",
        "managed Python",
    ] {
        assert!(manifest.contains(named), "{named}: {manifest}");
    }
    for (path, bytes) in files(&backup) {
        for secret in [KEY, TOKEN, "host-of-the-first-machine"] {
            assert!(!holds(&bytes, secret), "{} holds {secret}", path.display());
        }
    }
    assert!(!backup.join("credentials").exists());
    // Undo's restore store left out whole: none of its rows' digests in
    // any page of the backup's copy.
    let live = rusqlite::Connection::open(first.data().join("state.db")).unwrap();
    let digests: Vec<String> = live
        .prepare("SELECT digest FROM restore_blobs")
        .unwrap()
        .query_map([], |row| row.get(0))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    assert!(!digests.is_empty(), "the turn's span kept content");
    let copy = std::fs::read(backup.join("state.db")).unwrap();
    for digest in &digests {
        assert!(
            !holds(&copy, digest),
            "{digest} is still in a page of the copy"
        );
    }
    let refused = first.restore(&[&backup.display().to_string(), "--with-credentials"], "");
    assert!(!refused.status.success());
    assert!(
        String::from_utf8_lossy(&refused.stderr).contains("holds no credentials"),
        "{refused:?}"
    );

    let second = Machine::new();
    std::fs::remove_dir_all(second.path("config")).unwrap();
    let restored = second.restore(&[&backup.display().to_string()], "");
    let stdout = String::from_utf8_lossy(&restored.stdout);
    assert!(
        restored.status.success(),
        "{stdout}\n{}",
        String::from_utf8_lossy(&restored.stderr)
    );
    assert!(stdout.contains("no defects"), "{stdout}");
    assert!(
        !stdout.contains("Restore? [y/N]"),
        "nothing to replace: {stdout}"
    );
    // `oath doctor`'s store check finds no defect; its machine check is
    // this test machine's, not the store's.
    let report = String::from_utf8_lossy(&second.oath(&["doctor"]).stdout).into_owned();
    let store = report
        .split_once("database  ")
        .unwrap_or_else(|| panic!("no store check: {report}"))
        .1;
    assert!(store.contains("\nno defects"), "{report}");
    assert!(!store.contains("defect  "), "{report}");
    let shown = second.succeed(&["session", "show", &session]);
    assert!(
        shown.contains("approval  "),
        "the question is whole: {shown}"
    );
    assert!(
        second.path("config/oath/policies/ask.toml").is_file(),
        "the configuration came with it"
    );
    assert!(!second.path("state").exists(), "no credential was restored");
}

// With --with-credentials a backup says so first and holds the state
// directory's accounts and key files, each `0600` in a `0700` `credentials/`,
// and the keyring's entries it could read, saying why it read none; never the
// host's identity. A restore puts them back only with --with-credentials.
#[test]
fn a_backup_holds_credentials_only_when_asked_and_says_so() {
    let first = Machine::new();
    first.credentials();
    first.a_waiting_session();
    let backup = first.path("backup");
    let taken = first.succeed(&[
        "backup",
        &backup.display().to_string(),
        "--with-credentials",
    ]);
    assert!(
        taken
            .lines()
            .next()
            .unwrap()
            .contains("holds your credentials"),
        "said first: {taken}"
    );
    let credentials = backup.join("credentials");
    assert_eq!(mode(&credentials), 0o700);
    let key = credentials.join("state/keys/anthropic.key");
    assert_eq!(std::fs::read_to_string(&key).unwrap(), KEY);
    assert_eq!(mode(&key), 0o600);
    assert_eq!(
        std::fs::read_to_string(credentials.join("state/accounts/work.tokens.json")).unwrap(),
        TOKEN
    );
    assert!(
        !credentials.join("state/accounts/work.lock").exists(),
        "a lock is no credential"
    );
    let manifest = std::fs::read_to_string(backup.join("backup.toml")).unwrap();
    assert!(manifest.contains("credentials = true"), "{manifest}");
    assert!(manifest.contains("could not be reached"), "{manifest}");
    for (path, bytes) in files(&backup) {
        assert!(
            !holds(&bytes, "host-of-the-first-machine"),
            "{} holds the host's identity",
            path.display()
        );
    }

    let second = Machine::new();
    let without = second.restore(&[&backup.display().to_string()], "");
    assert!(without.status.success(), "{without:?}");
    assert!(
        String::from_utf8_lossy(&without.stdout).contains("--with-credentials restores them"),
        "{without:?}"
    );
    assert!(!second.path("state/oath/keys").exists());
    let with = second.restore(
        &[&backup.display().to_string(), "--with-credentials", "--yes"],
        "",
    );
    let stdout = String::from_utf8_lossy(&with.stdout);
    assert!(with.status.success(), "{stdout}");
    assert!(stdout.contains("keys restored"), "{stdout}");
    assert_eq!(
        std::fs::read_to_string(second.path("state/oath/keys/anthropic.key")).unwrap(),
        KEY
    );
    assert_eq!(mode(&second.path("state/oath/keys/anthropic.key")), 0o600);
    assert!(!second.path("state/oath/host-id").exists());
}

// A restore onto a store that has data asks; declined, nothing changes; agreed,
// what it replaced is kept whole beside the data directory, and what the store
// held since the backup is there and not in the restored one.
#[test]
fn a_restore_onto_a_store_with_data_asks_and_keeps_what_it_replaced() {
    let machine = Machine::new();
    let before = machine.a_waiting_session();
    let backup = machine.path("backup");
    machine.succeed(&["backup", &backup.display().to_string()]);
    let after = machine
        .succeed(&[
            "session",
            "new",
            "--objective",
            "later",
            "--workspace",
            &machine.repo(),
        ])
        .trim()
        .to_owned();

    let declined = machine.restore(&[&backup.display().to_string()], "n\n");
    let stdout = String::from_utf8_lossy(&declined.stdout);
    assert!(declined.status.success(), "{stdout}");
    assert!(stdout.contains("Restore? [y/N]"), "{stdout}");
    assert!(stdout.contains("nothing was restored"), "{stdout}");
    machine.succeed(&["session", "show", &after]);

    let agreed = machine.restore(&[&backup.display().to_string()], "y\n");
    let stdout = String::from_utf8_lossy(&agreed.stdout);
    assert!(agreed.status.success(), "{stdout}");
    machine.succeed(&["session", "show", &before]);
    assert!(
        !machine.oath(&["session", "show", &after]).status.success(),
        "the session made since the backup is not in the restored store"
    );
    let replaced: Vec<PathBuf> = std::fs::read_dir(machine.dir.path())
        .unwrap()
        .flatten()
        .map(|e| e.path())
        .filter(|p| {
            p.file_name()
                .unwrap()
                .to_string_lossy()
                .starts_with("data.replaced-")
        })
        .collect();
    assert_eq!(replaced.len(), 1, "{replaced:?}");
    // What the restore kept holds the store: its user's alone.
    assert_eq!(mode(&replaced[0]), 0o700);
    assert!(
        stdout.contains(&replaced[0].display().to_string()),
        "{stdout}"
    );
    let kept = rusqlite::Connection::open(replaced[0].join("state.db")).unwrap();
    let sessions: Vec<String> = kept
        .prepare("SELECT id FROM sessions")
        .unwrap()
        .query_map([], |row| row.get(0))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    assert!(sessions.contains(&after), "kept whole: {sessions:?}");
    assert!(replaced[0].join("config/policies/ask.toml").is_file());
}

// A backup whose manifest is missing, which a backup killed before it was
// written leaves, is incomplete and never restored; one whose store is newer
// than this build's is refused; the data directory is left as it was in both.
#[test]
fn a_backup_without_its_manifest_or_from_a_newer_schema_is_refused() {
    let machine = Machine::new();
    machine.a_waiting_session();
    let backup = machine.path("backup");
    machine.succeed(&["backup", &backup.display().to_string()]);
    let manifest = std::fs::read_to_string(backup.join("backup.toml")).unwrap();
    let before = files(&machine.data());

    let target = oath_store::migration::target_version();
    let newer = manifest.replace(
        &format!("schema = {target}\n"),
        &format!("schema = {}\n", target + 1),
    );
    assert_ne!(newer, manifest);
    std::fs::write(backup.join("backup.toml"), newer).unwrap();
    let refused = machine.restore(&[&backup.display().to_string(), "--yes"], "");
    assert!(!refused.status.success());
    let stderr = String::from_utf8_lossy(&refused.stderr);
    assert!(stderr.contains("newer than this build's"), "{stderr}");

    std::fs::remove_file(backup.join("backup.toml")).unwrap();
    let refused = machine.restore(&[&backup.display().to_string(), "--yes"], "");
    assert!(!refused.status.success());
    let stderr = String::from_utf8_lossy(&refused.stderr);
    assert!(stderr.contains("incomplete"), "{stderr}");
    assert_eq!(files(&machine.data()), before, "nothing changed");
}

// A backup is written to a directory of its own, never over one that holds
// anything, nor inside the data directory.
#[test]
fn a_backup_is_refused_a_directory_that_holds_anything_or_is_inside_the_data_directory() {
    let machine = Machine::new();
    machine.a_waiting_session();
    let full = machine.path("full");
    std::fs::create_dir_all(&full).unwrap();
    std::fs::write(full.join("mine.txt"), "mine").unwrap();
    let refused = machine.oath(&["backup", &full.display().to_string()]);
    assert!(!refused.status.success());
    assert!(String::from_utf8_lossy(&refused.stderr).contains("not empty"));
    assert_eq!(
        std::fs::read_to_string(full.join("mine.txt")).unwrap(),
        "mine"
    );
    let inside = machine.data().join("backup");
    let refused = machine.oath(&["backup", &inside.display().to_string()]);
    assert!(!refused.status.success());
    assert!(!inside.exists());
}

// And its sweep (security-2): a backup's directory is judged where it will be
// written, made absolute against the directory the command runs in, so one
// named relative to the data directory is refused as one inside it, and nothing
// anywhere is written.
#[test]
fn a_backup_directory_named_relative_to_inside_the_data_directory_is_refused_and_writes_nothing() {
    let machine = Machine::new();
    machine.a_waiting_session();
    let before = everything(machine.dir.path());
    let refused = machine
        .command(&["backup", "snap"])
        .current_dir(machine.data())
        .output()
        .unwrap();
    assert!(!refused.status.success());
    let stderr = String::from_utf8_lossy(&refused.stderr);
    assert!(stderr.contains("inside the data directory"), "{stderr}");
    assert!(!machine.data().join("snap").exists());
    assert_eq!(everything(machine.dir.path()), before);
}

// And its sweep (security-2): a `..` after a directory not there yet is judged
// as the system will reach it, so a path that walks back into the data
// directory is refused before anything is made, the directory it walks through
// among them; and one that walks elsewhere is written where it was judged to
// be, the directory it walks through never made.
#[test]
fn a_backup_directory_that_walks_back_into_the_data_directory_is_refused_and_writes_nothing() {
    let machine = Machine::new();
    machine.a_waiting_session();
    let before = everything(machine.dir.path());
    let through = machine.path("nowhere/../data/snap");
    let refused = machine.oath(&["backup", &through.display().to_string()]);
    assert!(!refused.status.success());
    let stderr = String::from_utf8_lossy(&refused.stderr);
    assert!(stderr.contains("inside the data directory"), "{stderr}");
    assert!(!machine.path("nowhere").exists());
    assert!(!machine.data().join("snap").exists());
    assert_eq!(everything(machine.dir.path()), before);

    let elsewhere = machine.path("nowhere/../elsewhere");
    machine.succeed(&["backup", &elsewhere.display().to_string()]);
    assert!(machine.path("elsewhere/backup.toml").is_file());
    assert!(!machine.path("nowhere").exists());
}

// And its sweep: a backup's directory is judged where it is written, so one
// that is a link is refused rather than followed, and the directory it points
// at is left as it was; one reached through a link to nothing cannot be judged,
// and is refused saying so.
#[test]
fn a_backup_directory_that_is_a_link_is_refused_and_writes_nothing() {
    let machine = Machine::new();
    machine.a_waiting_session();
    std::fs::create_dir_all(machine.path("elsewhere")).unwrap();
    std::os::unix::fs::symlink(machine.path("elsewhere"), machine.path("link")).unwrap();
    let before = everything(machine.dir.path());
    let refused = machine.oath(&["backup", &machine.path("link").display().to_string()]);
    assert!(!refused.status.success());
    let stderr = String::from_utf8_lossy(&refused.stderr);
    assert!(stderr.contains("is a link"), "{stderr}");
    assert_eq!(everything(machine.dir.path()), before);

    std::os::unix::fs::symlink(machine.path("gone"), machine.path("dangling")).unwrap();
    let before = everything(machine.dir.path());
    let through = machine.path("dangling/snap").display().to_string();
    let refused = machine.oath(&["backup", &through]);
    assert!(!refused.status.success());
    let stderr = String::from_utf8_lossy(&refused.stderr);
    assert!(stderr.contains("cannot be resolved"), "{stderr}");
    assert!(!machine.path("gone").exists());
    assert_eq!(everything(machine.dir.path()), before);
}

// And its sweep (security-1): a backup is refused a directory inside any
// directory oath keeps. The configuration directory is copied into the backup,
// so a backup inside it would copy itself level after level until the disk
// filled; the state directory's credential folders the same with
// --with-credentials; and `oath uninstall` removes each of the five, so a
// backup in any is lost with it. Nothing is written.
#[test]
fn a_backup_is_refused_a_directory_inside_any_directory_oath_keeps_and_writes_nothing() {
    let machine = Machine::new();
    machine.a_waiting_session();
    machine.credentials();
    for (inside, credentials, named) in [
        (
            "config/oath/backups/today",
            false,
            "the configuration directory",
        ),
        ("state/oath/accounts/today", true, "the state directory"),
        ("state/oath/backups/today", false, "the state directory"),
        ("run/oath/today", false, "the runtime directory"),
        ("cache/oath/today", false, "the cache directory"),
    ] {
        let before = everything(machine.dir.path());
        let target = machine.path(inside).display().to_string();
        let mut arguments = vec!["backup", target.as_str()];
        if credentials {
            arguments.push("--with-credentials");
        }
        let refused = machine.oath(&arguments);
        assert!(!refused.status.success(), "{inside}");
        let stderr = String::from_utf8_lossy(&refused.stderr);
        assert!(stderr.contains(named), "{inside}: {stderr}");
        assert!(!machine.path(inside).exists(), "{inside}");
        assert_eq!(everything(machine.dir.path()), before, "{inside}");
    }
}

// With --with-restore-points a backup takes undo's restore store whole, every
// blob its rows name, and a restore of it is a store doctor finds no defect in,
// its restore points listed as before.
#[test]
fn a_backup_with_restore_points_holds_their_content_and_restores_whole() {
    let first = Machine::new();
    let session = first.a_waiting_session();
    let points = first.succeed(&["session", "restore-points", &session]);
    let backup = first.path("backup");
    first.succeed(&[
        "backup",
        &backup.display().to_string(),
        "--with-restore-points",
    ]);
    let manifest = std::fs::read_to_string(backup.join("backup.toml")).unwrap();
    assert!(manifest.contains("restore_points = true"), "{manifest}");
    assert!(!manifest.contains("restore_contents = 0"), "{manifest}");

    let second = Machine::new();
    let restored = second.restore(&[&backup.display().to_string()], "");
    let stdout = String::from_utf8_lossy(&restored.stdout);
    assert!(restored.status.success(), "{stdout}");
    assert!(stdout.contains("no defects"), "{stdout}");
    assert_eq!(
        second.succeed(&["session", "restore-points", &session]),
        points
    );
    // Every restore blob the backup held is in the restored store.
    let held = files(&backup.join("restore")).len();
    assert!(held > 0);
    assert_eq!(files(&second.data().join("restore")).len(), held);
}

/// The first artifact content a backup holds.
fn a_backups_content(backup: &Path) -> PathBuf {
    files(&backup.join("artifacts/blobs"))
        .into_iter()
        .map(|(path, _)| path)
        .next()
        .expect("the backup holds content")
}

// A restore checks every content the backup's catalog names against its digest
// before placing it; a backup holding a content that does not match, or lacking
// one, or whose store is not at the schema its manifest says, is refused with
// the data directory as it was; a store the backup is taken from that lacks
// content is not backed up as though it were whole.
#[test]
fn a_backup_that_is_not_whole_is_refused_and_one_is_never_taken_of_missing_content() {
    let machine = Machine::new();
    machine.a_waiting_session();
    let backup = machine.path("backup");
    machine.succeed(&["backup", &backup.display().to_string()]);
    let before = files(&machine.data());
    let target = Machine::new();
    let content = a_backups_content(&backup);
    let original = std::fs::read(&content).unwrap();

    // A hard link shares the live store's file: the backup's own copy is
    // made to differ.
    std::fs::remove_file(&content).unwrap();
    let mut changed = original.clone();
    changed.push(b'!');
    std::fs::write(&content, &changed).unwrap();
    let refused = target.restore(&[&backup.display().to_string()], "");
    assert!(!refused.status.success());
    let stderr = String::from_utf8_lossy(&refused.stderr);
    assert!(stderr.contains("failed digest verification"), "{stderr}");
    assert!(!target.data().join("state.db").exists(), "nothing restored");

    std::fs::remove_file(&content).unwrap();
    let refused = target.restore(&[&backup.display().to_string()], "");
    assert!(!refused.status.success());
    let stderr = String::from_utf8_lossy(&refused.stderr);
    assert!(stderr.contains("lacks 1 content"), "{stderr}");
    assert!(!target.data().join("state.db").exists(), "nothing restored");
    std::fs::write(&content, &original).unwrap();

    let manifest = std::fs::read_to_string(backup.join("backup.toml")).unwrap();
    let schema = oath_store::migration::target_version();
    std::fs::write(
        backup.join("backup.toml"),
        manifest.replace(
            &format!("schema = {schema}\n"),
            &format!("schema = {}\n", schema - 1),
        ),
    )
    .unwrap();
    let refused = target.restore(&[&backup.display().to_string()], "");
    assert!(!refused.status.success());
    let stderr = String::from_utf8_lossy(&refused.stderr);
    assert!(stderr.contains("where its manifest says"), "{stderr}");
    assert!(!target.data().join("state.db").exists(), "nothing restored");
    assert_eq!(files(&machine.data()), before);

    // The live store lacking a content its catalog holds: no backup.
    let live = files(&machine.data().join("artifacts/blobs"));
    std::fs::remove_file(&live[0].0).unwrap();
    let again = machine.path("again");
    let failed = machine.oath(&["backup", &again.display().to_string()]);
    assert!(!failed.status.success());
    let stderr = String::from_utf8_lossy(&failed.stderr);
    assert!(stderr.contains("could not be found"), "{stderr}");
    assert!(!again.join("backup.toml").exists(), "no manifest");
}

// A restore takes the data directory's lock, so it is refused while another
// host holds it, whatever its socket.
#[test]
fn a_restore_is_refused_while_another_host_holds_the_data_directory() {
    let machine = Machine::new();
    machine.a_waiting_session();
    let backup = machine.path("backup");
    machine.succeed(&["backup", &backup.display().to_string()]);
    let held = oath_daemon::hold_host_lock_as_found(&machine.data()).unwrap();
    let refused = machine.restore(&[&backup.display().to_string(), "--yes"], "");
    assert!(!refused.status.success(), "{refused:?}");
    assert!(
        !std::fs::read_dir(machine.dir.path())
            .unwrap()
            .flatten()
            .any(|e| e.file_name().to_string_lossy().contains(".replaced-")),
        "nothing was moved aside"
    );
    drop(held);
}

/// Whether anything was moved aside beside `machine`'s data directory.
fn moved_aside(machine: &Machine) -> bool {
    std::fs::read_dir(machine.dir.path())
        .unwrap()
        .flatten()
        .any(|e| e.file_name().to_string_lossy().contains(".replaced-"))
}

// (the security review's finding): a backup received from elsewhere names
// nothing outside itself through a link: a store, a content or a configuration
// file that is a link refuses the restore, even one whose content matches, with
// nothing moved aside; and a backup reads nothing of the data directory through
// a link.
#[test]
fn a_backup_or_a_restore_never_reads_through_a_link() {
    let machine = Machine::new();
    machine.a_waiting_session();
    let backup = machine.path("backup");
    machine.succeed(&["backup", &backup.display().to_string()]);
    let at = backup.display().to_string();
    let swap_for_a_link = |path: &Path| {
        let outside = machine.path("outside").join(path.file_name().unwrap());
        std::fs::create_dir_all(outside.parent().unwrap()).unwrap();
        std::fs::copy(path, &outside).unwrap();
        std::fs::remove_file(path).unwrap();
        std::os::unix::fs::symlink(&outside, path).unwrap();
        outside
    };
    let put_back = |path: &Path, outside: &Path| {
        std::fs::remove_file(path).unwrap();
        std::fs::copy(outside, path).unwrap();
    };
    let before = files(&machine.data());
    for path in [
        backup.join("state.db"),
        a_backups_content(&backup),
        backup.join("config/policies/ask.toml"),
        backup.join("backup.toml"),
    ] {
        let outside = swap_for_a_link(&path);
        let refused = machine.restore(&[&at, "--yes"], "");
        assert!(!refused.status.success(), "{}", path.display());
        let stderr = String::from_utf8_lossy(&refused.stderr);
        assert!(stderr.contains("link"), "{}: {stderr}", path.display());
        assert!(!moved_aside(&machine), "{}", path.display());
        assert_eq!(files(&machine.data()), before);
        put_back(&path, &outside);
    }
    assert!(machine.restore(&[&at, "--yes"], "").status.success());

    // The data directory's evaluation file, and its store, as links.
    let eval = machine.data().join("eval");
    std::fs::create_dir_all(&eval).unwrap();
    std::fs::write(machine.path("outside/run.json"), "{}").unwrap();
    std::os::unix::fs::symlink(machine.path("outside/run.json"), eval.join("run.json")).unwrap();
    let refused = machine.oath(&["backup", &machine.path("b2").display().to_string()]);
    assert!(!refused.status.success());
    assert!(String::from_utf8_lossy(&refused.stderr).contains("link"));
    std::fs::remove_file(eval.join("run.json")).unwrap();
    let store = machine.data().join("state.db");
    let elsewhere = machine.path("outside/state.db");
    std::fs::rename(&store, &elsewhere).unwrap();
    std::os::unix::fs::symlink(&elsewhere, &store).unwrap();
    let refused = machine.oath(&["backup", &machine.path("b3").display().to_string()]);
    assert!(!refused.status.success());
    assert!(String::from_utf8_lossy(&refused.stderr).contains("link"));
}

// ── Restored work held ─────────────────────────────────

/// Write into `machine`'s store `session`'s next root turn as a host that
/// died in it leaves it: begun and still running; or, `interrupted`, ended
/// `INTERRUPTED` by a recovery, its host last alive a moment ago.
fn a_turn_left(machine: &Machine, session: &str, interrupted: bool) -> oath_core::ids::TurnId {
    a_turn_left_in(&machine.data().join("state.db"), session, interrupted)
}

/// [`a_turn_left`] in the store at `database`, which no host holds.
pub(crate) fn a_turn_left_in(
    database: &Path,
    session: &str,
    interrupted: bool,
) -> oath_core::ids::TurnId {
    use oath_core::event::{DomainEvent, NewEvent, StreamRef, TurnStarted};
    use oath_core::session::{LoopOutcome, Turn, TurnStatus};
    use oath_core::time::Clock as _;
    use oath_store::{EventStore as _, StateMutation};
    let session_id: oath_core::ids::SessionId = session.parse().unwrap();
    let db = std::sync::Arc::new(
        oath_store::Database::open(oath_store::DatabaseConfig::new(database)).unwrap(),
    );
    let clock = std::sync::Arc::new(oath_core::time::SystemClock);
    let writer = oath_store::EventWriter::new(std::sync::Arc::clone(&db), clock.clone(), 16);
    let found = oath_store::repository::session::get(&db.reader().unwrap(), session_id)
        .unwrap()
        .unwrap();
    let last = oath_store::SqliteEventStore::from_writer(&writer)
        .read(&oath_store::EventQuery::for_session(session_id))
        .unwrap()
        .pop()
        .unwrap()
        .id;
    let turn_id: oath_core::ids::TurnId = writer.ids().next();
    let now = clock.now();
    let event = |payload| {
        NewEvent::builder(StreamRef::turn(turn_id), now, payload)
            .principal(found.principal_id)
            .session(session_id)
            .task(found.current_task_id.unwrap())
            .agent(found.root_agent_id.unwrap())
            .build()
    };
    writer
        .commit(
            event(DomainEvent::TurnStarted(TurnStarted {
                turn_id,
                trigger_event_id: last,
                intent: None,
                budget_id: None,
            })),
            vec![StateMutation::InsertTurn(Box::new(Turn {
                id: turn_id,
                session_id,
                task_id: found.current_task_id,
                root_agent_id: found.root_agent_id.unwrap(),
                agent_id: found.root_agent_id,
                status: TurnStatus::Running,
                started_at: now,
                completed_at: None,
                trigger_event_id: last,
                intent: None,
                budget_id: None,
            }))],
        )
        .unwrap();
    if interrupted {
        let mut ended = oath_core::event::TurnCompleted::plain(turn_id, LoopOutcome::Interrupted);
        ended.ending = Some(oath_core::session::TurnEnding {
            host_last_alive_at: Some(now),
            ..oath_core::session::TurnEnding::new("its host stopped while it was running")
        });
        writer
            .commit(
                event(DomainEvent::TurnCompleted(ended)),
                vec![StateMutation::CompleteTurn {
                    turn_id,
                    status: TurnStatus::Failed,
                }],
            )
            .unwrap();
    }
    turn_id
}

/// Record in the store at `database`, which no host holds, a restore of
/// the backup taken at `taken_at`, as `oath restore` records it on the
/// store it puts in place.
pub(crate) fn restored_in(database: &Path, taken_at: oath_core::time::Timestamp) {
    use oath_core::event::{DomainEvent, NewEvent, StoreRestored, StreamRef};
    use oath_core::time::Clock as _;
    let db = std::sync::Arc::new(
        oath_store::Database::open(oath_store::DatabaseConfig::new(database)).unwrap(),
    );
    let clock = std::sync::Arc::new(oath_core::time::SystemClock);
    oath_store::EventWriter::new(db, clock.clone(), 16)
        .commit(
            NewEvent::builder(
                StreamRef::system(),
                clock.now(),
                DomainEvent::StoreRestored(StoreRestored::new(
                    taken_at,
                    "0.4.10",
                    oath_store::migration::target_version(),
                    false,
                )),
            )
            .build(),
            Vec::new(),
        )
        .unwrap();
}

/// Every event of the store at `database`, oldest first.
pub(crate) fn ledger(database: &Path) -> Vec<oath_core::event::EventEnvelope> {
    use oath_store::EventStore as _;
    let db = std::sync::Arc::new(
        oath_store::Database::open_existing(oath_store::DatabaseConfig::new(database)).unwrap(),
    );
    oath_store::SqliteEventStore::new(
        db,
        std::sync::Arc::new(oath_core::event::UpcasterRegistry::builtin()),
    )
    .read(&oath_store::EventQuery::default())
    .unwrap()
}

fn a_session(machine: &Machine, objective: &str) -> String {
    machine
        .succeed(&[
            "session",
            "new",
            "--objective",
            objective,
            "--workspace",
            &machine.repo(),
        ])
        .trim()
        .to_owned()
}

/// Every `task.continuation.held` of `machine`'s store.
fn holds_of(machine: &Machine) -> Vec<oath_core::event::TaskContinuationHeld> {
    ledger(&machine.data().join("state.db"))
        .into_iter()
        .filter_map(|event| match event.payload {
            oath_core::event::DomainEvent::TaskContinuationHeld(held) => Some(held),
            _ => None,
        })
        .collect()
}

// A backup taken while a root turn runs and beside a task interrupted within
// the hour, restored a moment later after another host ran and stopped on the
// machine, and a daemon then started: the restore records itself and cuts the
// record of the host before, so `host.lock` names no host and the daemon's
// recovery judges the host that ran the turn by the backup's latest event; the
// running turn is interrupted, and both tasks are held `RESTORED`, nothing
// continuing them by itself; `oath status` and the listing say the store was
// restored, by the backup's time, and how to continue; the person's resume
// continues it.
#[test]
fn work_a_restore_brings_back_waits_for_its_person_and_no_host_before_is_named() {
    let machine = Machine::new();
    let running = a_session(&machine, "running when the backup was taken");
    let interrupted = a_session(&machine, "interrupted before the backup");
    let running_turn = a_turn_left(&machine, &running, false);
    a_turn_left(&machine, &interrupted, true);
    let backup = machine.path("backup");
    machine.succeed(&["backup", &backup.display().to_string()]);
    let backed_up = ledger(&backup.join("state.db"));
    let latest = backed_up.last().unwrap().recorded_at;

    // Another host runs and stops on the machine, leaving its record.
    machine.succeed(&["session", "list"]);
    assert!(oath_daemon::HostRecord::read(&machine.data()).is_some());

    let restored = machine.restore(&[&backup.display().to_string(), "--yes"], "");
    let said = String::from_utf8_lossy(&restored.stdout);
    assert!(
        restored.status.success(),
        "{said}{}",
        String::from_utf8_lossy(&restored.stderr)
    );
    // The turn the backup caught running is what its host had mid-turn, not
    // a defect of what was restored: said, with what the next start does
    // (the unit's judgment).
    assert!(
        said.contains(&format!("information  turn_running  turn {running_turn}"))
            && said.contains("a task it leaves mid-turn waits for you: the store was restored")
            && said.contains("no defects;"),
        "{said}"
    );
    // Nor is the turn's task said to go on by itself, which the hold below
    // keeps it.
    assert!(!said.contains("its task continues"), "{said}");
    assert!(
        said.contains("where it is held, waits for `oath session resume`"),
        "{said}"
    );
    assert!(
        std::fs::read(machine.data().join("host.lock"))
            .unwrap()
            .is_empty(),
        "the record of the host before is cut"
    );
    let events = ledger(&machine.data().join("state.db"));
    let Some(oath_core::event::DomainEvent::StoreRestored(record)) =
        events.last().map(|event| &event.payload)
    else {
        panic!("the restore recorded itself last: {:?}", events.last());
    };
    let manifest: toml::Value =
        toml::from_str(&std::fs::read_to_string(backup.join("backup.toml")).unwrap()).unwrap();
    assert_eq!(
        Some(record.backup_taken_at),
        manifest["taken_at"]
            .as_str()
            .and_then(|at| oath_core::time::Timestamp::parse_rfc3339(at).ok()),
        "the backup's time, from its manifest"
    );
    assert_eq!(
        record.backup_schema,
        oath_store::migration::target_version()
    );
    assert!(!record.with_credentials);
    let status = machine.succeed(&["status"]);
    assert!(status.contains("daemon    not running"), "{status}");

    std::fs::write(
        machine.path("exec.json"),
        serde_json::json!({ "turns": [{ "kind": "RESPOND", "finish_reason": "STOP",
            "items": [{ "kind": "ASSISTANT_TEXT", "text": "should not be asked" }] }] })
        .to_string(),
    )
    .unwrap();
    let taken = oath_tui::render::minute_utc(record.backup_taken_at);
    let says = |session: &str| {
        let short =
            oath_core::ids::short_form(&session.parse::<oath_core::ids::SessionId>().unwrap())
                .to_string();
        format!(
            "held      {short} waits for you: the store was restored from a backup taken \
             {taken}; `oath session resume {short}` continues it"
        )
    };
    {
        let _daemon = machine.daemon();
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
        while holds_of(&machine).len() < 2 {
            assert!(
                std::time::Instant::now() < deadline,
                "the daemon never held the tasks"
            );
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
        let status = machine.succeed(&["status"]);
        assert!(status.contains("daemon    running"), "{status}");
        assert!(status.contains(&says(&running)), "{status}");
        assert!(status.contains(&says(&interrupted)), "{status}");
        let listed = machine.succeed(&["session", "list", "--all"]);
        assert!(
            listed.contains(&format!(
                "[held: the store was restored from a backup taken {taken}]"
            )),
            "{listed}"
        );
    }
    let holds = holds_of(&machine);
    assert_eq!(holds.len(), 2, "{holds:?}");
    for held in &holds {
        assert_eq!(
            held.reason,
            oath_core::session::ContinuationHeldReason::Restored
        );
        assert_eq!(held.backup_taken_at, Some(record.backup_taken_at));
    }
    let events = ledger(&machine.data().join("state.db"));
    let previous = events.iter().rev().find_map(|event| match &event.payload {
        oath_core::event::DomainEvent::RecoveryStarted(started) => {
            Some(started.previous_host_last_alive_at)
        }
        _ => None,
    });
    assert_eq!(previous, Some(Some(latest)), "the backup's latest event");
    let continued = events
        .iter()
        .filter(|event| matches!(event.payload, oath_core::event::DomainEvent::TurnStarted(_)))
        .count();
    assert_eq!(
        continued,
        backed_up
            .iter()
            .filter(|event| matches!(event.payload, oath_core::event::DomainEvent::TurnStarted(_)))
            .count(),
        "nothing continued a task by itself"
    );
    assert!(events.iter().any(|event| matches!(
        &event.payload,
        oath_core::event::DomainEvent::TurnCompleted(done)
            if done.turn_id == running_turn
                && done.outcome == oath_core::session::LoopOutcome::Interrupted
    )));

    let answer = machine.path("answer.json");
    std::fs::write(
        &answer,
        serde_json::json!({ "turns": [{ "kind": "RESPOND", "finish_reason": "STOP",
            "items": [{ "kind": "ASSISTANT_TEXT", "text": "going on as asked" }] }] })
        .to_string(),
    )
    .unwrap();
    let resumed = machine.succeed(&[
        "session",
        "resume",
        &running,
        "--workspace",
        &machine.repo(),
        "--model-script",
        &answer.display().to_string(),
    ]);
    assert!(resumed.contains("going on as asked"), "{resumed}");
    let status = machine.succeed(&["status"]);
    assert!(!status.contains(&says(&running)), "{status}");
    assert!(status.contains(&says(&interrupted)), "{status}");
}

// A restore refused beside a serving daemon, and one whose staging fails on a
// content the backup lacks, write no `store.restored` and leave the record of
// the host before as it was.
#[test]
fn a_refused_or_failed_restore_records_nothing_and_keeps_the_host_record() {
    let machine = Machine::new();
    machine.a_waiting_session();
    let backup = machine.path("backup");
    machine.succeed(&["backup", &backup.display().to_string()]);
    let restored = |events: &[oath_core::event::EventEnvelope]| {
        events
            .iter()
            .any(|e| matches!(e.payload, oath_core::event::DomainEvent::StoreRestored(_)))
    };
    {
        let _daemon = machine.daemon();
        let refused = machine.restore(&[&backup.display().to_string(), "--yes"], "");
        assert!(!refused.status.success());
        assert!(!restored(&ledger(&machine.data().join("state.db"))));
    }
    let record = std::fs::read(machine.data().join("host.lock")).unwrap();
    assert!(oath_daemon::HostRecord::read(&machine.data()).is_some());
    std::fs::remove_file(a_backups_content(&backup)).unwrap();
    let failed = machine.restore(&[&backup.display().to_string(), "--yes"], "");
    assert!(!failed.status.success());
    assert!(String::from_utf8_lossy(&failed.stderr).contains("lacks 1 content"));
    assert_eq!(
        std::fs::read(machine.data().join("host.lock")).unwrap(),
        record,
        "the record of the host before is kept"
    );
    assert!(!restored(&ledger(&machine.data().join("state.db"))));
    assert!(!restored(&ledger(&backup.join("state.db"))));
    assert!(!moved_aside(&machine));
}

// The unit's judgment: a backup behind this build is migrated where it is
// staged, its copy taken first there, and its restore recorded on it, before
// anything of the data directory changes; once in place, the copy is kept with
// the store's other copies and named.
#[test]
fn a_backup_behind_this_build_is_migrated_and_recorded_before_it_is_put_in_place() {
    let machine = Machine::new();
    let backup = machine.path("backup");
    std::fs::create_dir_all(&backup).unwrap();
    std::fs::set_permissions(&backup, std::fs::Permissions::from_mode(0o700)).unwrap();
    let behind = oath_store::migration::target_version() - 1;
    {
        let connection = rusqlite::Connection::open(backup.join("state.db")).unwrap();
        let _: String = connection
            .query_row("PRAGMA journal_mode = DELETE", [], |row| row.get(0))
            .unwrap();
        connection
            .pragma_update(None, "foreign_keys", "ON")
            .unwrap();
        oath_store::migration::apply_schema_through(
            &connection,
            oath_store::migration::Schema::Operational,
            behind,
        )
        .unwrap();
        let at = oath_core::time::Timestamp::parse_rfc3339("2026-10-01T00:00:00Z")
            .unwrap()
            .to_rfc3339();
        connection
            .execute(
                "INSERT INTO events (id, stream_kind, stream_id, stream_seq, type, \
                 schema_version, occurred_at, recorded_at, payload, sensitivity) VALUES \
                 (?1, 'SYSTEM', 'system', 1, 'recovery.started', 1, ?2, ?2, '{}', 'NORMAL')",
                rusqlite::params![oath_core::ids::EventId::generate().to_string(), at],
            )
            .unwrap();
    }
    std::fs::write(
        backup.join("backup.toml"),
        format!(
            "format = 1\noath_version = \"0.4.10\"\ntaken_at = \"2026-10-01T00:00:00Z\"\n\
             left_out = []\n\n[[stores]]\nname = \"state\"\nfile = \"state.db\"\n\
             schema = {behind}\n\n[holds]\nartifacts = 0\nartifact_bytes = 0\n\
             restore_points = false\nrestore_contents = 0\nconfiguration = false\n\
             credentials = false\nkeyring_entries = 0\n"
        ),
    )
    .unwrap();

    let restored = machine.restore(&[&backup.display().to_string(), "--yes"], "");
    let stdout = String::from_utf8_lossy(&restored.stdout);
    assert!(
        restored.status.success(),
        "{stdout}{}",
        String::from_utf8_lossy(&restored.stderr)
    );
    let copies =
        oath_store::backup::migration_copies(&machine.data().join("backups"), "state").unwrap();
    assert_eq!(copies.len(), 1, "{copies:?}");
    assert_eq!(copies[0].from, behind);
    assert_eq!(
        oath_store::backup::version_of(&copies[0].path).unwrap(),
        behind,
        "the copy is the backup's store as it was"
    );
    assert!(
        stdout.contains(&format!(
            "migrated  the store moved from schema {behind} to {}; a copy at {behind} is at {}",
            behind + 1,
            copies[0].path.display()
        )),
        "{stdout}"
    );
    let events = ledger(&machine.data().join("state.db"));
    let Some(oath_core::event::DomainEvent::StoreRestored(record)) =
        events.last().map(|event| &event.payload)
    else {
        panic!("the restore recorded itself: {:?}", events.last());
    };
    assert_eq!(record.backup_schema, behind);
    assert_eq!(record.backup_oath_version, "0.4.10");
    assert!(
        !std::fs::read_dir(machine.data())
            .unwrap()
            .flatten()
            .any(|e| e.file_name().to_string_lossy().starts_with(".restore-")),
        "nothing staged is left"
    );
}

/// Write into the store at `database`, which no host holds, a process
/// `session`'s root agent started in the session's folder and no host
/// ended, its recorded sandbox mounting that folder with `access`.
fn a_process_left_in(
    database: &Path,
    session: &str,
    access: oath_core::sandbox::MountAccess,
) -> oath_core::ids::ProcessId {
    use oath_core::event::{DomainEvent, NewEvent, ProcessStarted, StreamRef};
    use oath_core::process::{CommandLine, Process, ProcessLifecycleClass, ProcessStatus};
    use oath_core::sandbox::{
        MountSource, NetworkPolicy, ResourceLimits, Sandbox, SandboxBackendKind, SandboxMount,
        SandboxSpec, SandboxStatus,
    };
    use oath_core::time::Clock as _;
    let session_id: oath_core::ids::SessionId = session.parse().unwrap();
    let db = std::sync::Arc::new(
        oath_store::Database::open(oath_store::DatabaseConfig::new(database)).unwrap(),
    );
    let clock = std::sync::Arc::new(oath_core::time::SystemClock);
    let writer = oath_store::EventWriter::new(std::sync::Arc::clone(&db), clock.clone(), 16);
    let reader = db.reader().unwrap();
    let found = oath_store::repository::session::get(&reader, session_id)
        .unwrap()
        .unwrap();
    let workspace = oath_store::repository::workspace::of_session(&reader, session_id)
        .unwrap()
        .expect("the session's folder");
    assert!(workspace.host_path.is_some(), "a folder on the host");
    drop(reader);
    let now = clock.now();
    let task_id = found.current_task_id.unwrap();
    let spec = SandboxSpec {
        given: None,
        shared_loopback: false,
        landlock: None,
        secrets: Vec::new(),
        mounts: vec![SandboxMount {
            target: "/workspace".into(),
            source: MountSource::Workspace,
            host_path: None,
            access,
        }],
        network: NetworkPolicy::Off,
        limits: ResourceLimits {
            tasks_max: None,
            cpu_weight: None,
            memory_max_bytes: None,
            memory_swap_max_bytes: None,
            max_processes: 64,
            max_open_files: 256,
            max_file_size_bytes: 1 << 20,
            core_dump_bytes: 0,
        },
        environment: vec!["PATH".into()],
        syscall_filter: None,
        path: Vec::new(),
        browser: None,
    };
    let sandbox = Sandbox {
        id: writer.ids().next(),
        backend: SandboxBackendKind::Bubblewrap,
        workspace_id: Some(workspace.id),
        task_id: Some(task_id),
        plugin_instance_id: None,
        spec_digest: oath_core::artifact::ContentDigest::new(
            oath_core::artifact::DigestAlgorithm::Blake3,
            vec![3; 32],
        )
        .unwrap(),
        spec,
        status: SandboxStatus::Active,
        created_at: now,
        ended_at: None,
    };
    let process = Process {
        id: writer.ids().next(),
        owner_agent_id: found.root_agent_id,
        task_id: Some(task_id),
        workspace_id: Some(workspace.id),
        plugin_instance_id: None,
        sandbox_id: sandbox.id,
        operation_id: None,
        command: CommandLine {
            program: "watch-tests".into(),
            args: Vec::new(),
        },
        lifecycle_class: ProcessLifecycleClass::Attached,
        supervisor_backend: None,
        supervisor_identity: None,
        status: ProcessStatus::Running,
        started_at: now,
        ended_at: None,
        stdout_artifact_id: None,
        stderr_artifact_id: None,
        exit_code: None,
        limit_reached: None,
        by_person: false,
        applied_syscall_filter: None,
    };
    let started = DomainEvent::ProcessStarted(ProcessStarted {
        process_id: process.id,
        sandbox_id: sandbox.id,
        backend: sandbox.backend,
        spec_digest: sandbox.spec_digest.clone(),
        command: process.command.clone(),
        lifecycle_class: process.lifecycle_class,
        operation_id: None,
        applied_syscall_filter: None,
    });
    let id = process.id;
    writer
        .commit(
            NewEvent::builder(StreamRef::task(task_id), now, started)
                .principal(found.principal_id)
                .session(session_id)
                .task(task_id)
                .agent(found.root_agent_id.unwrap())
                .workspace(workspace.id)
                .build(),
            vec![
                oath_store::StateMutation::InsertSandbox(Box::new(sandbox)),
                oath_store::StateMutation::InsertProcess(Box::new(process)),
            ],
        )
        .unwrap();
    id
}

// A backup holding a process its host left running, whose recorded sandbox
// could write the person's folder, is restored with that process a defect, said
// before any host starts: ending it, the next start walks that folder and sets
// aside every nested `.git`, `.oath` and repository its launch did not bind,
// what the person made there since the backup among them. The store is in
// place, and the command fails, naming where what it replaced is.
#[test]
fn a_restored_process_whose_ending_walks_its_folder_is_a_defect_said_before_any_host_starts() {
    let machine = Machine::new();
    let session = a_session(&machine, "a watcher in the folder");
    let process = a_process_left_in(
        &machine.data().join("state.db"),
        &session,
        oath_core::sandbox::MountAccess::ReadWrite,
    );
    let backup = machine.path("backup");
    machine.succeed(&["backup", &backup.display().to_string()]);

    let restored = machine.restore(&[&backup.display().to_string(), "--yes"], "");
    let said = String::from_utf8_lossy(&restored.stdout);
    let stderr = String::from_utf8_lossy(&restored.stderr);
    assert!(!restored.status.success(), "{said}");
    assert!(
        said.contains(&format!("defect       process_unended  process {process}")),
        "{said}"
    );
    assert!(
        said.contains(&format!("could write to {}", machine.repo()))
            && said.contains("every nested .git, .oath and repository in that folder")
            && said.contains(
                "what you made in that folder since the backup is among what is set aside"
            ),
        "{said}"
    );
    assert!(said.contains("1 defect(s)"), "{said}");
    assert!(
        stderr.contains("the restored store is in place and has 1 defect(s)")
            && stderr.contains(".replaced-"),
        "{stderr}"
    );
    assert!(
        ledger(&machine.data().join("state.db"))
            .iter()
            .any(|e| matches!(e.payload, oath_core::event::DomainEvent::StoreRestored(_))),
        "the backup is in place"
    );
}

// Converse: a process whose recorded sandbox had the folder read-only writes
// nothing there, so the next start ends it by its record alone, and the restore
// says so as information.
#[test]
fn a_restored_process_with_no_writable_folder_is_information() {
    let machine = Machine::new();
    let session = a_session(&machine, "a reader in the folder");
    let process = a_process_left_in(
        &machine.data().join("state.db"),
        &session,
        oath_core::sandbox::MountAccess::ReadOnly,
    );
    let backup = machine.path("backup");
    machine.succeed(&["backup", &backup.display().to_string()]);

    let restored = machine.restore(&[&backup.display().to_string(), "--yes"], "");
    let said = String::from_utf8_lossy(&restored.stdout);
    assert!(
        restored.status.success(),
        "{said}{}",
        String::from_utf8_lossy(&restored.stderr)
    );
    assert!(
        said.contains(&format!("information  process_unended  process {process}"))
            && said.contains("was never ended; recovery ends it lost")
            && said.contains("the next host's start settles it")
            && said.contains("no defects;"),
        "{said}"
    );
    assert!(!said.contains("set aside"), "{said}");
}

// A restore that fails after its renames, here on a keyring entry it cannot
// keep again, has said where what it replaced is as soon as it was moved, and
// its failure says so too.
#[test]
fn a_restore_that_fails_after_its_renames_says_where_what_it_replaced_is() {
    let machine = Machine::new();
    machine.credentials();
    machine.a_waiting_session();
    let backup = machine.path("backup");
    machine.succeed(&[
        "backup",
        &backup.display().to_string(),
        "--with-credentials",
    ]);
    // An entry the backup read from a keyring this machine cannot reach.
    let keyring = backup.join("credentials/keyring");
    std::fs::create_dir_all(&keyring).unwrap();
    std::fs::set_permissions(&keyring, std::fs::Permissions::from_mode(0o700)).unwrap();
    std::fs::write(keyring.join("anthropic"), "sk-ant-kept-elsewhere").unwrap();

    let failed = machine.restore(
        &[&backup.display().to_string(), "--with-credentials", "--yes"],
        "",
    );
    let said = String::from_utf8_lossy(&failed.stdout);
    let stderr = String::from_utf8_lossy(&failed.stderr);
    assert!(!failed.status.success(), "{said}");
    let replaced: Vec<PathBuf> = std::fs::read_dir(machine.dir.path())
        .unwrap()
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.to_string_lossy().contains(".replaced-"))
        .collect();
    assert_eq!(replaced.len(), 1, "{replaced:?}");
    let at = replaced[0].display().to_string();
    assert!(said.contains(&format!("moved to {at}")), "{said}");
    assert!(
        stderr.contains("1 credential(s) could not be restored")
            && stderr.contains(&format!("what it replaced is at {at}")),
        "{stderr}"
    );
}

// A backup behind this build whose staged migration fails, after its staging
// has passed, is refused with nothing of the data directory moved, no
// `store.restored` written anywhere it stays, the record of the host before as
// it was, and nothing staged left.
#[test]
fn a_restore_whose_staged_migration_fails_moves_nothing_and_records_nothing() {
    let machine = Machine::new();
    machine.a_waiting_session();
    let before = files(&machine.data());
    let record = std::fs::read(machine.data().join("host.lock")).unwrap();
    assert!(oath_daemon::HostRecord::read(&machine.data()).is_some());

    let backup = machine.path("backup");
    std::fs::create_dir_all(&backup).unwrap();
    std::fs::set_permissions(&backup, std::fs::Permissions::from_mode(0o700)).unwrap();
    let behind = oath_store::migration::target_version() - 1;
    {
        let connection = rusqlite::Connection::open(backup.join("state.db")).unwrap();
        let _: String = connection
            .query_row("PRAGMA journal_mode = DELETE", [], |row| row.get(0))
            .unwrap();
        oath_store::migration::apply_schema_through(
            &connection,
            oath_store::migration::Schema::Operational,
            behind,
        )
        .unwrap();
        // A table the next migration makes, or a column it adds, already
        // there: that migration fails where it is staged, once the staging
        // is whole.
        let next = oath_store::migration::Schema::Operational
            .migrations()
            .last()
            .unwrap()
            .sql;
        let made = next
            .split("CREATE TABLE ")
            .nth(1)
            .and_then(|rest| rest.split_whitespace().next())
            .map(|table| format!("CREATE TABLE {table} (x INTEGER)"));
        let added = || {
            let rest = next.split("ALTER TABLE ").nth(1)?;
            let mut words = rest.split_whitespace();
            let table = words.next()?;
            let column = rest
                .split("ADD COLUMN ")
                .nth(1)?
                .split_whitespace()
                .next()?;
            Some(format!("ALTER TABLE {table} ADD COLUMN {column} TEXT"))
        };
        let clash = made
            .or_else(added)
            .expect("the next migration makes a table or adds a column");
        connection.execute_batch(&clash).unwrap();
    }
    std::fs::write(
        backup.join("backup.toml"),
        format!(
            "format = 1\noath_version = \"0.4.10\"\ntaken_at = \"2026-10-01T00:00:00Z\"\n\
             left_out = []\n\n[[stores]]\nname = \"state\"\nfile = \"state.db\"\n\
             schema = {behind}\n\n[holds]\nartifacts = 0\nartifact_bytes = 0\n\
             restore_points = false\nrestore_contents = 0\nconfiguration = false\n\
             credentials = false\nkeyring_entries = 0\n"
        ),
    )
    .unwrap();

    let failed = machine.restore(&[&backup.display().to_string(), "--yes"], "");
    assert!(
        !failed.status.success(),
        "{}",
        String::from_utf8_lossy(&failed.stdout)
    );
    assert_eq!(
        files(&machine.data()),
        before,
        "the data directory as it was"
    );
    assert_eq!(
        std::fs::read(machine.data().join("host.lock")).unwrap(),
        record,
        "the record of the host before is kept"
    );
    assert!(
        !ledger(&machine.data().join("state.db"))
            .iter()
            .any(|e| matches!(e.payload, oath_core::event::DomainEvent::StoreRestored(_)))
    );
    assert!(!moved_aside(&machine));
    assert!(
        !std::fs::read_dir(machine.data())
            .unwrap()
            .flatten()
            .any(|e| e.file_name().to_string_lossy().starts_with(".restore-")),
        "nothing staged is left"
    );
}

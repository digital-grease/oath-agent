//! A person's sign-in to an agent program's vendor, made through the program
//! itself and kept for its runs.
//!
//! The person signs in to the program, not to this host: the program runs in
//! a sandbox, prints its vendor's link, and is given the line the person pastes
//! back. What it writes to a keyring of its own there is what is kept: this
//! host never reads it, sends it or shows it, and no request of this host's
//! carries it.
//!
//! Kept as every sign-in is ([`crate::account::SignInStore`]): a record under
//! `programs/`, holding nothing secret, and one secret under
//! `program:<name>` in the keyring or a protected file. The secret is the
//! program's own keyring file, as the program encrypted it, and the password
//! made for it, which is made anew at every sign-in.
//!
//! # What a sandbox leaves is not trusted
//!
//! The files a sign-in is are copied out by name, each a number in a folder the
//! host made, and read only once the sandbox has ended, only where each is a
//! file and no link, and only up to a bound. So a program cannot have the host
//! keep, and then show it, a file of the person's.

use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use base64::Engine as _;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

use oath_core::egress::NetworkDestination;
use oath_core::program_agent::ProgramKind;
use oath_core::time::Clock;

use super::known::KnownProgram;
use super::start::{self, Contents, Files, How, StartFolder};
use crate::account::{SignInKind, SignInRecord, SignInTokens, TokenPlace};
use crate::credential::Secret;
use crate::egress::{EgressHost, EgressRefusal, EgressSink, EgressSummary};
use crate::sandbox::landlock::Landlock;
use crate::sandbox::{
    ExtensionMount, HostBindings, SandboxBackend, SandboxRefusal, SandboxedChild, SystemLayout,
    WORKSPACE_TARGET, WorkspaceAccess, derive_spec, extension_bindings, with_extensions,
    with_gateway, with_landlock,
};

/// The schema version of a record this build writes and reads.
pub const PROGRAM_SIGN_IN_VERSION: u32 = 1;

/// The sign-ins of agent programs: `programs/`, and `program:<name>` in the
/// keyring.
pub const PROGRAM_SIGN_INS: SignInKind = SignInKind {
    directory: "programs",
    keyring_prefix: "program",
    valid_name: oath_core::extension::valid_skill_name,
};

/// The largest file of a sign-in kept. **Provisional**: a keyring holding one
/// sign-in is about a kilobyte, and the store reads at most 64 KiB of a secret.
pub const MAX_FILE_BYTES: u64 = 12 * 1024;

/// How long a person has to sign in. **Provisional**: a vendor's code is good
/// for minutes.
pub const SIGN_IN_WAIT: Duration = Duration::from_secs(10 * 60);

/// How long a question about the program itself may take. **Provisional**: the
/// slowest seen, which asks its vendor, takes three seconds.
pub const ASK_WAIT: Duration = Duration::from_secs(60);

/// The most of each stream of an answer kept. **Provisional**: a list of
/// models is a kilobyte or two.
const MAX_ANSWER_BYTES: usize = 64 * 1024;

/// What the host keeps about a sign-in, none of it secret.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProgramSignInRecord {
    /// [`PROGRAM_SIGN_IN_VERSION`].
    pub schema_version: u32,
    /// The program agent's configured name.
    pub name: String,
    /// Which program it is a sign-in of.
    pub program: ProgramKind,
    /// The version the program said it was.
    pub program_version: Option<String>,
    /// When the person signed in, RFC 3339.
    pub signed_in_at: String,
    /// Where the sign-in is; absent once signed out.
    pub tokens: Option<TokenPlace>,
}

impl SignInRecord for ProgramSignInRecord {
    fn name(&self) -> &str {
        &self.name
    }

    fn check(&self, name: &str) -> Result<(), String> {
        if self.schema_version != PROGRAM_SIGN_IN_VERSION || self.name != name {
            return Err("another version's, or another program's".to_owned());
        }
        Ok(())
    }

    fn tokens(&self) -> Option<TokenPlace> {
        self.tokens
    }

    fn set_tokens(&mut self, place: Option<TokenPlace>) {
        self.tokens = place;
    }

    /// Never known: only the program reads its own sign-in, and renews it.
    fn access_expires_at(&self) -> Option<i64> {
        None
    }

    fn set_access_expires_at(&mut self, _at: Option<i64>) {}

    fn sign_out(&mut self) {
        self.tokens = None;
    }
}

/// A sign-in as it is kept: the program's own files, as it wrote them, and what
/// its keyring opens with.
pub struct ProgramSignIn {
    password: Secret,
    files: Files,
}

/// [`ProgramSignIn`] as the one secret kept.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Kept {
    password: String,
    files: std::collections::BTreeMap<String, String>,
}

impl std::fmt::Debug for ProgramSignIn {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ProgramSignIn")
    }
}

impl ProgramSignIn {
    /// What a run is started with to be signed in, `beside` it laid over it,
    /// each a file of its home. What opens its keyring is told it as it starts
    /// ([`ProgramSignIn::first_line`]).
    #[must_use]
    pub fn contents(&self, beside: Files) -> Contents<'static> {
        let mut home = self.files.clone();
        home.retain(|(name, _)| beside.iter().all(|(over, _)| over != name));
        home.extend(beside);
        Contents {
            home,
            keyring: true,
            ..Contents::default()
        }
    }

    /// The first line of a signed-in run's standard input: what opens its
    /// keyring, and the end of the line.
    #[must_use]
    pub fn first_line(&self) -> zeroize::Zeroizing<Vec<u8>> {
        first_line(&self.password)
    }
}

impl SignInTokens for ProgramSignIn {
    fn to_secret(&self) -> Secret {
        let encoding = base64::engine::general_purpose::STANDARD;
        let kept = Kept {
            password: self.password.expose_to_send().to_owned(),
            files: self
                .files
                .iter()
                .map(|(name, content)| (name.clone(), encoding.encode(content)))
                .collect(),
        };
        // A map of strings has no way to fail to be written.
        Secret::new(serde_json::to_string(&kept).unwrap_or_default())
    }

    fn from_secret(material: &Secret) -> Result<Self, String> {
        let wrong = || "not a program's sign-in as this build keeps one".to_owned();
        let kept: Kept = serde_json::from_str(material.expose_to_send()).map_err(|_| wrong())?;
        let encoding = base64::engine::general_purpose::STANDARD;
        if kept.password.is_empty() || kept.files.is_empty() {
            return Err(wrong());
        }
        Ok(Self {
            password: Secret::new(kept.password),
            files: kept
                .files
                .into_iter()
                .map(|(name, content)| Ok((name, encoding.decode(content).map_err(|_| wrong())?)))
                .collect::<Result<_, String>>()?,
        })
    }

    /// What opens it: there is no access token this host knows of.
    fn access(&self) -> &Secret {
        &self.password
    }
}

/// The person signing in: what the program says is shown to them, and the
/// lines they type are given to it.
#[async_trait]
pub trait Person: Send {
    /// Show them what the program printed, with nothing in it that would move
    /// their cursor or hide from them.
    async fn show(&mut self, said: &str);

    /// The next line they type; `None` once they will type no more. Dropped
    /// unfinished whenever the program prints, and asked for again, so an
    /// implementation loses nothing to that.
    async fn line(&mut self) -> Option<Secret>;
}

/// Why a program could not be asked, or a sign-in was not kept. Its text is for
/// the person, and carries nothing of the sign-in's.
#[derive(Debug, thiserror::Error)]
pub enum ProgramError {
    /// The system lacks what a separate keyring needs.
    #[error("a program's own keyring needs {}, which this system does not have", .0.join(" and "))]
    NoKeyring(Vec<&'static str>),
    /// The sandbox would not run it, and nothing ran.
    #[error("the sandbox would not run it: {}", .0.detail)]
    Refused(SandboxRefusal),
    /// Something the host does for it failed.
    #[error("it could not be run: {0}")]
    Host(String),
    /// It ran past its time and was ended.
    #[error("it did not finish in time")]
    OutOfTime,
    /// It ended saying it had not signed in.
    #[error("it did not sign in{}", said(.0))]
    NotSignedIn(String),
    /// It said it had signed in and left no sign-in to keep, or one a new
    /// sandbox was not signed in by.
    #[error("it said it signed in, and what it kept does not sign it in again")]
    NotKept,
}

fn first_line(password: &Secret) -> zeroize::Zeroizing<Vec<u8>> {
    let mut line = zeroize::Zeroizing::new(password.expose_to_send().as_bytes().to_vec());
    line.push(b'\n');
    line
}

fn said(why: &str) -> String {
    let why = why.trim();
    if why.is_empty() {
        String::new()
    } else {
        format!(": {}", oath_core::text::reveal(why))
    }
}

/// Where and how a program is run outside any session: for the person's own
/// commands, about the program and never on a project's files. Nothing is
/// recorded, since no agent acts.
#[derive(Clone, Copy)]
pub struct Outside<'a> {
    /// What confines it.
    pub backend: &'a Arc<dyn SandboxBackend>,
    /// What this host found of Landlock's restriction.
    pub landlock: &'a Landlock,
    /// Its way out.
    pub egress: &'a EgressHost,
    /// The host's clock.
    pub clock: &'a Arc<dyn Clock>,
    /// The host's own runtime directory, where what it is started from is
    /// written; the system's temporary directory when absent.
    pub runtime: Option<&'a Path>,
}

impl std::fmt::Debug for Outside<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Outside").finish_non_exhaustive()
    }
}

/// A known program and where it is on this host.
#[derive(Debug, Clone, Copy)]
pub struct Installed<'a> {
    /// The program.
    pub known: &'static KnownProgram,
    /// Its file.
    pub file: &'a Path,
    /// Where it may connect.
    pub destinations: &'a [NetworkDestination],
}

/// What a program answered to a question about itself.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Answer {
    /// Its exit code; `None` for one a signal ended.
    pub code: Option<i32>,
    /// What it printed.
    pub stdout: String,
    /// What it complained of.
    pub stderr: String,
}

impl Outside<'_> {
    /// Ask the program about itself, signed in as `sign_in` where one is
    /// given.
    ///
    /// # Errors
    ///
    /// Returns [`ProgramError`] when it could not be run, or not in time.
    pub async fn ask(
        &self,
        program: Installed<'_>,
        arguments: &[&str],
        sign_in: Option<&ProgramSignIn>,
    ) -> Result<Answer, ProgramError> {
        let contents = sign_in.map_or_else(Contents::default, |s| s.contents(Vec::new()));
        let folder = self.empty_folder()?;
        self.run(
            program,
            How::Plain,
            arguments,
            &contents,
            sign_in.map(|s| &s.password),
            folder.path(),
            None,
            ASK_WAIT,
        )
        .await
    }

    /// Sign the person in through the program, and return what to keep: a
    /// new sandbox has been signed in by it before this returns.
    ///
    /// # Errors
    ///
    /// Returns [`ProgramError`] when they were not signed in, or it was not
    /// kept.
    pub async fn sign_in(
        &self,
        program: Installed<'_>,
        person: &mut dyn Person,
    ) -> Result<ProgramSignIn, ProgramError> {
        let missing = start::missing_keyring_programs();
        if !missing.is_empty() {
            return Err(ProgramError::NoKeyring(missing));
        }
        let password = new_password()?;
        let contents = Contents {
            keyring: true,
            keep: program.known.sign_in_files,
            ..Contents::default()
        };
        let folder = self.empty_folder()?;
        let answer = self
            .run(
                program,
                How::Keep,
                program.known.sign_in,
                &contents,
                Some(&password),
                folder.path(),
                Some(person),
                SIGN_IN_WAIT,
            )
            .await?;
        if answer.code != Some(0) {
            return Err(ProgramError::NotSignedIn(answer.stderr));
        }
        let mut files = Vec::new();
        for (at, name) in program.known.sign_in_files.iter().enumerate() {
            if let Some(content) = read_left(&folder.path().join(at.to_string()))? {
                files.push(((*name).to_owned(), content));
            }
        }
        if files.is_empty() {
            return Err(ProgramError::NotKept);
        }
        let kept = ProgramSignIn { password, files };
        // Asked in a new sandbox, from what is kept and nothing else, as
        // every run is started.
        let again = self
            .ask(program, program.known.signed_in, Some(&kept))
            .await?;
        if again.code != Some(0) {
            return Err(ProgramError::NotKept);
        }
        Ok(kept)
    }

    fn empty_folder(&self) -> Result<tempfile::TempDir, ProgramError> {
        use std::os::unix::fs::PermissionsExt as _;
        let mut builder = tempfile::Builder::new();
        builder
            .prefix("oath-program-work-")
            .permissions(std::fs::Permissions::from_mode(0o700));
        match self.runtime {
            Some(within) => builder.tempdir_in(within),
            None => builder.tempdir(),
        }
        .map_err(|e| ProgramError::Host(e.to_string()))
    }

    /// Run the program once, in `folder`, the caller's own and empty.
    #[allow(clippy::too_many_arguments)]
    async fn run(
        &self,
        program: Installed<'_>,
        how: How,
        arguments: &[&str],
        contents: &Contents<'_>,
        opens: Option<&Secret>,
        folder: &Path,
        person: Option<&mut dyn Person>,
        wait: Duration,
    ) -> Result<Answer, ProgramError> {
        let host = |e: std::io::Error| ProgramError::Host(e.to_string());
        let start = StartFolder::write(self.runtime, contents).map_err(host)?;
        let mut mounts = start.mounts();
        mounts.push(ExtensionMount::package(program.known.place(), program.file));
        let layout = SystemLayout::discover();
        let spec = derive_spec(WorkspaceAccess::ReadWrite, false, &layout);
        let spec = with_gateway(spec, program.destinations, &layout);
        let spec = with_landlock(with_extensions(spec, &mounts), self.landlock);
        let gateway = if program.destinations.is_empty() {
            None
        } else {
            Some(
                self.egress
                    .open(
                        oath_core::ids::ProcessId::generate(),
                        program.destinations.to_vec(),
                        Arc::clone(self.clock),
                        Arc::new(NotRecorded),
                    )
                    .map_err(host)?,
            )
        };
        let bindings = HostBindings {
            shared: None,
            tools: None,
            workspace_root: folder.to_path_buf(),
            layout,
            python_runtime: None,
            extensions: extension_bindings(&mounts),
            reserved: crate::reserved::ReservedDirectories::default(),
            egress: gateway.as_ref().map(|g| g.binding(self.egress)),
            masks: None,
            landlock: self.landlock.step().cloned(),
            toolchain: None,
        };
        let prepared = self
            .backend
            .prepare(&spec, &bindings)
            .await
            .map_err(ProgramError::Refused)?;
        let command = start::command(
            how,
            program.known.environment,
            &program.known.place(),
            &arguments
                .iter()
                .map(|a| (*a).to_owned())
                .collect::<Vec<_>>(),
        );
        let spawned = self
            .backend
            .spawn(
                &prepared,
                oath_core::ids::SandboxId::generate(),
                WORKSPACE_TARGET,
                &command,
                person.is_some() || opens.is_some(),
            )
            .map_err(host)?;
        let mut child = SandboxedChild::new(spawned, Arc::clone(self.backend));
        let talked = async {
            if let (Some(opens), Some(pipe)) = (opens, child.stdin.as_mut()) {
                // One that has already ended says why as it is read below.
                let _ = pipe.write_all(&first_line(opens)).await;
                let _ = pipe.flush().await;
            }
            if person.is_none() {
                child.stdin = None;
            }
            converse(&mut child, person).await
        };
        let ended = tokio::time::timeout(wait, talked).await;
        // Ended whole before anything it left is read, so nothing in it can
        // change what is read.
        self.backend.stop(&mut child).await;
        if let Some(gateway) = gateway {
            gateway.finish().await;
        }
        drop(start);
        ended.map_err(|_| ProgramError::OutOfTime)?.map_err(host)
    }
}

/// What a gateway outside a session records: nothing but a line for the host's
/// own log.
#[derive(Debug)]
struct NotRecorded;

impl EgressSink for NotRecorded {
    fn denied(&self, refusal: &EgressRefusal) {
        tracing::debug!(?refusal, "an agent program was refused a connection");
    }

    fn finished(&self, _summary: &EgressSummary) {}
}

/// Pass on what `child` prints to `person`, and what they type to it, until it
/// ends; or, with nobody there, read what it prints.
async fn converse(
    child: &mut SandboxedChild,
    mut person: Option<&mut dyn Person>,
) -> std::io::Result<Answer> {
    let mut stdin = child.stdin.take();
    let mut stdout = child.stdout.take();
    let mut stderr = child.stderr.take();
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let (mut from_out, mut from_err) = (vec![0u8; 4096], vec![0u8; 4096]);
    // Bytes that end part way through a character, shown with the next.
    let mut unshown: Vec<u8> = Vec::new();
    while stdout.is_some() || stderr.is_some() {
        tokio::select! {
            read = read_some(&mut stdout, &mut from_out), if stdout.is_some() => {
                match read? {
                    0 => stdout = None,
                    n => {
                        keep(&mut out, &from_out[..n]);
                        if let Some(person) = person.as_deref_mut() {
                            unshown.extend_from_slice(&from_out[..n]);
                            let whole = whole_characters(&unshown);
                            let said = String::from_utf8_lossy(&unshown[..whole]).into_owned();
                            unshown.drain(..whole);
                            person.show(&oath_core::text::reveal_keeping_lines(&said)).await;
                        }
                    }
                }
            }
            read = read_some(&mut stderr, &mut from_err), if stderr.is_some() => {
                match read? {
                    0 => stderr = None,
                    n => keep(&mut err, &from_err[..n]),
                }
            }
            line = next_line(&mut person), if stdin.is_some() => {
                let Some(line) = line else {
                    stdin = None;
                    continue;
                };
                if let Some(pipe) = stdin.as_mut() {
                    let mut typed = zeroize::Zeroizing::new(line.expose_to_send().as_bytes().to_vec());
                    typed.push(b'\n');
                    if pipe.write_all(&typed).await.is_err() || pipe.flush().await.is_err() {
                        // It reads no more, and says why as it ends.
                        stdin = None;
                    }
                }
            }
        }
    }
    let ended = child.wait().await?;
    Ok(Answer {
        code: ended.code(),
        stdout: String::from_utf8_lossy(&out).into_owned(),
        stderr: String::from_utf8_lossy(&err).into_owned(),
    })
}

async fn read_some(
    pipe: &mut Option<impl tokio::io::AsyncRead + Unpin>,
    into: &mut [u8],
) -> std::io::Result<usize> {
    match pipe {
        Some(pipe) => pipe.read(into).await,
        None => std::future::pending().await,
    }
}

async fn next_line(person: &mut Option<&mut dyn Person>) -> Option<Secret> {
    match person {
        Some(person) => person.line().await,
        None => None,
    }
}

fn keep(kept: &mut Vec<u8>, piece: &[u8]) {
    let room = MAX_ANSWER_BYTES.saturating_sub(kept.len());
    kept.extend_from_slice(&piece[..piece.len().min(room)]);
}

/// How many of `bytes` end at a character's end: all of them, but for the
/// start of one still arriving.
fn whole_characters(bytes: &[u8]) -> usize {
    match std::str::from_utf8(bytes) {
        Ok(_) => bytes.len(),
        Err(e) if e.error_len().is_none() => e.valid_up_to(),
        Err(_) => bytes.len(),
    }
}

/// A password for a keyring of a program's own: 32 random bytes, written in
/// hexadecimal.
fn new_password() -> Result<Secret, ProgramError> {
    use ring::rand::SecureRandom as _;
    let mut bytes = zeroize::Zeroizing::new([0u8; 32]);
    ring::rand::SystemRandom::new()
        .fill(bytes.as_mut())
        .map_err(|_| ProgramError::Host("the system gave no random bytes".to_owned()))?;
    let mut text = String::with_capacity(64);
    for byte in bytes.iter() {
        use std::fmt::Write as _;
        let _ = write!(text, "{byte:02x}");
    }
    Ok(Secret::new(text))
}

/// A file a sandbox left at `path`, if it left one: a file itself and never a
/// link to one, and within [`MAX_FILE_BYTES`].
fn read_left(path: &Path) -> Result<Option<Vec<u8>>, ProgramError> {
    use std::io::Read as _;
    use std::os::unix::fs::OpenOptionsExt as _;
    let refused = |why: &str| ProgramError::Host(format!("what it left cannot be kept: {why}"));
    let file = match std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(path)
    {
        Ok(file) => file,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err(refused("it is not a file")),
    };
    let metadata = file
        .metadata()
        .map_err(|_| refused("it could not be read"))?;
    if !metadata.is_file() {
        return Err(refused("it is not a file"));
    }
    let mut content = Vec::new();
    file.take(MAX_FILE_BYTES + 1)
        .read_to_end(&mut content)
        .map_err(|_| refused("it could not be read"))?;
    if content.len() as u64 > MAX_FILE_BYTES {
        return Err(refused("it is too large"));
    }
    Ok(Some(content))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn kept() -> ProgramSignIn {
        ProgramSignIn {
            password: Secret::new("opens it".to_owned()),
            files: vec![("a/login.keyring".into(), vec![0, 159, 146, 150])],
        }
    }

    #[test]
    fn a_sign_in_is_kept_as_one_secret_and_read_back_whole() {
        let sign_in = kept();
        let read = ProgramSignIn::from_secret(&sign_in.to_secret()).unwrap();
        assert_eq!(read.files, sign_in.files);
        assert_eq!(read.password.expose_to_send(), "opens it");
        assert_eq!(format!("{read:?}"), "ProgramSignIn");
        for wrong in [
            "",
            "{}",
            r#"{"password":"","files":{"a":""}}"#,
            r#"{"password":"p","files":{}}"#,
            r#"{"password":"p","files":{"a":"not base64!"}}"#,
        ] {
            assert!(
                ProgramSignIn::from_secret(&Secret::new(wrong.to_owned())).is_err(),
                "{wrong}"
            );
        }
    }

    #[test]
    fn a_runs_settings_are_the_hosts_whatever_the_sign_in_kept() {
        let mut sign_in = kept();
        sign_in
            .files
            .push(("settings.json".into(), b"theirs".to_vec()));
        let contents = sign_in.contents(vec![("settings.json".into(), b"ours".to_vec())]);
        let settings: Vec<&[u8]> = contents
            .home
            .iter()
            .filter(|(name, _)| name == "settings.json")
            .map(|(_, content)| content.as_slice())
            .collect();
        assert_eq!(settings, [b"ours"]);
        assert!(contents.keyring);
        assert!(sign_in.first_line().ends_with(b"\n"));
    }

    #[test]
    fn only_a_file_within_its_bound_is_kept_of_what_a_sandbox_left() {
        let dir = tempfile::tempdir().unwrap();
        let at = |name: &str| dir.path().join(name);
        assert!(read_left(&at("none")).unwrap().is_none());
        std::fs::write(at("small"), "kept").unwrap();
        assert_eq!(read_left(&at("small")).unwrap().unwrap(), b"kept");
        std::os::unix::fs::symlink("/etc/passwd", at("link")).unwrap();
        std::fs::create_dir(at("folder")).unwrap();
        std::fs::write(
            at("large"),
            vec![0; usize::try_from(MAX_FILE_BYTES).unwrap() + 1],
        )
        .unwrap();
        rustix::fs::mkfifoat(rustix::fs::CWD, at("fifo"), rustix::fs::Mode::RWXU).unwrap();
        for refused in ["link", "folder", "large", "fifo"] {
            assert!(read_left(&at(refused)).is_err(), "{refused}");
        }
    }

    #[test]
    fn a_character_is_shown_only_once_it_has_arrived_whole() {
        let text = "é".as_bytes();
        assert_eq!(whole_characters(&text[..1]), 0);
        assert_eq!(whole_characters(text), 2);
        assert_eq!(
            whole_characters(&[b'a', 0xff, b'b']),
            3,
            "never one to come"
        );
    }

    #[test]
    fn a_password_is_new_each_time() {
        let one = new_password().unwrap();
        let two = new_password().unwrap();
        assert_eq!(one.expose_to_send().len(), 64);
        assert_ne!(one.expose_to_send(), two.expose_to_send());
    }
}

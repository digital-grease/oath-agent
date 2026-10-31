//! Signed-in accounts the host keeps, for a ChatGPT plan.
//!
//! An account is two things kept apart. Its **record**, in the host's state
//! directory, holds nothing secret: whose account it is, the client it was
//! issued, the host it was registered from, its scopes, when its access
//! expires, and where its tokens are. Its **tokens**, the ID, access and
//! refresh tokens together, are one secret in the Secret Service keyring,
//! or, where no keyring can be reached, a protected file beside the record.
//!
//! Every file here is the person's alone: created `0600` in a `0700`
//! directory, written whole to a temporary file and renamed into place, and
//! refused, never read, when it is a link, another user's, or readable by
//! anyone else. Renewing an account's access is serialized across processes
//! by a lock on the account ([`AccountStore::lock`]), so a rotated refresh
//! token is never spent twice.
//!
//! This crate keeps accounts and does not speak OpenAI's protocol, which is
//! `oath_inference::chatgpt`'s; the runtime joins the two.

use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::credential::{Keyring, Secret};

/// The keyring service an account's tokens are kept under, the one API keys
/// are read from.
pub const KEYRING_SERVICE: &str = "oath";

/// The schema version of an account record this build writes and reads.
pub const RECORD_VERSION: u32 = 1;

/// The largest record or token file read. **Provisional**: a record is a
/// few hundred bytes, and three tokens a few kilobytes.
pub const MAX_FILE_BYTES: u64 = 64 * 1024;

/// How long [`AccountStore::lock`] waits for another process's renewal.
/// **Provisional**: a renewal is one call to the issuer, bounded by its own
/// thirty seconds.
pub const LOCK_WAIT: Duration = Duration::from_secs(45);

/// The keyring account an account's tokens are kept under.
#[must_use]
pub fn keyring_account(account: &str) -> String {
    format!("chatgpt:{account}")
}

/// Whether `name` is an account's name: lowercase letters, digits and single
/// hyphens, as a skill's is, so it is safe as a file name.
#[must_use]
pub fn valid_account_name(name: &str) -> bool {
    oath_core::extension::valid_skill_name(name)
}

/// Why an account could not be kept or read. Never carries material.
#[derive(Debug, thiserror::Error)]
pub enum AccountError {
    /// The name is not an account's name.
    #[error("{0:?} is not an account's name: lowercase letters, digits and single hyphens")]
    BadName(String),
    /// No such account is kept.
    #[error("no account named {0} is signed in here")]
    Unknown(String),
    /// The account is kept but signed out.
    #[error("account {0} is signed out; sign in with `oath model login --account {0}`")]
    SignedOut(String),
    /// A file or directory is not the person's alone.
    #[error("{} is not the person's alone ({}); it is not read", .0.display(), .1)]
    Unsafe(PathBuf, &'static str),
    /// A file could not be read or written.
    #[error("{} could not be used: {}", .0.display(), .1)]
    Io(PathBuf, std::io::Error),
    /// A file is not what this build writes.
    #[error("{} is not an account this build reads: {}", .0.display(), .1)]
    Malformed(PathBuf, String),
    /// The keyring could not be used.
    #[error("the keyring could not be used: {0}")]
    Keyring(String),
    /// Another process held the account's lock too long.
    #[error("another process is renewing account {0}; try again")]
    Busy(String),
    /// No state directory could be found.
    #[error("no state directory: neither XDG_STATE_HOME nor HOME is set")]
    NoStateDirectory,
}

/// Where an account's tokens are kept.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum TokenPlace {
    /// The Secret Service keyring.
    Keyring,
    /// A protected file beside the record, where no keyring can be reached.
    File,
}

/// What the host keeps about an account, none of it secret.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AccountRecord {
    /// [`RECORD_VERSION`].
    pub schema_version: u32,
    /// The account's name, as `oath model login` gave it.
    pub account: String,
    /// The issuer that signed its ID token.
    pub issuer: String,
    /// The validated subject: who the account is.
    pub subject: String,
    /// The email its ID token named, if any.
    pub email: Option<String>,
    /// The client the issuer registered for it.
    pub client_id: String,
    /// The host identity it was registered or signed in from.
    pub ext_agent_host_id: String,
    /// The scopes granted at its last sign-in or renewal.
    pub scopes: Vec<String>,
    /// When its access token expires, in Unix seconds; absent signed out.
    pub access_expires_at: Option<i64>,
    /// The earliest time, in Unix seconds, the issuer will renew it.
    pub earliest_refresh_at: Option<i64>,
    /// When it was last written, RFC 3339.
    pub saved_at: String,
    /// Where its tokens are; absent while it is signed out.
    pub tokens: Option<TokenPlace>,
}

/// An account's tokens, kept together as one secret.
pub struct AccountTokens {
    /// The ID token, kept as OpenAI's record form keeps it; never sent.
    pub id_token: Option<Secret>,
    /// The access token.
    pub access: Secret,
    /// The rotating refresh token.
    pub refresh: Option<Secret>,
}

impl std::fmt::Debug for AccountTokens {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AccountTokens").finish_non_exhaustive()
    }
}

impl AccountTokens {
    fn to_secret(&self) -> Secret {
        let value = serde_json::json!({
            "id_token": self.id_token.as_ref().map(Secret::expose_to_send),
            "access_token": self.access.expose_to_send(),
            "refresh_token": self.refresh.as_ref().map(Secret::expose_to_send),
        });
        Secret::new(value.to_string())
    }

    fn from_secret(material: &Secret) -> Result<Self, String> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Stored {
            id_token: Option<String>,
            access_token: String,
            refresh_token: Option<String>,
        }
        let stored: Stored = serde_json::from_str(material.expose_to_send())
            .map_err(|_| "not this build's tokens".to_owned())?;
        if stored.access_token.is_empty() {
            return Err("an empty access token".to_owned());
        }
        Ok(Self {
            id_token: stored.id_token.map(Secret::new),
            access: Secret::new(stored.access_token),
            refresh: stored.refresh_token.map(Secret::new),
        })
    }
}

/// A keyring an account's tokens can be written to as well as read.
pub trait AccountKeyring: Keyring {
    /// Keep `material` for `service` and `account`, replacing any.
    ///
    /// # Errors
    ///
    /// The keyring's own account of why it could not.
    fn set(&self, service: &str, account: &str, material: &Secret) -> Result<(), String>;

    /// Remove the entry for `service` and `account`; none is not an error.
    ///
    /// # Errors
    ///
    /// The keyring's own account of why it could not.
    fn delete(&self, service: &str, account: &str) -> Result<(), String>;
}

impl AccountKeyring for crate::credential::SecretServiceKeyring {
    fn set(&self, service: &str, account: &str, material: &Secret) -> Result<(), String> {
        self.entry(service, account)?
            .set_password(material.expose_to_send())
            .map_err(|e| e.to_string())
    }

    fn delete(&self, service: &str, account: &str) -> Result<(), String> {
        match self.entry(service, account)?.delete_credential() {
            Ok(()) | Err(keyring_core::Error::NoEntry) => Ok(()),
            Err(error) => Err(error.to_string()),
        }
    }
}

/// The host's state directory: per machine, unlike a configuration
/// directory a person may copy between machines.
#[derive(Debug, Clone)]
pub struct StateDirectory {
    root: PathBuf,
}

impl StateDirectory {
    /// `$XDG_STATE_HOME/oath`, or `~/.local/state/oath`.
    ///
    /// # Errors
    ///
    /// Returns [`AccountError::NoStateDirectory`] when neither is set.
    pub fn host() -> Result<Self, AccountError> {
        let base = std::env::var_os("XDG_STATE_HOME")
            .map(PathBuf::from)
            .filter(|p| p.is_absolute())
            .or_else(|| {
                std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".local").join("state"))
            })
            .ok_or(AccountError::NoStateDirectory)?;
        Ok(Self::at(base.join("oath")))
    }

    /// The state directory at `root`.
    #[must_use]
    pub fn at(root: impl Into<PathBuf>) -> Self {
        Self { root: root.into() }
    }

    /// Its path.
    #[must_use]
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// The host's identity, made by `make` the first time and kept.
    ///
    /// # Errors
    ///
    /// Returns [`AccountError`] when the directory or the file is not the
    /// person's alone, or cannot be read or written.
    pub fn host_id<E: std::fmt::Display>(
        &self,
        make: impl FnOnce() -> Result<String, E>,
    ) -> Result<String, AccountError> {
        private_dir(&self.root)?;
        let path = self.root.join("host-id");
        if let Some(text) = read_private(&path)? {
            let id = text.trim().to_owned();
            if id.is_empty() || id.len() > 256 || !id.is_ascii() {
                return Err(AccountError::Malformed(
                    path,
                    "not a host identity".to_owned(),
                ));
            }
            return Ok(id);
        }
        let id = make().map_err(|e| AccountError::Malformed(path.clone(), e.to_string()))?;
        write_private(&path, format!("{id}\n").as_bytes())?;
        Ok(id)
    }
}

/// The accounts in a state directory.
#[derive(Clone)]
pub struct AccountStore {
    state: StateDirectory,
    keyring: Arc<dyn AccountKeyring>,
}

impl std::fmt::Debug for AccountStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AccountStore")
            .field("state", &self.state)
            .finish_non_exhaustive()
    }
}

impl AccountStore {
    /// The accounts in `state`, their tokens in `keyring` where kept there.
    #[must_use]
    pub fn new(state: StateDirectory, keyring: Arc<dyn AccountKeyring>) -> Self {
        Self { state, keyring }
    }

    /// The host's own: its state directory and the Secret Service.
    ///
    /// # Errors
    ///
    /// Returns [`AccountError::NoStateDirectory`] when none can be found.
    pub fn host() -> Result<Self, AccountError> {
        Ok(Self::new(
            StateDirectory::host()?,
            Arc::new(crate::credential::SecretServiceKeyring::new()),
        ))
    }

    /// Its state directory.
    #[must_use]
    pub const fn state(&self) -> &StateDirectory {
        &self.state
    }

    fn dir(&self) -> PathBuf {
        self.state.root.join("accounts")
    }

    fn record_path(&self, account: &str) -> Result<PathBuf, AccountError> {
        if !valid_account_name(account) {
            return Err(AccountError::BadName(account.to_owned()));
        }
        Ok(self.dir().join(format!("{account}.json")))
    }

    fn tokens_path(&self, account: &str) -> PathBuf {
        self.dir().join(format!("{account}.tokens.json"))
    }

    /// Every account kept, by name.
    ///
    /// # Errors
    ///
    /// Returns [`AccountError`] for a directory or record that is not the
    /// person's alone or cannot be read.
    pub fn list(&self) -> Result<Vec<AccountRecord>, AccountError> {
        let dir = self.dir();
        if !dir.exists() {
            return Ok(Vec::new());
        }
        accounts_dir(&dir)?;
        let mut names: Vec<String> = std::fs::read_dir(&dir)
            .map_err(|e| AccountError::Io(dir.clone(), e))?
            .filter_map(Result::ok)
            .filter_map(|e| e.file_name().into_string().ok())
            .filter_map(|n| n.strip_suffix(".json").map(str::to_owned))
            .filter(|n| valid_account_name(n))
            .collect();
        names.sort();
        let mut out = Vec::new();
        for name in names {
            if let Some(record) = self.read(&name)? {
                out.push(record);
            }
        }
        Ok(out)
    }

    /// The record of `account`, if it is kept.
    ///
    /// # Errors
    ///
    /// Returns [`AccountError`] for a bad name, or a record that is not the
    /// person's alone, cannot be read, or is not this build's.
    pub fn read(&self, account: &str) -> Result<Option<AccountRecord>, AccountError> {
        let path = self.record_path(account)?;
        if self.dir().exists() {
            accounts_dir(&self.dir())?;
        }
        let Some(text) = read_private(&path)? else {
            return Ok(None);
        };
        let record: AccountRecord = serde_json::from_str(&text)
            .map_err(|e| AccountError::Malformed(path.clone(), e.to_string()))?;
        if record.schema_version != RECORD_VERSION || record.account != account {
            return Err(AccountError::Malformed(
                path,
                "another version's, or another account's".to_owned(),
            ));
        }
        Ok(Some(record))
    }

    /// The tokens of `record`.
    ///
    /// # Errors
    ///
    /// Returns [`AccountError::SignedOut`] for an account with none, and
    /// [`AccountError`] when they cannot be read.
    pub fn tokens(&self, record: &AccountRecord) -> Result<AccountTokens, AccountError> {
        let signed_out = || AccountError::SignedOut(record.account.clone());
        let material = match record.tokens.ok_or_else(signed_out)? {
            TokenPlace::Keyring => self
                .keyring
                .get(KEYRING_SERVICE, &keyring_account(&record.account))
                .map_err(AccountError::Keyring)?
                .ok_or_else(signed_out)?,
            TokenPlace::File => {
                let path = self.tokens_path(&record.account);
                Secret::new(read_private(&path)?.ok_or_else(signed_out)?)
            }
        };
        AccountTokens::from_secret(&material)
            .map_err(|why| AccountError::Malformed(self.tokens_path(&record.account), why))
    }

    /// Keep `record` and its `tokens`, the tokens first, so a record never
    /// names tokens that were not written. The record says where they go.
    ///
    /// # Errors
    ///
    /// Returns [`AccountError`] when either cannot be written.
    pub fn save(&self, record: &AccountRecord, tokens: &AccountTokens) -> Result<(), AccountError> {
        let path = self.record_path(&record.account)?;
        private_dir(&self.state.root)?;
        accounts_dir(&self.dir())?;
        let material = tokens.to_secret();
        let before = self
            .read(&record.account)
            .ok()
            .flatten()
            .and_then(|r| r.tokens);
        match record.tokens {
            Some(TokenPlace::Keyring) => {
                self.keyring
                    .set(
                        KEYRING_SERVICE,
                        &keyring_account(&record.account),
                        &material,
                    )
                    .map_err(AccountError::Keyring)?;
                // A file left from an earlier keyring-less sign-in goes.
                remove_if_present(&self.tokens_path(&record.account))?;
            }
            Some(TokenPlace::File) => {
                write_private(
                    &self.tokens_path(&record.account),
                    material.expose_to_send().as_bytes(),
                )?;
                // The entry this account kept in the keyring before goes,
                // where the keyring can be reached at all. One it never
                // kept there is never touched.
                if before == Some(TokenPlace::Keyring) {
                    self.forget_keyring_entry(&record.account);
                }
            }
            None => {
                return Err(AccountError::Malformed(
                    path,
                    "a record saved with tokens says where they are".to_owned(),
                ));
            }
        }
        let text = serde_json::to_string_pretty(record)
            .map_err(|e| AccountError::Malformed(path.clone(), e.to_string()))?;
        write_private(&path, text.as_bytes())
    }

    /// Keep `record`, first trying `place` for its tokens and falling back
    /// to the file when the keyring cannot be used. Returns where they went.
    ///
    /// # Errors
    ///
    /// Returns [`AccountError`] when neither can be written.
    pub fn save_anywhere(
        &self,
        record: &mut AccountRecord,
        tokens: &AccountTokens,
        place: TokenPlace,
    ) -> Result<TokenPlace, AccountError> {
        record.tokens = Some(place);
        match self.save(record, tokens) {
            Err(AccountError::Keyring(detail)) if place == TokenPlace::Keyring => {
                tracing::info!(account = %record.account, %detail,
                    "the keyring could not keep the account's tokens; keeping them in a protected file");
                record.tokens = Some(TokenPlace::File);
                self.save(record, tokens)?;
                Ok(TokenPlace::File)
            }
            other => other.map(|()| place),
        }
    }

    /// Forget `account`'s tokens, wherever they are, and keep its record,
    /// its client and its identity, for a later sign-in.
    ///
    /// # Errors
    ///
    /// Returns [`AccountError`] when they cannot be removed.
    pub fn sign_out(&self, account: &str) -> Result<(), AccountError> {
        let Some(mut record) = self.read(account)? else {
            return Err(AccountError::Unknown(account.to_owned()));
        };
        // Only where its record says its tokens are: an account kept in a
        // file never touches a keyring. One moved from the keyring to a
        // file had its entry removed when it moved (`save`).
        if record.tokens == Some(TokenPlace::Keyring) {
            self.keyring
                .delete(KEYRING_SERVICE, &keyring_account(account))
                .map_err(AccountError::Keyring)?;
        }
        remove_if_present(&self.tokens_path(account))?;
        record.tokens = None;
        record.access_expires_at = None;
        record.earliest_refresh_at = None;
        let path = self.record_path(account)?;
        let text = serde_json::to_string_pretty(&record)
            .map_err(|e| AccountError::Malformed(path.clone(), e.to_string()))?;
        write_private(&path, text.as_bytes())
    }

    /// Forget `account` whole: its tokens, wherever they are, and its
    /// record, so its next sign-in registers a new client. For a client the
    /// issuer no longer knows.
    ///
    /// # Errors
    ///
    /// Returns [`AccountError`] when anything kept cannot be removed.
    pub fn forget(&self, account: &str) -> Result<(), AccountError> {
        let path = self.record_path(account)?;
        if self.read(account)?.is_some() {
            self.sign_out(account)?;
        }
        remove_if_present(&path)
    }

    fn forget_keyring_entry(&self, account: &str) {
        if let Err(detail) = self
            .keyring
            .delete(KEYRING_SERVICE, &keyring_account(account))
        {
            tracing::debug!(%account, %detail, "no keyring entry could be removed");
        }
    }

    /// Hold `account`'s lock, waiting at most `wait` for another process
    /// that holds it. Renewal reads the account again once it holds this.
    ///
    /// # Errors
    ///
    /// Returns [`AccountError::Busy`] after `wait`, and [`AccountError`] for
    /// a lock file that cannot be opened.
    pub fn lock(&self, account: &str, wait: Duration) -> Result<AccountLock, AccountError> {
        self.record_path(account)?;
        private_dir(&self.state.root)?;
        accounts_dir(&self.dir())?;
        let path = self.dir().join(format!("{account}.lock"));
        let file = open_private(&path, false)?;
        let deadline = std::time::Instant::now() + wait;
        loop {
            match file.try_lock() {
                Ok(()) => return Ok(AccountLock { _file: file }),
                Err(std::fs::TryLockError::WouldBlock) => {
                    if std::time::Instant::now() >= deadline {
                        return Err(AccountError::Busy(account.to_owned()));
                    }
                    std::thread::sleep(Duration::from_millis(25));
                }
                Err(std::fs::TryLockError::Error(e)) => return Err(AccountError::Io(path, e)),
            }
        }
    }
}

/// An account's lock, released when dropped.
#[derive(Debug)]
pub struct AccountLock {
    _file: std::fs::File,
}

fn euid() -> u32 {
    rustix::process::geteuid().as_raw()
}

/// [`private_dir`], and refused, too, when anyone else may list it: the
/// accounts' own directory, whose names are the person's alone.
fn accounts_dir(dir: &Path) -> Result<(), AccountError> {
    use std::os::unix::fs::MetadataExt as _;
    private_dir(dir)?;
    let mode = std::fs::symlink_metadata(dir)
        .map_err(|e| AccountError::Io(dir.to_owned(), e))?
        .mode();
    if mode & 0o077 != 0 {
        return Err(AccountError::Unsafe(dir.to_owned(), "others may read it"));
    }
    Ok(())
}

/// Make `dir` `0700` if it is absent, and refuse it when it is a link,
/// another user's, or writable by anyone else.
pub(crate) fn private_dir(dir: &Path) -> Result<(), AccountError> {
    use std::os::unix::fs::{DirBuilderExt as _, MetadataExt as _};
    match std::fs::symlink_metadata(dir) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            std::fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(dir)
                .map_err(|e| AccountError::Io(dir.to_owned(), e))?;
            Ok(())
        }
        Err(e) => Err(AccountError::Io(dir.to_owned(), e)),
        Ok(meta) => {
            if !meta.is_dir() {
                return Err(AccountError::Unsafe(dir.to_owned(), "not a directory"));
            }
            if meta.uid() != euid() {
                return Err(AccountError::Unsafe(dir.to_owned(), "another user's"));
            }
            if meta.mode() & 0o022 != 0 {
                return Err(AccountError::Unsafe(
                    dir.to_owned(),
                    "others may write to it",
                ));
            }
            Ok(())
        }
    }
}

/// The file at `path`, `None` when absent, refused when it is a link,
/// another user's, readable by anyone else, or too large.
pub(crate) fn read_private(path: &Path) -> Result<Option<String>, AccountError> {
    use std::io::Read as _;
    use std::os::unix::fs::{MetadataExt as _, OpenOptionsExt as _};
    let file = match std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(rustix::fs::OFlags::NOFOLLOW.bits() as i32)
        .open(path)
    {
        Ok(file) => file,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) if e.raw_os_error() == Some(rustix::io::Errno::LOOP.raw_os_error()) => {
            return Err(AccountError::Unsafe(path.to_owned(), "a link"));
        }
        Err(e) => return Err(AccountError::Io(path.to_owned(), e)),
    };
    let meta = file
        .metadata()
        .map_err(|e| AccountError::Io(path.to_owned(), e))?;
    if !meta.is_file() {
        return Err(AccountError::Unsafe(path.to_owned(), "not a file"));
    }
    if meta.uid() != euid() {
        return Err(AccountError::Unsafe(path.to_owned(), "another user's"));
    }
    if meta.mode() & 0o077 != 0 {
        return Err(AccountError::Unsafe(path.to_owned(), "others may read it"));
    }
    let mut text = String::new();
    file.take(MAX_FILE_BYTES + 1)
        .read_to_string(&mut text)
        .map_err(|e| AccountError::Io(path.to_owned(), e))?;
    if text.len() as u64 > MAX_FILE_BYTES {
        return Err(AccountError::Malformed(
            path.to_owned(),
            "too large".to_owned(),
        ));
    }
    Ok(Some(text))
}

pub(crate) fn open_private(path: &Path, truncate: bool) -> Result<std::fs::File, AccountError> {
    use std::os::unix::fs::OpenOptionsExt as _;
    std::fs::OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(truncate)
        .mode(0o600)
        .custom_flags(rustix::fs::OFlags::NOFOLLOW.bits() as i32)
        .open(path)
        .map_err(|e| AccountError::Io(path.to_owned(), e))
}

/// Write `bytes` to `path` whole: a `0600` temporary file beside it,
/// flushed, then renamed over it, so a reader finds the old file or the new
/// one and never a part.
pub(crate) fn write_private(path: &Path, bytes: &[u8]) -> Result<(), AccountError> {
    let dir = path
        .parent()
        .ok_or_else(|| AccountError::Unsafe(path.to_owned(), "no directory"))?;
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| AccountError::Unsafe(path.to_owned(), "no name"))?;
    let temporary = dir.join(format!(".{name}.{}.partial", std::process::id()));
    remove_if_present(&temporary)?;
    let mut file = open_private(&temporary, true)?;
    let written = file
        .write_all(bytes)
        .and_then(|()| file.sync_all())
        .and_then(|()| std::fs::rename(&temporary, path));
    if let Err(e) = written {
        let _ = std::fs::remove_file(&temporary);
        return Err(AccountError::Io(path.to_owned(), e));
    }
    // The rename is durable once the directory is.
    std::fs::File::open(dir)
        .and_then(|d| d.sync_all())
        .map_err(|e| AccountError::Io(dir.to_owned(), e))
}

fn remove_if_present(path: &Path) -> Result<(), AccountError> {
    match std::fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(AccountError::Io(path.to_owned(), e)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;
    use std::sync::Mutex;

    /// A keyring in memory, or one that cannot be reached.
    #[derive(Debug, Default)]
    struct MemoryKeyring {
        entries: Mutex<HashMap<(String, String), String>>,
        unreachable: bool,
    }

    impl Keyring for MemoryKeyring {
        fn get(&self, service: &str, account: &str) -> Result<Option<Secret>, String> {
            if self.unreachable {
                return Err("no Secret Service".into());
            }
            Ok(self
                .entries
                .lock()
                .unwrap()
                .get(&(service.to_owned(), account.to_owned()))
                .cloned()
                .map(Secret::new))
        }
    }

    impl AccountKeyring for MemoryKeyring {
        fn set(&self, service: &str, account: &str, material: &Secret) -> Result<(), String> {
            if self.unreachable {
                return Err("no Secret Service".into());
            }
            self.entries.lock().unwrap().insert(
                (service.to_owned(), account.to_owned()),
                material.expose_to_send().to_owned(),
            );
            Ok(())
        }

        fn delete(&self, service: &str, account: &str) -> Result<(), String> {
            if self.unreachable {
                return Err("no Secret Service".into());
            }
            self.entries
                .lock()
                .unwrap()
                .remove(&(service.to_owned(), account.to_owned()));
            Ok(())
        }
    }

    fn record(account: &str) -> AccountRecord {
        AccountRecord {
            schema_version: RECORD_VERSION,
            account: account.to_owned(),
            issuer: "https://auth.openai.com".into(),
            subject: "user-abc".into(),
            email: Some("person@example.com".into()),
            client_id: "oaiapp_issued".into(),
            ext_agent_host_id: "urn:uuid:00000000-0000-4000-8000-000000000000".into(),
            scopes: vec!["chatgpt.tokens.use.direct".into()],
            access_expires_at: Some(1_800_003_600),
            earliest_refresh_at: None,
            saved_at: "2027-01-15T08:00:00Z".into(),
            tokens: None,
        }
    }

    fn tokens(n: u8) -> AccountTokens {
        AccountTokens {
            id_token: Some(Secret::new(format!("id-{n}"))),
            access: Secret::new(format!("access-{n}")),
            refresh: Some(Secret::new(format!("refresh-{n}"))),
        }
    }

    fn mode(path: &Path) -> u32 {
        use std::os::unix::fs::MetadataExt as _;
        std::fs::metadata(path).unwrap().mode() & 0o777
    }

    fn all_text(dir: &Path) -> String {
        let mut out = String::new();
        for entry in walk(dir) {
            out.push_str(&std::fs::read_to_string(entry).unwrap_or_default());
        }
        out
    }

    fn walk(dir: &Path) -> Vec<PathBuf> {
        let mut out = Vec::new();
        for entry in std::fs::read_dir(dir).unwrap().flatten() {
            let path = entry.path();
            if path.is_dir() {
                out.extend(walk(&path));
            } else {
                out.push(path);
            }
        }
        out
    }

    // An account moved from the keyring to a file leaves nothing of itself in
    // the keyring, so signing out clears all it kept; an account always kept in
    // a file never touches the keyring; and its directory is refused once
    // others may read it.
    #[test]
    fn an_account_moved_to_a_file_leaves_nothing_in_the_keyring() {
        let dir = tempfile::tempdir().unwrap();
        let keyring = Arc::new(MemoryKeyring::default());
        let store = AccountStore::new(StateDirectory::at(dir.path().join("oath")), keyring.clone());
        let mut kept = record("chatgpt");
        store
            .save_anywhere(&mut kept, &tokens(1), TokenPlace::Keyring)
            .unwrap();
        assert_eq!(keyring.entries.lock().unwrap().len(), 1);
        store
            .save_anywhere(&mut kept, &tokens(2), TokenPlace::File)
            .unwrap();
        assert!(keyring.entries.lock().unwrap().is_empty());
        store.sign_out("chatgpt").unwrap();
        assert!(!all_text(dir.path()).contains("refresh-"));

        // Another account's entry, never this store's, is left alone.
        keyring.entries.lock().unwrap().insert(
            (KEYRING_SERVICE.to_owned(), keyring_account("filed")),
            "someone's".to_owned(),
        );
        let mut filed = record("filed");
        store
            .save_anywhere(&mut filed, &tokens(3), TokenPlace::File)
            .unwrap();
        store.sign_out("filed").unwrap();
        assert_eq!(keyring.entries.lock().unwrap().len(), 1);

        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(
            dir.path().join("oath/accounts"),
            std::fs::Permissions::from_mode(0o750),
        )
        .unwrap();
        assert!(matches!(
            store.read("chatgpt"),
            Err(AccountError::Unsafe(_, _))
        ));
    }

    // The tokens go to the keyring and the record, which holds none, to a
    // `0600` file in a `0700` directory.
    #[test]
    fn an_accounts_tokens_go_to_the_keyring_and_its_record_holds_none() {
        let dir = tempfile::tempdir().unwrap();
        let keyring = Arc::new(MemoryKeyring::default());
        let store = AccountStore::new(StateDirectory::at(dir.path().join("oath")), keyring.clone());
        let mut kept = record("chatgpt");
        let place = store
            .save_anywhere(&mut kept, &tokens(1), TokenPlace::Keyring)
            .unwrap();
        assert_eq!(place, TokenPlace::Keyring);
        let read = store.read("chatgpt").unwrap().unwrap();
        assert_eq!(read, kept);
        assert_eq!(
            store.tokens(&read).unwrap().access.expose_to_send(),
            "access-1"
        );
        assert_eq!(mode(&dir.path().join("oath")), 0o700);
        assert_eq!(mode(&dir.path().join("oath/accounts")), 0o700);
        assert_eq!(mode(&dir.path().join("oath/accounts/chatgpt.json")), 0o600);
        assert!(
            !dir.path()
                .join("oath/accounts/chatgpt.tokens.json")
                .exists()
        );
        let on_disk = all_text(dir.path());
        assert!(
            !on_disk.contains("access-1") && !on_disk.contains("refresh-1"),
            "{on_disk}"
        );
        assert!(
            keyring
                .entries
                .lock()
                .unwrap()
                .contains_key(&("oath".into(), "chatgpt:chatgpt".into()))
        );
        assert_eq!(store.list().unwrap(), [kept]);
    }

    // With no keyring to reach, the tokens go to a protected file beside the
    // record, and the record says so.
    #[test]
    fn without_a_keyring_the_tokens_go_to_a_protected_file() {
        let dir = tempfile::tempdir().unwrap();
        let keyring = Arc::new(MemoryKeyring {
            unreachable: true,
            ..MemoryKeyring::default()
        });
        let store = AccountStore::new(StateDirectory::at(dir.path()), keyring);
        let mut kept = record("work");
        assert_eq!(
            store
                .save_anywhere(&mut kept, &tokens(2), TokenPlace::Keyring)
                .unwrap(),
            TokenPlace::File
        );
        assert_eq!(kept.tokens, Some(TokenPlace::File));
        let tokens_file = dir.path().join("accounts/work.tokens.json");
        assert_eq!(mode(&tokens_file), 0o600);
        let read = store.read("work").unwrap().unwrap();
        assert_eq!(
            store
                .tokens(&read)
                .unwrap()
                .refresh
                .unwrap()
                .expose_to_send(),
            "refresh-2"
        );
        assert!(!format!("{:?}", store.tokens(&read).unwrap()).contains("access-2"));
        // No temporary file is left beside them.
        assert!(
            walk(dir.path())
                .iter()
                .all(|p| !p.to_string_lossy().contains("partial"))
        );
    }

    // Signing out forgets the tokens wherever they are, and keeps the account's
    // client and identity for a later sign-in.
    #[test]
    fn signing_out_forgets_the_tokens_and_keeps_the_client() {
        let dir = tempfile::tempdir().unwrap();
        let keyring = Arc::new(MemoryKeyring::default());
        let store = AccountStore::new(StateDirectory::at(dir.path()), keyring.clone());
        let mut kept = record("chatgpt");
        store
            .save_anywhere(&mut kept, &tokens(1), TokenPlace::Keyring)
            .unwrap();
        store.sign_out("chatgpt").unwrap();
        let read = store.read("chatgpt").unwrap().unwrap();
        assert_eq!((read.tokens, read.access_expires_at), (None, None));
        assert_eq!(read.client_id, "oaiapp_issued");
        assert!(keyring.entries.lock().unwrap().is_empty());
        assert!(matches!(
            store.tokens(&read),
            Err(AccountError::SignedOut(_))
        ));
        assert!(matches!(
            store.sign_out("nobody"),
            Err(AccountError::Unknown(_))
        ));
    }

    // A file that is a link, or that others may read, is refused and never
    // read; a name that is not an account's is never a path.
    #[test]
    fn a_file_others_may_read_or_a_link_is_refused_unread() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = tempfile::tempdir().unwrap();
        let store = AccountStore::new(
            StateDirectory::at(dir.path()),
            Arc::new(MemoryKeyring::default()),
        );
        let mut kept = record("chatgpt");
        store
            .save_anywhere(&mut kept, &tokens(1), TokenPlace::File)
            .unwrap();
        let tokens_file = dir.path().join("accounts/chatgpt.tokens.json");
        std::fs::set_permissions(&tokens_file, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(matches!(
            store.tokens(&kept),
            Err(AccountError::Unsafe(_, "others may read it"))
        ));
        std::fs::set_permissions(&tokens_file, std::fs::Permissions::from_mode(0o600)).unwrap();

        let elsewhere = dir.path().join("elsewhere.json");
        std::fs::rename(dir.path().join("accounts/chatgpt.json"), &elsewhere).unwrap();
        std::os::unix::fs::symlink(&elsewhere, dir.path().join("accounts/chatgpt.json")).unwrap();
        assert!(matches!(
            store.read("chatgpt"),
            Err(AccountError::Unsafe(_, "a link"))
        ));

        std::fs::set_permissions(
            dir.path().join("accounts"),
            std::fs::Permissions::from_mode(0o777),
        )
        .unwrap();
        assert!(matches!(
            store.list(),
            Err(AccountError::Unsafe(_, "others may write to it"))
        ));
        assert!(matches!(
            store.read("../keys"),
            Err(AccountError::BadName(_))
        ));
    }

    // The host's identity is made once and kept.
    #[test]
    fn the_hosts_identity_is_made_once_and_kept() {
        let dir = tempfile::tempdir().unwrap();
        let state = StateDirectory::at(dir.path());
        let first = state
            .host_id(|| Ok::<_, String>("urn:uuid:first".into()))
            .unwrap();
        let again = state
            .host_id(|| Ok::<_, String>("urn:uuid:second".into()))
            .unwrap();
        assert_eq!(
            (first.as_str(), again.as_str()),
            ("urn:uuid:first", "urn:uuid:first")
        );
        assert_eq!(mode(&dir.path().join("host-id")), 0o600);
    }

    // An account's lock is held by one holder at a time, and a second waits,
    // then gives up.
    #[test]
    fn an_accounts_lock_is_held_by_one_at_a_time() {
        let dir = tempfile::tempdir().unwrap();
        let store = AccountStore::new(
            StateDirectory::at(dir.path()),
            Arc::new(MemoryKeyring::default()),
        );
        let held = store.lock("chatgpt", Duration::from_secs(1)).unwrap();
        assert!(matches!(
            store.lock("chatgpt", Duration::from_millis(100)),
            Err(AccountError::Busy(_))
        ));
        drop(held);
        store.lock("chatgpt", Duration::from_millis(100)).unwrap();
    }
}

//! Sign-ins the host keeps for a person, and a ChatGPT plan's accounts
//! among them.
//!
//! A sign-in is two things kept apart. Its **record**, in the host's state
//! directory, holds nothing secret: whose it is, the client it was issued,
//! its scopes, when its access expires, and where its tokens are. Its
//! **tokens** are one secret in the Secret Service keyring, or, where no
//! keyring can be reached, a protected file beside the record.
//!
//! Every file here is the person's alone: created `0600` in a `0700`
//! directory, written whole to a temporary file and renamed into place, and
//! refused, never read, when it is a link, another user's, or readable by
//! anyone else. Renewing a sign-in's access is serialized across processes
//! by a lock on it ([`SignInStore::lock`]), so a rotated refresh token is
//! never spent twice.
//!
//! The keeping is shared: a [`SignInStore`] keeps the sign-ins of one
//! [`SignInKind`], a directory of the state directory and a prefix of the
//! keyring's accounts, whatever its records hold. A ChatGPT account is one
//! kind, [`CHATGPT_ACCOUNTS`]: its record ([`AccountRecord`]), its tokens
//! ([`AccountTokens`]), the keyring name `chatgpt:<account>` and the
//! `accounts/` directory are read and written wrote them, through
//! [`AccountStore`]. A remote MCP server's session is another,
//! [`crate::oauth_session::MCP_SESSIONS`]: its record
//! ([`crate::oauth_session::McpSessionRecord`]) in `oauth/<extension id>.json`,
//! its tokens ([`crate::oauth_session::McpSessionTokens`]) under
//! `mcp:<extension id>`.
//!
//! This crate keeps sign-ins and does not speak OAuth, which is
//! `oath_inference::oauth`'s, and OpenAI's profile of it
//! `oath_inference::chatgpt`'s; the runtime joins them.

use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

use crate::credential::{Keyring, Secret};

/// The keyring service a sign-in's tokens are kept under, the one API keys
/// are read from.
pub const KEYRING_SERVICE: &str = "oath";

/// The schema version of an account record this build writes and reads.
pub const RECORD_VERSION: u32 = 1;

/// The largest record or token file read. **Provisional**: a record is a
/// few hundred bytes, and three tokens a few kilobytes.
pub const MAX_FILE_BYTES: u64 = 64 * 1024;

/// The largest sealed file read and written. **Provisional**: what a site's
/// pages store of whoever is signed in is a few kilobytes, and some megabytes
/// where a site keeps more there.
pub const MAX_SEALED_BYTES: u64 = 64 * 1024 * 1024;

/// How long [`SignInStore::lock`] waits for another process's renewal.
/// **Provisional**: a renewal is one call to the issuer, bounded by its own
/// thirty seconds. A cloud identity's may run a person's program first, for as
/// long again, so one that waits on a slow one may give up before it ends; it
/// is told so as an outage, which is tried again.
pub const LOCK_WAIT: Duration = Duration::from_secs(45);

// ---------------------------------------------------------------------------
// What every kind of sign-in shares.
// ---------------------------------------------------------------------------

/// One kind of sign-in the host keeps: where its files are, and under which
/// keyring accounts its tokens.
///
/// A sign-in named `n` of a kind whose directory is `d` and whose prefix is
/// `p` has its record at `<state>/d/n.json`, its tokens' file, when they are
/// in a file, at `<state>/d/n.tokens.json`, its lock at `<state>/d/n.lock`,
/// and its keyring entry under service [`KEYRING_SERVICE`] and account
/// `p:n`.
#[derive(Debug, Clone, Copy)]
pub struct SignInKind {
    /// Its directory in the state directory.
    pub directory: &'static str,
    /// The prefix of its keyring accounts.
    pub keyring_prefix: &'static str,
    /// Whether a name is one of its sign-ins' names, safe as a file name
    /// and holding no `.`, so no record's name is another's tokens' file.
    pub valid_name: fn(&str) -> bool,
    /// Whether what it keeps may be larger than a keyring's entry should be.
    /// It is then in a file beside the record, `<state>/d/n.sealed`, sealed
    /// with a key of its own, and that key is what the keyring, or the
    /// protected file where there is none, has.
    pub sealed: bool,
}

impl SignInKind {
    /// The keyring account a sign-in of this kind named `name` is kept
    /// under.
    #[must_use]
    pub fn keyring_account(&self, name: &str) -> String {
        format!("{}:{name}", self.keyring_prefix)
    }
}

/// A ChatGPT plan's accounts: `accounts/`, and `chatgpt:<account>` in the
/// keyring.
pub const CHATGPT_ACCOUNTS: SignInKind = SignInKind {
    directory: "accounts",
    keyring_prefix: "chatgpt",
    valid_name: valid_account_name,
    sealed: false,
};

/// Why a sign-in could not be kept or read. Never carries material.
#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    /// The name is not one this kind keeps.
    #[error("{0:?} is not the name of a sign-in kept here")]
    BadName(String),
    /// No such sign-in is kept.
    #[error("nothing named {0} is signed in here")]
    Unknown(String),
    /// The sign-in is kept but signed out.
    #[error("{0} is signed out")]
    SignedOut(String),
    /// A file or directory is not the person's alone.
    #[error("{} is not the person's alone ({}); it is not read", .0.display(), .1)]
    Unsafe(PathBuf, &'static str),
    /// A file could not be read or written.
    #[error("{} could not be used: {}", .0.display(), .1)]
    Io(PathBuf, std::io::Error),
    /// A file is not what this build writes.
    #[error("{} is not what this build writes: {}", .0.display(), .1)]
    Malformed(PathBuf, String),
    /// The keyring could not be used.
    #[error("the keyring could not be used: {0}")]
    Keyring(String),
    /// Another process held the sign-in's lock too long.
    #[error("another process is renewing {0}; try again")]
    Busy(String),
    /// No state directory could be found.
    #[error("no state directory: neither XDG_STATE_HOME nor HOME is set")]
    NoStateDirectory,
}

/// Where a sign-in's tokens are kept.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum TokenPlace {
    /// The Secret Service keyring.
    Keyring,
    /// A protected file beside the record, where no keyring can be reached.
    File,
}

/// What a [`SignInStore`] needs of a kind's record.
pub trait SignInRecord: Serialize + DeserializeOwned {
    /// The name it is kept under.
    fn name(&self) -> &str;

    /// Whether, read from the file of `name`, it is one this build reads:
    /// its version, and its own name. The reason when it is not.
    ///
    /// # Errors
    ///
    /// Why it is not.
    fn check(&self, name: &str) -> Result<(), String>;

    /// Where its tokens are; `None` while it is signed out.
    fn tokens(&self) -> Option<TokenPlace>;

    /// Say where its tokens are.
    fn set_tokens(&mut self, place: Option<TokenPlace>);

    /// When its access expires, in Unix seconds; `None` when not known.
    fn access_expires_at(&self) -> Option<i64>;

    /// Say when its access expires: a refused token is marked expired, so
    /// the next use renews it first.
    fn set_access_expires_at(&mut self, at: Option<i64>);

    /// Forget what was its session's, where its tokens are included, and
    /// keep what a later sign-in reuses.
    fn sign_out(&mut self);
}

/// What a [`SignInStore`] needs of a kind's tokens: one secret, kept
/// together so a renewal replaces them together.
pub trait SignInTokens: Sized {
    /// They, as the one secret kept.
    fn to_secret(&self) -> Secret;

    /// They, read from the one secret kept; why not, naming no material.
    ///
    /// # Errors
    ///
    /// Why the secret is not this kind's tokens.
    fn from_secret(material: &Secret) -> Result<Self, String>;

    /// The access token among them.
    fn access(&self) -> &Secret;
}

/// A keyring a sign-in's tokens can be written to as well as read.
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

    /// The account of every entry kept under `service`: what a backup that
    /// takes a person's credentials reads, each entry then read by its
    /// account. A keyring that cannot list its entries says so, and nothing is
    /// read from it.
    ///
    /// # Errors
    ///
    /// The keyring's own account of why it could not list them.
    fn accounts(&self, service: &str) -> Result<Vec<String>, String> {
        let _ = service;
        Err("this keyring cannot list its entries".to_owned())
    }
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

    fn accounts(&self, service: &str) -> Result<Vec<String>, String> {
        self.search(service)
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
    /// Returns [`StoreError::NoStateDirectory`] when neither is set.
    pub fn host() -> Result<Self, StoreError> {
        let base = std::env::var_os("XDG_STATE_HOME")
            .map(PathBuf::from)
            .filter(|p| p.is_absolute())
            .or_else(|| {
                std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".local").join("state"))
            })
            .ok_or(StoreError::NoStateDirectory)?;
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

    /// The host's identity, made by `make` the first time and kept. OpenAI's
    /// registration alone names it (`ext_agent_host_id`), so its errors are an
    /// account's.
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

/// Who this process runs as, by the number the kernel knows them by.
#[must_use]
pub fn this_person() -> u32 {
    rustix::process::geteuid().as_raw()
}

/// The sign-ins of one kind in a state directory, their tokens in a
/// keyring where kept there.
#[derive(Clone)]
pub struct SignInStore {
    state: StateDirectory,
    keyring: Arc<dyn AccountKeyring>,
    kind: SignInKind,
}

impl std::fmt::Debug for SignInStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SignInStore")
            .field("state", &self.state)
            .field("kind", &self.kind.directory)
            .finish_non_exhaustive()
    }
}

impl SignInStore {
    /// The sign-ins of `kind` in `state`, their tokens in `keyring` where
    /// kept there.
    #[must_use]
    pub fn new(state: StateDirectory, keyring: Arc<dyn AccountKeyring>, kind: SignInKind) -> Self {
        Self {
            state,
            keyring,
            kind,
        }
    }

    /// Its state directory.
    #[must_use]
    pub const fn state(&self) -> &StateDirectory {
        &self.state
    }

    /// The kind it keeps.
    #[must_use]
    pub const fn kind(&self) -> SignInKind {
        self.kind
    }

    /// The directory its sign-ins are in.
    #[must_use]
    pub fn directory(&self) -> PathBuf {
        self.state.root.join(self.kind.directory)
    }

    fn record_path(&self, name: &str) -> Result<PathBuf, StoreError> {
        if !(self.kind.valid_name)(name) {
            return Err(StoreError::BadName(name.to_owned()));
        }
        Ok(self.directory().join(format!("{name}.json")))
    }

    /// The file `name`'s tokens are in when they are kept in a file.
    #[must_use]
    pub fn tokens_path(&self, name: &str) -> PathBuf {
        self.directory().join(format!("{name}.tokens.json"))
    }

    /// Where what a sign-in named `name` keeps is sealed, for a kind that is.
    fn sealed_path(&self, name: &str) -> PathBuf {
        self.directory().join(format!("{name}.sealed"))
    }

    /// What a sealed sign-in's file is sealed for: this one and no other.
    fn sealed_for(&self, name: &str) -> String {
        format!("oath sign-in {}", self.kind.keyring_account(name))
    }

    /// Seal `material` in `name`'s file, with the key it was sealed with before
    /// where that is still had, and give the key.
    fn seal(
        &self,
        name: &str,
        before: Option<Secret>,
        material: &Secret,
    ) -> Result<Secret, StoreError> {
        let path = self.sealed_path(name);
        let malformed = |why: &str| StoreError::Malformed(path.clone(), why.to_owned());
        let plain = material.expose_to_send().as_bytes();
        if plain.len() as u64 > MAX_SEALED_BYTES / 2 {
            return Err(malformed("what is to be kept is too large"));
        }
        let key = match before.filter(|key| sealing::key_of(key).is_some()) {
            Some(key) => key,
            None => {
                sealing::new_key().ok_or_else(|| malformed("this machine gives no random key"))?
            }
        };
        let sealed = sealing::seal(&key, &self.sealed_for(name), plain)
            .ok_or_else(|| malformed("it could not be sealed"))?;
        write_private(&path, &sealed)?;
        Ok(key)
    }

    /// Every sign-in kept, by name.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] for a directory or record that is not the
    /// person's alone or cannot be read.
    pub fn list<R: SignInRecord>(&self) -> Result<Vec<R>, StoreError> {
        let dir = self.directory();
        if !dir.exists() {
            return Ok(Vec::new());
        }
        sign_ins_dir(&dir)?;
        let mut names: Vec<String> = std::fs::read_dir(&dir)
            .map_err(|e| StoreError::Io(dir.clone(), e))?
            .filter_map(Result::ok)
            .filter_map(|e| e.file_name().into_string().ok())
            .filter_map(|n| n.strip_suffix(".json").map(str::to_owned))
            .filter(|n| (self.kind.valid_name)(n))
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

    /// The record of `name`, if it is kept.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] for a bad name, or a record that is not the
    /// person's alone, cannot be read, or is not this build's.
    pub fn read<R: SignInRecord>(&self, name: &str) -> Result<Option<R>, StoreError> {
        let path = self.record_path(name)?;
        if self.directory().exists() {
            sign_ins_dir(&self.directory())?;
        }
        let Some(text) = read_private(&path)? else {
            return Ok(None);
        };
        let record: R = serde_json::from_str(&text)
            .map_err(|e| StoreError::Malformed(path.clone(), e.to_string()))?;
        record
            .check(name)
            .map_err(|why| StoreError::Malformed(path, why))?;
        Ok(Some(record))
    }

    /// The tokens of `record`, as the one secret they were kept as.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::SignedOut`] for a sign-in with none, and
    /// [`StoreError`] when they cannot be read.
    pub fn tokens<R: SignInRecord>(&self, record: &R) -> Result<Secret, StoreError> {
        let kept = self.kept(record)?;
        if !self.kind.sealed {
            return Ok(kept);
        }
        let name = record.name();
        let path = self.sealed_path(name);
        let sealed = read_private_bytes(&path, MAX_SEALED_BYTES)?
            .ok_or_else(|| StoreError::SignedOut(name.to_owned()))?;
        sealing::open(&kept, &self.sealed_for(name), sealed)
            .ok_or_else(|| StoreError::Malformed(path, "its key does not open it".to_owned()))
    }

    /// What the keyring or the protected file has of `record`: its tokens, or
    /// the key that opens them.
    fn kept<R: SignInRecord>(&self, record: &R) -> Result<Secret, StoreError> {
        let name = record.name();
        let signed_out = || StoreError::SignedOut(name.to_owned());
        match record.tokens().ok_or_else(signed_out)? {
            TokenPlace::Keyring => self
                .keyring
                .get(KEYRING_SERVICE, &self.kind.keyring_account(name))
                .map_err(StoreError::Keyring)?
                .ok_or_else(signed_out),
            TokenPlace::File => Ok(Secret::new(
                read_private(&self.tokens_path(name))?.ok_or_else(signed_out)?,
            )),
        }
    }

    /// The tokens of `record`, read as `T`.
    ///
    /// # Errors
    ///
    /// As [`SignInStore::tokens`], and [`StoreError::Malformed`] for tokens
    /// that are not `T`.
    pub fn read_tokens<R: SignInRecord, T: SignInTokens>(
        &self,
        record: &R,
    ) -> Result<T, StoreError> {
        let material = self.tokens(record)?;
        T::from_secret(&material)
            .map_err(|why| StoreError::Malformed(self.tokens_path(record.name()), why))
    }

    /// Keep `record` and its tokens, `material`, the tokens first, so a
    /// record never names tokens that were not written. The record says
    /// where they go.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] when either cannot be written.
    pub fn save<R: SignInRecord>(&self, record: &R, material: &Secret) -> Result<(), StoreError> {
        let name = record.name();
        let path = self.record_path(name)?;
        private_dir(&self.state.root)?;
        sign_ins_dir(&self.directory())?;
        let known = self.read::<R>(name).ok().flatten();
        let before = known.as_ref().and_then(SignInRecord::tokens);
        let key;
        let material = if self.kind.sealed {
            let had = known.as_ref().and_then(|known| self.kept(known).ok());
            key = self.seal(name, had, material)?;
            &key
        } else {
            material
        };
        match record.tokens() {
            Some(TokenPlace::Keyring) => {
                self.keyring
                    .set(KEYRING_SERVICE, &self.kind.keyring_account(name), material)
                    .map_err(StoreError::Keyring)?;
                // A file left from an earlier keyring-less sign-in goes.
                remove_if_present(&self.tokens_path(name))?;
            }
            Some(TokenPlace::File) => {
                write_private(
                    &self.tokens_path(name),
                    material.expose_to_send().as_bytes(),
                )?;
                // The entry this sign-in kept in the keyring before goes,
                // where the keyring can be reached at all. One it never
                // kept there is never touched.
                if before == Some(TokenPlace::Keyring) {
                    self.forget_keyring_entry(name);
                }
            }
            None => {
                return Err(StoreError::Malformed(
                    path,
                    "a record saved with tokens says where they are".to_owned(),
                ));
            }
        }
        let text = serde_json::to_string_pretty(record)
            .map_err(|e| StoreError::Malformed(path.clone(), e.to_string()))?;
        write_private(&path, text.as_bytes())
    }

    /// Write `record` alone, its tokens left where they are: a change to
    /// what a record says beside its tokens, such as the scopes a server
    /// asked for. The caller holds the sign-in's lock and read the record under
    /// it, so no renewal's write is lost.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] when it cannot be written.
    pub fn write_record<R: SignInRecord>(&self, record: &R) -> Result<(), StoreError> {
        let path = self.record_path(record.name())?;
        private_dir(&self.state.root)?;
        sign_ins_dir(&self.directory())?;
        let text = serde_json::to_string_pretty(record)
            .map_err(|e| StoreError::Malformed(path.clone(), e.to_string()))?;
        write_private(&path, text.as_bytes())
    }

    /// Keep `record`, first trying `place` for its tokens and falling back
    /// to the file when the keyring cannot be used. Returns where they went.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] when neither can be written.
    pub fn save_anywhere<R: SignInRecord>(
        &self,
        record: &mut R,
        material: &Secret,
        place: TokenPlace,
    ) -> Result<TokenPlace, StoreError> {
        record.set_tokens(Some(place));
        match self.save(record, material) {
            Err(StoreError::Keyring(detail)) if place == TokenPlace::Keyring => {
                tracing::info!(name = %record.name(), kind = self.kind.directory, %detail,
                    "the keyring could not keep the sign-in's tokens; keeping them in a protected file");
                record.set_tokens(Some(TokenPlace::File));
                self.save(record, material)?;
                Ok(TokenPlace::File)
            }
            other => other.map(|()| place),
        }
    }

    /// Forget `name`'s tokens, wherever they are, and keep its record, as
    /// [`SignInRecord::sign_out`] leaves it, for a later sign-in.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] when they cannot be removed.
    pub fn sign_out<R: SignInRecord>(&self, name: &str) -> Result<(), StoreError> {
        let Some(mut record) = self.read::<R>(name)? else {
            return Err(StoreError::Unknown(name.to_owned()));
        };
        // Only where its record says its tokens are: a sign-in kept in a
        // file never touches a keyring. One moved from the keyring to a
        // file had its entry removed when it moved (`save`).
        if record.tokens() == Some(TokenPlace::Keyring) {
            self.keyring
                .delete(KEYRING_SERVICE, &self.kind.keyring_account(name))
                .map_err(StoreError::Keyring)?;
        }
        remove_if_present(&self.tokens_path(name))?;
        if self.kind.sealed {
            remove_if_present(&self.sealed_path(name))?;
        }
        record.sign_out();
        let path = self.record_path(name)?;
        let text = serde_json::to_string_pretty(&record)
            .map_err(|e| StoreError::Malformed(path.clone(), e.to_string()))?;
        write_private(&path, text.as_bytes())
    }

    /// Forget `name` whole: its tokens, wherever they are, and its record.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] when anything kept cannot be removed.
    pub fn forget<R: SignInRecord>(&self, name: &str) -> Result<(), StoreError> {
        let path = self.record_path(name)?;
        if self.read::<R>(name)?.is_some() {
            self.sign_out::<R>(name)?;
        }
        remove_if_present(&path)
    }

    fn forget_keyring_entry(&self, name: &str) {
        if let Err(detail) = self
            .keyring
            .delete(KEYRING_SERVICE, &self.kind.keyring_account(name))
        {
            tracing::debug!(%name, kind = self.kind.directory, %detail,
                "no keyring entry could be removed");
        }
    }

    /// Hold `name`'s lock, waiting at most `wait` for another process that
    /// holds it. Renewal reads the sign-in again once it holds this.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Busy`] after `wait`, and [`StoreError`] for a
    /// lock file that cannot be opened.
    pub fn lock(&self, name: &str, wait: Duration) -> Result<SignInLock, StoreError> {
        self.record_path(name)?;
        private_dir(&self.state.root)?;
        sign_ins_dir(&self.directory())?;
        let path = self.directory().join(format!("{name}.lock"));
        let file = open_private(&path, false)?;
        let deadline = std::time::Instant::now() + wait;
        loop {
            match file.try_lock() {
                Ok(()) => return Ok(SignInLock { _file: file }),
                Err(std::fs::TryLockError::WouldBlock) => {
                    if std::time::Instant::now() >= deadline {
                        return Err(StoreError::Busy(name.to_owned()));
                    }
                    std::thread::sleep(Duration::from_millis(25));
                }
                Err(std::fs::TryLockError::Error(e)) => return Err(StoreError::Io(path, e)),
            }
        }
    }
}

/// Sealing what a keyring is too small for: `ChaCha20-Poly1305` with a key of 256
/// random bits, a nonce of 96 for each time it is written, and what it is for
/// bound in.
mod sealing {
    use base64::Engine as _;
    use ring::aead::{Aad, CHACHA20_POLY1305, LessSafeKey, NONCE_LEN, Nonce, UnboundKey};
    use ring::rand::{SecureRandom as _, SystemRandom};

    use super::Secret;

    const LETTERS: base64::engine::GeneralPurpose = base64::engine::general_purpose::STANDARD;

    pub(super) fn new_key() -> Option<Secret> {
        let mut key = zeroize::Zeroizing::new([0u8; 32]);
        SystemRandom::new().fill(key.as_mut()).ok()?;
        Some(Secret::new(LETTERS.encode(key.as_ref())))
    }

    pub(super) fn key_of(key: &Secret) -> Option<LessSafeKey> {
        let key = zeroize::Zeroizing::new(LETTERS.decode(key.expose_to_send()).ok()?);
        UnboundKey::new(&CHACHA20_POLY1305, &key)
            .ok()
            .map(LessSafeKey::new)
    }

    pub(super) fn seal(key: &Secret, what_for: &str, plain: &[u8]) -> Option<Vec<u8>> {
        let mut nonce = [0u8; NONCE_LEN];
        SystemRandom::new().fill(&mut nonce).ok()?;
        let mut sealed = plain.to_vec();
        key_of(key)?
            .seal_in_place_append_tag(
                Nonce::assume_unique_for_key(nonce),
                Aad::from(what_for),
                &mut sealed,
            )
            .ok()?;
        Some([nonce.as_slice(), &sealed].concat())
    }

    pub(super) fn open(key: &Secret, what_for: &str, mut sealed: Vec<u8>) -> Option<Secret> {
        let (nonce, rest) = sealed.split_at_mut_checked(NONCE_LEN)?;
        let nonce = Nonce::try_assume_unique_for_key(nonce).ok()?;
        let plain = key_of(key)?
            .open_in_place(nonce, Aad::from(what_for), rest)
            .ok()?;
        std::str::from_utf8(plain)
            .ok()
            .map(|plain| Secret::new(plain.to_owned()))
    }
}

/// A sign-in's lock, released when dropped.
#[derive(Debug)]
pub struct SignInLock {
    _file: std::fs::File,
}

// ---------------------------------------------------------------------------
// A ChatGPT plan's accounts, one kind of sign-in.
// ---------------------------------------------------------------------------

/// The keyring account an account's tokens are kept under.
#[must_use]
pub fn keyring_account(account: &str) -> String {
    CHATGPT_ACCOUNTS.keyring_account(account)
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

impl From<StoreError> for AccountError {
    /// The shared store's error, in an account's words.
    fn from(error: StoreError) -> Self {
        match error {
            StoreError::BadName(name) => Self::BadName(name),
            StoreError::Unknown(name) => Self::Unknown(name),
            StoreError::SignedOut(name) => Self::SignedOut(name),
            StoreError::Unsafe(path, why) => Self::Unsafe(path, why),
            StoreError::Io(path, error) => Self::Io(path, error),
            StoreError::Malformed(path, why) => Self::Malformed(path, why),
            StoreError::Keyring(detail) => Self::Keyring(detail),
            StoreError::Busy(name) => Self::Busy(name),
            StoreError::NoStateDirectory => Self::NoStateDirectory,
        }
    }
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

impl SignInRecord for AccountRecord {
    fn name(&self) -> &str {
        &self.account
    }

    fn check(&self, name: &str) -> Result<(), String> {
        if self.schema_version != RECORD_VERSION || self.account != name {
            return Err("another version's, or another account's".to_owned());
        }
        Ok(())
    }

    fn tokens(&self) -> Option<TokenPlace> {
        self.tokens
    }

    fn set_tokens(&mut self, place: Option<TokenPlace>) {
        self.tokens = place;
    }

    fn access_expires_at(&self) -> Option<i64> {
        self.access_expires_at
    }

    fn set_access_expires_at(&mut self, at: Option<i64>) {
        self.access_expires_at = at;
    }

    /// Its tokens and their expiry go; its client and identity stay, for a
    /// later sign-in.
    fn sign_out(&mut self) {
        self.tokens = None;
        self.access_expires_at = None;
        self.earliest_refresh_at = None;
    }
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

impl SignInTokens for AccountTokens {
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

    fn access(&self) -> &Secret {
        &self.access
    }
}

/// The ChatGPT accounts in a state directory: a [`SignInStore`] of
/// [`CHATGPT_ACCOUNTS`], its records [`AccountRecord`]s and its tokens
/// [`AccountTokens`], its errors in an account's words.
#[derive(Clone)]
pub struct AccountStore {
    sign_ins: SignInStore,
}

impl std::fmt::Debug for AccountStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AccountStore")
            .field("state", self.sign_ins.state())
            .finish_non_exhaustive()
    }
}

/// An account's lock, released when dropped.
pub type AccountLock = SignInLock;

impl AccountStore {
    /// The accounts in `state`, their tokens in `keyring` where kept there.
    #[must_use]
    pub fn new(state: StateDirectory, keyring: Arc<dyn AccountKeyring>) -> Self {
        Self {
            sign_ins: SignInStore::new(state, keyring, CHATGPT_ACCOUNTS),
        }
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
        self.sign_ins.state()
    }

    /// The shared store beneath it, for what every kind of sign-in does
    /// alike: renewal's discipline under the lock, and signing out.
    #[must_use]
    pub const fn sign_ins(&self) -> &SignInStore {
        &self.sign_ins
    }

    /// Every account kept, by name.
    ///
    /// # Errors
    ///
    /// Returns [`AccountError`] for a directory or record that is not the
    /// person's alone or cannot be read.
    pub fn list(&self) -> Result<Vec<AccountRecord>, AccountError> {
        Ok(self.sign_ins.list()?)
    }

    /// The record of `account`, if it is kept.
    ///
    /// # Errors
    ///
    /// Returns [`AccountError`] for a bad name, or a record that is not the
    /// person's alone, cannot be read, or is not this build's.
    pub fn read(&self, account: &str) -> Result<Option<AccountRecord>, AccountError> {
        Ok(self.sign_ins.read(account)?)
    }

    /// The tokens of `record`.
    ///
    /// # Errors
    ///
    /// Returns [`AccountError::SignedOut`] for an account with none, and
    /// [`AccountError`] when they cannot be read.
    pub fn tokens(&self, record: &AccountRecord) -> Result<AccountTokens, AccountError> {
        Ok(self.sign_ins.read_tokens(record)?)
    }

    /// Keep `record` and its `tokens`, the tokens first, so a record never
    /// names tokens that were not written. The record says where they go.
    ///
    /// # Errors
    ///
    /// Returns [`AccountError`] when either cannot be written.
    pub fn save(&self, record: &AccountRecord, tokens: &AccountTokens) -> Result<(), AccountError> {
        Ok(self.sign_ins.save(record, &tokens.to_secret())?)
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
        Ok(self
            .sign_ins
            .save_anywhere(record, &tokens.to_secret(), place)?)
    }

    /// Forget `account`'s tokens, wherever they are, and keep its record,
    /// its client and its identity, for a later sign-in.
    ///
    /// # Errors
    ///
    /// Returns [`AccountError`] when they cannot be removed.
    pub fn sign_out(&self, account: &str) -> Result<(), AccountError> {
        Ok(self.sign_ins.sign_out::<AccountRecord>(account)?)
    }

    /// Forget `account` whole: its tokens, wherever they are, and its
    /// record, so its next sign-in registers a new client. For a client the
    /// issuer no longer knows.
    ///
    /// # Errors
    ///
    /// Returns [`AccountError`] when anything kept cannot be removed.
    pub fn forget(&self, account: &str) -> Result<(), AccountError> {
        Ok(self.sign_ins.forget::<AccountRecord>(account)?)
    }

    /// Hold `account`'s lock, waiting at most `wait` for another process
    /// that holds it. Renewal reads the account again once it holds this.
    ///
    /// # Errors
    ///
    /// Returns [`AccountError::Busy`] after `wait`, and [`AccountError`] for
    /// a lock file that cannot be opened.
    pub fn lock(&self, account: &str, wait: Duration) -> Result<AccountLock, AccountError> {
        Ok(self.sign_ins.lock(account, wait)?)
    }
}

// ---------------------------------------------------------------------------
// Files the person alone may read, shared by every kind and by the egress
// gateway's authority.
// ---------------------------------------------------------------------------

fn euid() -> u32 {
    rustix::process::geteuid().as_raw()
}

/// [`private_dir`], and refused, too, when anyone else may list it: a kind's
/// own directory, whose names are the person's alone.
pub(crate) fn sign_ins_dir(dir: &Path) -> Result<(), StoreError> {
    use std::os::unix::fs::MetadataExt as _;
    private_dir(dir)?;
    let mode = std::fs::symlink_metadata(dir)
        .map_err(|e| StoreError::Io(dir.to_owned(), e))?
        .mode();
    if mode & 0o077 != 0 {
        return Err(StoreError::Unsafe(dir.to_owned(), "others may read it"));
    }
    Ok(())
}

/// Make `dir` `0700` if it is absent, and refuse it when it is a link,
/// another user's, or writable by anyone else.
pub(crate) fn private_dir(dir: &Path) -> Result<(), StoreError> {
    use std::os::unix::fs::{DirBuilderExt as _, MetadataExt as _};
    match std::fs::symlink_metadata(dir) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            std::fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(dir)
                .map_err(|e| StoreError::Io(dir.to_owned(), e))?;
            Ok(())
        }
        Err(e) => Err(StoreError::Io(dir.to_owned(), e)),
        Ok(meta) => {
            if !meta.is_dir() {
                return Err(StoreError::Unsafe(dir.to_owned(), "not a directory"));
            }
            if meta.uid() != euid() {
                return Err(StoreError::Unsafe(dir.to_owned(), "another user's"));
            }
            if meta.mode() & 0o022 != 0 {
                return Err(StoreError::Unsafe(dir.to_owned(), "others may write to it"));
            }
            Ok(())
        }
    }
}

/// The file at `path`, `None` when absent, refused when it is a link,
/// another user's, readable by anyone else, no text, or too large.
pub(crate) fn read_private(path: &Path) -> Result<Option<String>, StoreError> {
    read_private_bytes(path, MAX_FILE_BYTES)?
        .map(String::from_utf8)
        .transpose()
        .map_err(|_| StoreError::Malformed(path.to_owned(), "it is no text".to_owned()))
}

/// The same, whatever it holds, at most `most` bytes of it.
fn read_private_bytes(path: &Path, most: u64) -> Result<Option<Vec<u8>>, StoreError> {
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
            return Err(StoreError::Unsafe(path.to_owned(), "a link"));
        }
        Err(e) => return Err(StoreError::Io(path.to_owned(), e)),
    };
    let meta = file
        .metadata()
        .map_err(|e| StoreError::Io(path.to_owned(), e))?;
    if !meta.is_file() {
        return Err(StoreError::Unsafe(path.to_owned(), "not a file"));
    }
    if meta.uid() != euid() {
        return Err(StoreError::Unsafe(path.to_owned(), "another user's"));
    }
    if meta.mode() & 0o077 != 0 {
        return Err(StoreError::Unsafe(path.to_owned(), "others may read it"));
    }
    let mut bytes = Vec::new();
    file.take(most + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| StoreError::Io(path.to_owned(), e))?;
    if bytes.len() as u64 > most {
        return Err(StoreError::Malformed(
            path.to_owned(),
            "too large".to_owned(),
        ));
    }
    Ok(Some(bytes))
}

pub(crate) fn open_private(path: &Path, truncate: bool) -> Result<std::fs::File, StoreError> {
    use std::os::unix::fs::OpenOptionsExt as _;
    std::fs::OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(truncate)
        .mode(0o600)
        .custom_flags(rustix::fs::OFlags::NOFOLLOW.bits() as i32)
        .open(path)
        .map_err(|e| StoreError::Io(path.to_owned(), e))
}

/// Write `bytes` to `path` whole: a `0600` temporary file beside it,
/// flushed, then renamed over it, so a reader finds the old file or the new
/// one and never a part.
pub(crate) fn write_private(path: &Path, bytes: &[u8]) -> Result<(), StoreError> {
    let dir = path
        .parent()
        .ok_or_else(|| StoreError::Unsafe(path.to_owned(), "no directory"))?;
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| StoreError::Unsafe(path.to_owned(), "no name"))?;
    let temporary = dir.join(format!(".{name}.{}.partial", std::process::id()));
    remove_if_present(&temporary)?;
    let mut file = open_private(&temporary, true)?;
    let written = file
        .write_all(bytes)
        .and_then(|()| file.sync_all())
        .and_then(|()| std::fs::rename(&temporary, path));
    if let Err(e) = written {
        let _ = std::fs::remove_file(&temporary);
        return Err(StoreError::Io(path.to_owned(), e));
    }
    // The rename is durable once the directory is.
    std::fs::File::open(dir)
        .and_then(|d| d.sync_all())
        .map_err(|e| StoreError::Io(dir.to_owned(), e))
}

fn remove_if_present(path: &Path) -> Result<(), StoreError> {
    match std::fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(StoreError::Io(path.to_owned(), e)),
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

    /// An account's record store wrote it, byte for byte: its tokens in a file.
    const RECORD_BEFORE: &str = r#"{
  "schema_version": 1,
  "account": "chatgpt",
  "issuer": "https://auth.openai.com",
  "subject": "user-abc",
  "email": "person@example.com",
  "client_id": "oaiapp_issued",
  "ext_agent_host_id": "urn:uuid:00000000-0000-4000-8000-000000000000",
  "scopes": [
    "chatgpt.tokens.use.direct"
  ],
  "access_expires_at": 1800003600,
  "earliest_refresh_at": 1800000600,
  "saved_at": "2027-01-15T08:00:00Z",
  "tokens": "FILE"
}"#;

    /// Its tokens' file, byte for byte.
    const TOKENS_BEFORE: &str =
        r#"{"id_token":"id-1","access_token":"access-1","refresh_token":"refresh-1"}"#;

    /// Another account's record store wrote it: its tokens in the keyring,
    /// under `chatgpt:work`, as [`KEYRING_BEFORE`].
    const KEYRING_RECORD_BEFORE: &str = r#"{
  "schema_version": 1,
  "account": "work",
  "issuer": "https://auth.openai.com",
  "subject": "user-abc",
  "email": null,
  "client_id": "oaiapp_issued",
  "ext_agent_host_id": "urn:uuid:00000000-0000-4000-8000-000000000000",
  "scopes": [
    "chatgpt.tokens.use.direct"
  ],
  "access_expires_at": 1800003600,
  "earliest_refresh_at": null,
  "saved_at": "2027-01-15T08:00:00Z",
  "tokens": "KEYRING"
}"#;

    /// That account's keyring entry, byte for byte.
    const KEYRING_BEFORE: &str =
        r#"{"id_token":"id-2","access_token":"access-2","refresh_token":"refresh-2"}"#;

    fn place_before(path: &Path, text: &str) {
        use std::os::unix::fs::{DirBuilderExt as _, OpenOptionsExt as _};
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(path.parent().unwrap())
            .unwrap();
        let mut file = std::fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(path)
            .unwrap();
        file.write_all(text.as_bytes()).unwrap();
    }

    // "The account store's shared part is generalized in place, its ChatGPT
    // records read and written as before." Records, a tokens file and a keyring
    // entry that store wrote read back, and are written again byte for byte,
    // under `accounts/` and `chatgpt:<account>`.
    #[test]
    fn a_chatgpt_account_kept_before_the_shared_store_reads_back_and_is_written_the_same() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("oath");
        place_before(&root.join("accounts/chatgpt.json"), RECORD_BEFORE);
        place_before(&root.join("accounts/chatgpt.tokens.json"), TOKENS_BEFORE);
        place_before(&root.join("accounts/work.json"), KEYRING_RECORD_BEFORE);
        let keyring = Arc::new(MemoryKeyring::default());
        keyring.entries.lock().unwrap().insert(
            ("oath".to_owned(), "chatgpt:work".to_owned()),
            KEYRING_BEFORE.to_owned(),
        );
        let store = AccountStore::new(StateDirectory::at(&root), keyring.clone());

        let read = store.read("chatgpt").unwrap().unwrap();
        let mut expected = record("chatgpt");
        expected.earliest_refresh_at = Some(1_800_000_600);
        expected.tokens = Some(TokenPlace::File);
        assert_eq!(read, expected);
        let tokens = store.tokens(&read).unwrap();
        assert_eq!(tokens.id_token.as_ref().unwrap().expose_to_send(), "id-1");
        assert_eq!(tokens.access.expose_to_send(), "access-1");
        assert_eq!(
            tokens.refresh.as_ref().unwrap().expose_to_send(),
            "refresh-1"
        );

        let work = store.read("work").unwrap().unwrap();
        assert_eq!(
            (work.email.as_deref(), work.tokens),
            (None, Some(TokenPlace::Keyring))
        );
        let work_tokens = store.tokens(&work).unwrap();
        assert_eq!(work_tokens.access.expose_to_send(), "access-2");
        assert_eq!(
            store
                .list()
                .unwrap()
                .iter()
                .map(|r| r.account.as_str())
                .collect::<Vec<_>>(),
            ["chatgpt", "work"]
        );

        // Written again, each is the same bytes in the same places.
        store.save(&read, &tokens).unwrap();
        store.save(&work, &work_tokens).unwrap();
        let text = |name: &str| std::fs::read_to_string(root.join("accounts").join(name)).unwrap();
        assert_eq!(text("chatgpt.json"), RECORD_BEFORE);
        assert_eq!(text("chatgpt.tokens.json"), TOKENS_BEFORE);
        assert_eq!(text("work.json"), KEYRING_RECORD_BEFORE);
        assert_eq!(
            keyring.entries.lock().unwrap().clone(),
            HashMap::from([(
                ("oath".to_owned(), "chatgpt:work".to_owned()),
                KEYRING_BEFORE.to_owned()
            )])
        );
        assert_eq!(mode(&root.join("accounts/chatgpt.json")), 0o600);
    }

    /// A sign-in of another kind, as a remote MCP server's session is: its
    /// own record, directory and keyring prefix.
    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    struct OtherRecord {
        name: String,
        url: String,
        expires_at: Option<i64>,
        tokens: Option<TokenPlace>,
    }

    impl SignInRecord for OtherRecord {
        fn name(&self) -> &str {
            &self.name
        }

        fn check(&self, name: &str) -> Result<(), String> {
            if self.name == name {
                Ok(())
            } else {
                Err("another sign-in's".to_owned())
            }
        }

        fn tokens(&self) -> Option<TokenPlace> {
            self.tokens
        }

        fn set_tokens(&mut self, place: Option<TokenPlace>) {
            self.tokens = place;
        }

        fn access_expires_at(&self) -> Option<i64> {
            self.expires_at
        }

        fn set_access_expires_at(&mut self, at: Option<i64>) {
            self.expires_at = at;
        }

        fn sign_out(&mut self) {
            self.tokens = None;
            self.expires_at = None;
        }
    }

    const OTHER: SignInKind = SignInKind {
        directory: "oauth",
        keyring_prefix: "mcp",
        valid_name: |name| name.starts_with("extension-") && valid_account_name(name),
        sealed: false,
    };

    // What is too large for a keyring is in a file no one reads without the
    // key the keyring has: not whoever has the file, nor with another's key or
    // under another's name; and it goes with the sign-in.
    #[test]
    fn what_is_too_large_for_a_keyring_is_sealed_with_a_key_it_has() {
        const SEALED: SignInKind = SignInKind {
            directory: "sites",
            keyring_prefix: "site",
            sealed: true,
            ..OTHER
        };
        for unreachable in [false, true] {
            let dir = tempfile::tempdir().unwrap();
            let keyring = Arc::new(MemoryKeyring {
                unreachable,
                ..MemoryKeyring::default()
            });
            let state = StateDirectory::at(dir.path().join("oath"));
            let store = SignInStore::new(state, keyring.clone(), SEALED);
            let mut signed = OtherRecord {
                name: "extension-a".to_owned(),
                url: "https://a.example".to_owned(),
                expires_at: None,
                tokens: None,
            };
            let large = "a secret word ".repeat(100_000);
            let place = store
                .save_anywhere(
                    &mut signed,
                    &Secret::new(large.clone()),
                    TokenPlace::Keyring,
                )
                .unwrap();
            assert_eq!(place == TokenPlace::File, unreachable);
            let path = dir.path().join("oath/sites/extension-a.sealed");
            let sealed = std::fs::read(&path).unwrap();
            assert_eq!(mode(&path), 0o600);
            assert!(!sealed.windows(6).any(|part| part == b"secret"));
            assert_eq!(store.tokens(&signed).unwrap().expose_to_send(), large);
            assert_eq!(store.list::<OtherRecord>().unwrap(), [signed.clone()]);

            // Kept again it is sealed anew, with the same key.
            let key = store.kept(&signed).unwrap();
            store.save(&signed, &Secret::new(large.clone())).unwrap();
            assert_eq!(
                store.kept(&signed).unwrap().expose_to_send(),
                key.expose_to_send()
            );
            assert_ne!(std::fs::read(&path).unwrap(), sealed);

            // Another's file under this name is not opened, nor one changed.
            let mut other = OtherRecord {
                name: "extension-b".to_owned(),
                ..signed.clone()
            };
            store
                .save_anywhere(&mut other, &Secret::new("b".into()), place)
                .unwrap();
            std::fs::copy(dir.path().join("oath/sites/extension-b.sealed"), &path).unwrap();
            assert!(matches!(
                store.tokens(&signed),
                Err(StoreError::Malformed(..))
            ));
            let mut changed = sealed;
            changed[40] ^= 1;
            std::fs::write(&path, changed).unwrap();
            assert!(store.tokens(&signed).is_err());

            store.sign_out::<OtherRecord>("extension-a").unwrap();
            assert!(!path.exists());
            assert_eq!(
                keyring.entries.lock().unwrap().len(),
                usize::from(!unreachable)
            );
        }
    }

    // The store is shared by kind. Another kind's sign-in of the same name is
    // kept apart from a ChatGPT account, in its own directory under the same
    // refusals, under its own keyring prefix and its own lock, and each kind
    // refuses a name its rule does not allow.
    #[test]
    fn two_kinds_of_sign_in_are_kept_apart_in_one_state_directory() {
        let dir = tempfile::tempdir().unwrap();
        let keyring = Arc::new(MemoryKeyring::default());
        let state = StateDirectory::at(dir.path().join("oath"));
        let accounts = AccountStore::new(state.clone(), keyring.clone());
        let other = SignInStore::new(state, keyring.clone(), OTHER);
        let name = "extension-a";

        let mut account = record(name);
        accounts
            .save_anywhere(&mut account, &tokens(1), TokenPlace::Keyring)
            .unwrap();
        let mut signed = OtherRecord {
            name: name.to_owned(),
            url: "https://mcp.example/api".to_owned(),
            expires_at: Some(1_800_000_000),
            tokens: None,
        };
        assert_eq!(
            other
                .save_anywhere(
                    &mut signed,
                    &Secret::new("other-material".into()),
                    TokenPlace::Keyring
                )
                .unwrap(),
            TokenPlace::Keyring
        );
        {
            let entries = keyring.entries.lock().unwrap();
            assert_eq!(entries.len(), 2);
            assert!(entries.contains_key(&("oath".to_owned(), "mcp:extension-a".to_owned())));
            assert!(entries.contains_key(&("oath".to_owned(), "chatgpt:extension-a".to_owned())));
        }
        assert_eq!(mode(&dir.path().join("oath/oauth")), 0o700);
        assert_eq!(mode(&dir.path().join("oath/oauth/extension-a.json")), 0o600);
        assert_eq!(other.list::<OtherRecord>().unwrap(), [signed.clone()]);
        assert_eq!(accounts.list().unwrap(), [account.clone()]);

        // One kind's lock does not hold the other's of the same name.
        let held = other.lock(name, Duration::from_secs(1)).unwrap();
        let _account_lock = accounts.lock(name, Duration::from_millis(100)).unwrap();
        assert!(matches!(
            other.lock(name, Duration::from_millis(100)),
            Err(StoreError::Busy(_))
        ));
        drop(held);

        // Signing one out leaves the other signed in.
        other.sign_out::<OtherRecord>(name).unwrap();
        let after = other.read::<OtherRecord>(name).unwrap().unwrap();
        assert_eq!((after.tokens, after.expires_at), (None, None));
        assert!(matches!(
            other.tokens(&after),
            Err(StoreError::SignedOut(_))
        ));
        assert_eq!(
            accounts
                .tokens(&accounts.read(name).unwrap().unwrap())
                .unwrap()
                .access
                .expose_to_send(),
            "access-1"
        );
        assert_eq!(keyring.entries.lock().unwrap().len(), 1);

        // Each kind's rule refuses a name the other allows.
        assert!(matches!(
            other.read::<OtherRecord>("chatgpt"),
            Err(StoreError::BadName(_))
        ));
        assert!(matches!(
            other.lock("../accounts/x", LOCK_WAIT),
            Err(StoreError::BadName(_))
        ));

        // The same refusals hold of its directory.
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(
            dir.path().join("oath/oauth"),
            std::fs::Permissions::from_mode(0o750),
        )
        .unwrap();
        assert!(matches!(
            other.read::<OtherRecord>(name),
            Err(StoreError::Unsafe(_, "others may read it"))
        ));
        assert!(accounts.read(name).unwrap().is_some());
    }

    // The shared store names files and reasons, never what a token file holds,
    // and a sign-in's tokens never reach its record.
    #[test]
    fn the_shared_stores_errors_and_records_carry_no_material() {
        let dir = tempfile::tempdir().unwrap();
        let keyring = Arc::new(MemoryKeyring::default());
        let store = SignInStore::new(StateDirectory::at(dir.path()), keyring, OTHER);
        let mut signed = OtherRecord {
            name: "extension-b".to_owned(),
            url: "https://mcp.example/api".to_owned(),
            expires_at: None,
            tokens: None,
        };
        store
            .save_anywhere(
                &mut signed,
                &Secret::new("file-material".into()),
                TokenPlace::File,
            )
            .unwrap();
        let record_text =
            std::fs::read_to_string(dir.path().join("oauth/extension-b.json")).unwrap();
        assert!(!record_text.contains("file-material"), "{record_text}");
        assert_eq!(
            store.tokens(&signed).unwrap().expose_to_send(),
            "file-material"
        );

        // A record that names no place for its tokens is refused unwritten.
        signed.tokens = None;
        let refused = store
            .save(&signed, &Secret::new("unwritten-material".into()))
            .unwrap_err();
        // A ChatGPT tokens file that is not this build's is refused by name.
        let accounts = AccountStore::new(
            StateDirectory::at(dir.path()),
            Arc::new(MemoryKeyring::default()),
        );
        let mut kept = record("chatgpt");
        accounts
            .save_anywhere(&mut kept, &tokens(1), TokenPlace::File)
            .unwrap();
        std::fs::write(
            dir.path().join("accounts/chatgpt.tokens.json"),
            r#"{"access_token":"garbled-material","extra":"x"}"#,
        )
        .unwrap();
        let garbled = accounts.tokens(&kept).unwrap_err();
        let shown = format!("{refused}{refused:?}{garbled}{garbled:?}{store:?}{accounts:?}");
        for material in [
            "file-material",
            "unwritten-material",
            "garbled-material",
            "access-1",
        ] {
            assert!(!shown.contains(material), "{material}: {shown}");
        }
    }
}

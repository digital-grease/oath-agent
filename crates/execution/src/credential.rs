//! The host's credential resolver.
//!
//! The contract, [`CredentialResolver`] and [`Secret`], is the domain's
//! (`oath_core::secret`), so a provider adapter and the MCP gateway share it
//! without depending on each other. This is the one implementation that
//! reaches the keyring and the process environment.
//!
//! # Where the material is read from
//!
//! The Secret Service keyring first, and an environment variable as the fallback. A
//! binding's sources are tried in order. A source that is absent or unreachable
//! passes to the next; a source that answers ends the search, so a keyring entry
//! always wins over a stale variable.
//!
//! A key may also be kept in a **protected file**,
//! `$XDG_STATE_HOME/oath/keys/<binding>.key`, `0600` in a directory `0700`, written
//! whole and synced, where no keyring can be reached ([`KeyFiles`]): a binding
//! naming a keyring entry has it as its next source, so the order is the keyring,
//! the file, then the variable. A file that is present but not the person's alone
//! refuses the binding rather than passing over it. Whether the keyring can be
//! reached is judged before a key is written ([`Keyring::reachable`],
//! [`store_key`]), not learnt from a failed write, and a binding none of whose
//! sources answers fails saying why each gave nothing
//! ([`CredentialError::Missing`]), never at a log level below the default.
//!
//! # Stored bindings
//!
//! A remote integration names a binding stored from configuration.
//! [`resolve_stored`] reads it by name, and only for the integration it is for, and
//! only while it is `ACTIVE`: a binding's name in an integration's configuration is
//! a project's text when the project is trusted, and must not reach a binding
//! declared for another integration.

use std::sync::Arc;

use oath_core::inference::{CredentialSource, CredentialStatus};
pub use oath_core::secret::{CredentialError, CredentialResolver, Secret};
use oath_store::Database;
use oath_store::repository::credential;

/// A keyring the resolver can read. A seam, so the resolver's ordering can be
/// tested without a Secret Service.
pub trait Keyring: Send + Sync + std::fmt::Debug {
    /// The material stored for `service` and `account`.
    ///
    /// `Ok(None)` when there is no such entry, `Err` when the keyring could
    /// not be asked at all. The resolver treats both as "try the next source"
    /// and keeps why, because a locked or absent keyring is an operational
    /// fact rather than a reason to refuse a fallback the operator
    /// configured.
    ///
    /// # Errors
    ///
    /// The keyring's own account of why it could not answer.
    fn get(&self, service: &str, account: &str) -> Result<Option<Secret>, String>;

    /// Whether the keyring can be reached at all, judged before anything is
    /// written to it. One that cannot say is taken as reachable, its write's
    /// own failure then deciding.
    ///
    /// # Errors
    ///
    /// Which part is missing, in a person's words: for the Secret Service,
    /// the bus's address unset, no bus answering, or no service on it.
    fn reachable(&self) -> Result<(), String> {
        Ok(())
    }
}

/// The process environment, as the resolver reads it. A seam for the same
/// reason as [`Keyring`]: tests cannot safely change a running process's
/// environment.
pub trait Environment: Send + Sync + std::fmt::Debug {
    /// The value of `variable`, if it is set.
    fn get(&self, variable: &str) -> Option<Secret>;
}

/// The real process environment.
#[derive(Debug, Clone, Copy, Default)]
pub struct ProcessEnvironment;

impl Environment for ProcessEnvironment {
    fn get(&self, variable: &str) -> Option<Secret> {
        std::env::var(variable).ok().map(Secret::new)
    }
}

/// The variable naming the session bus's address.
pub const SESSION_BUS_VARIABLE: &str = "DBUS_SESSION_BUS_ADDRESS";

/// The name the Secret Service owns on the session bus.
pub const SECRET_SERVICE_NAME: &str = "org.freedesktop.secrets";

/// The Secret Service keyring, over D-Bus.
///
/// Connected lazily, on the first read, so a host with no Secret Service pays
/// nothing until a binding asks, and then passes to the fallback.
///
/// The session bus is the one [`SESSION_BUS_VARIABLE`] names, and
/// with it unset the keyring is not reached at all, for reading as for writing,
/// rather than at a socket guessed from the runtime directory, so that what
/// [`Keyring::reachable`] judges is what a read and a write then use.
#[derive(Debug, Default)]
pub struct SecretServiceKeyring {
    store: std::sync::OnceLock<Result<Arc<zbus_secret_service_keyring_store::Store>, String>>,
}

impl SecretServiceKeyring {
    /// A keyring that connects when first read.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }
}

/// Why no session bus is named: its variable unset or empty.
fn bus_named() -> Result<(), String> {
    match std::env::var_os(SESSION_BUS_VARIABLE) {
        Some(address) if !address.is_empty() => Ok(()),
        _ => Err(format!("no session bus: {SESSION_BUS_VARIABLE} is not set")),
    }
}

impl SecretServiceKeyring {
    /// The entry for `service` and `account`, connecting on first use.
    pub(crate) fn entry(
        &self,
        service: &str,
        account: &str,
    ) -> Result<keyring_core::Entry, String> {
        use keyring_core::api::CredentialStoreApi as _;

        bus_named()?;
        let store = self
            .store
            .get_or_init(|| {
                zbus_secret_service_keyring_store::Store::new().map_err(|e| e.to_string())
            })
            .as_ref()
            .map_err(Clone::clone)?;
        store
            .build(service, account, None)
            .map_err(|e| e.to_string())
    }

    /// The account of every entry under `service`, by the Secret Service's
    /// own search on its `service` attribute, sorted and each once.
    pub(crate) fn search(&self, service: &str) -> Result<Vec<String>, String> {
        use keyring_core::api::CredentialStoreApi as _;

        bus_named()?;
        let store = self
            .store
            .get_or_init(|| {
                zbus_secret_service_keyring_store::Store::new().map_err(|e| e.to_string())
            })
            .as_ref()
            .map_err(Clone::clone)?;
        let found = store
            .search(&std::collections::HashMap::from([("service", service)]))
            .map_err(|e| e.to_string())?;
        let mut accounts: Vec<String> = found
            .iter()
            .filter_map(keyring_core::Entry::get_specifiers)
            .filter(|(of, _)| of == service)
            .map(|(_, account)| account)
            .collect();
        accounts.sort();
        accounts.dedup();
        Ok(accounts)
    }
}

impl Keyring for SecretServiceKeyring {
    fn get(&self, service: &str, account: &str) -> Result<Option<Secret>, String> {
        let entry = self.entry(service, account)?;
        match entry.get_password() {
            Ok(material) => Ok(Some(Secret::new(material))),
            Err(keyring_core::Error::NoEntry) => Ok(None),
            Err(error) => Err(error.to_string()),
        }
    }

    /// The session bus [`SESSION_BUS_VARIABLE`] names answers, and
    /// [`SECRET_SERVICE_NAME`] is owned on it.
    fn reachable(&self) -> Result<(), String> {
        bus_named()?;
        secret_service_on_bus()
    }
}

#[cfg(target_os = "linux")]
fn secret_service_on_bus() -> Result<(), String> {
    let bus = zbus::blocking::Connection::session().map_err(|e| {
        format!("no session bus answers at the address {SESSION_BUS_VARIABLE} names ({e})")
    })?;
    let owned: bool = bus
        .call_method(
            Some("org.freedesktop.DBus"),
            "/org/freedesktop/DBus",
            Some("org.freedesktop.DBus"),
            "NameHasOwner",
            &(SECRET_SERVICE_NAME,),
        )
        .and_then(|reply| reply.body().deserialize())
        .map_err(|e| format!("the session bus did not answer ({e})"))?;
    if owned {
        Ok(())
    } else {
        Err(format!(
            "no Secret Service: {SECRET_SERVICE_NAME} is not on the session bus"
        ))
    }
}

#[cfg(not(target_os = "linux"))]
fn secret_service_on_bus() -> Result<(), String> {
    Err("no Secret Service on this platform".to_owned())
}

// ---------------------------------------------------------------------------
// The protected key file.
// ---------------------------------------------------------------------------

/// The directory of the state directory a key's protected file is in.
pub const KEYS_DIRECTORY: &str = "keys";

/// Why a protected key file could not be read, written or removed. Never
/// carries material.
#[derive(Debug, thiserror::Error)]
pub enum KeyFileError {
    /// The name is not a binding's.
    #[error("{0:?} is not a binding's name: lowercase letters, digits and single hyphens")]
    BadName(String),
    /// The file, or its directory, could not be used.
    #[error(transparent)]
    Store(#[from] crate::account::StoreError),
}

/// The protected key files of a state directory: `keys/<binding>.key`, each
/// `0600` in a `0700` directory no one else may list, written whole to a
/// temporary file, synced and renamed, and refused, never read, when it is a
/// link, another user's or readable by anyone else, as a sign-in's tokens
/// are (`crate::account`).
#[derive(Debug, Clone)]
pub struct KeyFiles {
    state: crate::account::StateDirectory,
}

impl KeyFiles {
    /// The key files of `state`.
    #[must_use]
    pub const fn new(state: crate::account::StateDirectory) -> Self {
        Self { state }
    }

    /// The host's: under `$XDG_STATE_HOME/oath`, or `~/.local/state/oath`.
    ///
    /// # Errors
    ///
    /// When neither is set.
    pub fn host() -> Result<Self, KeyFileError> {
        Ok(Self::new(crate::account::StateDirectory::host()?))
    }

    /// The directory the files are in.
    #[must_use]
    pub fn directory(&self) -> std::path::PathBuf {
        self.state.root().join(KEYS_DIRECTORY)
    }

    /// The file `binding`'s key is kept in.
    ///
    /// # Errors
    ///
    /// Returns [`KeyFileError::BadName`] for a name that is not a binding's,
    /// which is a file name's safe form and holds no `.` or `/`.
    pub fn path(&self, binding: &str) -> Result<std::path::PathBuf, KeyFileError> {
        if !oath_core::extension::valid_skill_name(binding) {
            return Err(KeyFileError::BadName(binding.to_owned()));
        }
        Ok(self.directory().join(format!("{binding}.key")))
    }

    /// The key kept for `binding`, `None` when there is no file.
    ///
    /// # Errors
    ///
    /// Returns [`KeyFileError`] for a file or directory that is not the
    /// person's alone, or cannot be read.
    pub fn read(&self, binding: &str) -> Result<Option<Secret>, KeyFileError> {
        let path = self.path(binding)?;
        let directory = self.directory();
        if !directory.exists() {
            return Ok(None);
        }
        crate::account::sign_ins_dir(&directory)?;
        Ok(crate::account::read_private(&path)?.map(Secret::new))
    }

    /// Keep `material` as `binding`'s key, replacing any, and return the
    /// file's path.
    ///
    /// # Errors
    ///
    /// Returns [`KeyFileError`] when it cannot be written.
    pub fn write(
        &self,
        binding: &str,
        material: &Secret,
    ) -> Result<std::path::PathBuf, KeyFileError> {
        let path = self.path(binding)?;
        crate::account::private_dir(self.state.root())?;
        crate::account::sign_ins_dir(&self.directory())?;
        crate::account::write_private(&path, material.expose_to_send().as_bytes())?;
        Ok(path)
    }

    /// Remove `binding`'s file; whether there was one.
    ///
    /// # Errors
    ///
    /// Returns [`KeyFileError`] when it cannot be removed.
    pub fn remove(&self, binding: &str) -> Result<bool, KeyFileError> {
        let path = self.path(binding)?;
        match std::fs::remove_file(&path) {
            Ok(()) => Ok(true),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
            Err(e) => Err(crate::account::StoreError::Io(path, e).into()),
        }
    }
}

/// Where a key was kept.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyPlace {
    /// The keyring entry its binding names.
    Keyring,
    /// Its protected file.
    File,
}

/// What [`store_key`] did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredKey {
    /// Where the key went.
    pub place: KeyPlace,
    /// Its file, when it went to one.
    pub path: Option<std::path::PathBuf>,
    /// Why the keyring was not used, when it was not: judged unreachable
    /// before the write, or its write refused.
    pub keyring: Option<String>,
}

/// Keep `material` as `binding`'s key: in the keyring entry `service` and
/// `account` where the keyring is judged reachable and takes it, and
/// otherwise in its protected file. The keyring is judged first, not learnt
/// from a failed write; a write it refuses after all is kept in the file too,
/// and said. A key kept in the keyring removes a file left from an earlier one,
/// so no stale copy stays on disk.
///
/// # Errors
///
/// Returns [`KeyFileError`] when the file it falls to cannot be written, or
/// a stale one removed.
pub fn store_key(
    keyring: &dyn crate::account::AccountKeyring,
    files: &KeyFiles,
    binding: &str,
    service: &str,
    account: &str,
    material: &Secret,
) -> Result<StoredKey, KeyFileError> {
    files.path(binding)?;
    let why = match keyring.reachable() {
        Ok(()) => match keyring.set(service, account, material) {
            Ok(()) => {
                files.remove(binding)?;
                return Ok(StoredKey {
                    place: KeyPlace::Keyring,
                    path: None,
                    keyring: None,
                });
            }
            Err(refused) => format!("the keyring refused it ({refused})"),
        },
        Err(unreachable) => format!("the keyring could not be reached ({unreachable})"),
    };
    let path = files.write(binding, material)?;
    Ok(StoredKey {
        place: KeyPlace::File,
        path: Some(path),
        keyring: Some(why),
    })
}

/// What [`remove_key`] removed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemovedKey {
    /// Whether the keyring's entry was removed, or why it could not be.
    pub keyring: Result<(), String>,
    /// Whether there was a protected file, now removed.
    pub file: bool,
}

/// Remove `binding`'s key from both places: its keyring entry, where the
/// keyring can be reached, and its protected file.
///
/// # Errors
///
/// Returns [`KeyFileError`] when the file cannot be removed.
pub fn remove_key(
    keyring: &dyn crate::account::AccountKeyring,
    files: &KeyFiles,
    binding: &str,
    service: &str,
    account: &str,
) -> Result<RemovedKey, KeyFileError> {
    files.path(binding)?;
    let keyring = keyring
        .reachable()
        .and_then(|()| keyring.delete(service, account));
    let file = files.remove(binding)?;
    Ok(RemovedKey { keyring, file })
}

/// Which of a binding's sources held its material.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FoundIn {
    /// Its keyring entry.
    Keyring,
    /// Its protected file.
    File,
    /// Its environment variable.
    Environment,
}

/// The host's resolver: each binding's sources, in order.
///
/// `Debug` is written by hand and shows neither source.
#[derive(Clone)]
pub struct HostCredentialResolver {
    keyring: Arc<dyn Keyring>,
    environment: Arc<dyn Environment>,
    keys: Option<KeyFiles>,
}

impl std::fmt::Debug for HostCredentialResolver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HostCredentialResolver")
            .finish_non_exhaustive()
    }
}

impl HostCredentialResolver {
    /// A resolver over the Secret Service, the host's protected key files
    /// and the process environment.
    #[must_use]
    pub fn system() -> Self {
        let resolver = Self::new(
            Arc::new(SecretServiceKeyring::new()),
            Arc::new(ProcessEnvironment),
        );
        match KeyFiles::host() {
            Ok(keys) => resolver.with_key_files(keys),
            Err(_) => resolver,
        }
    }

    /// A resolver over the given keyring and environment, and no protected
    /// key files: a binding's file is then passed over as absent.
    #[must_use]
    pub fn new(keyring: Arc<dyn Keyring>, environment: Arc<dyn Environment>) -> Self {
        Self {
            keyring,
            environment,
            keys: None,
        }
    }

    /// The same, reading protected key files from `keys`.
    #[must_use]
    pub fn with_key_files(mut self, keys: KeyFiles) -> Self {
        self.keys = Some(keys);
        self
    }

    /// The material of the binding named `name`, and which of its sources
    /// held it: what `oath model key status` reports, the material dropped
    /// unread.
    ///
    /// # Errors
    ///
    /// As [`CredentialResolver::resolve`].
    pub fn find(
        &self,
        name: &str,
        sources: &[CredentialSource],
    ) -> Result<(FoundIn, Secret), CredentialError> {
        let mut reasons = Vec::new();
        let mut unread = false;
        for source in sources {
            let found = match source {
                CredentialSource::Keyring { service, account } => {
                    match self.keyring.get(service, account) {
                        Ok(Some(found)) => Some((FoundIn::Keyring, found)),
                        Ok(None) => {
                            reasons.push("no keyring entry".to_owned());
                            None
                        }
                        Err(detail) => {
                            let none = self.keyring.reachable().err();
                            unread |= none.is_none();
                            let why = none.unwrap_or(detail);
                            reasons.push(format!("the keyring could not be reached ({why})"));
                            None
                        }
                    }
                }
                CredentialSource::Environment { variable } => {
                    let found = self.environment.get(variable);
                    if found.is_none() {
                        reasons.push(format!("`{variable}` is not set"));
                    }
                    found.map(|found| (FoundIn::Environment, found))
                }
                // A signed-in account's access is renewed as it is used, by
                // the token source the runtime gives an adapter, never read
                // here as if it were a key.
                CredentialSource::Account { .. } => {
                    return Err(CredentialError::Invalid {
                        binding: name.to_owned(),
                        detail: "a signed-in account is used through its token source, not \
                                 read as a key"
                            .to_owned(),
                    });
                }
                // The binding's protected key file: absent, the next source is
                // read; present but not the person's alone, the binding is
                // refused, never passed over to a variable behind it.
                CredentialSource::ProtectedFile => match &self.keys {
                    None => {
                        reasons.push("no protected file (no state directory)".to_owned());
                        None
                    }
                    Some(keys) => match keys.read(name) {
                        Ok(Some(found)) => Some((FoundIn::File, found)),
                        Ok(None) => {
                            reasons.push("no protected file".to_owned());
                            None
                        }
                        Err(error) => {
                            return Err(CredentialError::Invalid {
                                binding: name.to_owned(),
                                detail: format!("its protected key file is refused: {error}"),
                            });
                        }
                    },
                },
                // An MCP server's OAuth session is renewed as it is used, by
                // the token source the runtime gives the gateway, never read
                // here as if it were a key.
                CredentialSource::OAuthSession { .. } => {
                    return Err(CredentialError::Invalid {
                        binding: name.to_owned(),
                        detail: "an OAuth session is used through its token source, not read \
                                 as a key"
                            .to_owned(),
                    });
                }
                // A cloud identity's access is got and renewed as it is used,
                // by the token source the runtime gives an adapter: reading it
                // here would run a person's program, or spend an identity
                // token that is exchanged once.
                CredentialSource::AnthropicFederation { .. }
                | CredentialSource::AccessCommand(_)
                | CredentialSource::OpenaiFederation { .. }
                | CredentialSource::GoogleCredentials { .. }
                | CredentialSource::AwsCommand(_) => {
                    return Err(CredentialError::Invalid {
                        binding: name.to_owned(),
                        detail: "a cloud identity is used through its token source, not read \
                                 as a key"
                            .to_owned(),
                    });
                }
            };
            if let Some((place, secret)) = found {
                if secret.expose_to_send().trim().is_empty() {
                    return Err(CredentialError::Invalid {
                        binding: name.to_owned(),
                        detail: "the material is empty".to_owned(),
                    });
                }
                remember_handed_out(&secret);
                return Ok((place, secret));
            }
        }
        if sources
            .iter()
            .any(|s| matches!(s, CredentialSource::Keyring { .. }))
        {
            reasons.push(format!("store one with `oath model key set {name}`"));
        }
        Err(CredentialError::Missing {
            binding: name.to_owned(),
            reasons,
            unread,
        })
    }
}

impl CredentialResolver for HostCredentialResolver {
    fn resolve(&self, name: &str, sources: &[CredentialSource]) -> Result<Secret, CredentialError> {
        self.find(name, sources).map(|(_, secret)| secret)
    }
}

/// How many of the values a resolver handed out are kept to scrub from the
/// host's log.
///
/// **Provisional**: a host resolves a credential per binding it uses, a
/// handful; 64 is far past any person's bindings, and keeps the scrub of each
/// log line cheap. The oldest is let go first.
pub const HANDED_OUT_KEPT: usize = 64;

/// Every credential value this process's resolvers have handed out, the
/// latest [`HANDED_OUT_KEPT`], zeroed when let go.
static HANDED_OUT: std::sync::Mutex<Vec<zeroize::Zeroizing<Vec<u8>>>> =
    std::sync::Mutex::new(Vec::new());

/// Scrub `secret` from this host's log from now on, as every key a resolver
/// hands out is: for a credential that comes from a token source, which no
/// resolver reads.
pub fn remember_handed_out(secret: &Secret) {
    let value = secret.expose_to_send().as_bytes();
    let mut kept = HANDED_OUT
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if kept.iter().any(|held| held.as_slice() == value) {
        return;
    }
    if kept.len() >= HANDED_OUT_KEPT {
        kept.remove(0);
    }
    kept.push(zeroize::Zeroizing::new(value.to_vec()));
}

/// `text` with every credential value this process's resolvers have handed
/// out, and its base64 forms, replaced by [`crate::scrub::REDACTED`]: what
/// the host's log passes each line through, beside the secret gate's
/// patterns, as a process's output passes through its own values' scrubber.
#[must_use]
pub fn scrub_handed_out(text: &str) -> String {
    let kept = HANDED_OUT
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if kept.is_empty() {
        return text.to_owned();
    }
    let scrubber = crate::scrub::Scrubber::for_values(kept.iter().map(|v| v.as_slice()));
    drop(kept);
    String::from_utf8_lossy(&crate::scrub::Scrubber::whole(&scrubber, text.as_bytes())).into_owned()
}

/// Why a stored binding was not used.
#[derive(Debug, thiserror::Error)]
pub enum StoredCredentialError {
    /// No binding has the name, or it is not `ACTIVE`.
    #[error("no active credential binding is named {0}")]
    Unknown(String),
    /// The binding is for another integration.
    #[error("credential binding {binding} is not for integration {integration}")]
    OtherIntegration {
        /// The binding's name.
        binding: String,
        /// The integration that asked.
        integration: String,
    },
    /// Its material could not be read.
    #[error(transparent)]
    Credential(#[from] CredentialError),
    /// The store failed.
    #[error(transparent)]
    Store(#[from] oath_store::StoreError),
}

/// The material of the stored binding named `name`, for `integration` only,
/// while the binding is `ACTIVE`.
///
/// # Errors
///
/// Returns [`StoredCredentialError`] for an unknown, revoked or suspended
/// binding, one for another integration, or material that cannot be read.
pub fn resolve_stored(
    db: &Database,
    resolver: &dyn CredentialResolver,
    name: &str,
    integration: &str,
) -> Result<Secret, StoredCredentialError> {
    let binding = credential::find(&db.reader()?, name)?
        .filter(|b| b.status == CredentialStatus::Active)
        .ok_or_else(|| StoredCredentialError::Unknown(name.to_owned()))?;
    if binding.provider_or_integration != integration {
        return Err(StoredCredentialError::OtherIntegration {
            binding: name.to_owned(),
            integration: integration.to_owned(),
        });
    }
    Ok(resolver.resolve(&binding.name, &binding.storage_ref)?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    #[derive(Debug, Default)]
    struct FakeKeyring {
        entries: std::sync::Mutex<HashMap<(String, String), String>>,
        broken: bool,
        refuses_writes: bool,
    }

    impl Keyring for FakeKeyring {
        fn get(&self, service: &str, account: &str) -> Result<Option<Secret>, String> {
            if self.broken {
                return Err("org.freedesktop.DBus.Error.ServiceUnknown".to_owned());
            }
            Ok(self
                .entries
                .lock()
                .unwrap()
                .get(&(service.to_owned(), account.to_owned()))
                .cloned()
                .map(Secret::new))
        }

        fn reachable(&self) -> Result<(), String> {
            if self.broken {
                return Err("no session bus: DBUS_SESSION_BUS_ADDRESS is not set".to_owned());
            }
            Ok(())
        }
    }

    impl crate::account::AccountKeyring for FakeKeyring {
        fn set(&self, service: &str, account: &str, material: &Secret) -> Result<(), String> {
            assert!(!self.broken, "an unreachable keyring is never written to");
            if self.refuses_writes {
                return Err("the collection is locked".to_owned());
            }
            self.entries.lock().unwrap().insert(
                (service.to_owned(), account.to_owned()),
                material.expose_to_send().to_owned(),
            );
            Ok(())
        }

        fn delete(&self, service: &str, account: &str) -> Result<(), String> {
            self.entries
                .lock()
                .unwrap()
                .remove(&(service.to_owned(), account.to_owned()));
            Ok(())
        }
    }

    #[derive(Debug, Default)]
    struct FakeEnvironment(HashMap<String, String>);

    impl Environment for FakeEnvironment {
        fn get(&self, variable: &str) -> Option<Secret> {
            self.0.get(variable).cloned().map(Secret::new)
        }
    }

    fn sources(fallback: bool) -> Vec<CredentialSource> {
        let mut sources = vec![CredentialSource::Keyring {
            service: "oath".into(),
            account: "anthropic".into(),
        }];
        if fallback {
            sources.push(CredentialSource::Environment {
                variable: "ANTHROPIC_API_KEY".into(),
            });
        }
        sources
    }

    // Every value a resolver hands out is scrubbed from what the host logs, its
    // base64 form too; one never handed out is not.
    #[test]
    fn a_value_the_resolver_handed_out_is_scrubbed_from_the_log() {
        let resolver = resolver(
            FakeKeyring::default(),
            &[("U6_HANDED_OUT", "u6-handed-out-value-7f3a")],
        );
        let sources = [CredentialSource::Environment {
            variable: "U6_HANDED_OUT".to_owned(),
        }];
        let line = "the call failed: u6-handed-out-value-7f3a was refused";
        assert_eq!(scrub_handed_out("nothing here"), "nothing here");
        resolver.resolve("scrubbed", &sources).unwrap();
        let scrubbed = scrub_handed_out(line);
        assert!(!scrubbed.contains("u6-handed-out-value-7f3a"), "{scrubbed}");
        assert!(scrubbed.contains("[secret redacted]"), "{scrubbed}");
        use base64::Engine as _;
        let encoded = base64::engine::general_purpose::STANDARD.encode("u6-handed-out-value-7f3a");
        assert!(!scrub_handed_out(&format!("Basic {encoded}")).contains(&encoded[..20]));
    }

    fn resolver(keyring: FakeKeyring, environment: &[(&str, &str)]) -> HostCredentialResolver {
        HostCredentialResolver::new(
            Arc::new(keyring),
            Arc::new(FakeEnvironment(
                environment
                    .iter()
                    .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
                    .collect(),
            )),
        )
    }

    fn keyring_with(material: &str) -> FakeKeyring {
        let keyring = FakeKeyring::default();
        keyring.entries.lock().unwrap().insert(
            ("oath".to_owned(), "anthropic".to_owned()),
            material.to_owned(),
        );
        keyring
    }

    #[test]
    fn the_keyring_is_tried_first_and_wins() {
        // Keyring first: a stale variable must not shadow
        // the entry the operator stored.
        let secret = resolver(
            keyring_with("from-keyring"),
            &[("ANTHROPIC_API_KEY", "from-env")],
        )
        .resolve("anthropic", &sources(true))
        .unwrap();
        assert_eq!(secret.expose_to_send(), "from-keyring");
    }

    #[test]
    fn an_absent_entry_falls_back_to_the_environment() {
        let secret = resolver(FakeKeyring::default(), &[("ANTHROPIC_API_KEY", "from-env")])
            .resolve("anthropic", &sources(true))
            .unwrap();
        assert_eq!(secret.expose_to_send(), "from-env");
    }

    #[test]
    fn an_unreachable_keyring_falls_back_to_the_environment() {
        // A headless host has no Secret Service; the fallback is what the
        // operator configured for exactly that case.
        let broken = FakeKeyring {
            broken: true,
            ..FakeKeyring::default()
        };
        let secret = resolver(broken, &[("ANTHROPIC_API_KEY", "from-env")])
            .resolve("anthropic", &sources(true))
            .unwrap();
        assert_eq!(secret.expose_to_send(), "from-env");
    }

    #[test]
    fn no_source_is_not_found_and_names_no_material() {
        let error = resolver(FakeKeyring::default(), &[])
            .resolve("anthropic", &sources(true))
            .unwrap_err();
        assert_eq!(
            error,
            CredentialError::Missing {
                binding: "anthropic".into(),
                reasons: vec![
                    "no keyring entry".into(),
                    "`ANTHROPIC_API_KEY` is not set".into(),
                    "store one with `oath model key set anthropic`".into(),
                ],
                unread: false,
            }
        );
    }

    #[test]
    fn a_binding_without_a_fallback_reads_only_the_keyring() {
        let error = resolver(FakeKeyring::default(), &[("ANTHROPIC_API_KEY", "from-env")])
            .resolve("anthropic", &sources(false))
            .unwrap_err();
        assert!(
            matches!(&error, CredentialError::Missing { reasons, .. } if reasons.len() == 2),
            "{error:?}"
        );
    }

    fn with_file(sources: &mut Vec<CredentialSource>) {
        sources.insert(1, CredentialSource::ProtectedFile);
    }

    fn key_files() -> (tempfile::TempDir, KeyFiles) {
        let dir = tempfile::tempdir().unwrap();
        let files = KeyFiles::new(crate::account::StateDirectory::at(dir.path().join("oath")));
        (dir, files)
    }

    fn mode(path: &std::path::Path) -> u32 {
        use std::os::unix::fs::MetadataExt as _;
        std::fs::symlink_metadata(path).unwrap().mode() & 0o777
    }

    // The keyring, then the protected file, then the variable; a file the
    // person stored a key in is never shadowed by a stale variable, and a
    // keyring entry before it still wins.
    #[test]
    fn a_protected_file_is_read_after_the_keyring_and_before_the_variable() {
        let (_dir, files) = key_files();
        files
            .write("anthropic", &Secret::new("from-file".into()))
            .unwrap();
        let mut sources = sources(true);
        with_file(&mut sources);
        let env = [("ANTHROPIC_API_KEY", "from-env")];
        let (found, secret) = resolver(FakeKeyring::default(), &env)
            .with_key_files(files.clone())
            .find("anthropic", &sources)
            .unwrap();
        assert_eq!(
            (found, secret.expose_to_send()),
            (FoundIn::File, "from-file")
        );
        let (found, _) = resolver(keyring_with("from-keyring"), &env)
            .with_key_files(files.clone())
            .find("anthropic", &sources)
            .unwrap();
        assert_eq!(found, FoundIn::Keyring);
        files.remove("anthropic").unwrap();
        let (found, secret) = resolver(FakeKeyring::default(), &env)
            .with_key_files(files)
            .find("anthropic", &sources)
            .unwrap();
        assert_eq!(
            (found, secret.expose_to_send()),
            (FoundIn::Environment, "from-env")
        );
    }

    // A protected file that others may read, or a link, is refused, never read
    // and never passed over to the variable behind it.
    #[test]
    fn a_protected_file_not_the_persons_alone_refuses_the_binding() {
        use std::os::unix::fs::PermissionsExt as _;
        let (_dir, files) = key_files();
        let path = files
            .write("anthropic", &Secret::new("from-file".into()))
            .unwrap();
        let mut sources = sources(true);
        with_file(&mut sources);
        let env = [("ANTHROPIC_API_KEY", "from-env")];
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        let error = resolver(FakeKeyring::default(), &env)
            .with_key_files(files.clone())
            .resolve("anthropic", &sources)
            .unwrap_err();
        assert!(
            matches!(error, CredentialError::Invalid { .. }),
            "{error:?}"
        );
        std::fs::remove_file(&path).unwrap();
        let elsewhere = path.with_file_name("elsewhere");
        std::fs::write(&elsewhere, "from-link").unwrap();
        std::fs::set_permissions(&elsewhere, std::fs::Permissions::from_mode(0o600)).unwrap();
        std::os::unix::fs::symlink(&elsewhere, &path).unwrap();
        let error = resolver(FakeKeyring::default(), &env)
            .with_key_files(files.clone())
            .resolve("anthropic", &sources)
            .unwrap_err();
        assert!(
            matches!(error, CredentialError::Invalid { .. }),
            "{error:?}"
        );
        std::fs::remove_file(&path).unwrap();
        std::fs::set_permissions(files.directory(), std::fs::Permissions::from_mode(0o755))
            .unwrap();
        files
            .write("other", &Secret::new("x".into()))
            .expect_err("a directory others may list is refused");
        let error = resolver(FakeKeyring::default(), &env)
            .with_key_files(files)
            .resolve("anthropic", &sources)
            .unwrap_err();
        assert!(
            matches!(error, CredentialError::Invalid { .. }),
            "{error:?}"
        );
    }

    // A binding with no material says why each source gave nothing and how to
    // store one, and names no value.
    #[test]
    fn a_binding_with_no_material_says_why_each_source_gave_nothing() {
        let (_dir, files) = key_files();
        let broken = FakeKeyring {
            broken: true,
            ..FakeKeyring::default()
        };
        let mut sources = sources(true);
        with_file(&mut sources);
        let error = resolver(broken, &[])
            .with_key_files(files)
            .resolve("anthropic", &sources)
            .unwrap_err()
            .to_string();
        assert_eq!(
            error,
            "credential binding anthropic has no material: the keyring could not be reached \
             (no session bus: DBUS_SESSION_BUS_ADDRESS is not set); no protected file; \
             `ANTHROPIC_API_KEY` is not set; store one with `oath model key set anthropic`"
        );
        let error = resolver(FakeKeyring::default(), &[])
            .resolve("anthropic", &sources)
            .unwrap_err()
            .to_string();
        assert!(
            error.contains("no protected file (no state directory)"),
            "{error}"
        );
    }

    // The keyring is judged before a key is written; one that cannot be reached
    // is never written to, and the key goes to a `0600` file in a `0700`
    // directory, said with why; one reached keeps it and the stale file goes.
    #[test]
    fn a_key_is_kept_where_the_keyring_is_judged_reachable_else_in_its_file() {
        let (_dir, files) = key_files();
        let key = Secret::new("sk-test-material".into());
        let broken = FakeKeyring {
            broken: true,
            ..FakeKeyring::default()
        };
        let stored = store_key(&broken, &files, "anthropic", "oath", "anthropic", &key).unwrap();
        assert_eq!(stored.place, KeyPlace::File);
        let path = stored.path.clone().unwrap();
        assert_eq!(path, files.directory().join("anthropic.key"));
        assert_eq!(mode(&path), 0o600);
        assert_eq!(mode(&files.directory()), 0o700);
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "sk-test-material");
        assert!(
            stored
                .keyring
                .as_deref()
                .is_some_and(|w| w.contains("DBUS_SESSION_BUS_ADDRESS")),
            "{stored:?}"
        );

        let locked = FakeKeyring {
            refuses_writes: true,
            ..FakeKeyring::default()
        };
        let stored = store_key(&locked, &files, "anthropic", "oath", "anthropic", &key).unwrap();
        assert_eq!(stored.place, KeyPlace::File);
        assert!(stored.keyring.unwrap().contains("refused"));

        let keyring = FakeKeyring::default();
        let stored = store_key(&keyring, &files, "anthropic", "oath", "anthropic", &key).unwrap();
        assert_eq!(stored.place, KeyPlace::Keyring);
        assert!(
            !path.exists(),
            "the stale file goes once the keyring keeps it"
        );
        assert_eq!(
            keyring
                .get("oath", "anthropic")
                .unwrap()
                .unwrap()
                .expose_to_send(),
            "sk-test-material"
        );

        files.write("anthropic", &key).unwrap();
        let removed = remove_key(&keyring, &files, "anthropic", "oath", "anthropic").unwrap();
        assert!(removed.file && removed.keyring.is_ok());
        assert!(keyring.get("oath", "anthropic").unwrap().is_none());
        assert!(!path.exists());
        let removed = remove_key(&broken, &files, "anthropic", "oath", "anthropic").unwrap();
        assert!(!removed.file && removed.keyring.is_err());
        assert!(matches!(
            store_key(&keyring, &files, "../x", "oath", "x", &key),
            Err(KeyFileError::BadName(_))
        ));
    }

    // With the session bus's address unset the Secret Service is judged
    // unreachable, and neither read nor written.
    #[test]
    fn the_secret_service_is_unreachable_with_no_session_bus_named() {
        if std::env::var_os(SESSION_BUS_VARIABLE).is_some() {
            // Only where the variable is unset: a test never changes its
            // process's environment, and never touches a real keyring.
            return;
        }
        let keyring = SecretServiceKeyring::new();
        let why = keyring.reachable().unwrap_err();
        assert!(why.contains(SESSION_BUS_VARIABLE), "{why}");
        assert!(keyring.get("oath", "nothing").is_err());
    }

    #[test]
    fn empty_material_is_refused_rather_than_sent() {
        let error = resolver(keyring_with("  "), &[])
            .resolve("anthropic", &sources(true))
            .unwrap_err();
        assert!(matches!(error, CredentialError::Invalid { .. }));
    }

    // An MCP server's OAuth session is used through its token source, renewed
    // as it is used, and never read as a key, whatever the keyring or
    // environment holds under its integration's name.
    #[test]
    fn an_oauth_session_is_never_read_as_a_key() {
        let error = resolver(keyring_with("from-keyring"), &[("GITHUB", "from-env")])
            .resolve(
                "github-oauth",
                &[CredentialSource::OAuthSession {
                    integration: "github".into(),
                    issuer: None,
                    client_id: None,
                    redirect_port: None,
                    scopes: Vec::new(),
                }],
            )
            .unwrap_err();
        assert!(
            matches!(error, CredentialError::Invalid { .. }),
            "{error:?}"
        );
    }

    // A cloud identity's access comes from its token source: reading it as a
    // key runs no program and opens no file.
    #[test]
    fn a_cloud_identity_is_never_read_as_a_key() {
        use oath_core::inference::{IdentityTokenSource, TokenCommand};
        let dir = tempfile::tempdir().unwrap();
        let ran = dir.path().join("ran");
        let command = TokenCommand {
            command: vec!["touch".into(), ran.display().to_string()],
            environment_kept: Vec::new(),
        };
        for source in [
            CredentialSource::AccessCommand(command.clone()),
            CredentialSource::AnthropicFederation {
                organization: "01234567-89ab-cdef-0123-456789abcdef".into(),
                rule: "fdrl_01".into(),
                service_account: None,
                workspace: None,
                identity: IdentityTokenSource::Command(command),
            },
        ] {
            let error = resolver(keyring_with("from-keyring"), &[])
                .resolve("anthropic", &[source])
                .unwrap_err();
            assert!(
                matches!(error, CredentialError::Invalid { .. }),
                "{error:?}"
            );
        }
        assert!(!ran.exists(), "no program was run");
    }
}

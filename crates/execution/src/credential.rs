//! The host's credential resolver.
//!
//! The contract, [`CredentialResolver`] and [`Secret`], is the domain's
//! (`oath_core::secret`), so a provider adapter and the MCP gateway share it
//! without depending on each other. This is the one implementation that
//! reaches the keyring and the process environment.
//!
//! # Where the material is read from
//!
//! The Secret Service keyring first, and an environment variable as the
//! fallback. A binding's sources are tried in order. A source that is absent or
//! unreachable passes to the next; a source that answers ends the search, so a
//! keyring entry always wins over a stale variable.
//!
//! # Stored bindings
//!
//! A remote integration names a binding stored from configuration.
//! [`resolve_stored`] reads it by name, and only for the integration it is for,
//! and only while it is `ACTIVE`: a binding's name in an integration's
//! configuration is a project's text when the project is trusted, and must not
//! reach a binding declared for another integration.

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
    /// and logs the second, because a locked or absent keyring is an
    /// operational fact rather than a reason to refuse a fallback the
    /// operator configured.
    ///
    /// # Errors
    ///
    /// The keyring's own account of why it could not answer.
    fn get(&self, service: &str, account: &str) -> Result<Option<Secret>, String>;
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

/// The Secret Service keyring, over D-Bus.
///
/// Connected lazily, on the first read, so a host with no Secret Service pays
/// nothing until a binding asks, and then passes to the fallback.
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

impl SecretServiceKeyring {
    /// The entry for `service` and `account`, connecting on first use.
    pub(crate) fn entry(
        &self,
        service: &str,
        account: &str,
    ) -> Result<keyring_core::Entry, String> {
        use keyring_core::api::CredentialStoreApi as _;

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
}

/// The host's resolver: each binding's sources, in order.
///
/// `Debug` is written by hand and shows neither source.
#[derive(Clone)]
pub struct HostCredentialResolver {
    keyring: Arc<dyn Keyring>,
    environment: Arc<dyn Environment>,
}

impl std::fmt::Debug for HostCredentialResolver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HostCredentialResolver")
            .finish_non_exhaustive()
    }
}

impl HostCredentialResolver {
    /// A resolver over the Secret Service and the process environment.
    #[must_use]
    pub fn system() -> Self {
        Self::new(
            Arc::new(SecretServiceKeyring::new()),
            Arc::new(ProcessEnvironment),
        )
    }

    /// A resolver over the given keyring and environment.
    #[must_use]
    pub fn new(keyring: Arc<dyn Keyring>, environment: Arc<dyn Environment>) -> Self {
        Self {
            keyring,
            environment,
        }
    }
}

impl CredentialResolver for HostCredentialResolver {
    fn resolve(&self, name: &str, sources: &[CredentialSource]) -> Result<Secret, CredentialError> {
        for source in sources {
            let found = match source {
                CredentialSource::Keyring { service, account } => {
                    match self.keyring.get(service, account) {
                        Ok(found) => found,
                        Err(detail) => {
                            tracing::info!(binding = %name, %detail,
                                "the keyring could not be read; trying the next source");
                            None
                        }
                    }
                }
                CredentialSource::Environment { variable } => self.environment.get(variable),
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
                // A protected key file is read, which writes and judges it;
                // until then it is refused rather than read by a guess at its
                // place.
                CredentialSource::ProtectedFile => {
                    return Err(CredentialError::Invalid {
                        binding: name.to_owned(),
                        detail: "a protected key file is not read by this build".to_owned(),
                    });
                }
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
            };
            if let Some(secret) = found {
                if secret.expose_to_send().trim().is_empty() {
                    return Err(CredentialError::Invalid {
                        binding: name.to_owned(),
                        detail: "the material is empty".to_owned(),
                    });
                }
                return Ok(secret);
            }
        }
        Err(CredentialError::NotFound {
            binding: name.to_owned(),
            sources: sources.len(),
        })
    }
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
        entries: HashMap<(String, String), String>,
        broken: bool,
    }

    impl Keyring for FakeKeyring {
        fn get(&self, service: &str, account: &str) -> Result<Option<Secret>, String> {
            if self.broken {
                return Err("no Secret Service on this bus".to_owned());
            }
            Ok(self
                .entries
                .get(&(service.to_owned(), account.to_owned()))
                .cloned()
                .map(Secret::new))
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
        let mut keyring = FakeKeyring::default();
        keyring.entries.insert(
            ("oath".to_owned(), "anthropic".to_owned()),
            material.to_owned(),
        );
        keyring
    }

    #[test]
    fn the_keyring_is_tried_first_and_wins() {
        // Decided 2026-09-30: keyring first. A stale variable must not shadow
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
            CredentialError::NotFound {
                binding: "anthropic".into(),
                sources: 2
            }
        );
    }

    #[test]
    fn a_binding_without_a_fallback_reads_only_the_keyring() {
        let error = resolver(FakeKeyring::default(), &[("ANTHROPIC_API_KEY", "from-env")])
            .resolve("anthropic", &sources(false))
            .unwrap_err();
        assert!(matches!(
            error,
            CredentialError::NotFound { sources: 1, .. }
        ));
    }

    // The protected key file is read from the milestone's; until then a binding
    // that reaches it is refused, never passed over to the variable behind it,
    // and a keyring entry before it still wins.
    #[test]
    fn a_protected_key_file_is_refused_until_it_is_read() {
        let mut sources = sources(true);
        sources.insert(1, CredentialSource::ProtectedFile);
        let error = resolver(FakeKeyring::default(), &[("ANTHROPIC_API_KEY", "from-env")])
            .resolve("anthropic", &sources)
            .unwrap_err();
        assert!(
            matches!(error, CredentialError::Invalid { .. }),
            "{error:?}"
        );
        let secret = resolver(
            keyring_with("from-keyring"),
            &[("ANTHROPIC_API_KEY", "from-env")],
        )
        .resolve("anthropic", &sources)
        .unwrap();
        assert_eq!(secret.expose_to_send(), "from-keyring");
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
}

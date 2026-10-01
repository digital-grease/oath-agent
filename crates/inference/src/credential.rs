//! Provider credentials, held host-side.
//!
//! > The agent usually needs the ability to use a credential, not to know the
//! > credential.
//!
//! A [`CredentialBinding`] names where a credential's material is; it never
//! holds it. A [`CredentialResolver`] reads the material at the moment of a
//! call, into a [`Secret`] that cannot be printed, serialized or logged, and
//! hands it to the adapter that needs it. Nothing upstream of the adapter, the
//! runtime that drives the loop included, ever sees the material.
//!
//! # Where the material is read from
//!
//! The Secret Service keyring first, and an environment variable as the
//! fallback. A binding's sources are tried in order. A source that is absent or
//! unreachable passes to the next; a source that answers ends the search, so a
//! keyring entry always wins over a stale variable.
//!
//! # What is not here
//!
//! Stored binding records and pools wait for the commands that manage
//! credentials; `secrets.use` as a capability and brokered integration
//! authentication wait for the integration gateway.

use std::sync::Arc;

use oath_core::ids::CredentialBindingId;
use zeroize::Zeroizing;

/// Credential material. Redacted everywhere but the one call that sends it.
///
/// Not `Clone`, not `Serialize`, and its `Debug` prints nothing of the value,
/// so a struct holding one cannot leak it through a log line or an event by
/// accident. The memory is wiped when it is dropped.
pub struct Secret(Zeroizing<String>);

impl Secret {
    /// Wrap material read from a store.
    #[must_use]
    pub fn new(material: String) -> Self {
        Self(Zeroizing::new(material))
    }

    /// The material, for the one place that sends it.
    #[must_use]
    pub(crate) fn expose(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Debug for Secret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Secret([redacted])")
    }
}

/// Where a credential's material may be read from (`storage_ref`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CredentialSource {
    /// A Secret Service keyring entry.
    Keyring {
        /// The entry's service attribute.
        service: String,
        /// The entry's account (user) attribute.
        account: String,
    },
    /// A process environment variable, for compatibility.
    Environment {
        /// The variable's name.
        variable: String,
    },
}

/// What kind of credential a binding names.
///
/// Open: introduces the list with "Types:" and no marker. Only the kind the
/// first adapter uses exists.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum CredentialKind {
    /// A static API key.
    ApiKey,
}

/// A stable host-side reference to one credential.
///
/// The configuration form, held in memory. Durable record, with its principal,
/// policy tags and status, arrives with the commands that store and manage
/// bindings; until then nothing writes one, and this type does not pretend to
/// be it. `sources` is `storage_ref`, as an ordered list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CredentialBinding {
    /// Its identity, recorded on the route decisions that select it.
    pub id: CredentialBindingId,
    /// The name configuration refers to it by.
    pub name: String,
    /// What kind of credential it is.
    pub kind: CredentialKind,
    /// The provider or integration it is for.
    pub provider: String,
    /// Where its material may be read from, in the order to try.
    pub sources: Vec<CredentialSource>,
}

impl CredentialBinding {
    /// The conventional binding for a provider: its keyring entry under the
    /// `oath` service, then, if named, an environment variable.
    #[must_use]
    pub fn for_provider(
        id: CredentialBindingId,
        name: impl Into<String>,
        provider: impl Into<String>,
        environment_fallback: Option<String>,
    ) -> Self {
        let name = name.into();
        let mut sources = vec![CredentialSource::Keyring {
            service: KEYRING_SERVICE.to_owned(),
            account: name.clone(),
        }];
        if let Some(variable) = environment_fallback {
            sources.push(CredentialSource::Environment { variable });
        }
        Self {
            id,
            name,
            kind: CredentialKind::ApiKey,
            provider: provider.into(),
            sources,
        }
    }
}

/// The keyring service every binding's entry is stored under.
pub const KEYRING_SERVICE: &str = "oath";

/// Why a credential could not be resolved.
///
/// Carries no material, by construction: none of its variants has a field
/// that could hold one.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum CredentialError {
    /// No source held the material.
    #[error("credential binding {binding} has no material in any of its {sources} source(s)")]
    NotFound {
        /// The binding's name.
        binding: String,
        /// How many sources were tried.
        sources: usize,
    },
    /// A source held something that is not usable material.
    #[error("credential binding {binding}: {detail}")]
    Invalid {
        /// The binding's name.
        binding: String,
        /// What was wrong, never the value.
        detail: String,
    },
}

/// Reads credential material for a binding.
pub trait CredentialResolver: Send + Sync + std::fmt::Debug {
    /// The material `binding` names.
    ///
    /// # Errors
    ///
    /// Returns [`CredentialError`] when no source answers.
    fn resolve(&self, binding: &CredentialBinding) -> Result<Secret, CredentialError>;
}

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

impl Keyring for SecretServiceKeyring {
    fn get(&self, service: &str, account: &str) -> Result<Option<Secret>, String> {
        use keyring_core::api::CredentialStoreApi as _;

        let store = self
            .store
            .get_or_init(|| {
                zbus_secret_service_keyring_store::Store::new().map_err(|e| e.to_string())
            })
            .as_ref()
            .map_err(Clone::clone)?;
        let entry = store
            .build(service, account, None)
            .map_err(|e| e.to_string())?;
        match entry.get_password() {
            Ok(material) => Ok(Some(Secret::new(material))),
            Err(keyring_core::Error::NoEntry) => Ok(None),
            Err(error) => Err(error.to_string()),
        }
    }
}

/// The host's resolver: each binding's sources, in order.
///
/// `Debug` is written by hand and shows neither source, for the reason given
/// on [`crate::anthropic::AnthropicAdapter`].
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
    fn resolve(&self, binding: &CredentialBinding) -> Result<Secret, CredentialError> {
        for source in &binding.sources {
            let found = match source {
                CredentialSource::Keyring { service, account } => {
                    match self.keyring.get(service, account) {
                        Ok(found) => found,
                        Err(detail) => {
                            tracing::info!(binding = %binding.name, %detail,
                                "the keyring could not be read; trying the next source");
                            None
                        }
                    }
                }
                CredentialSource::Environment { variable } => self.environment.get(variable),
            };
            if let Some(secret) = found {
                if secret.expose().trim().is_empty() {
                    return Err(CredentialError::Invalid {
                        binding: binding.name.clone(),
                        detail: "the material is empty".to_owned(),
                    });
                }
                return Ok(secret);
            }
        }
        Err(CredentialError::NotFound {
            binding: binding.name.clone(),
            sources: binding.sources.len(),
        })
    }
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

    fn binding() -> CredentialBinding {
        CredentialBinding::for_provider(
            CredentialBindingId::generate(),
            "anthropic",
            "anthropic",
            Some("ANTHROPIC_API_KEY".to_owned()),
        )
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
        .resolve(&binding())
        .unwrap();
        assert_eq!(secret.expose(), "from-keyring");
    }

    #[test]
    fn an_absent_entry_falls_back_to_the_environment() {
        let secret = resolver(FakeKeyring::default(), &[("ANTHROPIC_API_KEY", "from-env")])
            .resolve(&binding())
            .unwrap();
        assert_eq!(secret.expose(), "from-env");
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
            .resolve(&binding())
            .unwrap();
        assert_eq!(secret.expose(), "from-env");
    }

    #[test]
    fn no_source_is_not_found_and_names_no_material() {
        let error = resolver(FakeKeyring::default(), &[])
            .resolve(&binding())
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
        let keyring_only = CredentialBinding::for_provider(
            CredentialBindingId::generate(),
            "anthropic",
            "anthropic",
            None,
        );
        let error = resolver(FakeKeyring::default(), &[("ANTHROPIC_API_KEY", "from-env")])
            .resolve(&keyring_only)
            .unwrap_err();
        assert!(matches!(
            error,
            CredentialError::NotFound { sources: 1, .. }
        ));
    }

    #[test]
    fn empty_material_is_refused_rather_than_sent() {
        let error = resolver(keyring_with("  "), &[])
            .resolve(&binding())
            .unwrap_err();
        assert!(matches!(error, CredentialError::Invalid { .. }));
    }

    #[test]
    fn a_secret_never_prints_its_value() {
        // Invariant 5: logs do not persist raw credentials.
        let secret = Secret::new("sk-ant-very-secret".to_owned());
        let rendered = format!("{secret:?} {:?}", Some(&secret));
        assert!(!rendered.contains("very-secret"), "{rendered}");
    }
}

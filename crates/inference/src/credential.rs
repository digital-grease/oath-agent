//! Provider credentials, as a deployment names them.
//!
//! > The agent usually needs the ability to use a credential, not to know the
//! > credential.
//!
//! A [`CredentialBinding`] names where a credential's material is; it never
//! holds it. The adapter that needs the material asks a [`CredentialResolver`]
//! at the moment of the call, and gets a [`Secret`] that cannot be printed,
//! serialized or logged. Nothing upstream of the adapter, the runtime that
//! drives the loop included, ever sees the material.
//!
//! The resolver's contract is the domain's (`oath_core::secret`), and the
//! host's implementation, over the keyring and the process environment, is
//! `oath-execution`'s, so a provider adapter and the MCP gateway share one
//! without depending on each other.

pub use oath_core::inference::CredentialSource;
pub use oath_core::secret::{CredentialError, CredentialResolver, Secret};

use std::sync::Arc;

use oath_core::ids::CredentialBindingId;

use crate::error::{ErrorClass, ProviderError};

/// What kind of credential a binding names.
///
/// The kinds an adapter uses: a static key, or access that is renewed as it
/// is used, a plan's or a cloud identity's, which a [`TokenSource`] gives.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum CredentialKind {
    /// A static API key.
    ApiKey,
    /// A plan a signed-in account holds, its access renewed by a
    /// [`TokenSource`].
    Subscription,
    /// Access got from an identity something else vouches for, with no key
    /// kept, got again by a [`TokenSource`] as it runs out.
    CloudIdentity,
}

/// Why access could not be had.
#[derive(Debug, thiserror::Error)]
pub enum TokenError {
    /// The account is signed out, its session has ended, its plan's use is
    /// off, or a cloud identity was refused or could not be read: a person
    /// puts it right. Never retried by the host.
    #[error("{0}")]
    SignedOut(String),
    /// Access could not be had now, the issuer being unreachable: the call
    /// is retried as an unavailable provider's is.
    #[error("{0}")]
    Unavailable(String),
}

/// Current access, a signed-in account's or a cloud identity's, renewed as it
/// is used, by the host and never the agent loop.
#[async_trait::async_trait]
pub trait TokenSource: Send + Sync + std::fmt::Debug {
    /// The account's name, or the binding's whose access it is.
    fn account(&self) -> &str;

    /// A current access token, renewed first when it is about to expire.
    ///
    /// # Errors
    ///
    /// Returns [`TokenError`].
    async fn access(&self) -> Result<Secret, TokenError>;

    /// The API refused `access` as a credential: the next [`access`] renews
    /// first rather than sending it again. An access token since replaced is
    /// left alone.
    ///
    /// [`access`]: TokenSource::access
    async fn refused(&self, access: &Secret) {
        let _ = access;
    }
}

/// A provider's credential, as a deployment's configuration names it.
///
/// The configuration form, held in memory. A stored binding, with its
/// principal, policy tags and status, is `oath_core::inference`'s and is a
/// remote integration's. `sources` is `storage_ref`, as an ordered list.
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

    /// Its material, read by `resolver`.
    ///
    /// # Errors
    ///
    /// Returns [`CredentialError`] when no source answers.
    pub fn resolve(&self, resolver: &dyn CredentialResolver) -> Result<Secret, CredentialError> {
        resolver.resolve(&self.name, &self.sources)
    }
}

/// The keyring service every binding's entry is stored under.
pub const KEYRING_SERVICE: &str = "oath";

/// How an adapter gets the credential each call sends.
#[derive(Clone)]
pub(crate) enum Access {
    /// A key, read by the host's resolver at each call.
    Key(Arc<dyn CredentialResolver>),
    /// Access renewed as it is used, asked for at each call.
    Tokens(Arc<dyn TokenSource>),
}

impl Access {
    /// The credential a call on `binding` sends. A call without one is never
    /// sent, and its failure says so.
    pub(crate) async fn credential(
        &self,
        binding: &CredentialBinding,
    ) -> Result<Secret, ProviderError> {
        match self {
            Self::Key(resolver) => binding
                .resolve(resolver.as_ref())
                .map_err(|e| ProviderError::new(ErrorClass::Authentication, e.to_string())),
            Self::Tokens(tokens) => tokens.access().await.map_err(|e| match e {
                // A person puts it right; never retried into.
                TokenError::SignedOut(why) => ProviderError::new(ErrorClass::Authentication, why),
                // The issuer could not renew it now: as an outage.
                TokenError::Unavailable(why) => ProviderError::new(ErrorClass::Network, why),
            }),
        }
        .map_err(ProviderError::not_sent)
    }

    /// Whether what a call sends is renewed, so a call the API refuses for it
    /// may be sent again with other.
    pub(crate) const fn renews(&self) -> bool {
        matches!(self, Self::Tokens(_))
    }

    /// What to send a call `again` with, where the API answered `status` to
    /// one that sent `sent`: other access, where it refused that as a
    /// credential and it can be renewed. A `401` read nothing of the call and
    /// billed nothing, so sending it again repeats no work. What it refused is
    /// told to its source either way, so no later call sends it.
    ///
    /// # Errors
    ///
    /// Why no other access could be had, which says more than the API's
    /// refusal does.
    pub(crate) async fn instead_of(
        &self,
        binding: &CredentialBinding,
        sent: &Secret,
        status: u16,
        again: bool,
    ) -> Result<Option<Secret>, ProviderError> {
        let (Self::Tokens(tokens), 401) = (self, status) else {
            return Ok(None);
        };
        tokens.refused(sent).await;
        if !again {
            return Ok(None);
        }
        let other = self.credential(binding).await?;
        Ok((other.expose_to_send() != sent.expose_to_send()).then_some(other))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_providers_binding_reads_the_keyring_then_its_fallback() {
        let binding = CredentialBinding::for_provider(
            CredentialBindingId::generate(),
            "anthropic",
            "anthropic",
            Some("ANTHROPIC_API_KEY".to_owned()),
        );
        assert_eq!(
            binding.sources,
            [
                CredentialSource::Keyring {
                    service: "oath".into(),
                    account: "anthropic".into()
                },
                CredentialSource::Environment {
                    variable: "ANTHROPIC_API_KEY".into()
                }
            ]
        );
    }
}

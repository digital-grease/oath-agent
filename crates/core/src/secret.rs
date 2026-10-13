//! Credential material and the contract for reading it.
//!
//! > The agent usually needs the ability to use a credential, not to know the
//! > credential.
//!
//! A [`Secret`] holds material between the moment a host reads it and the one
//! call that sends it. A [`CredentialResolver`] reads it, from the places a
//! binding names ([`CredentialSource`]). The contract is here, in the domain,
//! because two crates that may not depend on each other use it: a provider
//! adapter in `oath-inference` and the MCP gateway beside `oath-execution`. The
//! host's implementation, which reaches the keyring and the process
//! environment, is `oath-execution`'s; nothing here does any I/O.

use crate::inference::CredentialSource;

/// Credential material. Redacted everywhere but the one call that sends it.
///
/// Not `Clone`, not `Serialize`, and its `Debug` prints nothing of the value,
/// so a struct holding one cannot leak it through a log line or an event by
/// accident. The memory is wiped when it is dropped.
pub struct Secret(zeroize::Zeroizing<String>);

impl Secret {
    /// Wrap material read from a store.
    #[must_use]
    pub fn new(material: String) -> Self {
        Self(zeroize::Zeroizing::new(material))
    }

    /// The material, for the one place that sends it: a request's header,
    /// built as the request is sent. Named so that every use is found by one
    /// search; nothing else should call it.
    #[must_use]
    pub fn expose_to_send(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Debug for Secret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Secret([redacted])")
    }
}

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
    /// The material the binding named `name` keeps in `sources`, tried in
    /// order.
    ///
    /// # Errors
    ///
    /// Returns [`CredentialError`] when no source answers.
    fn resolve(&self, name: &str, sources: &[CredentialSource]) -> Result<Secret, CredentialError>;
}

#[cfg(test)]
mod tests {
    use super::*;

    // Invariant 5: logs do not persist raw credentials.
    #[test]
    fn a_secret_never_prints_its_value() {
        let secret = Secret::new(format!("{}{}", "sk-", "very-secret"));
        let rendered = format!("{secret:?} {:?}", Some(&secret));
        assert!(!rendered.contains("very-secret"), "{rendered}");
        assert_eq!(secret.expose_to_send(), "sk-very-secret");
    }
}

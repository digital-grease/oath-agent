//! The access a cloud identity was given, kept as a sign-in is: one kind of
//! the shared sign-in store, [`crate::account::SignInStore`].
//!
//! - **Why it is kept.** An identity token that names itself by a `jti` is
//!   exchanged once. Held in one process's memory, the access it bought would
//!   be asked for again by the next command, or by a daemon started again,
//!   with the same token its file still holds, and refused.
//! - **The record**, `$XDG_STATE_HOME/oath/workload/<name>.json`, holds nothing
//!   secret: whom the access is for, when it was given and runs out, where it
//!   is, and a digest of the identity token it was exchanged for
//!   ([`CloudAccessRecord`]).
//! - **The access** is one secret ([`CloudAccess`]) in the Secret Service
//!   keyring under service `oath` and account `workload:<name>`, or a protected
//!   file beside the record. It lives a day at most, and nothing renews it but
//!   another identity token.
//! - **One per identity, not per binding.** The name is a digest of the
//!   binding's source ([`name_of`]), so two deployments that name one
//!   federation and one identity token share what it bought, rather than the
//!   second spending the token again; and a binding whose source is changed
//!   finds nothing kept for what it now says.
//!
//! Nothing here speaks to Anthropic; the runtime joins this to
//! `oath_inference::federation`.

use serde::{Deserialize, Serialize};

use oath_core::inference::CredentialSource;

use crate::account::{SignInKind, SignInRecord, SignInTokens, TokenPlace};
use crate::credential::Secret;

/// The schema version of a record this build writes and reads.
pub const CLOUD_ACCESS_VERSION: u32 = 1;

/// What cloud identities were given: `workload/`, and `workload:<name>` in the
/// keyring.
pub const CLOUD_ACCESS: SignInKind = SignInKind {
    directory: "workload",
    keyring_prefix: "workload",
    valid_name: is_name,
    sealed: false,
};

/// How many characters a name is: 128 bits of a digest, in hexadecimal.
const NAME_CHARS: usize = 32;

/// Whether `name` is one [`name_of`] gives.
#[must_use]
pub fn is_name(name: &str) -> bool {
    name.len() == NAME_CHARS
        && name
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// The name access got through `source` is kept under: a digest of the
/// source whole, so what is named apart is kept apart.
///
/// # Errors
///
/// Returns the serializer's error, which a source has no way to make.
pub fn name_of(source: &CredentialSource) -> Result<String, serde_json::Error> {
    let mut name = blake3::hash(&serde_json::to_vec(source)?)
        .to_hex()
        .to_string();
    name.truncate(NAME_CHARS);
    Ok(name)
}

/// The digest an identity token is remembered by: enough to say that a file
/// still holds the one already exchanged, and nothing of the token.
#[must_use]
pub fn digest_of(identity: &Secret) -> String {
    format!(
        "blake3:{}",
        blake3::hash(identity.expose_to_send().as_bytes()).to_hex()
    )
}

/// What the host keeps about access it was given, none of it secret.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CloudAccessRecord {
    /// [`CLOUD_ACCESS_VERSION`].
    pub schema_version: u32,
    /// The name it is kept under.
    pub name: String,
    /// The Anthropic organization, for a person reading the file.
    pub organization: String,
    /// The federation rule, for the same.
    pub rule: String,
    /// The digest of the identity token it was exchanged for ([`digest_of`]).
    pub identity: String,
    /// When it was given, in Unix seconds.
    pub given_at: i64,
    /// When it runs out, in Unix seconds; absent once it is forgotten.
    pub access_expires_at: Option<i64>,
    /// When the record was last written, RFC 3339.
    pub saved_at: String,
    /// Where the access is; absent once it is forgotten.
    pub tokens: Option<TokenPlace>,
}

/// How long before access runs out another is asked for.
///
/// **Provisional**: Anthropic's own clients ask two minutes before.
pub const RENEW_BEFORE_SECONDS: i64 = 120;

/// How long before it runs out access is no longer sent, so that none runs
/// out on its way.
///
/// **Provisional**: Anthropic's own clients stop at thirty seconds.
pub const UNUSABLE_BEFORE_SECONDS: i64 = 30;

impl CloudAccessRecord {
    /// `before`, held to one part in `part` of how long this access lives:
    /// a rule may give access that lives a minute, which two minutes before it
    /// runs out is always.
    fn ahead(&self, before: i64, part: i64) -> Option<i64> {
        let ends = self.access_expires_at?;
        let lives = ends.saturating_sub(self.given_at).max(0);
        Some(ends.saturating_sub(before.min(lives / part)))
    }

    /// Whether the access may be sent at `now`.
    #[must_use]
    pub fn usable(&self, now: i64) -> bool {
        self.ahead(UNUSABLE_BEFORE_SECONDS, 8)
            .is_some_and(|until| now < until)
    }

    /// Whether other access is to be asked for at `now`.
    #[must_use]
    pub fn due(&self, now: i64) -> bool {
        self.ahead(RENEW_BEFORE_SECONDS, 4)
            .is_none_or(|from| now >= from)
    }
}

impl SignInRecord for CloudAccessRecord {
    fn name(&self) -> &str {
        &self.name
    }

    fn check(&self, name: &str) -> Result<(), String> {
        if self.schema_version != CLOUD_ACCESS_VERSION || self.name != name {
            return Err("another version's, or another identity's".to_owned());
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

    /// The access goes; what it was exchanged for stays, so an identity token
    /// already spent is still known as one.
    fn sign_out(&mut self) {
        self.tokens = None;
        self.access_expires_at = None;
    }
}

/// The access itself: one token, sent to Anthropic alone.
pub struct CloudAccess(pub Secret);

impl std::fmt::Debug for CloudAccess {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("CloudAccess")
    }
}

impl SignInTokens for CloudAccess {
    fn to_secret(&self) -> Secret {
        Secret::new(self.0.expose_to_send().to_owned())
    }

    fn from_secret(material: &Secret) -> Result<Self, String> {
        let token = material.expose_to_send();
        if token.is_empty() || !token.bytes().all(|b| b.is_ascii_graphic()) {
            return Err("not this build's access".to_owned());
        }
        Ok(Self(Secret::new(token.to_owned())))
    }

    fn access(&self) -> &Secret {
        &self.0
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use oath_core::inference::IdentityTokenSource;

    fn source(rule: &str, path: &str) -> CredentialSource {
        CredentialSource::AnthropicFederation {
            organization: "01234567-89ab-cdef-0123-456789abcdef".into(),
            rule: rule.into(),
            service_account: None,
            workspace: None,
            identity: IdentityTokenSource::File { path: path.into() },
        }
    }

    fn lives(seconds: i64) -> CloudAccessRecord {
        CloudAccessRecord {
            schema_version: CLOUD_ACCESS_VERSION,
            name: name_of(&source("fdrl_1", "/t")).unwrap(),
            organization: "o".into(),
            rule: "fdrl_1".into(),
            identity: digest_of(&Secret::new("a.b.c".into())),
            given_at: 1_000,
            access_expires_at: Some(1_000 + seconds),
            saved_at: "1970-01-01T00:16:40Z".into(),
            tokens: Some(TokenPlace::File),
        }
    }

    // One identity is one name, whatever binding names it, and another rule or
    // another place its token comes from is another; a name is safe as a
    // file's.
    #[test]
    fn access_is_kept_by_the_identity_it_was_given_to() {
        let name = name_of(&source("fdrl_1", "/t")).unwrap();
        assert!(is_name(&name), "{name}");
        assert_eq!(name, name_of(&source("fdrl_1", "/t")).unwrap());
        assert_ne!(name, name_of(&source("fdrl_2", "/t")).unwrap());
        assert_ne!(name, name_of(&source("fdrl_1", "/u")).unwrap());
        for refused in ["", "../x", "ABCDEF0123456789ABCDEF0123456789", "a.json"] {
            assert!(!is_name(refused), "{refused}");
        }
        let digest = digest_of(&Secret::new("a.b.c".into()));
        assert!(!digest.contains("a.b.c"));
    }

    // Access is asked for again before it runs out and not sent in its last
    // moments, both in proportion for access that lives minutes: some is
    // always used before it is due, and some due is still usable.
    #[test]
    fn access_is_due_before_it_is_unusable_however_briefly_it_lives() {
        for (seconds, due, unusable) in [
            (3_600, 3_480, 3_570),
            (600, 480, 570),
            (60, 45, 53),
            (86_400, 86_280, 86_370),
        ] {
            let record = lives(seconds);
            assert!(record.usable(1_000) && !record.due(1_000), "{seconds}");
            assert!(!record.due(1_000 + due - 1), "{seconds}");
            assert!(record.due(1_000 + due), "{seconds}");
            assert!(record.usable(1_000 + unusable - 1), "{seconds}");
            assert!(!record.usable(1_000 + unusable), "{seconds}");
        }
        // Refused, it is marked as run out when it was.
        let mut refused = lives(3_600);
        refused.set_access_expires_at(Some(1_200));
        assert!(refused.due(1_200) && !refused.usable(1_200));
        refused.sign_out();
        assert!(refused.due(1_000) && !refused.usable(1_000));
        assert!(refused.tokens().is_none());
    }

    // The record holds no secret, and the access never prints.
    #[test]
    fn the_record_and_the_accesss_debug_hold_no_secret() {
        let access = CloudAccess(Secret::new("sk-ant-oat01-SEEKRET".into()));
        assert!(!format!("{access:?}").contains("SEEKRET"));
        let back = CloudAccess::from_secret(&access.to_secret()).unwrap();
        assert_eq!(back.access().expose_to_send(), "sk-ant-oat01-SEEKRET");
        assert!(CloudAccess::from_secret(&Secret::new("a b".into())).is_err());
        assert!(CloudAccess::from_secret(&Secret::new(String::new())).is_err());
        let text = serde_json::to_string(&lives(60)).unwrap();
        assert!(!text.contains("a.b.c"), "{text}");
        let read: CloudAccessRecord = serde_json::from_str(&text).unwrap();
        assert!(read.check(&read.name).is_ok());
        assert!(read.check("another").is_err());
    }
}

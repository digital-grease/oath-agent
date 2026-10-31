//! A process's stand-ins: what a secret reference to a binding that declares
//! destinations puts in its environment, which its egress gateway alone can
//! swap for the credential.
//!
//! A stand-in is 256 random bits, made for one process and one binding at
//! its launch, written `oath_si_` and 64 lowercase hexadecimal digits, so it
//! passes unchanged through a URL, a form, JSON and a header, and is told at
//! a glance for what it is. It is held in the process's gateway's memory and
//! in the process's environment, and nowhere else: never stored, never
//! recorded, scrubbed from what the process prints. Outside that gateway it
//! is 32 random bytes: another process's gateway does not know it, and a
//! forged one matches nothing, so either passes through as the bytes it is.
//!
//! [`StandInAuthority`] is asked at each request whether a stand-in is still
//! in force, so a binding revoked or its form changed, or a process's
//! `secrets.use` ended, or any grant that one derives from, stops the swap
//! at once.

use std::sync::Arc;

use base64::Engine as _;
use oath_core::capability::{GrantStatus, GrantSubject, ResourceScope};
use oath_core::egress::NetworkDestination;
use oath_core::ids::{CredentialBindingId, ProcessId};
use oath_core::inference::{CredentialInjection, CredentialStatus};

use crate::scrub::{Replacement, Scrubber};

/// What every stand-in begins with.
pub const STAND_IN_PREFIX: &str = "oath_si_";

/// A new stand-in: [`STAND_IN_PREFIX`] and 256 random bits in hexadecimal.
///
/// # Errors
///
/// Returns why the system's random source could not be read.
pub fn new_token() -> Result<zeroize::Zeroizing<String>, String> {
    let mut bits = zeroize::Zeroizing::new([0u8; 32]);
    ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), bits.as_mut())
        .map_err(|_| "the system's random source failed".to_owned())?;
    let mut token = zeroize::Zeroizing::new(String::with_capacity(STAND_IN_PREFIX.len() + 64));
    token.push_str(STAND_IN_PREFIX);
    for byte in bits.iter() {
        token.push(char::from(b"0123456789abcdef"[usize::from(byte >> 4)]));
        token.push(char::from(b"0123456789abcdef"[usize::from(byte & 0x0f)]));
    }
    Ok(token)
}

/// One stand-in a process holds, with the credential it stands for. `Debug`
/// names the binding alone.
#[derive(Clone)]
pub struct StandIn {
    binding_id: CredentialBindingId,
    token: zeroize::Zeroizing<String>,
    credential: zeroize::Zeroizing<String>,
    injection: CredentialInjection,
    destinations: Vec<NetworkDestination>,
}

impl std::fmt::Debug for StandIn {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StandIn")
            .field("binding_id", &self.binding_id)
            .field("destinations", &self.destinations)
            .finish_non_exhaustive()
    }
}

impl StandIn {
    /// `token`, standing for `credential`, the binding `binding_id`'s, to be
    /// written as `injection` says at `destinations` alone: the binding as
    /// it was when its process was launched.
    #[must_use]
    pub fn new(
        binding_id: CredentialBindingId,
        token: zeroize::Zeroizing<String>,
        credential: &oath_core::secret::Secret,
        injection: CredentialInjection,
        destinations: Vec<NetworkDestination>,
    ) -> Self {
        Self {
            binding_id,
            token,
            credential: zeroize::Zeroizing::new(credential.expose_to_send().to_owned()),
            injection,
            destinations,
        }
    }

    /// The binding it stands for.
    #[must_use]
    pub const fn binding_id(&self) -> CredentialBindingId {
        self.binding_id
    }

    /// The stand-in, as its process holds it.
    #[must_use]
    pub fn token(&self) -> &str {
        &self.token
    }

    /// The credential it stands for, which only its gateway uses.
    #[must_use]
    pub fn credential(&self) -> &str {
        &self.credential
    }

    /// How its binding wrote the credential when its process was launched.
    #[must_use]
    pub const fn injection(&self) -> &CredentialInjection {
        &self.injection
    }

    /// Whether its binding, as it was at the launch, covers `destination`.
    #[must_use]
    pub fn covers(&self, destination: &NetworkDestination) -> bool {
        self.destinations.iter().any(|d| d.covers(destination))
    }

    /// The header value the credential is written as under `injection`.
    #[must_use]
    pub fn rendered(&self, injection: &CredentialInjection) -> zeroize::Zeroizing<String> {
        zeroize::Zeroizing::new(match injection {
            CredentialInjection::Bearer => format!("Bearer {}", self.credential.as_str()),
            CredentialInjection::Basic { username } => {
                let pair =
                    zeroize::Zeroizing::new(format!("{username}:{}", self.credential.as_str()));
                format!(
                    "Basic {}",
                    base64::engine::general_purpose::STANDARD.encode(pair.as_bytes())
                )
            }
            CredentialInjection::Header { .. } => self.credential.as_str().to_owned(),
        })
    }
}

/// Whether `credential` can be written into a request as `injection` says:
/// a header's value holds no control character but a tab, and begins and
/// ends with neither space nor tab, so the value the server reads is the
/// credential. Basic authentication encodes it, so any credential may be a
/// password.
#[must_use]
pub fn writable(credential: &str, injection: &CredentialInjection) -> bool {
    if matches!(injection, CredentialInjection::Basic { .. }) {
        return !credential.is_empty();
    }
    !credential.is_empty()
        && credential
            .bytes()
            .all(|b| b == b'\t' || (b' '..=b'~').contains(&b) || b >= 0x80)
        && !credential.starts_with([' ', '\t'])
        && !credential.ends_with([' ', '\t'])
}

/// A stand-in's binding as it is now, while it is in force for its process.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InForce {
    /// How its credential is written now.
    pub injection: CredentialInjection,
    /// Where it may be swapped now.
    pub destinations: Vec<NetworkDestination>,
}

/// Asked at each request: whether a process's stand-in for a binding is
/// still in force.
pub trait StandInAuthority: Send + Sync + std::fmt::Debug {
    /// `binding` as it is now, if it is `ACTIVE`, for processes, declares a
    /// form and destinations, and `process` still holds `secrets.use` over
    /// it; `None` otherwise, or when that cannot be read.
    fn in_force(&self, process: ProcessId, binding: CredentialBindingId) -> Option<InForce>;
}

/// The host's answer, from the store: the binding's record, and the
/// process's own grants, each with its whole authority chain.
pub struct StoredStandIns {
    db: Arc<oath_store::Database>,
    clock: Arc<dyn oath_core::time::Clock>,
}

impl std::fmt::Debug for StoredStandIns {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StoredStandIns").finish_non_exhaustive()
    }
}

impl StoredStandIns {
    /// Answers from `db`, a grant's time and its ancestors' read by
    /// `clock`.
    #[must_use]
    pub fn new(db: Arc<oath_store::Database>, clock: Arc<dyn oath_core::time::Clock>) -> Self {
        Self { db, clock }
    }
}

impl StandInAuthority for StoredStandIns {
    fn in_force(&self, process: ProcessId, binding: CredentialBindingId) -> Option<InForce> {
        let reader = self.db.reader().ok()?;
        let found = oath_store::repository::credential::get(&reader, binding).ok()??;
        if found.status != CredentialStatus::Active
            || found.provider_or_integration
                != oath_core::process::process_binding_target(&found.name)
            || found.destinations.is_empty()
        {
            return None;
        }
        let injection = found.injection?;
        let wanted = ResourceScope::Credential {
            binding_id: binding,
        };
        let now = self.clock.now();
        // The process's own grant, ACTIVE and unexpired, and every grant it
        // derives from too: a person's standing answer revoked, or a lease
        // lapsed, above it stops the swap at the next request, by the one
        // rule the broker's check at use applies. A grant that cannot be read
        // holds nothing.
        let holds = oath_store::repository::grant::list_active_for_subject(
            &reader,
            GrantSubject::Process(process),
        )
        .ok()?
        .iter()
        .any(|grant| {
            grant.capability.to_string() == "secrets.use"
                && grant.status == GrantStatus::Active
                && grant.expires_at.is_none_or(|at| at > now)
                && grant.resource_scope.contains(&wanted)
                && oath_core::capability::authority_chain_is_live(grant, now, |id| {
                    oath_store::repository::grant::get(&reader, id)
                })
                .unwrap_or(false)
        });
        holds.then_some(InForce {
            injection,
            destinations: found.destinations,
        })
    }
}

/// A process's stand-ins and what is asked whether each is in force; empty
/// for every process but one holding a stand-in.
#[derive(Debug, Default)]
pub struct StandIns {
    list: Vec<StandIn>,
    authority: Option<Arc<dyn StandInAuthority>>,
}

impl StandIns {
    /// None: a process holding no stand-in.
    #[must_use]
    pub fn none() -> Self {
        Self::default()
    }

    /// `list`, each asked of `authority` at every request.
    #[must_use]
    pub fn new(list: Vec<StandIn>, authority: Arc<dyn StandInAuthority>) -> Self {
        Self {
            list,
            authority: Some(authority),
        }
    }

    /// Whether there are none.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.list.is_empty()
    }

    /// Each stand-in.
    pub fn iter(&self) -> impl Iterator<Item = &StandIn> {
        self.list.iter()
    }

    /// The `index`th.
    pub(crate) fn get(&self, index: usize) -> Option<&StandIn> {
        self.list.get(index)
    }

    /// Whether any stand-in's binding, as launched, covers `destination`:
    /// a destination the gateway terminates TLS for.
    pub(crate) fn terminates(&self, destination: &NetworkDestination) -> bool {
        self.list.iter().any(|s| s.covers(destination))
    }

    /// The stand-in `index` as it is now for `process`, if in force.
    pub(crate) fn in_force(&self, process: ProcessId, index: usize) -> Option<InForce> {
        let stand_in = self.list.get(index)?;
        self.authority
            .as_ref()?
            .in_force(process, stand_in.binding_id)
    }

    /// A search, changing nothing, for any stand-in, as it is and in base64,
    /// in a stream.
    pub(crate) fn detector(&self) -> Scrubber {
        Scrubber::with_forms(
            self.list.iter().map(|s| s.token.as_bytes()),
            std::iter::empty(),
            Replacement::Detect,
        )
    }

    /// The stand-ins `bytes` holds, each once: as they are, in base64, or as
    /// a basic credential's password, base64 after the word `Basic`.
    pub(crate) fn found_in(&self, bytes: &[u8]) -> Vec<usize> {
        let mut found = Vec::new();
        let decoded = basic_credentials(bytes);
        for (index, stand_in) in self.list.iter().enumerate() {
            let mut detector = Scrubber::with_forms(
                [stand_in.token.as_bytes()],
                std::iter::empty(),
                Replacement::Detect,
            );
            let _ = detector.feed(bytes);
            let _ = detector.finish();
            let in_basic = decoded
                .iter()
                .any(|pair| contains(pair, stand_in.token.as_bytes()));
            if detector.found() || in_basic {
                found.push(index);
            }
        }
        found
    }

    /// Whether `name`, a response header's name, holds any stand-in's
    /// credential, its case ignored, as a header's name is.
    pub(crate) fn names_a_credential(&self, name: &[u8]) -> bool {
        let name = name.to_ascii_lowercase();
        self.list.iter().any(|s| {
            let credential = zeroize::Zeroizing::new(s.credential.as_bytes().to_ascii_lowercase());
            contains(&name, &credential)
        })
    }

    /// The scrub of a response: each credential, its base64 forms and each
    /// form it is written in, replaced byte for byte, so the response's
    /// length holds.
    pub(crate) fn response_scrubber(&self) -> Scrubber {
        let rendered: Vec<zeroize::Zeroizing<String>> = self
            .list
            .iter()
            .flat_map(|s| {
                let mut forms = vec![s.rendered(&s.injection)];
                // A basic credential's encoding is what a server reflecting
                // the header would send back.
                if let Some(encoded) = forms[0].strip_prefix("Basic ") {
                    let encoded = zeroize::Zeroizing::new(encoded.to_owned());
                    forms.push(encoded);
                }
                forms
            })
            .collect();
        Scrubber::with_forms(
            self.list.iter().map(|s| s.credential.as_bytes()),
            rendered.iter().map(|r| r.as_bytes()),
            Replacement::Fill(b'*'),
        )
    }
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && haystack.windows(needle.len()).any(|w| w == needle)
}

/// Every basic credential `bytes` holds, decoded: the base64 after each
/// `Basic` word, compared without regard to case.
fn basic_credentials(bytes: &[u8]) -> Vec<zeroize::Zeroizing<Vec<u8>>> {
    let mut out = Vec::new();
    let lower = bytes.to_ascii_lowercase();
    let mut from = 0;
    while let Some(at) = lower[from..]
        .windows(6)
        .position(|w| w == b"basic ")
        .map(|p| p + from)
    {
        let rest = &bytes[at + 6..];
        let start = rest
            .iter()
            .position(|b| *b != b' ' && *b != b'\t')
            .unwrap_or(rest.len());
        let token: Vec<u8> = rest[start..]
            .iter()
            .copied()
            .take_while(|b| b.is_ascii_alphanumeric() || b"+/=".contains(b))
            .collect();
        if let Ok(decoded) = base64::engine::general_purpose::STANDARD.decode(&token) {
            out.push(zeroize::Zeroizing::new(decoded));
        }
        from = at + 6;
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn stand_in(injection: CredentialInjection) -> StandIn {
        StandIn::new(
            oath_core::testing::DeterministicWorld::new(7).next_id(),
            new_token().unwrap(),
            &oath_core::secret::Secret::new("real-credential-value".into()),
            injection,
            vec!["api.example.com:443".parse().unwrap()],
        )
    }

    // 256 random bits, a new one each time, in a form that passes through a
    // URL, a form and JSON unchanged.
    #[test]
    fn a_stand_in_is_256_random_bits_and_never_the_same_twice() {
        let a = new_token().unwrap();
        let b = new_token().unwrap();
        assert_ne!(*a, *b);
        let hex = a.strip_prefix(STAND_IN_PREFIX).unwrap();
        assert_eq!(hex.len(), 64);
        assert!(
            hex.bytes()
                .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
        );
        assert!(!format!("{:?}", stand_in(CredentialInjection::Bearer)).contains(STAND_IN_PREFIX));
        assert!(
            !format!("{:?}", stand_in(CredentialInjection::Bearer)).contains("real-credential")
        );
    }

    // Each form writes the credential as it says.
    #[test]
    fn each_form_writes_the_credential_as_it_says() {
        let bearer = stand_in(CredentialInjection::Bearer);
        assert_eq!(
            bearer.rendered(&CredentialInjection::Bearer).as_str(),
            "Bearer real-credential-value"
        );
        let basic = CredentialInjection::Basic {
            username: "ci".into(),
        };
        assert_eq!(
            bearer.rendered(&basic).as_str(),
            format!(
                "Basic {}",
                base64::engine::general_purpose::STANDARD.encode("ci:real-credential-value")
            )
        );
        let header = CredentialInjection::Header {
            name: "X-Api-Key".into(),
        };
        assert_eq!(bearer.rendered(&header).as_str(), "real-credential-value");
        assert!(writable("abc", &header));
        assert!(!writable("a\r\nX-Evil: 1", &header));
        assert!(!writable(" padded", &CredentialInjection::Bearer));
        assert!(writable("a\r\nb", &basic), "encoded, so any password");
    }

    // A stand-in is found as it is, in base64, and as a basic credential's
    // password, and another's is not this one.
    #[test]
    fn a_stand_in_is_found_as_it_is_in_base64_and_in_a_basic_credential() {
        let one = stand_in(CredentialInjection::Bearer);
        let token = one.token().to_owned();
        let stand_ins = StandIns {
            list: vec![one],
            authority: None,
        };
        assert_eq!(
            stand_ins.found_in(format!("Bearer {token}").as_bytes()),
            [0]
        );
        let b64 = base64::engine::general_purpose::STANDARD.encode(&token);
        assert_eq!(stand_ins.found_in(format!("x={b64}").as_bytes()), [0]);
        let basic = base64::engine::general_purpose::STANDARD.encode(format!("user:{token}"));
        assert_eq!(stand_ins.found_in(format!("BASIC {basic}").as_bytes()), [0]);
        let forged = new_token().unwrap();
        assert!(stand_ins.found_in(forged.as_bytes()).is_empty());
        assert!(stand_ins.found_in(&token.as_bytes()[..20]).is_empty());
    }

    // A response's scrub replaces the credential and each form it is written
    // in, keeping the length.
    #[test]
    fn a_responses_scrub_replaces_the_credential_in_each_form_it_takes() {
        let basic = stand_in(CredentialInjection::Basic {
            username: "ci".into(),
        });
        let rendered = basic.rendered(&basic.injection).to_string();
        let stand_ins = StandIns {
            list: vec![basic],
            authority: None,
        };
        let text = format!("{{\"auth\":\"{rendered}\",\"raw\":\"real-credential-value\"}}");
        let out = Scrubber::whole(&stand_ins.response_scrubber(), text.as_bytes());
        assert_eq!(out.len(), text.len());
        let out = String::from_utf8(out).unwrap();
        assert!(!out.contains("real-credential-value"));
        assert!(!out.contains(rendered.strip_prefix("Basic ").unwrap()));
    }
}

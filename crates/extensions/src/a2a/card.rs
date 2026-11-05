//! A remote agent's card: fetched, read and checked (A2A 1.0).
//!
//! The card is read leniently, as the specification asks: a field this host
//! does not know is passed over. What it must have is a name, a version and
//! an interface this host can use: the first it lists that speaks JSON-RPC at
//! protocol version 1.0, at an HTTPS endpoint, or HTTP on this machine. A
//! card before 1.0, with its endpoint at the top, is refused, since its wire
//! is another specification's, and so is a card whose agent requires an
//! extension of the protocol, since this host speaks none.
//!
//! Its digest is over the card made canonical, its keys sorted at every
//! level, so a server that reorders a card's keys does not make a person
//! enable it again; any change of a value does. The card is kept in that
//! form. A signature on a card is not checked: what a person enables is the
//! digest of the card they were shown, and a card that changes since must
//! be enabled again, which is the trust this host gives a card.

use std::sync::Arc;
use std::time::Duration;

use serde::Deserialize;
use serde_json::Value;

use oath_core::artifact::{ContentDigest, DigestAlgorithm};

use crate::http::{HttpClient, HttpError, read_all};

/// The protocol version this host speaks, as a card's interface names it,
/// major and minor only (A2A 1.0).
pub const PROTOCOL_VERSION: &str = "1.0";

/// The binding this host speaks (A2A 1.0).
pub const JSONRPC_BINDING: &str = "JSONRPC";

/// The largest card read. **Provisional**: a card lists its skills and
/// interfaces in a few kilobytes; a quarter of a megabyte leaves room for a
/// large catalog of skills and bounds one that never ends.
pub const MAX_CARD_BYTES: usize = 256 * 1024;

/// How long a card's fetch may take. **Provisional**: a card is a small
/// static document.
pub const FETCH_TIMEOUT: Duration = Duration::from_secs(30);

/// The longest name, description or skill text kept, in characters.
/// **Provisional**: the catalog's own bound
/// ([`crate::catalog::MAX_DESCRIPTION_CHARS`]), so nothing kept is longer
/// than is ever shown.
pub const MAX_TEXT_CHARS: usize = 200;

/// The longest version kept, in characters. **Provisional**: a version is a
/// few characters.
pub const MAX_VERSION_CHARS: usize = 64;

/// The most skills kept to show a person. **Provisional**: the card itself
/// is kept whole; this bounds what a listing prints.
pub const MAX_SKILLS: usize = 64;

/// Why a card was not read.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum CardError {
    /// It could not be fetched.
    #[error("the card could not be fetched: {0}")]
    Fetch(#[from] HttpError),
    /// Its server answered with a status that is not success.
    #[error("the card's server answered {0}")]
    Status(u16),
    /// What was fetched is not a card this host can use.
    #[error("the card is refused: {0}")]
    Refused(String),
}

fn refuse(reason: impl Into<String>) -> CardError {
    CardError::Refused(reason.into())
}

/// An interface the card offers, as chosen.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Interface {
    /// Its endpoint.
    pub url: String,
    /// Its tenant, which every request names, if it has one.
    pub tenant: Option<String>,
    /// Its protocol version, as the card gives it.
    pub protocol_version: String,
}

/// A skill the card lists, as a person is shown it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Skill {
    /// Its identity, cut.
    pub id: String,
    /// Its name, cut.
    pub name: String,
    /// Its description, cut.
    pub description: String,
}

/// A card, read and checked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Card {
    /// The card, canonical: what is stored and what the digest is over.
    pub canonical: Vec<u8>,
    /// The digest a person enables.
    pub digest: ContentDigest,
    /// Its name, cut and shown safely.
    pub name: String,
    /// Its version, cut and shown safely.
    pub version: String,
    /// Its description, cut and shown safely.
    pub description: String,
    /// The interface chosen.
    pub interface: Interface,
    /// Whether it says it streams a task's updates.
    pub streaming: bool,
    /// Its skills, at most [`MAX_SKILLS`], each shown safely.
    pub skills: Vec<Skill>,
    /// How many skills it lists.
    pub skill_count: usize,
    /// The names of the security schemes it declares, each with its kind:
    /// what credential it expects, which a person binds (A2A 1.0).
    pub security: Vec<(String, String)>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct WireCard {
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    description: Option<String>,
    #[serde(default)]
    supported_interfaces: Option<Vec<WireInterface>>,
    #[serde(default)]
    version: Option<String>,
    #[serde(default)]
    capabilities: WireCapabilities,
    #[serde(default)]
    skills: Vec<WireSkill>,
    #[serde(default)]
    security_schemes: serde_json::Map<String, Value>,
    /// A card before 1.0 names its one endpoint here.
    #[serde(default)]
    url: Option<Value>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct WireInterface {
    #[serde(default)]
    url: String,
    #[serde(default)]
    protocol_binding: String,
    #[serde(default)]
    tenant: Option<String>,
    #[serde(default)]
    protocol_version: String,
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct WireCapabilities {
    #[serde(default)]
    streaming: Option<bool>,
    #[serde(default)]
    extensions: Vec<WireExtension>,
}

#[derive(Debug, Deserialize)]
struct WireExtension {
    #[serde(default)]
    uri: String,
    #[serde(default)]
    required: bool,
}

#[derive(Debug, Deserialize)]
struct WireSkill {
    #[serde(default)]
    id: String,
    #[serde(default)]
    name: String,
    #[serde(default)]
    description: String,
}

/// Fetch the card at `url` and read it.
///
/// # Errors
///
/// Returns [`CardError`] naming why no card was read.
pub async fn fetch(http: &Arc<dyn HttpClient>, url: &str) -> Result<Card, CardError> {
    let exchange = async {
        let mut reply = http
            .get(
                url,
                vec![("accept".to_owned(), "application/json".to_owned())],
            )
            .await?;
        if !(200..300).contains(&reply.status) {
            return Err(CardError::Status(reply.status));
        }
        Ok(read_all(reply.body.as_mut(), MAX_CARD_BYTES).await?)
    };
    let bytes = tokio::time::timeout(FETCH_TIMEOUT, exchange)
        .await
        .map_err(|_| CardError::Fetch(HttpError::Timeout))??;
    read(&bytes)
}

/// Read a card's bytes.
///
/// # Errors
///
/// Returns [`CardError::Refused`] naming what is wrong.
pub fn read(bytes: &[u8]) -> Result<Card, CardError> {
    if bytes.len() > MAX_CARD_BYTES {
        return Err(refuse(format!("larger than {MAX_CARD_BYTES} bytes")));
    }
    let value: Value = serde_json::from_slice(bytes).map_err(|_| refuse("it is not JSON"))?;
    if !value.is_object() {
        return Err(refuse("it is not a JSON object"));
    }
    let canonical = serde_json::to_vec(&canonicalize(&value)).expect("a value serializes");
    let wire: WireCard =
        serde_json::from_value(value).map_err(|_| refuse("its fields are not a card's"))?;
    let Some(interfaces) = wire.supported_interfaces else {
        return Err(refuse(if wire.url.is_some() {
            "it is a card of A2A before 1.0, which this host does not speak"
        } else {
            "it lists no interfaces"
        }));
    };
    let name = shown(wire.name.as_deref().unwrap_or(""), MAX_TEXT_CHARS);
    if name.is_empty() {
        return Err(refuse("it has no name"));
    }
    let version = shown(wire.version.as_deref().unwrap_or(""), MAX_VERSION_CHARS);
    if version.is_empty() {
        return Err(refuse("it has no version"));
    }
    if let Some(required) = wire.capabilities.extensions.iter().find(|e| e.required) {
        return Err(refuse(format!(
            "its agent requires the extension {}, which this host does not speak",
            shown(&required.uri, MAX_TEXT_CHARS)
        )));
    }
    let interface = choose(&interfaces)?;
    let digest = ContentDigest::new(
        DigestAlgorithm::Blake3,
        blake3::hash(&canonical).as_bytes().to_vec(),
    )
    .expect("a BLAKE3 hash is 32 bytes");
    let mut security: Vec<(String, String)> = wire
        .security_schemes
        .iter()
        .map(|(name, scheme)| {
            let kind = scheme
                .as_object()
                .and_then(|o| o.keys().next())
                .map_or("unknown", String::as_str);
            (shown(name, MAX_TEXT_CHARS), shown(kind, MAX_TEXT_CHARS))
        })
        .collect();
    security.sort();
    Ok(Card {
        canonical,
        digest,
        name,
        version,
        description: shown(wire.description.as_deref().unwrap_or(""), MAX_TEXT_CHARS),
        interface,
        streaming: wire.capabilities.streaming.unwrap_or(false),
        skill_count: wire.skills.len(),
        skills: wire
            .skills
            .iter()
            .take(MAX_SKILLS)
            .map(|s| Skill {
                id: shown(&s.id, MAX_TEXT_CHARS),
                name: shown(&s.name, MAX_TEXT_CHARS),
                description: shown(&s.description, MAX_TEXT_CHARS),
            })
            .collect(),
        security,
    })
}

/// The first interface that speaks JSON-RPC at 1.0 at an endpoint this host
/// sends to (A2A 1.0): the card's order is its preference.
fn choose(interfaces: &[WireInterface]) -> Result<Interface, CardError> {
    let speaks = |i: &&WireInterface| {
        i.protocol_binding == JSONRPC_BINDING && major_minor(&i.protocol_version)
    };
    let mut refused = None;
    for interface in interfaces.iter().filter(speaks) {
        match crate::http::check_url(&interface.url) {
            Ok(_) => {
                return Ok(Interface {
                    url: interface.url.clone(),
                    tenant: interface.tenant.clone().filter(|t| !t.is_empty()),
                    protocol_version: PROTOCOL_VERSION.to_owned(),
                });
            }
            Err(_) => refused = Some(()),
        }
    }
    Err(refuse(if refused.is_some() {
        "its JSON-RPC interface at 1.0 is not reached over HTTPS"
    } else {
        "it offers no JSON-RPC interface at protocol version 1.0"
    }))
}

/// Whether `version` is 1.0, a patch number ignored (A2A 1.0).
fn major_minor(version: &str) -> bool {
    let mut parts = version.split('.');
    parts.next() == Some("1") && parts.next() == Some("0")
}

/// `value` with every object's keys sorted, at every level.
fn canonicalize(value: &Value) -> Value {
    match value {
        Value::Object(map) => {
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort();
            Value::Object(
                keys.into_iter()
                    .map(|k| (k.clone(), canonicalize(&map[k])))
                    .collect(),
            )
        }
        Value::Array(items) => Value::Array(items.iter().map(canonicalize).collect()),
        other => other.clone(),
    }
}

/// `text` as a person may be shown it: trimmed, every control character a
/// space, cut to `limit` characters. A card is a stranger's words, printed
/// to a terminal.
///
/// Its other characters no person can see are kept as received, not
/// escaped here: a card's words reach a model as well as a person, and an
/// escape written into them would spell a tag character's letter where the
/// model reads it, past the strip the split every adapter renders through
/// applies. Each display reveals them (`oath_core::text::reveal`), and that
/// split strips them.
#[must_use]
pub fn shown(text: &str, limit: usize) -> String {
    let plain: String = text
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    plain.trim().chars().take(limit).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn card() -> Value {
        json!({
            "name": "Reviewer",
            "description": "Reviews a change",
            "version": "2.1.0",
            "supportedInterfaces": [
                {"url": "https://agent.example/grpc", "protocolBinding": "GRPC",
                 "protocolVersion": "1.0"},
                {"url": "https://agent.example/old", "protocolBinding": "JSONRPC",
                 "protocolVersion": "0.3"},
                {"url": "https://agent.example/a2a", "protocolBinding": "JSONRPC",
                 "protocolVersion": "1.0", "tenant": "acme"}
            ],
            "capabilities": {"streaming": true},
            "securitySchemes": {"bearer": {"httpAuthSecurityScheme": {"scheme": "Bearer"}}},
            "defaultInputModes": ["text/plain"],
            "defaultOutputModes": ["text/plain"],
            "skills": [{"id": "review", "name": "Review", "description": "Reviews\u{1b}[31m",
                        "tags": []}],
            "somethingNew": 1
        })
    }

    // A2A 1.0: the first interface that speaks JSON-RPC at 1.0 is chosen, in
    // the card's order, with its tenant.
    #[test]
    fn the_first_json_rpc_interface_at_one_point_oh_is_chosen() {
        let read = read(&serde_json::to_vec(&card()).unwrap()).unwrap();
        assert_eq!(read.interface.url, "https://agent.example/a2a");
        assert_eq!(read.interface.tenant.as_deref(), Some("acme"));
        assert_eq!(read.name, "Reviewer");
        assert_eq!(read.version, "2.1.0");
        assert!(read.streaming);
        assert_eq!(read.skills[0].description, "Reviews [31m");
        assert_eq!(
            read.security,
            [("bearer".to_owned(), "httpAuthSecurityScheme".to_owned())]
        );
    }

    // The digest is the card's, whatever order its keys come in, and changes
    // with any value.
    #[test]
    fn a_cards_digest_ignores_key_order_and_follows_its_values() {
        let one = read(&serde_json::to_vec(&card()).unwrap()).unwrap();
        let text = serde_json::to_string(&card()).unwrap();
        let reordered: Value = serde_json::from_str(&text).unwrap();
        let mut map: Vec<(String, Value)> =
            reordered.as_object().unwrap().clone().into_iter().collect();
        map.reverse();
        let reordered = Value::Object(map.into_iter().collect());
        assert_eq!(
            read(&serde_json::to_vec(&reordered).unwrap())
                .unwrap()
                .digest,
            one.digest
        );
        let mut changed = card();
        changed["supportedInterfaces"][2]["url"] = json!("https://elsewhere.example/a2a");
        assert_ne!(
            read(&serde_json::to_vec(&changed).unwrap()).unwrap().digest,
            one.digest
        );
    }

    // No interface this host speaks, an older card, a required extension, an
    // endpoint in the clear, or no name, is refused.
    #[test]
    fn a_card_this_host_cannot_use_is_refused() {
        let refused = |mutate: &dyn Fn(&mut Value)| {
            let mut c = card();
            mutate(&mut c);
            read(&serde_json::to_vec(&c).unwrap()).unwrap_err()
        };
        let older = refused(&|c| {
            c.as_object_mut().unwrap().remove("supportedInterfaces");
            c["url"] = json!("https://agent.example/a2a");
        });
        assert!(older.to_string().contains("before 1.0"), "{older}");
        let none = refused(&|c| {
            c["supportedInterfaces"] = json!([{"url": "https://x", "protocolBinding": "GRPC",
                                                "protocolVersion": "1.0"}]);
        });
        assert!(none.to_string().contains("no JSON-RPC interface"), "{none}");
        let clear = refused(&|c| {
            c["supportedInterfaces"][2]["url"] = json!("http://agent.example/a2a");
        });
        assert!(clear.to_string().contains("HTTPS"), "{clear}");
        let required = refused(&|c| {
            c["capabilities"]["extensions"] = json!([{"uri": "urn:x", "required": true}]);
        });
        assert!(required.to_string().contains("urn:x"), "{required}");
        assert!(matches!(
            refused(&|c| c["name"] = json!("")),
            CardError::Refused(_)
        ));
        assert!(read(b"[1]").is_err());
        assert!(read(b"not json").is_err());
        assert!(read(&vec![b' '; MAX_CARD_BYTES + 1]).is_err());
    }

    #[test]
    fn a_patch_number_is_not_considered() {
        assert!(major_minor("1.0"));
        assert!(major_minor("1.0.2"));
        assert!(!major_minor("1.1"));
        assert!(!major_minor("0.3"));
        assert!(!major_minor("10.0"));
    }
}

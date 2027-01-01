//! Artifact identity and catalog metadata.
//!
//! Large logs, diffs, reports, traces, snapshots and screenshots MUST NOT be
//! stored inline in event payloads. Local storage is content-addressed, with
//! **stable public artifact IDs independent from the chosen digest algorithm**.
//!
//! This module owns identity and metadata only. Blob storage lives in
//! `oath-store`; `core` never touches the filesystem.

use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};

use crate::error::DomainError;
use crate::ids::{ArtifactId, EventId};
use crate::sensitivity::{RetentionClass, Sensitivity};
use crate::time::Timestamp;

/// Content digest algorithm.
///
/// BLAKE3 is the default, not a settled choice. The algorithm therefore
/// travels *with* every digest so a later choice can be adopted without
/// rewriting stored references.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "lowercase")]
#[non_exhaustive]
pub enum DigestAlgorithm {
    /// BLAKE3, 256-bit output. The only algorithm implemented.
    Blake3,
}

impl DigestAlgorithm {
    /// The canonical label used in the textual digest form.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Blake3 => "blake3",
        }
    }

    /// The digest length in bytes.
    #[must_use]
    pub const fn output_len(self) -> usize {
        match self {
            Self::Blake3 => 32,
        }
    }
}

impl fmt::Display for DigestAlgorithm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.label())
    }
}

/// A content digest, tagged with the algorithm that produced it.
///
/// Canonical textual form is `<algorithm>:<lowercase hex>`.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ContentDigest {
    algorithm: DigestAlgorithm,
    bytes: Vec<u8>,
}

impl ContentDigest {
    /// Build a digest from raw bytes.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError::TooLarge`] when the byte length does not match the
    /// algorithm's output length.
    pub fn new(algorithm: DigestAlgorithm, bytes: Vec<u8>) -> Result<Self, DomainError> {
        if bytes.len() != algorithm.output_len() {
            return Err(DomainError::TooLarge {
                field: "content_digest",
                limit: algorithm.output_len() as u64,
                actual: bytes.len() as u64,
            });
        }
        Ok(Self { algorithm, bytes })
    }

    /// The algorithm that produced this digest.
    #[must_use]
    pub const fn algorithm(&self) -> DigestAlgorithm {
        self.algorithm
    }

    /// The raw digest bytes.
    #[must_use]
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Lowercase hex of the digest bytes, without the algorithm label.
    #[must_use]
    pub fn to_hex(&self) -> String {
        let mut hex = String::with_capacity(self.bytes.len() * 2);
        for byte in &self.bytes {
            hex.push(char::from(HEX[usize::from(byte >> 4)]));
            hex.push(char::from(HEX[usize::from(byte & 0x0f)]));
        }
        hex
    }
}

/// The lowercase hex digits, by value.
const HEX: &[u8; 16] = b"0123456789abcdef";

/// The value of one lowercase or uppercase hex digit, as `u8::from_str_radix`
/// reads it.
const fn hex_value(digit: u8) -> Option<u8> {
    match digit {
        b'0'..=b'9' => Some(digit - b'0'),
        b'a'..=b'f' => Some(digit - b'a' + 10),
        b'A'..=b'F' => Some(digit - b'A' + 10),
        _ => None,
    }
}

impl fmt::Display for ContentDigest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Written in one piece, the canonical form: a state of fifty
        // thousand files names as many digests.
        let mut text = [0u8; 128];
        let label = self.algorithm.label().as_bytes();
        let length = label.len() + 1 + self.bytes.len() * 2;
        if length > text.len() {
            return write!(f, "{}:{}", self.algorithm.label(), self.to_hex());
        }
        text[..label.len()].copy_from_slice(label);
        text[label.len()] = b':';
        for (n, byte) in self.bytes.iter().enumerate() {
            let at = label.len() + 1 + n * 2;
            text[at] = HEX[usize::from(byte >> 4)];
            text[at + 1] = HEX[usize::from(byte & 0x0f)];
        }
        f.write_str(std::str::from_utf8(&text[..length]).map_err(|_| fmt::Error)?)
    }
}

impl fmt::Debug for ContentDigest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "ContentDigest({self})")
    }
}

impl FromStr for ContentDigest {
    type Err = DomainError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let (algorithm, hex) = s
            .split_once(':')
            .ok_or_else(|| DomainError::UnknownVariant {
                kind: "ContentDigest",
                value: s.to_owned(),
            })?;
        let algorithm = match algorithm {
            "blake3" => DigestAlgorithm::Blake3,
            other => {
                return Err(DomainError::UnknownVariant {
                    kind: "DigestAlgorithm",
                    value: other.to_owned(),
                });
            }
        };
        let malformed = || DomainError::UnknownVariant {
            kind: "ContentDigest",
            value: s.to_owned(),
        };
        if hex.len() % 2 != 0 {
            return Err(malformed());
        }
        let bytes = hex
            .as_bytes()
            .as_chunks::<2>()
            .0
            .iter()
            .map(|pair| match pair {
                // As `u8::from_str_radix` reads a pair, which takes a sign.
                [b'+', low] => hex_value(*low),
                [high, low] => Some((hex_value(*high)? << 4) | hex_value(*low)?),
            })
            .collect::<Option<Vec<u8>>>()
            .ok_or_else(malformed)?;
        Self::new(algorithm, bytes)
    }
}

impl Serialize for ContentDigest {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for ContentDigest {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        /// Reads the text borrowed where the input allows and owned
        /// otherwise, parsing either as the canonical form.
        struct Text;
        impl serde::de::Visitor<'_> for Text {
            type Value = ContentDigest;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a content digest, `<algorithm>:<lowercase hex>`")
            }
            fn visit_str<E: serde::de::Error>(self, text: &str) -> Result<Self::Value, E> {
                text.parse().map_err(E::custom)
            }
        }
        d.deserialize_str(Text)
    }
}

#[cfg(feature = "schemars")]
impl schemars::JsonSchema for ContentDigest {
    fn schema_name() -> std::borrow::Cow<'static, str> {
        std::borrow::Cow::Borrowed("ContentDigest")
    }
    fn json_schema(_: &mut schemars::SchemaGenerator) -> schemars::Schema {
        schemars::json_schema!({
            "type": "string",
            "description": "Content digest as `<algorithm>:<lowercase hex>`.",
            "pattern": "^[a-z0-9]+:[0-9a-f]+$",
        })
    }
}

/// How an artifact's bytes are encoded at rest.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "lowercase")]
// Deliberately *not* `#[non_exhaustive]`: every storage backend must handle
// every encoding, so adding one should break the backends at compile time
// rather than at read time.
pub enum Compression {
    /// Stored verbatim.
    #[default]
    None,
    /// Zstandard. Preferred for text, logs, JSON, and diffs.
    Zstd,
}

/// What an artifact holds, for retrieval and rendering decisions.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
#[non_exhaustive]
pub enum ArtifactKind {
    /// Captured standard output of a process.
    ProcessStdout,
    /// Captured standard error of a process.
    ProcessStderr,
    /// A unified diff.
    Diff,
    /// A test or build report.
    Report,
    /// A durable trace capture.
    Trace,
    /// A rendered model request/response pair.
    ModelIoTrace,
    /// A serialized `ContextManifest` rendering.
    ContextTrace,
    /// A workspace snapshot.
    WorkspaceSnapshot,
    /// A child agent's full report.
    AgentReport,
    /// A persisted search or retrieval result set.
    ResultSet,
    /// One representation of what a Python execution displayed, an image,
    /// HTML or a text form among them, named by `kernel.display.produced`. The
    /// code's output, which the model wrote: untrusted, and rendered by a
    /// client only with scripts and the network off.
    Display,
    /// Arbitrary bytes not otherwise classified.
    Blob,
}

/// How an artifact's bytes are protected at rest.
///
/// A typed reference rather than a Boolean, so it can carry a scheme and a key
/// binding. Raw key material never belongs in the artifact record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct ArtifactEncryption {
    /// Which scheme protects the bytes.
    pub scheme: String,
    /// The host credential binding that holds the key.
    pub key_binding_ref: String,
    /// Backend-specific metadata, where a backend needs any.
    pub backend_metadata: Option<String>,
}

/// Catalog metadata for one immutable artifact.
///
/// Once finalized an artifact is immutable; new content produces a new
/// [`ArtifactId`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct Artifact {
    /// Stable public identity, independent of the digest.
    pub id: ArtifactId,
    /// What the artifact holds.
    pub kind: ArtifactKind,
    /// IANA media type of the *decompressed* content.
    pub mime_type: String,
    /// Decompressed size in bytes.
    pub size: u64,
    /// Digest of the *decompressed* content.
    pub digest: ContentDigest,
    /// Encoding used at rest.
    pub compression: Compression,
    /// Handling classification.
    pub sensitivity: Sensitivity,
    /// Whether its person's yes lets a model look at it wherever that model
    /// is, though its class would keep it on this host: what a browser signed
    /// in as them at a site was given there, once they said it may go there
    /// for their agent. It lowers no class, and says nothing of anybody but a
    /// model of the session's. What is made of it carries the same.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub shown_by_yes: bool,
    /// Which backend holds the bytes.
    pub storage_backend: StorageBackend,
    /// Backend-private location. Never derived from an untrusted display name.
    pub storage_key: String,
    /// How the bytes are protected at rest, when they are.
    pub encryption: Option<ArtifactEncryption>,
    /// Retention policy class.
    pub retention_class: RetentionClass,
    /// The event that created this artifact, when there is one.
    pub created_by_event_id: Option<EventId>,
    /// When the artifact was finalized.
    pub created_at: Timestamp,
    /// Whether the bytes are still held.
    ///
    /// A purge removes the content and keeps this record, so every reference
    /// to the artifact still resolves to its identity, digest and metadata.
    #[serde(default)]
    pub content_state: ArtifactContentState,
    /// When the content was purged, if it was.
    #[serde(default)]
    pub purged_at: Option<Timestamp>,
}

impl Artifact {
    /// Whether a model may look at it only where this host reaches that model
    /// at a loopback or a private address: classed `SENSITIVE` or
    /// `SECRET_ADJACENT`, with no yes of its person's to its being shown.
    #[must_use]
    pub fn stays_on_host(&self) -> bool {
        self.sensitivity > Sensitivity::Normal && !self.shown_by_yes
    }
}

/// Whether an artifact's content bytes are still held.
///
/// Closed. Identity and content are separate: purging the content leaves the
/// record, which is what lets a reference outlive the bytes it points at
/// without dangling.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ArtifactContentState {
    /// The bytes are held.
    #[default]
    Available,
    /// The bytes were purged; the record remains.
    Purged,
}

/// Which backend implementation holds an artifact's bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
#[non_exhaustive]
pub enum StorageBackend {
    /// Content-addressed store on the local filesystem.
    LocalCas,
}

/// The role an artifact plays for the record that references it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
#[non_exhaustive]
pub enum ArtifactRole {
    /// Captured stdout.
    Stdout,
    /// Captured stderr.
    Stderr,
    /// A diff produced by the referencing record.
    Diff,
    /// Supporting evidence for a claim.
    Evidence,
    /// A snapshot taken by the referencing record.
    Snapshot,
    /// The complete report the referencing record summarises.
    FullReport,
    /// The referencing record's serialized input.
    Input,
    /// The referencing record's serialized output.
    Output,
    /// The output schema an inference was validated against.
    ///
    /// Distinct from [`Self::Input`]: the schema is not what the model was
    /// given, it is the contract its answer had to satisfy. An invocation that
    /// names one is retaining it, and ordinary artifact collection must not take
    /// it while that invocation is retained, because a validation nobody can
    /// reproduce is a validation nobody can audit.
    InferenceOutputSchema,
    /// What the referencing record keeps for its person: what they were shown as they were asked,
    /// or what undoes what they did. The record keeps it from collection, and no agent is told of
    /// it or may read it by that record's naming it, since it may hold what the agent's own
    /// authority does not cover.
    ForItsPerson,
}

/// A typed reference from a durable record to an artifact.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct ArtifactRef {
    /// The artifact being referenced.
    pub artifact_id: ArtifactId,
    /// Why it is referenced.
    pub role: ArtifactRole,
}

impl ArtifactRef {
    /// Build a reference.
    #[must_use]
    pub const fn new(artifact_id: ArtifactId, role: ArtifactRole) -> Self {
        Self { artifact_id, role }
    }

    /// Whether an agent of the record's session may be told of it and read it.
    #[must_use]
    pub const fn is_for_agents(&self) -> bool {
        !matches!(self.role, ArtifactRole::ForItsPerson)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn digest() -> ContentDigest {
        ContentDigest::new(DigestAlgorithm::Blake3, vec![0xab; 32]).unwrap()
    }

    #[test]
    fn digest_round_trips_through_its_textual_form() {
        let d = digest();
        assert!(d.to_string().starts_with("blake3:"));
        assert_eq!(d.to_string().parse::<ContentDigest>().unwrap(), d);
    }

    // A digest's text is written and read in one piece, a state of fifty
    // thousand files naming as many, and says exactly what its form said
    // before: the same canonical text for every digest, and the same reading of
    // every text, a sign and capitals as `u8::from_str_radix` read them, a text
    // that is not hex refused, and one that is not ASCII refused rather than
    // cut through a character.
    #[test]
    fn a_digests_text_is_written_and_read_as_it_always_was() {
        let before_hex =
            |bytes: &[u8]| bytes.iter().map(|b| format!("{b:02x}")).collect::<String>();
        let before_read = |text: &str| -> Option<Vec<u8>> {
            let hex = text.strip_prefix("blake3:")?;
            if hex.len() % 2 != 0 || !hex.is_ascii() {
                return None;
            }
            let bytes = (0..hex.len())
                .step_by(2)
                .map(|i| u8::from_str_radix(&hex[i..i + 2], 16))
                .collect::<Result<Vec<u8>, _>>()
                .ok()?;
            (bytes.len() == 32).then_some(bytes)
        };
        for seed in 0..=255u8 {
            let bytes: Vec<u8> = (0..32u8)
                .map(|n| n.wrapping_mul(37).wrapping_add(seed))
                .collect();
            let digest = ContentDigest::new(DigestAlgorithm::Blake3, bytes.clone()).unwrap();
            let text = format!("blake3:{}", before_hex(&bytes));
            assert_eq!(digest.to_string(), text);
            assert_eq!(digest.to_hex(), before_hex(&bytes));
            assert_eq!(
                serde_json::to_string(&digest).unwrap(),
                format!("\"{text}\"")
            );
            let read: ContentDigest = serde_json::from_str(&format!("\"{text}\"")).unwrap();
            assert_eq!(read, digest);
            let escaped = format!("\"\\u0062lake3:{}\"", before_hex(&bytes));
            assert_eq!(
                serde_json::from_str::<ContentDigest>(&escaped).unwrap(),
                digest
            );
        }
        let zeros = "0".repeat(62);
        for text in [
            format!("blake3:+f{zeros}"),
            format!("blake3:FF{zeros}"),
            format!("blake3:Ab{zeros}"),
            format!("blake3:-f{zeros}"),
            format!("blake3:++{zeros}"),
            format!("blake3:f+{zeros}"),
            format!("blake3:zz{zeros}"),
            format!("blake3:0{zeros}"),
            format!("blake3:0{zeros}00"),
            format!("blake3:\u{e9}{}", "0".repeat(61)),
            format!("blake3:{zeros}"),
            "blake3:".to_owned(),
        ] {
            assert_eq!(
                text.parse::<ContentDigest>()
                    .ok()
                    .map(|d| d.bytes().to_vec()),
                before_read(&text),
                "{text}"
            );
        }
    }

    #[test]
    fn a_digest_names_its_algorithm_so_a_later_algorithm_keeps_references_valid() {
        // The stored form must name the algorithm, so choosing a different
        // algorithm later does not invalidate references written today.
        assert!(digest().to_string().contains(':'));
        assert!("sha256:00".parse::<ContentDigest>().is_err());
    }

    #[test]
    fn digest_length_is_validated() {
        assert!(ContentDigest::new(DigestAlgorithm::Blake3, vec![0u8; 31]).is_err());
        assert!(ContentDigest::new(DigestAlgorithm::Blake3, vec![0u8; 32]).is_ok());
    }

    #[test]
    fn artifact_id_is_independent_of_the_digest() {
        let a = Artifact {
            id: ArtifactId::generate(),
            kind: ArtifactKind::Blob,
            mime_type: "application/octet-stream".into(),
            size: 3,
            digest: digest(),
            compression: Compression::None,
            sensitivity: Sensitivity::Normal,
            shown_by_yes: false,
            storage_backend: StorageBackend::LocalCas,
            storage_key: "ab/abab".into(),
            encryption: None,
            retention_class: RetentionClass::Standard,
            created_by_event_id: None,
            created_at: Timestamp::UNIX_EPOCH,
            content_state: ArtifactContentState::Available,
            purged_at: None,
        };
        let b = Artifact {
            id: ArtifactId::generate(),
            ..a.clone()
        };
        assert_ne!(
            a.id, b.id,
            "identical content must still get distinct public ids"
        );
        assert_eq!(a.digest, b.digest);
    }

    #[test]
    fn encryption_metadata_is_a_reference_not_a_flag() {
        // Raw key material never enters the artifact record. A Boolean could
        // not carry the binding a decryptor actually needs.
        let encryption = ArtifactEncryption {
            scheme: "aes-256-gcm".into(),
            key_binding_ref: "credential_0192...".into(),
            backend_metadata: None,
        };
        let json = serde_json::to_string(&encryption).unwrap();
        assert!(
            !json.contains("key\":\"") || !json.contains("BEGIN"),
            "no key material"
        );
        assert_eq!(
            serde_json::from_str::<ArtifactEncryption>(&json).unwrap(),
            encryption
        );
    }

    #[test]
    fn artifact_metadata_round_trips() {
        let a = Artifact {
            id: ArtifactId::generate(),
            kind: ArtifactKind::ProcessStdout,
            mime_type: "text/plain; charset=utf-8".into(),
            size: 12,
            digest: digest(),
            compression: Compression::Zstd,
            sensitivity: Sensitivity::Sensitive,
            shown_by_yes: false,
            storage_backend: StorageBackend::LocalCas,
            storage_key: "ab/abababab".into(),
            encryption: None,
            retention_class: RetentionClass::Standard,
            created_by_event_id: Some(crate::ids::EventId::generate()),
            created_at: Timestamp::UNIX_EPOCH,
            content_state: ArtifactContentState::Available,
            purged_at: None,
        };
        let json = serde_json::to_string(&a).unwrap();
        assert_eq!(serde_json::from_str::<Artifact>(&json).unwrap(), a);
    }
}

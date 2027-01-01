//! Typed durable identifiers.
//!
//! The design requires identifiers that are globally unique, sortable where
//! practical, non-semantic, safe to log, and stable across process restart, and
//! names `UUIDv7` as the default candidate.
//!
//! Every durable object gets its own Rust type so that an [`AgentId`] can never
//! be passed where a [`TaskId`] is expected. The canonical textual form is
//! `<prefix>_<uuid>`; the prefix encodes the object *kind*, which is immutable,
//! and never encodes a mutable field such as a task title or model name.
//!
//! Parsing splits on the **last** underscore, so multi-word prefixes such as
//! `credential_pool` are unambiguous (a hyphenated UUID contains no `_`).

use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use uuid::Uuid;

use crate::error::IdParseError;

/// Implemented by every typed identifier in this module.
pub trait TypedId: Sized + Copy + fmt::Display + FromStr<Err = IdParseError> {
    /// The immutable kind prefix used in the canonical textual form.
    const PREFIX: &'static str;

    /// The underlying UUID.
    fn as_uuid(&self) -> Uuid;

    /// Wrap an existing UUID. Used by storage decode paths and deterministic tests.
    fn from_uuid(uuid: Uuid) -> Self;

    /// Mint a fresh time-ordered identifier from the system clock.
    fn generate() -> Self {
        Self::from_uuid(Uuid::now_v7())
    }
}

/// Where identifiers come from.
///
/// Injected the way [`crate::time::Clock`] is, so that a run whose outcome
/// must be reproducible can mint the same identifiers every time. Identifiers
/// reach model input, a task-state fragment names its task, so a run minting
/// them from the system clock and randomness has an unpinned dependency and
/// cannot be sealed.
///
/// Production uses [`SystemIds`]. An evaluation lab uses [`SeededIds`], over a
/// store of its own: two sources writing one store could mint the same
/// identifier.
pub trait IdSource: Send + Sync + fmt::Debug {
    /// The next identifier's UUID.
    fn next_uuid(&self) -> Uuid;
}

impl dyn IdSource + '_ {
    /// The next identifier of type `T`.
    pub fn next<T: TypedId>(&self) -> T {
        T::from_uuid(self.next_uuid())
    }
}

/// Time-ordered identifiers from the system clock and randomness: `UUIDv7`,
/// the production default.
#[derive(Debug, Clone, Copy, Default)]
pub struct SystemIds;

impl IdSource for SystemIds {
    fn next_uuid(&self) -> Uuid {
        Uuid::now_v7()
    }
}

/// Reproducible identifiers from a seed and a counter.
///
/// The same seed yields the same sequence, laid out as well-formed
/// version-7 UUIDs whose order follows the counter, so sorting behaves as it
/// does in production. The layout is [`crate::testing::DeterministicWorld`]'s,
/// made shareable across threads.
#[derive(Debug)]
pub struct SeededIds {
    seed: u64,
    counter: std::sync::atomic::AtomicU64,
}

impl SeededIds {
    /// A source seeded with `seed`, starting at its first identifier.
    #[must_use]
    pub const fn new(seed: u64) -> Self {
        Self::starting_at(seed, 0)
    }

    /// A source seeded with `seed` whose first identifier is the one after
    /// `start` others: a second process of one scenario, given a start past
    /// every identifier the first minted, mints none of the first's and
    /// orders after them.
    #[must_use]
    pub const fn starting_at(seed: u64, start: u64) -> Self {
        Self {
            seed,
            counter: std::sync::atomic::AtomicU64::new(start),
        }
    }
}

impl IdSource for SeededIds {
    fn next_uuid(&self) -> Uuid {
        let n = self
            .counter
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        seeded_uuid(self.seed, n.wrapping_add(1))
    }
}

/// The `n`th identifier of a seeded source: a well-formed version-7 UUID that
/// sorts as `n` does, its last eight bytes the seed's.
///
/// `n` fills the 48 bits a version-7 UUID keeps for its time and the 12 bits
/// after its version, the version taking the four bits between them, so no two
/// values of `n` below 2^60 make one identifier. Below 4,096 the layout is the
/// one these sources always had; before it skipped the version's bits, the
/// version overwrote the counter's bits 12 to 15, and the 4,097th identifier
/// repeated the first.
pub(crate) fn seeded_uuid(seed: u64, n: u64) -> Uuid {
    let spread = ((n >> 12) << 16) | (n & 0x0fff);
    let mut bytes = [0u8; 16];
    bytes[..8].copy_from_slice(&spread.to_be_bytes());
    bytes[8..].copy_from_slice(&seed.to_be_bytes());
    bytes[6] = (bytes[6] & 0x0f) | 0x70;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    Uuid::from_bytes(bytes)
}

pub(crate) fn parse_prefixed(prefix: &'static str, s: &str) -> Result<Uuid, IdParseError> {
    let Some((got_prefix, uuid_part)) = s.rsplit_once('_') else {
        return Err(IdParseError::WrongPrefix {
            expected: prefix,
            got: s.to_owned(),
        });
    };
    if got_prefix != prefix {
        return Err(IdParseError::WrongPrefix {
            expected: prefix,
            got: s.to_owned(),
        });
    }
    Uuid::parse_str(uuid_part).map_err(|_| IdParseError::MalformedUuid {
        expected: prefix,
        got: s.to_owned(),
    })
}

macro_rules! define_id {
    ($(#[$doc:meta])* $name:ident => $prefix:literal) => {
        $(#[$doc])*
        #[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
        pub struct $name(Uuid);

        impl $name {
            /// The immutable kind prefix used in the canonical textual form.
            pub const PREFIX: &'static str = $prefix;

            /// Wrap an existing UUID.
            #[must_use]
            pub const fn from_uuid(uuid: Uuid) -> Self {
                Self(uuid)
            }

            /// The underlying UUID.
            #[must_use]
            pub const fn as_uuid(&self) -> Uuid {
                self.0
            }

            /// Mint a fresh time-ordered identifier from the system clock.
            #[must_use]
            pub fn generate() -> Self {
                Self(Uuid::now_v7())
            }

            /// The canonical textual form, `<prefix>_<uuid>`.
            #[must_use]
            pub fn to_canonical_string(&self) -> String {
                format!("{}_{}", $prefix, self.0)
            }
        }

        impl $crate::ids::TypedId for $name {
            const PREFIX: &'static str = $prefix;
            fn as_uuid(&self) -> Uuid { self.0 }
            fn from_uuid(uuid: Uuid) -> Self { Self(uuid) }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, "{}_{}", $prefix, self.0)
            }
        }

        // Debug renders the canonical form so log lines and assertion failures
        // stay readable and unambiguous about which id kind they refer to.
        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, "{}({}_{})", stringify!($name), $prefix, self.0)
            }
        }

        impl FromStr for $name {
            type Err = IdParseError;
            fn from_str(s: &str) -> Result<Self, Self::Err> {
                $crate::ids::parse_prefixed($prefix, s).map(Self)
            }
        }

        impl Serialize for $name {
            fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
                s.serialize_str(&self.to_canonical_string())
            }
        }

        impl<'de> Deserialize<'de> for $name {
            fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
                let raw = String::deserialize(d)?;
                raw.parse().map_err(serde::de::Error::custom)
            }
        }

        #[cfg(feature = "schemars")]
        impl schemars::JsonSchema for $name {
            fn schema_name() -> std::borrow::Cow<'static, str> {
                std::borrow::Cow::Borrowed(stringify!($name))
            }
            fn json_schema(_: &mut schemars::SchemaGenerator) -> schemars::Schema {
                schemars::json_schema!({
                    "type": "string",
                    "description": concat!(
                        "Opaque durable identifier of the form `",
                        $prefix,
                        "_<uuid>`."
                    ),
                    "pattern": concat!(
                        "^",
                        $prefix,
                        "_[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-",
                        "[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
                    ),
                })
            }
        }
    };
}

define_id!(
    /// The authority owner on whose behalf work is performed.
    PrincipalId => "principal"
);
define_id!(
    /// Durable continuity for a root-agent execution tree.
    SessionId => "session"
);
define_id!(
    /// One user-visible agent continuation cycle.
    TurnId => "turn"
);
define_id!(
    /// A durable responsibility contract.
    TaskId => "task"
);
define_id!(
    /// A structured task restriction that must survive compaction.
    TaskConstraintId => "constraint"
);
define_id!(
    /// A concrete reasoning worker.
    AgentId => "agent"
);
define_id!(
    /// A reusable, versioned agent behavioural definition.
    AgentProfileId => "profile"
);
define_id!(
    /// A hierarchical resource allocation.
    BudgetId => "budget"
);
define_id!(
    /// Concrete runtime authority.
    GrantId => "grant"
);
define_id!(
    /// A rule governing grant issuance.
    PolicyRuleId => "policy"
);
define_id!(
    /// A pending authority escalation decision.
    ApprovalRequestId => "approval"
);
define_id!(
    /// A runtime view of files and source-control state.
    WorkspaceId => "workspace"
);
define_id!(
    /// Explicit trust in a repository.
    ///
    /// Not a [`WorkspaceId`]: a workspace is a host's view of files, while
    /// trust is granted to a repository by a person and outlives every view of
    /// it.
    WorkspaceTrustId => "trust"
);
define_id!(
    /// A reviewable set of mutations from an isolated workspace.
    ChangeSetId => "changeset"
);
define_id!(
    /// One verifier's verdict on a change set.
    ChangeSetVerificationId => "verification"
);
define_id!(
    /// What publishing a change set needs to be completed or undone after an
    /// interruption.
    PublishJournalId => "journal"
);
define_id!(
    /// A host-supervised execution object.
    ProcessId => "process"
);
define_id!(
    /// One run of a session's persistent Python environment.
    KernelId => "kernel"
);
define_id!(
    /// One run of a browser the host started for an agent.
    BrowserId => "browser"
);
define_id!(
    /// A saved durable Python namespace.
    KernelSnapshotId => "ksnapshot"
);
define_id!(
    /// The packages a person added for one folder's kernels, as of one act
    /// of theirs.
    KernelEnvironmentId => "kenv"
);
define_id!(
    /// One effectful host action with explicit lifecycle.
    OperationId => "operation"
);
define_id!(
    /// Immutable evidence that something happened.
    EventId => "event"
);
define_id!(
    /// Groups a broader activity across many events (event model).
    CorrelationId => "correlation"
);
define_id!(
    /// Large or detailed data referenced by identity.
    ///
    /// Deliberately independent of the content digest so the digest algorithm can
    /// change without rewriting references.
    ArtifactId => "artifact"
);
define_id!(
    /// A structured derived knowledge object.
    MemoryId => "memory"
);
define_id!(
    /// A candidate for memory, not yet memory.
    MemoryProposalId => "mproposal"
);
define_id!(
    /// What decided a memory proposal.
    MemoryCurationId => "mcuration"
);
define_id!(
    /// A question put to the person about where a memory applies.
    MemoryScopeQuestionId => "mquestion"
);
define_id!(
    /// A question a session's root agent put to its person, which a turn
    /// waits durably to have answered. Not a [`MemoryScopeQuestionId`]: that
    /// question is the host's, about where a memory applies, and this one is
    /// the agent's words.
    PersonQuestionId => "question"
);
define_id!(
    /// A change of its person's settings that an agent proposed.
    SettingProposalId => "setting_proposal"
);
define_id!(
    /// The model and dimension a set of comparable vectors came.
    EmbeddingSpaceId => "espace"
);
define_id!(
    /// Pre-route estimate of an invocation's attention requirements.
    ContextDemandId => "demand"
);
define_id!(
    /// Durable record of what a model invocation was actually given.
    ContextManifestId => "manifest"
);
define_id!(
    /// What compaction leaves in a model's context in place of the history it
    /// pages out.
    ContextCheckpointId => "ccheckpoint"
);
define_id!(
    /// One candidate unit of compiled context.
    ContextFragmentId => "fragment"
);
define_id!(
    /// One claim in an agent result.
    FindingId => "finding"
);
define_id!(
    /// One note in an agent's working memory.
    WorkingMemoryItemId => "wmitem"
);
define_id!(
    /// Why the runtime needs a model invocation.
    InferenceIntentId => "intent"
);
define_id!(
    /// A reasoning system identity, distinct from where it is served.
    ModelId => "model"
);
define_id!(
    /// Where and how a model is served.
    DeploymentId => "deployment"
);
define_id!(
    /// A stable host-side reference to one credential source.
    CredentialBindingId => "credential"
);
define_id!(
    /// A group of compatible credential bindings for a deployment.
    CredentialPoolId => "credential_pool"
);
define_id!(
    /// The audited outcome of routing one inference.
    RouteDecisionId => "route"
);
define_id!(
    /// A routing stability lease.
    ///
    /// A `RouteLease` is what stops a route switching on a tiny score difference:
    /// an agent's for its task, and the curator's for a pass. The identity
    /// predates the record because `RouteDecision.route_lease_id` is durable
    /// schema, and an audited decision cannot gain the reference afterwards.
    RouteLeaseId => "lease"
);
define_id!(
    /// One model invocation.
    InvocationId => "invocation"
);
define_id!(
    /// A persisted reusable search/retrieval result set.
    ResultSetId => "result_set"
);
define_id!(
    /// Structured communication between agents.
    AgentMessageId => "message"
);
define_id!(
    /// A stored extension: a skill or an integration. Opaque, since an
    /// extension's identity names a version that changes.
    ExtensionId => "extension"
);
define_id!(
    /// One run of a runtime plugin, from its start to its stop: what a plugin's
    /// grant is held by and its process is owned by.
    PluginInstanceId => "plugin"
);
define_id!(
    /// A typed child-agent deliverable.
    AgentResultId => "result"
);
define_id!(
    /// A task delegated to a remote agent, as this host records it: this host's
    /// identity for it, never the remote agent's own.
    RemoteTaskId => "remote_task"
);
define_id!(
    /// A task given to another vendor's agent program that this host runs,
    /// as this host records it: never the program's own identity for its
    /// conversation.
    ProgramTaskId => "program_task"
);
define_id!(
    /// A session worker instance (daemon topology).
    WorkerId => "worker"
);
define_id!(
    /// One OS-level confinement applied to a process.
    SandboxId => "sandbox"
);
define_id!(
    /// A runtime checkpoint that accelerates resume.
    CheckpointId => "checkpoint"
);
define_id!(
    /// One span of a root agent's work in its folder, taken before the
    /// span's first operation and closed when it ends.
    RestorePointId => "restore_point"
);
define_id!(
    /// One scan in a folder's sequence. Not a [`RestorePointId`]: a restore
    /// point is opened and closed by two scans, and other sessions' scans fall
    /// between.
    WorkspaceScanId => "scan"
);
define_id!(
    /// A person's restore of a folder and its conversation, by its journal:
    /// what a restore point of the restore's own span and a `session.archived`
    /// it caused name. Not a [`PublishJournalId`]: a publish writes a change
    /// set, and a restore writes a plan.
    RestoreId => "restore"
);

/// How many trailing hexadecimal digits of an identifier's UUID its short
/// form shows.
///
/// The trailing digits, never the leading ones: a version-7 UUID's leading
/// digits are its time, which two identifiers minted close together share,
/// and its trailing ones are random.
pub const SHORT_ID_DIGITS: usize = 8;

/// The fewest trailing digits a person may write to name an identifier.
///
/// **Provisional**: six hexadecimal digits are some sixteen million values, so
/// two of a person's sessions sharing them is rare, and when two do the
/// reference is refused with both named rather than either guessed.
pub const MIN_TRAILING_DIGITS: usize = 6;

/// The 32 lowercase hexadecimal digits of a UUID, without its hyphens.
fn hex_digits(uuid: Uuid) -> String {
    uuid.simple().to_string()
}

/// An identifier's short form: the last [`SHORT_ID_DIGITS`] hexadecimal
/// digits of its UUID, what a listing shows and a person types.
#[must_use]
pub fn short_form<T: TypedId>(id: &T) -> String {
    let digits = hex_digits(id.as_uuid());
    digits[digits.len() - SHORT_ID_DIGITS..].to_owned()
}

/// The identity no host mints, the nil UUID's: what a reference that was
/// never resolved names, so that a host refuses it as unknown rather than
/// taking it for another.
#[must_use]
pub fn unminted<T: TypedId>() -> T {
    T::from_uuid(Uuid::nil())
}

/// How a person named an identifier of one kind: whole, or by the
/// trailing digits of its UUID.
///
/// Whole is the canonical form, `session_<uuid>`, or its UUID alone;
/// trailing digits are [`MIN_TRAILING_DIGITS`] or more of the UUID's last
/// hexadecimal digits, with or without the kind's prefix, in either case,
/// a hyphen among them ignored. Which identifier trailing digits name is
/// the caller's to settle against what it can list, refusing a reference
/// that names more than one: this type matches and never chooses.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WrittenId {
    /// The whole UUID.
    Whole(Uuid),
    /// Trailing hexadecimal digits, lowercase, without hyphens.
    Trailing(String),
}

impl WrittenId {
    /// Read `written` as a reference to an identifier of kind `T`, or
    /// `None` when it is not one: another kind's prefix, a character that
    /// is no hexadecimal digit, or fewer than [`MIN_TRAILING_DIGITS`]
    /// digits.
    #[must_use]
    pub fn parse<T: TypedId>(written: &str) -> Option<Self> {
        let written = written.trim();
        if let Ok(id) = written.parse::<T>() {
            return Some(Self::Whole(id.as_uuid()));
        }
        let bare = written
            .strip_prefix(T::PREFIX)
            .and_then(|rest| rest.strip_prefix('_'))
            .unwrap_or(written);
        if let Ok(uuid) = Uuid::try_parse(bare) {
            return Some(Self::Whole(uuid));
        }
        let digits: String = bare.chars().filter(|c| *c != '-').collect();
        let hexadecimal = !digits.is_empty() && digits.chars().all(|c| c.is_ascii_hexdigit());
        (hexadecimal && (MIN_TRAILING_DIGITS..32).contains(&digits.len()))
            .then(|| Self::Trailing(digits.to_ascii_lowercase()))
    }

    /// Whether `id` is an identifier this reference names.
    #[must_use]
    pub fn matches<T: TypedId>(&self, id: &T) -> bool {
        match self {
            Self::Whole(uuid) => id.as_uuid() == *uuid,
            Self::Trailing(digits) => hex_digits(id.as_uuid()).ends_with(digits.as_str()),
        }
    }

    /// The identifier itself, when the reference is whole.
    #[must_use]
    pub fn whole<T: TypedId>(&self) -> Option<T> {
        match self {
            Self::Whole(uuid) => Some(T::from_uuid(*uuid)),
            Self::Trailing(_) => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // A seeded source's identifiers stay distinct and sort as they were minted
    // past the 4,096th, where the version's four bits once overwrote the
    // counter's and the 4,097th repeated the first; the first 4,095 are laid
    // out as before, so what a seeded run recorded reads back the same; a
    // source started past another's mints none of its identifiers; and a
    // deterministic world mints a seeded source's sequence.
    #[test]
    fn a_seeded_sources_identifiers_stay_distinct_and_ordered_past_its_4096th() {
        let ids = SeededIds::new(7);
        let minted: Vec<Uuid> = (0..20_000).map(|_| ids.next_uuid()).collect();
        assert!(minted.windows(2).all(|w| w[0] < w[1]), "ordered as minted");
        assert!(
            minted
                .iter()
                .all(|id| id.get_version_num() == 7 && id.get_variant() == uuid::Variant::RFC4122)
        );
        for (i, id) in minted.iter().take(4_095).enumerate() {
            let mut bytes = [0u8; 16];
            bytes[..8].copy_from_slice(&(i as u64 + 1).to_be_bytes());
            bytes[8..].copy_from_slice(&7u64.to_be_bytes());
            bytes[6] = (bytes[6] & 0x0f) | 0x70;
            bytes[8] = (bytes[8] & 0x3f) | 0x80;
            assert_eq!(
                *id,
                Uuid::from_bytes(bytes),
                "identifier {} as before",
                i + 1
            );
        }
        let later = SeededIds::starting_at(7, 20_000);
        let next: Vec<Uuid> = (0..5_000).map(|_| later.next_uuid()).collect();
        assert!(next[0] > minted[minted.len() - 1]);
        let all: std::collections::BTreeSet<Uuid> = minted.iter().chain(&next).copied().collect();
        assert_eq!(all.len(), 25_000);

        let world = crate::testing::DeterministicWorld::new(7);
        for id in minted.iter().take(5_000) {
            assert_eq!(world.next_id::<SessionId>().as_uuid(), *id);
        }
    }

    // A short id is the UUID's last eight digits, the random ones, and six or
    // more trailing digits name an identifier, with or without its prefix;
    // another kind's prefix names nothing.
    #[test]
    fn a_short_form_is_the_uuids_trailing_digits_and_a_reference_matches_by_them() {
        let id = SessionId::from_uuid(Uuid::from_u128(0x0192_0000_0000_7000_8000_0000_4f2a_1c9b));
        assert_eq!(short_form(&id), "4f2a1c9b");
        for written in [
            "4f2a1c9b",
            "2a1c9b",
            "4F2A1C9B",
            "session_4f2a1c9b",
            "0000-4f2a1c9b",
            "01920000-0000-7000-8000-00004f2a1c9b",
            "session_01920000-0000-7000-8000-00004f2a1c9b",
        ] {
            let reference = WrittenId::parse::<SessionId>(written)
                .unwrap_or_else(|| panic!("{written} is a reference"));
            assert!(reference.matches(&id), "{written}");
        }
        assert_eq!(
            WrittenId::parse::<SessionId>(&id.to_string())
                .and_then(|reference| reference.whole::<SessionId>()),
            Some(id)
        );
        let other =
            SessionId::from_uuid(Uuid::from_u128(0x0192_0000_0000_7000_8000_0000_4f2a_1c9c));
        assert!(
            !WrittenId::parse::<SessionId>("2a1c9b")
                .unwrap()
                .matches(&other)
        );
        // Trailing digits, never digits from its middle.
        assert!(
            !WrittenId::parse::<SessionId>("4f2a1c")
                .unwrap()
                .matches(&id)
        );
        for refused in ["1c9b", "task_4f2a1c9b", "4f2a1c9g", "", "last"] {
            assert_eq!(WrittenId::parse::<SessionId>(refused), None, "{refused}");
        }
    }

    #[test]
    fn canonical_form_round_trips() {
        let id = SessionId::generate();
        let text = id.to_string();
        assert!(text.starts_with("session_"));
        assert_eq!(text.parse::<SessionId>().unwrap(), id);
    }

    #[test]
    fn multi_word_prefix_round_trips() {
        let id = CredentialPoolId::generate();
        let text = id.to_string();
        assert!(text.starts_with("credential_pool_"));
        assert_eq!(text.parse::<CredentialPoolId>().unwrap(), id);
    }

    #[test]
    fn wrong_prefix_is_rejected() {
        let task = TaskId::generate().to_string();
        assert!(task.parse::<SessionId>().is_err());
        assert!("session_not-a-uuid".parse::<SessionId>().is_err());
        assert!("nounderscore".parse::<SessionId>().is_err());
    }

    #[test]
    fn serde_uses_the_canonical_string() {
        let id = TaskId::from_uuid(Uuid::from_u128(0x0192_0000_0000_7000_8000_0000_0000_0001));
        let json = serde_json::to_string(&id).unwrap();
        assert_eq!(json, "\"task_01920000-0000-7000-8000-000000000001\"");
        assert_eq!(serde_json::from_str::<TaskId>(&json).unwrap(), id);
    }

    #[test]
    fn deserialising_a_foreign_prefix_fails() {
        let err =
            serde_json::from_str::<TaskId>("\"session_01920000-0000-7000-8000-000000000001\"");
        assert!(err.is_err());
    }

    #[test]
    fn v7_ids_sort_by_creation_order() {
        let mut ids: Vec<EventId> = (0..64).map(|_| EventId::generate()).collect();
        let ordered = ids.clone();
        ids.sort();
        assert_eq!(ids, ordered, "UUIDv7 identifiers must sort in mint order");
    }

    #[test]
    fn debug_is_safe_to_log_and_names_the_kind() {
        let id = AgentId::from_uuid(Uuid::from_u128(0x0192_0000_0000_7000_8000_0000_0000_00ff));
        assert_eq!(
            format!("{id:?}"),
            "AgentId(agent_01920000-0000-7000-8000-0000000000ff)"
        );
    }
}

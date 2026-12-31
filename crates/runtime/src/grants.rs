//! A session's root grants, stored and kept in line with the host's
//! configuration.
//!
//! The grants the host configured were minted in memory for each call and never
//! stored. A child derives its authority from its parent's grants, so the
//! parent's must be records: they are now stored, with the root agent as subject,
//! the `SESSION` lifetime and the session's workspace as scope, issued by the one
//! identity that marks host configuration ([`HOST_CONFIGURATION_RULE`]).
//!
//! The configuration can differ from one invocation to the next (a
//! command-line `--allow`), so a session's stored host grants are brought into
//! line with it as each turn starts: a configured grant not yet stored is
//! issued, and a stored one no longer configured is revoked. Grants an
//! approval issued are never touched. A session created before root grants were
//! stored gets its grants this way on its next turn.
//!
//! The read capabilities, with `memory.propose` and `memory.note`, are
//! delegable one level down; so are every filesystem mutation, `process.exec`,
//! and the starting and signalling of a process that stays running, but only over a child's own view, which the derivation itself enforces
//! (`oath_execution::delegation::VIEW_ONLY`). So are `integration.skill.read`,
//! `integration.skill.invoke`, `integration.mcp.read` and
//! `integration.mcp.write`, but only over the items a delegation hands, each a
//! grant of its own (`oath_execution::delegation::ITEM_ONLY`).
//! `integration.catalog.read` is not. Nothing else is.
//!
//! # An answer held for its call
//!
//! A one-use grant is held for the operation that may spend it, and moves
//! with that operation: [`held_changes`] builds what the operation's own commit
//! carries for each one held for it, spent beside its dispatch or a read's
//! outcome, ended beside any other ending, released beside recovery's
//! cancellation.

use std::collections::BTreeSet;

use oath_core::capability::{
    Capability, CapabilityGrant, DelegationPolicy, GrantConstraints, GrantIssuer, GrantLifetime,
    GrantStatus, GrantSubject, HOST_CONFIGURATION_RULE, ResourceScope, authority_chain_is_live,
};
use oath_core::event::{
    CapabilityGrantConsumed, CapabilityGrantInvalidated, CapabilityGrantIssued,
    CapabilityGrantReleased, CapabilityGrantRevoked, DomainEvent, NewEvent, NewEventBuilder,
    StreamRef,
};
use oath_core::ids::{AgentId, GrantId, OperationId, PrincipalId, SessionId, WorkspaceId};
use oath_core::operation::{OperationStatus, RecoveryStrategy};
use oath_core::time::Timestamp;
use oath_store::repository::grant as grant_repo;
use oath_store::{Database, EventWriter, StateMutation};

use crate::error::RuntimeResult;

/// The capabilities a root grant lets its holder delegate one level down
/// (both confirmed). Closed here: a capability is delegable only by being
/// named.
pub const DELEGABLE: &[&str] = &[
    "filesystem.read",
    "artifact.read",
    "memory.read",
    "history.read",
    "memory.propose",
    "memory.note",
    // Messaging, so a child can ask its parent.
    "agents.message",
    // What a person answered of a search holds for the work it is part of.
    "web.search",
    // Its own pages, and sites its person is asked about each.
    "browser.read",
    "browser.act",
    // Delegable only over the child's own view.
    "filesystem.create",
    "filesystem.write",
    "filesystem.delete",
    "filesystem.rename",
    "process.exec",
    // The same, and held by no built-in profile: what a program's task tests a
    // server of its own with.
    "process.spawn_background",
    "process.signal",
    // Delegable only over the items a delegation hands.
    "integration.skill.read",
    "integration.skill.invoke",
    "integration.mcp.read",
    "integration.mcp.write",
];

/// Whether the stored grant `grant_id` is usable at `now`: itself `ACTIVE`
/// and unexpired, as the broker's `mismatch` asks of a grant it uses, and
/// every grant it derives from too, by the one rule every check at use
/// shares ([`oath_core::capability::authority_chain_is_live`]). The MCP gateway
/// asks it of the grants a local server's view rests on, and the skill gate of
/// an invocation's. A grant not found, or a store that cannot be read, holds
/// nothing.
pub(crate) fn stored_grant_is_live(db: &Database, grant_id: GrantId, now: Timestamp) -> bool {
    let Ok(reader) = db.reader() else {
        return false;
    };
    let Ok(Some(grant)) = grant_repo::get(&reader, grant_id) else {
        return false;
    };
    grant.status == GrantStatus::Active
        && grant.expires_at.is_none_or(|at| at > now)
        && authority_chain_is_live(&grant, now, |id| grant_repo::get(&reader, id)).unwrap_or(false)
}

/// Whether a root grant of `capability` may be delegated.
#[must_use]
pub fn delegable(capability: &Capability) -> bool {
    DELEGABLE.contains(&capability.to_string().as_str())
}

/// Who the root grants are for, and where.
#[derive(Debug, Clone, Copy)]
pub struct RootIdentity {
    /// The session.
    pub session_id: SessionId,
    /// Whose authority it exercises.
    pub principal_id: PrincipalId,
    /// The root agent, the grants' subject.
    pub agent_id: AgentId,
    /// The session's workspace, the grants' scope.
    pub workspace_id: WorkspaceId,
}

/// The grant the host's configuration gives the root for `capability`.
fn host_grant(
    writer: &EventWriter,
    identity: RootIdentity,
    capability: &Capability,
    now: Timestamp,
) -> CapabilityGrant {
    CapabilityGrant {
        id: writer.ids().next(),
        principal_id: identity.principal_id,
        subject: GrantSubject::Agent(identity.agent_id),
        capability: capability.clone(),
        resource_scope: ResourceScope::Workspace {
            workspace_id: identity.workspace_id,
        },
        constraints: GrantConstraints::default(),
        issued_by: GrantIssuer::Policy {
            rule_id: HOST_CONFIGURATION_RULE,
        },
        reason: "configured by the host for this session".to_owned(),
        parent_grant_id: None,
        lifetime: GrantLifetime::Session,
        delegation_policy: if delegable(capability) {
            DelegationPolicy::one_level()
        } else {
            DelegationPolicy::default()
        },
        created_at: now,
        expires_at: None,
        consumed_at: None,
        held_for_operation_id: None,
        status: GrantStatus::Active,
    }
}

/// Whether `grant` is one the host's configuration issued to `identity`'s
/// root.
fn is_host_grant(grant: &CapabilityGrant, identity: RootIdentity) -> bool {
    matches!(grant.issued_by, GrantIssuer::Policy { rule_id } if rule_id == HOST_CONFIGURATION_RULE)
        && grant.subject == GrantSubject::Agent(identity.agent_id)
}

/// Bring the root's stored host grants into line with `configured`, and
/// return them.
///
/// A stored host grant matches a configured capability when it has that
/// capability, the session's workspace as scope, and the delegation policy
/// this build gives it; anything else is revoked and the right one issued.
/// All of it commits at once, or not at all.
///
/// # Errors
///
/// Returns the store's error.
pub fn reconcile(
    db: &Database,
    writer: &EventWriter,
    identity: RootIdentity,
    configured: &[Capability],
    now: Timestamp,
) -> RuntimeResult<Vec<CapabilityGrant>> {
    let reader = db.reader()?;
    let stored: Vec<CapabilityGrant> =
        grant_repo::list_active_for_subject(&reader, GrantSubject::Agent(identity.agent_id))?
            .into_iter()
            .filter(|grant| is_host_grant(grant, identity))
            .collect();
    let wanted: BTreeSet<String> = configured.iter().map(ToString::to_string).collect();
    let scope = ResourceScope::Workspace {
        workspace_id: identity.workspace_id,
    };

    let mut kept = Vec::new();
    let mut batch = Vec::new();
    let mut held: BTreeSet<String> = BTreeSet::new();
    for grant in stored {
        let name = grant.capability.to_string();
        let current = wanted.contains(&name)
            && grant.resource_scope == scope
            && grant.delegation_policy
                == if delegable(&grant.capability) {
                    DelegationPolicy::one_level()
                } else {
                    DelegationPolicy::default()
                }
            && !held.contains(&name);
        if current {
            held.insert(name);
            kept.push(grant);
        } else {
            batch.push((
                NewEvent::builder(
                    StreamRef::capability(grant.id),
                    now,
                    DomainEvent::CapabilityGrantRevoked(CapabilityGrantRevoked {
                        grant_id: grant.id,
                        reason: "no longer configured by the host".to_owned(),
                    }),
                )
                .principal(identity.principal_id)
                .session(identity.session_id)
                .agent(identity.agent_id)
                .build(),
                vec![StateMutation::RevokeCapabilityGrant { grant_id: grant.id }],
            ));
        }
    }
    for capability in configured {
        let name = capability.to_string();
        if held.contains(&name) {
            continue;
        }
        held.insert(name);
        let grant = host_grant(writer, identity, capability, now);
        batch.push((
            NewEvent::builder(
                StreamRef::capability(grant.id),
                now,
                DomainEvent::CapabilityGrantIssued(CapabilityGrantIssued::from(&grant)),
            )
            .principal(identity.principal_id)
            .session(identity.session_id)
            .agent(identity.agent_id)
            .build(),
            vec![StateMutation::InsertCapabilityGrant(Box::new(
                grant.clone(),
            ))],
        ));
        kept.push(grant);
    }
    if !batch.is_empty() {
        writer.commit_all(batch)?;
    }
    Ok(kept)
}

/// What becomes of the one-use grants held for an operation as it moves.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Held {
    /// Its call was sent, or a read ran: spent.
    Spent,
    /// Its call ended without being sent: `INVALID`, the answer ending with
    /// the call it was given for.
    EndedUnsent,
    /// Recovery cancelled its call, which its host's death left unsent:
    /// held for none and still `ACTIVE`, for the continuing turn.
    Released,
}

impl Held {
    /// What an operation's ending does to the answers still held for it:
    /// spent if it ran unmarked, a read or a computation, and has an
    /// outcome, since such a call is never marked dispatched; ended otherwise,
    /// since a marked call's answer was spent at its dispatch and one still
    /// held was never sent.
    #[must_use]
    pub const fn at_ending(
        strategy: RecoveryStrategy,
        started: bool,
        ending: OperationStatus,
    ) -> Self {
        if started
            && !strategy.is_dispatch_marked()
            && matches!(ending, OperationStatus::Completed | OperationStatus::Failed)
        {
            Self::Spent
        } else {
            Self::EndedUnsent
        }
    }
}

/// What moves each `ACTIVE` one-use grant held for `operation_id`, `held`'s
/// way: an event on the grant's stream and its mutation, attributed by
/// `attribute` as the operation's own event is, for the caller to commit in
/// the same transaction as that event.
///
/// # Errors
///
/// Returns the store's error.
pub fn held_changes(
    db: &Database,
    operation_id: OperationId,
    held: Held,
    now: Timestamp,
    attribute: impl Fn(NewEventBuilder) -> NewEventBuilder,
) -> RuntimeResult<Vec<(NewEvent, Vec<StateMutation>)>> {
    let grants = grant_repo::list_held_for(&db.reader()?, operation_id)?;
    Ok(grants
        .into_iter()
        .map(|grant| {
            let (event, mutation) = match held {
                Held::Spent => (
                    DomainEvent::CapabilityGrantConsumed(CapabilityGrantConsumed {
                        grant_id: grant.id,
                    }),
                    StateMutation::ConsumeCapabilityGrant { grant_id: grant.id },
                ),
                Held::EndedUnsent => (
                    DomainEvent::CapabilityGrantInvalidated(CapabilityGrantInvalidated {
                        grant_id: grant.id,
                        reason: "the call it was held for ended without being sent".to_owned(),
                    }),
                    StateMutation::InvalidateCapabilityGrant { grant_id: grant.id },
                ),
                Held::Released => (
                    DomainEvent::CapabilityGrantReleased(CapabilityGrantReleased {
                        grant_id: grant.id,
                        operation_id,
                    }),
                    StateMutation::ReleaseCapabilityGrant {
                        grant_id: grant.id,
                        operation_id,
                    },
                ),
            };
            (
                attribute(NewEvent::builder(
                    StreamRef::capability(grant.id),
                    now,
                    event,
                ))
                .build(),
                vec![mutation],
            )
        })
        .collect())
}

/// Commit `event`, an operation's, with what it does to the answers held
/// for the operation, `held`'s way, in one transaction: each grant's event
/// caused by `event` and attributed by `attribute` as `event` is. Returns
/// `event`'s envelope.
///
/// # Errors
///
/// Returns the store's error, and commits nothing then.
#[allow(clippy::too_many_arguments)]
pub fn commit_with_held(
    writer: &EventWriter,
    event: NewEvent,
    mutations: Vec<StateMutation>,
    operation_id: OperationId,
    held: Held,
    now: Timestamp,
    attribute: impl Fn(NewEventBuilder) -> NewEventBuilder,
) -> RuntimeResult<oath_core::event::EventEnvelope> {
    commit_with_held_and(
        writer,
        event,
        mutations,
        operation_id,
        held,
        now,
        attribute,
        Vec::new(),
    )
}

/// As [`commit_with_held`], with `with` committed after the operation's
/// event in the same transaction: what its result carried into its task,
/// a taint, each event of which names the operation's as its cause.
///
/// # Errors
///
/// As [`commit_with_held`].
#[allow(clippy::too_many_arguments)]
pub fn commit_with_held_and(
    writer: &EventWriter,
    event: NewEvent,
    mutations: Vec<StateMutation>,
    operation_id: OperationId,
    held: Held,
    now: Timestamp,
    attribute: impl Fn(NewEventBuilder) -> NewEventBuilder,
    with: Vec<(NewEvent, Vec<StateMutation>)>,
) -> RuntimeResult<oath_core::event::EventEnvelope> {
    // Its identity is given here, so the grants' events can name it as
    // their cause before the writer commits it.
    let mut event = event;
    if event.id == NewEvent::UNASSIGNED {
        event.id = writer.ids().next();
    }
    let caused_by = event.id;
    let mut batch = vec![(event, mutations)];
    batch.extend(with);
    batch.extend(held_changes(
        writer.database(),
        operation_id,
        held,
        now,
        |builder| attribute(builder).caused_by(caused_by),
    )?);
    Ok(writer.commit_all(batch)?.remove(0))
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::time::Duration;

    use oath_core::capability::{
        CapabilityGrant, DelegationPolicy, GrantConstraints, GrantIssuer, GrantLifetime,
        GrantStatus, GrantSubject, ResourceScope,
    };
    use oath_core::event::{
        CapabilityGrantIssued, CapabilityGrantRevoked, DomainEvent, NewEvent, StreamRef,
    };
    use oath_core::ids::{AgentId, GrantId, PolicyRuleId};
    use oath_core::time::{Clock as _, FixedClock, Timestamp};
    use oath_store::{Database, DatabaseConfig, EventWriter, StateMutation};

    use super::stored_grant_is_live;

    struct Store {
        _dir: tempfile::TempDir,
        db: Arc<Database>,
        writer: Arc<EventWriter>,
        clock: Arc<FixedClock>,
    }

    impl Store {
        fn new() -> Self {
            let dir = tempfile::tempdir().unwrap();
            let db =
                Arc::new(Database::open(DatabaseConfig::new(dir.path().join("state.db"))).unwrap());
            let clock = Arc::new(FixedClock::new(Timestamp::UNIX_EPOCH, 1_000_000));
            let writer = Arc::new(EventWriter::new(Arc::clone(&db), clock.clone(), 64));
            Self {
                _dir: dir,
                db,
                writer,
                clock,
            }
        }

        /// Store a `SESSION` grant derived from `parent`, lasting until
        /// `expires_at`.
        fn grant(&self, parent: Option<GrantId>, expires_at: Option<Timestamp>) -> GrantId {
            let grant = CapabilityGrant {
                id: self.writer.ids().next(),
                principal_id: oath_core::principal::LOCAL_USER,
                subject: GrantSubject::Agent(AgentId::generate()),
                capability: "filesystem.read".parse().unwrap(),
                resource_scope: ResourceScope::Nothing,
                constraints: GrantConstraints::default(),
                issued_by: parent.map_or(
                    GrantIssuer::Policy {
                        rule_id: PolicyRuleId::generate(),
                    },
                    |parent_grant_id| GrantIssuer::Delegation { parent_grant_id },
                ),
                reason: "a test".into(),
                parent_grant_id: parent,
                lifetime: GrantLifetime::Session,
                delegation_policy: DelegationPolicy::default(),
                created_at: Timestamp::UNIX_EPOCH,
                expires_at,
                consumed_at: None,
                held_for_operation_id: None,
                status: GrantStatus::Active,
            };
            self.writer
                .commit(
                    NewEvent::builder(
                        StreamRef::capability(grant.id),
                        self.clock.now(),
                        DomainEvent::CapabilityGrantIssued(CapabilityGrantIssued::from(&grant)),
                    )
                    .build(),
                    self.local_user_if_new()
                        .into_iter()
                        .chain([StateMutation::InsertCapabilityGrant(Box::new(
                            grant.clone(),
                        ))])
                        .collect(),
                )
                .unwrap();
            grant.id
        }

        /// The principal a grant names, recorded with the first.
        fn local_user_if_new(&self) -> Option<StateMutation> {
            let known = oath_store::repository::principal::get(
                &self.db.reader().unwrap(),
                oath_core::principal::LOCAL_USER,
            )
            .unwrap()
            .is_some();
            (!known).then(|| {
                StateMutation::InsertPrincipal(Box::new(oath_core::principal::Principal {
                    id: oath_core::principal::LOCAL_USER,
                    kind: oath_core::principal::PrincipalKind::User,
                    display_name: None,
                    tenant_scope: None,
                    status: oath_core::principal::PrincipalStatus::Active,
                    created_at: Timestamp::UNIX_EPOCH,
                }))
            })
        }

        fn revoke(&self, grant_id: GrantId) {
            self.writer
                .commit(
                    NewEvent::builder(
                        StreamRef::capability(grant_id),
                        self.clock.now(),
                        DomainEvent::CapabilityGrantRevoked(CapabilityGrantRevoked {
                            grant_id,
                            reason: "a person withdrew it".into(),
                        }),
                    )
                    .build(),
                    vec![StateMutation::RevokeCapabilityGrant { grant_id }],
                )
                .unwrap();
        }

        fn live(&self, grant_id: GrantId) -> bool {
            stored_grant_is_live(&self.db, grant_id, self.clock.now())
        }
    }

    // ("One rule for a grant's chain"): what the MCP gateway asks of the grants
    // a local server's view rests on, and the skill gate of an invocation's. A
    // grant is usable only while it and every grant it derives from are ACTIVE
    // and unexpired: an ancestor revoked or lapsed two steps up refuses it, its
    // own record untouched, as does its own revocation or lapse, and a grant
    // not stored holds nothing.
    #[test]
    fn a_stored_grant_is_live_only_while_it_and_its_whole_chain_are() {
        let hour = Timestamp::UNIX_EPOCH.saturating_add(Duration::from_secs(3_600));

        let store = Store::new();
        let root = store.grant(None, None);
        let middle = store.grant(Some(root), None);
        let leaf = store.grant(Some(middle), None);
        assert!(store.live(leaf), "every grant live");
        store.revoke(root);
        assert!(!store.live(leaf), "an ancestor revoked two steps up");

        let store = Store::new();
        let root = store.grant(None, Some(hour));
        let middle = store.grant(Some(root), None);
        let leaf = store.grant(Some(middle), None);
        assert!(store.live(leaf), "before the root's lease lapses");
        store.clock.advance(Duration::from_secs(7_200));
        assert!(!store.live(leaf), "an ancestor lapsed two steps up");

        let store = Store::new();
        let root = store.grant(None, None);
        let own = store.grant(Some(root), Some(hour));
        let revoked = store.grant(Some(root), None);
        store.revoke(revoked);
        assert!(!store.live(revoked), "its own record revoked");
        store.clock.advance(Duration::from_secs(7_200));
        assert!(!store.live(own), "its own lease lapsed");
        assert!(store.live(root), "the root itself is untouched");
        assert!(!store.live(GrantId::generate()), "a grant not stored");
    }
}

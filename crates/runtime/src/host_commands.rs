//! What a person does about authority: answer an approval, ask why policy
//! decided as it did, trust or untrust a workspace, revoke a grant; and pin a
//! session's routing, which says where its content may be sent, and set the
//! reasoning level its turns prefer, which is the session's person's to set as
//! its pin is.
//!
//! One implementation for every host. The daemon calls it for its protocol
//! methods and the CLI calls it when it runs in-process, so the rules below
//! cannot differ between the two paths:
//!
//! - **Who.** Every act is done by a principal the host identified, never one
//!   a client named: the daemon takes it from the connection's peer identity
//!   and the CLI is the local user by being the process.
//! - **Whose.** A person answers only an approval raised for them, and revokes
//!   only a grant held with their authority. Anything else is refused, not
//!   silently done on someone else's behalf.
//! - **When it takes effect.** Trusting or untrusting the directory a runtime
//!   is rooted at re-reads its policy files at once, so a project's rules are
//!   honoured or discounted from the next decision, not from the next start.
//!   A pin, too, binds from the next route decision, a running turn's
//!   included: routing reads the session's pin each time it decides, and
//!   ends a lease the pin no longer admits. So does a reasoning level, which
//!   routing reads with the pin and which ends no lease.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use oath_core::capability::{
    ApprovalResolution, Capability, GrantStatus, PolicyRule, PolicySubject, PolicyTarget,
    ResourceScope,
};
use oath_core::event::{
    CapabilityGrantRevoked, DomainEvent, NewEvent, SessionReasoningSet, SessionRoutePinned,
    SessionRouteUnpinned, SessionSpeedSet, StreamRef, WorkspaceTrustGranted, WorkspaceTrustRevoked,
};
use oath_core::ids::{ApprovalRequestId, GrantId, PrincipalId, SessionId};
use oath_core::session::{RoutePin, RoutePinKind, Session, SessionStatus};
use oath_core::time::Clock;
use oath_core::workspace::{WorkspaceTrust, WorkspaceTrustSubject};
use oath_execution::{ApprovalDesk, ApprovalError, ApprovalOutcome, PolicyEvaluation, evaluate};
use oath_store::repository::{
    agent as agent_repo, grant as grant_repo, policy, session as session_repo,
};
use oath_store::repository::{
    approval as approval_repo, trust as trust_repo, workspace as workspace_repo,
};
use oath_store::{Database, EventWriter, StateMutation};

use crate::error::{RuntimeError, RuntimeResult};
use crate::policy_files::PolicyDirectories;

/// The longest reason recorded for a revocation.
///
/// **Provisional**, for the reason a workspace event's reason is
/// (`oath_execution::isolation::MAX_REASON_BYTES`).
pub const MAX_REASON_BYTES: usize = 1024;

/// Why policy decided as it did, with the rules it weighed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyExplanation {
    /// The verdict and every rule that matched, strongest first.
    pub evaluation: PolicyEvaluation,
    /// Those rules, so their file and trust can be shown.
    pub rules: Vec<PolicyRule>,
}

/// A person's acts about authority, over one store.
#[derive(Debug)]
pub struct HostAuthority {
    db: Arc<Database>,
    writer: Arc<EventWriter>,
    clock: Arc<dyn Clock>,
    reload: Option<(PathBuf, PolicyDirectories)>,
    /// The host's extensions, found again for the root when its trust
    /// changes.
    extensions: Option<crate::extensions::ExtensionHost>,
    /// The roots a daemon's sessions work in, each read again when its trust
    /// changes.
    roots: Option<Arc<crate::roots::WorkspaceRoots>>,
    /// The level the host's sessions' turns prefer where a session sets
    /// none, `[turn] reasoning`: what a session returned to the default is
    /// told it now prefers.
    default_reasoning: Option<oath_core::inference::ReasoningIntensity>,
}

impl HostAuthority {
    /// Over `db`, writing through `writer`.
    #[must_use]
    pub fn new(db: Arc<Database>, writer: Arc<EventWriter>, clock: Arc<dyn Clock>) -> Self {
        Self {
            db,
            writer,
            clock,
            reload: None,
            extensions: None,
            roots: None,
            default_reasoning: None,
        }
    }

    /// The host's default reasoning level, `[turn] reasoning`, which a
    /// session with no level of its own prefers.
    #[must_use]
    pub const fn with_default_reasoning(
        mut self,
        level: Option<oath_core::inference::ReasoningIntensity>,
    ) -> Self {
        self.default_reasoning = level;
        self
    }

    /// The host's default reasoning level, if it has one.
    #[must_use]
    pub const fn default_reasoning(&self) -> Option<oath_core::inference::ReasoningIntensity> {
        self.default_reasoning
    }

    /// Re-read `directories`' policy files for `workspace_root` whenever its
    /// trust changes.
    #[must_use]
    pub fn reloading(mut self, workspace_root: PathBuf, directories: PolicyDirectories) -> Self {
        if directories != PolicyDirectories::none() {
            self.reload = Some((workspace_root, directories));
        }
        self
    }

    /// Find `extensions` again for the root when its trust changes, before
    /// its policy files are read again: a rule may name an integration only
    /// the new trust lets take part.
    #[must_use]
    pub fn reloading_extensions(mut self, extensions: crate::extensions::ExtensionHost) -> Self {
        self.extensions = Some(extensions);
        self
    }

    /// Read again, when a directory's trust changes, whichever of `roots`
    /// it is: its project's extensions, then its policy files. For a host whose
    /// sessions work in more than one folder, in place of
    /// [`HostAuthority::reloading`] and
    /// [`HostAuthority::reloading_extensions`].
    #[must_use]
    pub fn reloading_roots(mut self, roots: Arc<crate::roots::WorkspaceRoots>) -> Self {
        self.roots = Some(roots);
        self
    }

    /// Answer an approval request as `by`, through `via`, the client that gave
    /// the answer by the name it gave at connection, when a client gave it.
    ///
    /// # Errors
    ///
    /// Returns [`RuntimeError::Refused`] for a request raised for someone
    /// else, or one no longer pending, and [`RuntimeError::NotFound`] for an
    /// unknown one.
    pub fn resolve_approval(
        &self,
        by: PrincipalId,
        approval_id: ApprovalRequestId,
        resolution: ApprovalResolution,
        via: Option<String>,
    ) -> RuntimeResult<ApprovalOutcome> {
        self.persons_approval(by, approval_id)?;
        let desk = self.desk();
        let outcome = desk
            .resolve_via(approval_id, resolution, by, via.clone())
            .map_err(approval_refusal)?;
        // What it covers of the task's other questions, asked about side by side, is
        // answered with it: each call it was asked for is let through once.
        let asked = oath_store::repository::approval::get(&self.db.reader()?, approval_id)?;
        if let Some(asked) = asked {
            for other in desk
                .covered_by(&asked, resolution)
                .map_err(approval_refusal)?
            {
                // One another client answered meanwhile stays as it was answered.
                let once = ApprovalResolution::AllowedOnce;
                if let Err(error) = desk.resolve_via(other, once, by, via.clone()) {
                    tracing::debug!(%error, "a question beside the one answered was not pending");
                }
            }
        }
        Ok(outcome)
    }

    /// Record that `via`, a client of `by`'s, put `by`'s pending approval
    /// request in front of them.
    ///
    /// # Errors
    ///
    /// As [`HostAuthority::resolve_approval`].
    pub fn present_approval(
        &self,
        by: PrincipalId,
        approval_id: ApprovalRequestId,
        via: Option<String>,
    ) -> RuntimeResult<()> {
        self.persons_approval(by, approval_id)?;
        self.desk()
            .present(approval_id, via)
            .map_err(approval_refusal)
    }

    /// Refuse unless `approval_id` was raised for `by`: a request asks its
    /// principal, and another principal answering it would be deciding
    /// authority over work that is not theirs.
    fn persons_approval(
        &self,
        by: PrincipalId,
        approval_id: ApprovalRequestId,
    ) -> RuntimeResult<()> {
        let request = approval_repo::get(&self.db.reader()?, approval_id)?
            .ok_or_else(|| RuntimeError::NotFound(format!("approval request {approval_id}")))?;
        if request.principal_id != by {
            return Err(RuntimeError::Refused(
                "the approval was raised for another principal".to_owned(),
            ));
        }
        Ok(())
    }

    fn desk(&self) -> ApprovalDesk {
        ApprovalDesk::new(
            Arc::clone(&self.db),
            Arc::clone(&self.writer),
            Arc::clone(&self.clock),
        )
    }

    /// Why policy decides as it does about `capability` for `session`'s root
    /// agent, in its workspace.
    ///
    /// Policy only: the rules that matched and what became of each. Whether a
    /// grant is held is the broker's question, which this does not ask.
    ///
    /// # Errors
    ///
    /// Returns [`RuntimeError::SessionNotFound`] for an unknown session.
    pub fn explain_policy(
        &self,
        session_id: SessionId,
        capability: &Capability,
    ) -> RuntimeResult<PolicyExplanation> {
        let reader = self.db.reader()?;
        let session = session_repo::get(&reader, session_id)?
            .ok_or(RuntimeError::SessionNotFound(session_id))?;
        let agent = match session.root_agent_id {
            Some(agent_id) => agent_repo::get_agent(&reader, agent_id)?,
            None => None,
        };
        let workspace_id = agent.as_ref().and_then(|a| a.workspace_id);
        let resource_scope = workspace_id.map_or(ResourceScope::Nothing, |workspace_id| {
            ResourceScope::Workspace { workspace_id }
        });
        // With the host's built-in rules, which are evaluated as the
        // broker evaluates them, so the explanation is the decision's own.
        let mut rules = policy::list_for_capability(&reader, capability)?;
        rules.extend(oath_core::capability::built_in_rules(capability));
        let evaluation = evaluate(
            &rules,
            &PolicySubject {
                principal_id: session.principal_id,
                session_id: Some(session_id),
                task_id: session.current_task_id,
                workspace_id,
                target: PolicyTarget::Capability {
                    capability,
                    resource_scope: &resource_scope,
                },
            },
        );
        let rules = evaluation
            .considered
            .iter()
            .filter_map(|c| rules.iter().find(|r| r.id == c.rule_id).cloned())
            .collect();
        Ok(PolicyExplanation { evaluation, rules })
    }

    /// Trust the repository at `dir`, by its canonical path. Trusting one
    /// already trusted returns the record in force.
    ///
    /// # Errors
    ///
    /// Returns [`RuntimeError::Refused`] for a path that is not a directory.
    pub fn trust_workspace(&self, by: PrincipalId, dir: &Path) -> RuntimeResult<WorkspaceTrust> {
        let subject = subject_for(dir)?;
        if let Some(record) = trust_repo::find_in_force(&self.db.reader()?, &subject)? {
            return Ok(record);
        }
        let record = WorkspaceTrust {
            id: self.writer.ids().next(),
            subject,
            granted_by: by,
            granted_at: self.clock.now(),
            revoked_at: None,
        };
        let mut mutations = self.local_user_if_new(by)?;
        mutations.push(StateMutation::InsertWorkspaceTrust(Box::new(
            record.clone(),
        )));
        self.writer.commit(
            NewEvent::builder(
                StreamRef::system(),
                self.clock.now(),
                DomainEvent::WorkspaceTrustGranted(WorkspaceTrustGranted::from(&record)),
            )
            .principal(by)
            .build(),
            mutations,
        )?;
        self.reload_if_root(dir)?;
        Ok(record)
    }

    /// Withdraw trust in the repository at `dir`. The record is kept with its
    /// withdrawal stamped. `None` when nothing trusted it.
    ///
    /// # Errors
    ///
    /// Returns [`RuntimeError::Refused`] for a path that is not a directory.
    pub fn untrust_workspace(
        &self,
        by: PrincipalId,
        dir: &Path,
    ) -> RuntimeResult<Option<WorkspaceTrust>> {
        let subject = subject_for(dir)?;
        let Some(record) = trust_repo::find_in_force(&self.db.reader()?, &subject)? else {
            return Ok(None);
        };
        // The root's trusted rules go first, so that a reload failing below
        // leaves none of them standing. Whichever host recorded the root, its
        // rules are this directory's.
        if let Some(root) = workspace_repo::find_root(&self.db.reader()?, &canonical_dir(dir)?)? {
            crate::policy_files::withdraw_trusted_project_rules(
                &self.db,
                &self.writer,
                self.clock.as_ref(),
                &root,
            )?;
        }
        self.writer.commit(
            NewEvent::builder(
                StreamRef::system(),
                self.clock.now(),
                DomainEvent::WorkspaceTrustRevoked(WorkspaceTrustRevoked {
                    trust_id: record.id,
                }),
            )
            .principal(by)
            .build(),
            vec![StateMutation::RevokeWorkspaceTrust {
                trust_id: record.id,
            }],
        )?;
        self.reload_if_root(dir)?;
        Ok(trust_repo::get(&self.db.reader()?, record.id)?)
    }

    /// The recorded root folder at `dir`.
    fn folder_root(&self, dir: &Path) -> RuntimeResult<oath_core::workspace::Workspace> {
        let canonical = canonical_dir(dir)?;
        workspace_repo::find_root(&self.db.reader()?, &canonical)?.ok_or_else(|| {
            RuntimeError::Refused(
                "no session of this host has worked in that folder, so none of its instruction \
                 files was read"
                    .to_owned(),
            )
        })
    }

    /// Accept the instruction file at `path` of the folder at `dir`, at
    /// `digest`, the digest of the content `oath instructions show` printed:
    /// `by`'s act, recorded as `workspace.instruction.accepted` naming them.
    /// One file, its path and digest both given.
    ///
    /// # Errors
    ///
    /// Returns [`RuntimeError::Refused`] for a path that is not a recorded
    /// folder, one not trusted, a file the host never read as an instruction
    /// file, a digest not well formed, one that is not the content shown,
    /// or one that is not the file's content now.
    pub fn accept_instructions(
        &self,
        by: PrincipalId,
        dir: &Path,
        path: &str,
        digest: &str,
    ) -> RuntimeResult<crate::instructions::Accepted> {
        let root = self.folder_root(dir)?;
        let digest = digest
            .parse::<oath_core::artifact::ContentDigest>()
            .map_err(|_| RuntimeError::Refused(format!("`{digest}` is not a digest")))?;
        crate::instructions::accept(
            &self.db,
            &self.writer,
            self.clock.as_ref(),
            by,
            root.id,
            path,
            &digest,
        )
    }

    /// The instruction file at `path` of the folder at `dir`, as a person
    /// is shown it before accepting it, its content read from `artifacts`.
    ///
    /// # Errors
    ///
    /// As [`crate::instructions::show`], and [`RuntimeError::Refused`] for a
    /// path that is not a recorded folder.
    pub fn show_instruction(
        &self,
        artifacts: &dyn oath_store::artifact::ArtifactStore,
        dir: &Path,
        path: &str,
    ) -> RuntimeResult<crate::instructions::Shown> {
        let root = self.folder_root(dir)?;
        crate::instructions::show(&self.db, artifacts, root.id, path)
    }

    /// Revoke a grant held with `by`'s authority. Its descendants stop
    /// authorizing at their next use, by the broker's chain check.
    ///
    /// # Errors
    ///
    /// Returns [`RuntimeError::NotFound`] for a grant not stored, which
    /// includes a host grant held only in memory, and [`RuntimeError::Refused`]
    /// for another principal's grant or one no longer active.
    pub fn revoke_grant(
        &self,
        by: PrincipalId,
        grant_id: GrantId,
        reason: &str,
    ) -> RuntimeResult<()> {
        let grant = grant_repo::get(&self.db.reader()?, grant_id)?
            .ok_or_else(|| RuntimeError::NotFound(format!("grant {grant_id}")))?;
        if grant.principal_id != by {
            return Err(RuntimeError::Refused(
                "the grant is held with another principal's authority".to_owned(),
            ));
        }
        if grant.status != GrantStatus::Active {
            return Err(RuntimeError::Refused(
                "the grant is no longer active".to_owned(),
            ));
        }
        let reason = bounded(reason);
        self.writer.commit(
            NewEvent::builder(
                StreamRef::capability(grant_id),
                self.clock.now(),
                DomainEvent::CapabilityGrantRevoked(CapabilityGrantRevoked {
                    grant_id,
                    reason: reason.to_owned(),
                }),
            )
            .principal(by)
            .build(),
            vec![StateMutation::RevokeCapabilityGrant { grant_id }],
        )?;
        Ok(())
    }

    /// The rules that speak for `by`, each with where it came from, oldest
    /// first; withdrawn ones too when `all`
    /// ([`crate::standing`]). A read: a person seeing their own.
    ///
    /// # Errors
    ///
    /// Returns the store's error when it cannot be read.
    pub fn standing_rules(
        &self,
        by: PrincipalId,
        all: bool,
    ) -> RuntimeResult<Vec<crate::standing::StandingRule>> {
        crate::standing::rules(&self.db, by, all)
    }

    /// The live grants held with `by`'s authority, each with where it came
    /// from, oldest first; only `session`'s when one is named.
    ///
    /// # Errors
    ///
    /// Returns the store's error when it cannot be read.
    pub fn live_grants(
        &self,
        by: PrincipalId,
        session: Option<SessionId>,
    ) -> RuntimeResult<Vec<crate::standing::LiveGrant>> {
        crate::standing::grants(&self.db, by, session, self.clock.now())
    }

    /// Withdraw `rule_id`, a standing answer of `by`'s, so the next
    /// identical call asks again: recorded by `policy.rule.revoked` naming
    /// `by`, the grants it minted revoked with it.
    ///
    /// # Errors
    ///
    /// As [`crate::standing::withdraw`].
    pub fn withdraw_rule(
        &self,
        by: PrincipalId,
        rule_id: oath_core::ids::PolicyRuleId,
        reason: Option<&str>,
    ) -> RuntimeResult<crate::standing::Withdrawn> {
        crate::standing::withdraw(&self.writer, self.clock.as_ref(), by, rule_id, reason)
    }

    /// Pin `session_id`'s routing to `target`, a model by its configured
    /// name or a provider by its configuration name. A pin replaces any other;
    /// pinning to what it is already pinned to records nothing. Returns the
    /// session's pin and whether this changed it.
    ///
    /// # Errors
    ///
    /// Returns [`RuntimeError::SessionNotFound`] for an unknown session,
    /// [`RuntimeError::NotFound`] for a model no configuration has recorded,
    /// and [`RuntimeError::Refused`] for another principal's session, one
    /// that has ended, or a target that names nothing a pin can.
    pub fn pin_route(
        &self,
        by: PrincipalId,
        session_id: SessionId,
        kind: RoutePinKind,
        target: &str,
    ) -> RuntimeResult<(RoutePin, bool)> {
        let session = self.routable(by, session_id, "pin")?;
        match kind {
            // A model the host has never recorded would leave the session
            // no route at all; a typo is refused here rather than found at
            // the next turn. A recorded model whose deployments are gone
            // may still be pinned: the turn then says so.
            RoutePinKind::Model => {
                if !oath_core::inference::valid_catalog_name(target) {
                    return Err(RuntimeError::Refused(
                        "a model is named as its configuration names it".to_owned(),
                    ));
                }
                if oath_store::repository::catalog::find_model(&self.db.reader()?, target)?
                    .is_none()
                {
                    return Err(RuntimeError::NotFound(format!("model `{target}`")));
                }
            }
            RoutePinKind::Provider => {
                if oath_core::inference::ProviderKind::from_config_name(target).is_none() {
                    return Err(RuntimeError::Refused(
                        "a provider is anthropic, openai, openai_compatible or scripted".to_owned(),
                    ));
                }
            }
        }
        if let Some(pin) = session
            .route_pin
            .filter(|pin| pin.kind == kind && pin.target == target)
        {
            return Ok((pin, false));
        }
        let pin = RoutePin {
            kind,
            target: target.to_owned(),
            principal_id: by,
            set_at: self.clock.now(),
        };
        self.writer.commit(
            NewEvent::builder(
                StreamRef::session(session_id),
                pin.set_at,
                DomainEvent::SessionRoutePinned(SessionRoutePinned {
                    session_id,
                    pin: pin.clone(),
                }),
            )
            .principal(by)
            .session(session_id)
            .build(),
            vec![StateMutation::SetSessionRoutePin {
                session_id,
                pin: Some(Box::new(pin.clone())),
            }],
        )?;
        Ok((pin, true))
    }

    /// Remove `session_id`'s pin, returning it; `None`, recording nothing,
    /// when it has none.
    ///
    /// # Errors
    ///
    /// Returns [`RuntimeError::SessionNotFound`] for an unknown session, and
    /// [`RuntimeError::Refused`] for another principal's session or one that
    /// has ended.
    pub fn unpin_route(
        &self,
        by: PrincipalId,
        session_id: SessionId,
    ) -> RuntimeResult<Option<RoutePin>> {
        let Some(pin) = self.routable(by, session_id, "pin")?.route_pin else {
            return Ok(None);
        };
        self.writer.commit(
            NewEvent::builder(
                StreamRef::session(session_id),
                self.clock.now(),
                DomainEvent::SessionRouteUnpinned(SessionRouteUnpinned {
                    session_id,
                    unpinned_by: by,
                }),
            )
            .principal(by)
            .session(session_id)
            .build(),
            vec![StateMutation::SetSessionRoutePin {
                session_id,
                pin: None,
            }],
        )?;
        Ok(Some(pin))
    }

    /// Set the reasoning level `session_id`'s turns prefer to `level`, or,
    /// with none, return them to the host's default. It binds from the next
    /// route decision, a running turn's included; setting the level the session
    /// already has records nothing. Returns the session's own level as it now
    /// stands, none for the host's default, and whether this changed it.
    ///
    /// # Errors
    ///
    /// Returns [`RuntimeError::SessionNotFound`] for an unknown session, and
    /// [`RuntimeError::Refused`] for another principal's session or one
    /// that has ended.
    pub fn set_reasoning(
        &self,
        by: PrincipalId,
        session_id: SessionId,
        level: Option<oath_core::inference::ReasoningIntensity>,
    ) -> RuntimeResult<(Option<oath_core::session::SessionReasoning>, bool)> {
        let session = self.routable(by, session_id, "set the reasoning of")?;
        if session.reasoning.map(|own| own.level) == level {
            return Ok((session.reasoning, false));
        }
        let now = self.clock.now();
        let reasoning = level.map(|level| oath_core::session::SessionReasoning {
            level,
            principal_id: by,
            set_at: now,
        });
        self.writer.commit(
            NewEvent::builder(
                StreamRef::session(session_id),
                now,
                DomainEvent::SessionReasoningSet(SessionReasoningSet {
                    session_id,
                    level,
                    set_by: by,
                }),
            )
            .principal(by)
            .session(session_id)
            .build(),
            vec![StateMutation::SetSessionReasoning {
                session_id,
                reasoning,
            }],
        )?;
        Ok((reasoning, true))
    }

    /// Set how fast `session_id`'s calls are served to `speed`, or, with none, return
    /// them to each deployment's own. It binds from the next call, a running turn's
    /// included; setting the speed the session already has records nothing. Returns the
    /// session's own speed as it now stands, and whether this changed it.
    ///
    /// # Errors
    ///
    /// As [`Self::set_reasoning`].
    pub fn set_speed(
        &self,
        by: PrincipalId,
        session_id: SessionId,
        speed: Option<oath_core::inference::Speed>,
    ) -> RuntimeResult<(Option<oath_core::session::SessionSpeed>, bool)> {
        let session = self.routable(by, session_id, "set the speed of")?;
        if session.speed.map(|own| own.speed) == speed {
            return Ok((session.speed, false));
        }
        let now = self.clock.now();
        let own = speed.map(|speed| oath_core::session::SessionSpeed {
            speed,
            principal_id: by,
            set_at: now,
        });
        self.writer.commit(
            NewEvent::builder(
                StreamRef::session(session_id),
                now,
                DomainEvent::SessionSpeedSet(SessionSpeedSet {
                    session_id,
                    speed,
                    set_by: by,
                }),
            )
            .principal(by)
            .session(session_id)
            .build(),
            vec![StateMutation::SetSessionSpeed {
                session_id,
                speed: own,
            }],
        )?;
        Ok((own, true))
    }

    /// Call `session_id` `title`, as its person, or, with none, take back what they called it, so
    /// that it is called what its agent calls it again. Returns what it is called by each, and
    /// whether this changed it. An ended session and an archived one may be named too, since both
    /// are listed.
    ///
    /// # Errors
    ///
    /// Returns [`RuntimeError::SessionNotFound`] for an unknown session, and
    /// [`RuntimeError::Refused`] for another principal's session or a title that says nothing.
    pub fn set_title(
        &self,
        by: PrincipalId,
        session_id: SessionId,
        title: Option<&str>,
    ) -> RuntimeResult<(oath_core::session::SessionTitle, bool)> {
        let session = session_repo::get(&self.db.reader()?, session_id)?
            .ok_or(RuntimeError::SessionNotFound(session_id))?;
        if session.principal_id != by {
            return Err(RuntimeError::Refused(
                "the session is another principal's to name".to_owned(),
            ));
        }
        crate::titles::give(
            &self.writer,
            session_id,
            oath_core::session::TitleGiver::Person,
            title,
            self.clock.now(),
            |builder| builder.principal(by),
        )
    }

    /// Settle an operation whose outcome is `UNKNOWN`, as `by` says it
    /// went: the one move out of `UNKNOWN`, the person's act recorded with
    /// their principal as `operation.resolved`. The operation becomes
    /// `COMPLETED` or `FAILED` and keeps that it was `UNKNOWN`. Returns its new
    /// status.
    ///
    /// Only a person settles one: no model and no host infers it, so no
    /// inference becomes the canonical fact that an effect happened.
    ///
    /// # Errors
    ///
    /// Returns [`RuntimeError::NotFound`] for an unknown operation, and
    /// [`RuntimeError::Refused`] for one that is not `UNKNOWN` or belongs to
    /// another principal's session.
    pub fn resolve_operation(
        &self,
        by: PrincipalId,
        operation_id: oath_core::ids::OperationId,
        resolution: oath_core::operation::OperationResolution,
    ) -> RuntimeResult<oath_core::operation::OperationStatus> {
        let operation =
            oath_store::repository::operation::get(&self.db.reader()?, operation_id)?
                .ok_or_else(|| RuntimeError::NotFound(format!("operation {operation_id}")))?;
        let events = oath_store::SqliteEventStore::from_writer(&self.writer);
        let called = crate::inspect::called(&self.db, &events, None, operation_id)?;
        // Whose it is to settle: the person of the session its call ran in,
        // or, for an act no session's call asked for, whoever's authority it
        // exercised.
        let owner = match called.session_id {
            Some(session_id) => {
                session_repo::get(&self.db.reader()?, session_id)?
                    .ok_or(RuntimeError::SessionNotFound(session_id))?
                    .principal_id
            }
            None => operation.principal_id,
        };
        if owner != by {
            return Err(RuntimeError::Refused(
                "the operation is another principal's to settle".to_owned(),
            ));
        }
        if operation.status != oath_core::operation::OperationStatus::Unknown {
            return Err(RuntimeError::Refused(format!(
                "operation {operation_id} is {:?}; only an UNKNOWN one is settled by a person",
                operation.status
            )));
        }
        let mut event = NewEvent::builder(
            StreamRef::operation(operation_id),
            self.clock.now(),
            DomainEvent::OperationResolved(oath_core::event::OperationResolved {
                operation_id,
                resolution,
            }),
        )
        .principal(by);
        if let Some(session_id) = called.session_id {
            event = event.session(session_id);
        }
        if let Some(task_id) = operation.task_id {
            event = event.task(task_id);
        }
        if let Some(agent_id) = operation.agent_id {
            event = event.agent(agent_id);
        }
        match self.writer.commit(
            event.build(),
            vec![StateMutation::ResolveOperation {
                operation_id,
                resolution,
                resolved_by: by,
            }],
        ) {
            Ok(_) => Ok(resolution.status()),
            // Settled by someone else between the read and the write.
            Err(oath_store::StoreError::InvalidTransition { .. }) => Err(RuntimeError::Refused(
                format!("operation {operation_id} is no longer UNKNOWN"),
            )),
            Err(error) => Err(error.into()),
        }
    }

    /// `session_id`, if `by` may change how it routes, `act` naming the
    /// change: theirs, and not ended. A paused session may be, since it
    /// routes again when it resumes.
    fn routable(
        &self,
        by: PrincipalId,
        session_id: SessionId,
        act: &str,
    ) -> RuntimeResult<Session> {
        let session = session_repo::get(&self.db.reader()?, session_id)?
            .ok_or(RuntimeError::SessionNotFound(session_id))?;
        if session.principal_id != by {
            return Err(RuntimeError::Refused(format!(
                "the session is another principal's to {act}"
            )));
        }
        if matches!(
            session.status,
            SessionStatus::Completed
                | SessionStatus::Failed
                | SessionStatus::Cancelled
                | SessionStatus::Archived
        ) {
            return Err(RuntimeError::Refused(format!(
                "the session is {:?}; it routes nothing more",
                session.status
            )));
        }
        Ok(session)
    }

    /// The local user's principal, to record with an act it is the first to
    /// take on this store.
    ///
    /// The local user is a fixed identity (`oath_core::principal::LOCAL_USER`)
    /// that the first session records; trusting a directory can come before
    /// any session, and a trust record names who granted it. Only the local
    /// user is recorded this way: any other principal must already exist,
    /// because naming one into existence is authority arriving from a request.
    fn local_user_if_new(&self, by: PrincipalId) -> RuntimeResult<Vec<StateMutation>> {
        if oath_store::repository::principal::get(&self.db.reader()?, by)?.is_some() {
            return Ok(Vec::new());
        }
        if by != oath_core::principal::LOCAL_USER {
            return Err(RuntimeError::PrincipalNotFound(by));
        }
        Ok(vec![StateMutation::InsertPrincipal(Box::new(
            oath_core::principal::Principal {
                id: by,
                kind: oath_core::principal::PrincipalKind::User,
                display_name: Some(crate::session::LOCAL_PRINCIPAL.to_owned()),
                tenant_scope: None,
                status: oath_core::principal::PrincipalStatus::Active,
                created_at: self.clock.now(),
            },
        ))])
    }

    fn reload_if_root(&self, dir: &Path) -> RuntimeResult<()> {
        if let Some(roots) = &self.roots {
            roots.reload(dir)?;
        }
        let Some((root_dir, directories)) = &self.reload else {
            return Ok(());
        };
        let same = std::fs::canonicalize(dir).ok() == std::fs::canonicalize(root_dir).ok();
        if !same {
            return Ok(());
        }
        let root = oath_execution::isolation::open_root(
            &self.db,
            &self.writer,
            self.clock.as_ref(),
            root_dir,
            None,
        )?;
        if let Some(extensions) = &self.extensions {
            let project = crate::extensions::project_root(&self.db, self.clock.as_ref(), &root)?;
            for notice in extensions.reload(project.as_ref())? {
                tracing::warn!(%notice, "an extension was not loaded");
            }
        }
        crate::policy_files::load(
            &self.db,
            &self.writer,
            self.clock.as_ref(),
            &root,
            directories,
            self.extensions.as_ref(),
        )?;
        Ok(())
    }
}

/// `text` cut to [`MAX_REASON_BYTES`] on a character boundary.
pub(crate) fn bounded(text: &str) -> &str {
    let mut end = text.len().min(MAX_REASON_BYTES);
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    &text[..end]
}

/// The trust subject for the directory at `dir`: its canonical path, the one
/// subject the first implementation matches.
fn subject_for(dir: &Path) -> RuntimeResult<WorkspaceTrustSubject> {
    Ok(WorkspaceTrustSubject::repository_path(canonical_dir(dir)?)?)
}

/// The canonical form of the directory at `dir`, as a root records it.
fn canonical_dir(dir: &Path) -> RuntimeResult<String> {
    let canonical = std::fs::canonicalize(dir)
        .map_err(|_| RuntimeError::Refused("the path does not name a directory".to_owned()))?;
    if !canonical.is_dir() {
        return Err(RuntimeError::Refused(
            "a workspace is trusted by its directory".to_owned(),
        ));
    }
    canonical
        .to_str()
        .map(str::to_owned)
        .ok_or_else(|| RuntimeError::Refused("the path is not UTF-8".to_owned()))
}

/// An approval desk's refusal, as the runtime reports it.
fn approval_refusal(error: ApprovalError) -> RuntimeError {
    match error {
        ApprovalError::NotFound(id) => RuntimeError::NotFound(format!("approval request {id}")),
        ApprovalError::NotPending { .. } => {
            RuntimeError::Refused("the approval is no longer pending".to_owned())
        }
        ApprovalError::Store(error) => RuntimeError::Store(error),
        other => RuntimeError::Refused(other.to_string()),
    }
}

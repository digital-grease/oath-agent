//! The approval flow: asking a principal, and minting what the answer says.
//!
//! "Approval is controlled capability issuance, never a bypass around
//! enforcement." what issuance means, what it must never mean: an approval
//! mints a narrow grant and does nothing to the sandbox or the broker.
//!
//! [`ApprovalDesk`] raises a request when the broker answers
//! `APPROVAL_REQUIRED`, and records a decider's answer. What each answer mints
//! is, read from [`ApprovalResolution::minted_lifetime`]:
//!
//! ```text
//! DENIED            nothing
//! ALLOWED_ONCE      a ONE_USE grant
//! ALLOWED_TASK      a TASK grant
//! ALLOWED_SESSION   a SESSION grant
//! ALLOWED_POLICY    no grant; an ALLOW rule recording the approval
//! ```
//!
//! Everything minted covers exactly the capability and resource asked about,
//! for the agent that asked, and is not delegable.
//!
//! # One commit, the answer first in it
//!
//! The answer and what it mints are separate events (`approval.granted`, then
//! `capability.grant.issued` or `policy.rule.created`), committed in one
//! transaction, answer first, the mint naming the answer as its cause, and
//! published only once both are in. Authority never stands with no recorded
//! decision behind it, which is the failure that matters; and an answer is
//! never seen allowed before what it minted is there, so a call waiting on
//! the answer, inside an execution, by the bus or by looking at the store,
//! and authorized again the moment it reads it, finds the grant or the rule
//! and is not asked a second time. A crash, or a mint that fails, leaves the
//! question pending, and the person may answer again.
//!
//! The answer's write is conditional on the request still being `PENDING`, so
//! two deciders answering at once cannot both mint: the second is refused,
//! and nothing of its transaction stays.
//!
//! # A question does not wait forever
//!
//! Every request is raised with an `expires_at?` [`APPROVAL_LIFETIME`] ahead.
//! Past it, an answer is refused and the request is expired. Nothing watches
//! the clock: [`ApprovalDesk::expire_lapsed`] ends every lapsed request, and a
//! host runs it when it starts and whenever an answer or a resumption arrives,
//! which are the moments a lapsed question would otherwise be acted on.
//!
//! # Who answers
//!
//! The desk records who answered (`resolved_by?`), as its caller names them. It
//! does not decide who *may* answer: the host does, from the connection's peer
//! identity and the request's principal (`oath_runtime::host_commands`). It
//! does not route to an automated reviewer, which defers.

use std::sync::Arc;

use oath_core::authority::EvidenceAuthority;
use oath_core::capability::{
    ApprovalRequest, ApprovalResolution, ApprovalRisk, ApprovalStatus, CapabilityGrant,
    DelegationPolicy, GrantConstraints, GrantIssuer, GrantStatus, PolicyEffect, PolicyLayer,
    PolicyMatcher, PolicyRule, PolicyScope, ResourceMatch,
};
use oath_core::event::{
    ApprovalCancelled, ApprovalDenied, ApprovalExpired, ApprovalGranted, ApprovalPresented,
    ApprovalRequested, CapabilityGrantIssued, DomainEvent, NewEvent, PolicyRuleCreated, StreamRef,
};
use oath_core::ids::{ApprovalRequestId, EventId, OperationId, PrincipalId};
use oath_core::time::Clock;
use oath_store::repository::approval;
use oath_store::{
    Database, DeferredCause, EventWriter, SqliteEventStore, StateMutation, StoreError,
};

use crate::broker::CapabilityRequest;
use crate::denial::{NOT_ANOTHER_WAY, already_constrained, constraint_for, describe_resource};

/// How long a request stays answerable.
///
/// **Provisional**. Nothing in the design fixes a period. A turn waiting on an
/// answer holds no model slot, so a long wait costs only the open question, and
/// a day covers a person who steps away overnight. A host constant
/// configuration system can carry it.
pub const APPROVAL_LIFETIME: std::time::Duration = std::time::Duration::from_secs(24 * 60 * 60);

/// Why an approval could not be raised or answered.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum ApprovalError {
    /// No such request.
    #[error("approval request {0} does not exist")]
    NotFound(ApprovalRequestId),
    /// The request is no longer waiting for an answer.
    ///
    /// Already answered, expired, or cancelled, including one whose
    /// `expires_at?` has just passed, which is expired as the answer arrives.
    /// A second answer is refused rather than applied, because the first may
    /// already have minted authority.
    #[error("approval request {approval_id} is no longer pending")]
    NotPending {
        /// Which request.
        approval_id: ApprovalRequestId,
    },
    /// The answer is not one this request may be given: a `secrets.reveal`
    /// is answered once, for the process that asked, or denied, never for a
    /// task, a session or as a standing rule; and a question the built-in taint
    /// rule asked is answered once, for its task, or denied, never for a
    /// session or as a standing rule. The request stays pending, for an answer
    /// it may be given.
    #[error(
        "approval request {approval_id} is not answered {resolution:?}: a secret's value is allowed once or denied, and a send from a task that read private data is allowed once, for its task, or denied"
    )]
    AnswerNotOffered {
        /// Which request.
        approval_id: ApprovalRequestId,
        /// The answer refused.
        resolution: ApprovalResolution,
    },
    /// The store failed.
    #[error(transparent)]
    Store(#[from] StoreError),
}

/// What an answer produced.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ApprovalOutcome {
    /// Refused. Nothing was minted.
    Denied,
    /// A grant was minted.
    Granted {
        /// The grant.
        grant: Box<CapabilityGrant>,
    },
    /// A standing rule was created.
    RuleCreated {
        /// The rule.
        rule: Box<PolicyRule>,
    },
}

/// Raises approval requests and records their answers.
#[derive(Debug)]
pub struct ApprovalDesk {
    db: Arc<Database>,
    writer: Arc<EventWriter>,
    clock: Arc<dyn Clock>,
    events: SqliteEventStore,
    /// Where a verifier's result is read from, so a publish question can
    /// quote its checks; without it a question says the checks could not be
    /// read.
    artifacts: Option<Arc<dyn oath_store::artifact::ArtifactStore>>,
    /// The checks a person's configuration requires of a pass in a folder,
    /// which a publish question names with what the host found of each; without
    /// it a question names none.
    required: Option<Arc<dyn crate::publication::RequiredChecks>>,
}

impl ApprovalDesk {
    /// A desk over `db`, writing through `writer`.
    #[must_use]
    pub fn new(db: Arc<Database>, writer: Arc<EventWriter>, clock: Arc<dyn Clock>) -> Self {
        let events = SqliteEventStore::from_writer(&writer);
        Self {
            db,
            writer,
            clock,
            events,
            artifacts: None,
            required: None,
        }
    }

    /// This desk, naming in a publish question each check `required` says
    /// the change set's folder requires, and what the host found of it.
    #[must_use]
    pub fn with_required_checks(
        mut self,
        required: Arc<dyn crate::publication::RequiredChecks>,
    ) -> Self {
        self.required = Some(required);
        self
    }

    /// This desk, reading a verifier's result from `artifacts` for a
    /// publish question's checks.
    #[must_use]
    pub fn with_artifacts(
        mut self,
        artifacts: Arc<dyn oath_store::artifact::ArtifactStore>,
    ) -> Self {
        self.artifacts = Some(artifacts);
        self
    }

    /// What a publish question says of the pass it would publish on, for a
    /// `workspace.publish` that names its change set; `None` for any other
    /// request, or a change set with no verdict, which the publish's own checks
    /// refuse before anything is asked.
    fn publication(&self, request: &CapabilityRequest) -> Result<Option<String>, ApprovalError> {
        let Some(publishing) = request.publishing else {
            return Ok(None);
        };
        if request.capability.to_string() != "workspace.publish" {
            return Ok(None);
        }
        let Some(verdict) = crate::publication::latest(&self.db, publishing.changeset_id)? else {
            return Ok(None);
        };
        // The checks are the verifier's own words, in its result's details.
        let checks = self.artifacts.as_ref().and_then(|artifacts| {
            let result = oath_store::repository::agent::get_result(
                &self.db.reader().ok()?,
                verdict.result_id,
            )
            .ok()??;
            let whole: serde_json::Value =
                serde_json::from_slice(&artifacts.get(result.artifact_id).ok()?).ok()?;
            serde_json::from_value::<Vec<oath_core::workspace::VerificationCheck>>(
                whole.pointer("/details/checks")?.clone(),
            )
            .ok()
        });
        // What the host found of the latest run each check's subject names,
        // read as the evidence was: where the verifier's runs cannot be read,
        // the question says only what the evidence holds.
        let ran = checks.as_ref().and_then(|checks| {
            let (view, runs) = crate::publication::runs_of(&self.db, &verdict).ok()?;
            Some(
                checks
                    .iter()
                    .map(|check| verdict.found(view, &runs, &check.subject))
                    .collect::<Vec<_>>(),
            )
        });
        // And the person's own checks of the folder, with what the host
        // found of each.
        let required =
            crate::publication::required_found(&self.db, &verdict, self.required.as_deref())?;
        Ok(Some(crate::publication::describe_requiring(
            &verdict,
            checks.as_deref(),
            ran.as_deref(),
            &required,
        )))
    }

    /// Ask the request's principal about `request`.
    ///
    /// `reason` is shown to the decider and should name the concrete effect
    /// ("cargo fetch wants outbound HTTPS to crates.io for task T41", not
    /// "Python wants permission").
    ///
    /// # Errors
    ///
    /// Returns [`ApprovalError::Store`] if the request cannot be recorded.
    pub fn raise(
        &self,
        request: &CapabilityRequest,
        operation_id: Option<OperationId>,
        reason: impl Into<String>,
        risk: ApprovalRisk,
    ) -> Result<ApprovalRequest, ApprovalError> {
        self.raise_for(request, operation_id, reason, risk, None, None)
    }

    /// As [`Self::raise`], for a call an extension makes or serves: an MCP
    /// tool's or an executable skill's, which the question names, so the
    /// person sees whose it is; and with `change`, what the call would change of a file, which they are
    /// shown and the call is then held to ([`crate::Authorization::as_asked`]).
    ///
    /// # Errors
    ///
    /// Returns [`ApprovalError::Store`] if the request cannot be recorded.
    pub fn raise_for(
        &self,
        request: &CapabilityRequest,
        operation_id: Option<OperationId>,
        reason: impl Into<String>,
        risk: ApprovalRisk,
        extension_id: Option<oath_core::ids::ExtensionId>,
        change: Option<oath_core::capability::AskedChange>,
    ) -> Result<ApprovalRequest, ApprovalError> {
        // A tainted task's open-world send is the built-in taint rule's
        // question: recorded as such, so only an answer to it answers the rule,
        // and named, with its source, in the question its person reads. Read
        // here, where every question is raised, so no caller can raise one
        // without it.
        let taint = crate::taint::constraining_for(&self.db, &self.events, request, operation_id)?;
        let mut reason = reason.into();
        if let Some(taint) = &taint {
            reason = format!(
                "{reason}; {}",
                crate::taint::describe_for(&self.db, request, taint)?
            );
        }
        // A publish's question says what the pass it would publish on rests
        // on, read here, as the taint is, so no caller raises one without it.
        if let Some(pass) = self.publication(request)? {
            reason = format!("{reason}; {pass}");
        }
        let raised = ApprovalRequest {
            id: self.writer.ids().next(),
            principal_id: request.principal_id,
            requesting_agent_id: request.agent_id,
            task_id: request.task_id,
            operation_id,
            capability: request.capability.clone(),
            resource_scope: request.resource_scope.clone(),
            reason,
            risk,
            status: ApprovalStatus::Pending,
            created_at: self.clock.now(),
            expires_at: Some(self.clock.now().saturating_add(APPROVAL_LIFETIME)),
            resolved_at: None,
            resolution: None,
            resolved_by: None,
            extension_id,
            resolved_via: None,
            taint: taint.map(|_| oath_core::task::TaintKind::PrivateData),
            change: change.map(Box::new),
        };
        let mut event = NewEvent::builder(
            StreamRef::task(raised.task_id),
            raised.created_at,
            DomainEvent::ApprovalRequested(ApprovalRequested::from(&raised)),
        )
        .principal(raised.principal_id)
        .task(raised.task_id)
        .agent(raised.requesting_agent_id);
        if let Some(session_id) = request.session_id {
            event = event.session(session_id);
        }
        self.writer.commit(
            event.build(),
            vec![StateMutation::InsertApprovalRequest(Box::new(
                raised.clone(),
            ))],
        )?;
        Ok(raised)
    }

    /// Record a decider's answer, and mint what it says to mint.
    ///
    /// # Errors
    ///
    /// Returns [`ApprovalError::NotFound`] for an unknown request,
    /// [`ApprovalError::NotPending`] if it was already answered, expired or
    /// cancelled, and [`ApprovalError::Store`] if the commit fails. The answer
    /// and its mint commit together or not at all, so a mint that fails
    /// leaves the question pending with nothing recorded; see the module
    /// documentation.
    pub fn resolve(
        &self,
        approval_id: ApprovalRequestId,
        resolution: ApprovalResolution,
        resolved_by: PrincipalId,
    ) -> Result<ApprovalOutcome, ApprovalError> {
        self.resolve_via(approval_id, resolution, resolved_by, None)
    }

    /// As [`ApprovalDesk::resolve`], recording `via`, the client that gave
    /// the answer by the name it gave at connection, when a client gave it. The
    /// name authorizes nothing and limits nothing.
    ///
    /// # Errors
    ///
    /// As [`ApprovalDesk::resolve`].
    pub fn resolve_via(
        &self,
        approval_id: ApprovalRequestId,
        resolution: ApprovalResolution,
        resolved_by: PrincipalId,
        via: Option<String>,
    ) -> Result<ApprovalOutcome, ApprovalError> {
        let request = self.pending(approval_id)?;
        // Past its time, an answer is refused and the request ends unanswered:
        // a lapsed question is not answerable just because nobody had swept it
        // yet.
        if lapsed(&request, self.clock.now()) {
            self.expire(approval_id)?;
            return Err(ApprovalError::NotPending { approval_id });
        }
        // A secret's value is the person's to give for each process: once, or
        // not at all; and a tainted task's send is allowed once or for its task
        // at most. Any wider answer is refused before it is recorded, and the
        // question stays open. The rule clients offer their answers by, so none
        // offers what this refuses.
        if !request.offers(resolution) {
            return Err(ApprovalError::AnswerNotOffered {
                approval_id,
                resolution,
            });
        }

        // Who answered is recorded with what they answered. The caller names
        // them from the connection's peer identity, never from anything a
        // client said.
        let answer = if resolution == ApprovalResolution::Denied {
            DomainEvent::ApprovalDenied(ApprovalDenied {
                approval_id,
                resolved_by: Some(resolved_by),
                resolved_via: via.clone(),
            })
        } else {
            DomainEvent::ApprovalGranted(ApprovalGranted {
                approval_id,
                resolution,
                resolved_by: Some(resolved_by),
                resolved_via: via.clone(),
            })
        };
        let mut answer_event =
            self.about(&request, StreamRef::task(request.task_id), answer, None)?;
        // Its identity is given now, not at its append, since what it mints
        // and the constraint a denial records name it in the same commit.
        answer_event.id = self.writer.ids().next();
        let mut mutations = vec![StateMutation::ResolveApprovalRequest {
            approval_id,
            resolution,
            resolved_by: Some(resolved_by),
            resolved_via: via,
        }];
        // A person saying no establishes a constraint, recorded with the answer
        // and naming it as its source. Activating it is the runtime's, which
        // holds `TaskState`.
        if resolution == ApprovalResolution::Denied
            && !already_constrained(
                &self.db,
                &self.events,
                request.task_id,
                &request.capability,
                &request.resource_scope,
            )?
        {
            mutations.push(StateMutation::InsertTaskConstraint(Box::new(
                constraint_for(
                    self.writer.ids().next(),
                    request.task_id,
                    answer_event.id,
                    EvidenceAuthority::UserExplicit,
                    format!(
                        "{} on {} was denied by the user, who was asked: \"{}\". {NOT_ANOTHER_WAY}",
                        request.capability,
                        describe_resource(&request.resource_scope),
                        request.reason,
                    ),
                    self.clock.now(),
                ),
            )));
        }
        // The answer and its mint commit as one (module documentation): the
        // mint names the answer, appended before it in the same transaction.
        let answer_id = answer_event.id;
        let mut batch = vec![(answer_event, mutations)];

        if resolution == ApprovalResolution::AllowedPolicy {
            let rule = self.standing_rule(&request)?;
            batch.push((
                self.about_at(
                    &request,
                    StreamRef::system(),
                    DomainEvent::PolicyRuleCreated(PolicyRuleCreated::from(&rule)),
                    Some(answer_id),
                    rule.created_at,
                )?,
                vec![StateMutation::InsertPolicyRule(Box::new(rule.clone()))],
            ));
            self.writer
                .commit_all(batch)
                .map_err(|e| refusal(e, approval_id))?;
            return Ok(ApprovalOutcome::RuleCreated {
                rule: Box::new(rule),
            });
        }
        let Some(lifetime) = resolution.minted_lifetime() else {
            self.writer
                .commit_all(batch)
                .map_err(|e| refusal(e, approval_id))?;
            return Ok(ApprovalOutcome::Denied);
        };

        let grant = CapabilityGrant {
            id: self.writer.ids().next(),
            principal_id: request.principal_id,
            // The agent's that asked, or the program's task it was asked for.
            subject: crate::holder::holder_of(
                &self.db,
                request.requesting_agent_id,
                request.task_id,
            )?
            .subject(),
            capability: request.capability.clone(),
            resource_scope: request.resource_scope.clone(),
            constraints: GrantConstraints::default(),
            issued_by: GrantIssuer::Approval { approval_id },
            reason: format!("{}: {}", describe(resolution), request.reason),
            parent_grant_id: None,
            lifetime,
            // An answer about a search covers whoever the asker gives work to
            // while it holds, so that no child asks again what was answered.
            delegation_policy: if is_search(&request.capability)
                && lifetime != oath_core::capability::GrantLifetime::OneUse
            {
                DelegationPolicy::one_level()
            } else {
                DelegationPolicy::default()
            },
            created_at: self.clock.now(),
            expires_at: None,
            consumed_at: None,
            // An answer given once is held for the call its question was
            // raised for, and answers no other: spent when that call is
            // sent, ended when it is settled unsent. A question raised for no
            // operation mints one held for none.
            held_for_operation_id: (lifetime == oath_core::capability::GrantLifetime::OneUse)
                .then_some(request.operation_id)
                .flatten(),
            status: GrantStatus::Active,
        };
        batch.push((
            self.about_at(
                &request,
                StreamRef::capability(grant.id),
                DomainEvent::CapabilityGrantIssued(CapabilityGrantIssued::from(&grant)),
                Some(answer_id),
                grant.created_at,
            )?,
            vec![StateMutation::InsertCapabilityGrant(Box::new(
                grant.clone(),
            ))],
        ));
        self.writer
            .commit_all(batch)
            .map_err(|e| refusal(e, approval_id))?;
        Ok(ApprovalOutcome::Granted {
            grant: Box::new(grant),
        })
    }

    /// Every other search waiting in the task of `answered`, a search, that its
    /// answer covers: by nobody it does not, asked for the same holder, and with
    /// nothing so that was not when the answered one was asked. Searches asked about
    /// side by side are then one question. None of any other capability: what each
    /// of those does is its own to answer for, a change published above all.
    ///
    /// # Errors
    ///
    /// Returns the store's error.
    pub fn covered_by(
        &self,
        answered: &ApprovalRequest,
        resolution: ApprovalResolution,
    ) -> Result<Vec<ApprovalRequestId>, ApprovalError> {
        if answered.capability.to_string() != "web.search"
            || matches!(
                resolution,
                ApprovalResolution::AllowedOnce | ApprovalResolution::Denied
            )
        {
            return Ok(Vec::new());
        }
        let reader = self.db.reader().map_err(ApprovalError::Store)?;
        let waiting = approval::list_for_task(&reader, answered.task_id)?;
        if !crate::taint::is_as_asked(&self.db, &self.events, answered)
            .map_err(ApprovalError::Store)?
        {
            return Ok(Vec::new());
        }
        Ok(waiting
            .into_iter()
            .filter(|other| {
                other.id != answered.id
                    && other.status == ApprovalStatus::Pending
                    && other.requesting_agent_id == answered.requesting_agent_id
                    && other.capability == answered.capability
                    && answered.resource_scope.contains(&other.resource_scope)
                    && (other.taint.is_none() || answered.taint.is_some())
            })
            .map(|other| other.id)
            .collect())
    }

    /// Record that nobody answered in time.
    ///
    /// # Errors
    ///
    /// As [`ApprovalDesk::resolve`], less the mint.
    pub fn expire(&self, approval_id: ApprovalRequestId) -> Result<(), ApprovalError> {
        self.expire_caused(approval_id, None)
    }

    fn expire_caused(
        &self,
        approval_id: ApprovalRequestId,
        caused_by: Option<EventId>,
    ) -> Result<(), ApprovalError> {
        let request = self.pending(approval_id)?;
        self.writer
            .commit(
                self.about(
                    &request,
                    StreamRef::task(request.task_id),
                    DomainEvent::ApprovalExpired(ApprovalExpired { approval_id }),
                    caused_by,
                )?,
                vec![StateMutation::ExpireApprovalRequest { approval_id }],
            )
            .map_err(|e| refusal(e, approval_id))?;
        Ok(())
    }

    /// Expire every pending request whose time has passed, returning which,
    /// each expiry caused by `cause`: a host's recovery at start, or none.
    ///
    /// A request another caller ended first is skipped rather than reported
    /// as a failure: it is no longer pending either way.
    ///
    /// # Errors
    ///
    /// Returns [`ApprovalError::Store`] if the store fails.
    pub fn expire_lapsed(
        &self,
        cause: &DeferredCause,
    ) -> Result<Vec<ApprovalRequestId>, ApprovalError> {
        let now = self.clock.now();
        let mut expired = Vec::new();
        for request in approval::list_lapsed(&self.db.reader()?, now)? {
            match self.expire_caused(request.id, cause.id()?) {
                Ok(()) => expired.push(request.id),
                Err(ApprovalError::NotPending { .. } | ApprovalError::NotFound(_)) => {}
                Err(other) => return Err(other),
            }
        }
        Ok(expired)
    }

    /// Withdraw a request before anyone answers, normally because its task
    /// ended.
    ///
    /// # Errors
    ///
    /// As [`ApprovalDesk::resolve`], less the mint.
    pub fn cancel(&self, approval_id: ApprovalRequestId) -> Result<(), ApprovalError> {
        self.cancel_caused(approval_id, None)
    }

    /// As [`Self::cancel`], caused by `caused_by`: a host's recovery
    /// withdrawing the question of a turn it interrupted.
    ///
    /// # Errors
    ///
    /// As [`Self::cancel`].
    pub fn cancel_caused(
        &self,
        approval_id: ApprovalRequestId,
        caused_by: Option<EventId>,
    ) -> Result<(), ApprovalError> {
        let request = self.pending(approval_id)?;
        self.writer
            .commit(
                self.about(
                    &request,
                    StreamRef::task(request.task_id),
                    DomainEvent::ApprovalCancelled(ApprovalCancelled { approval_id }),
                    caused_by,
                )?,
                vec![StateMutation::CancelApprovalRequest { approval_id }],
            )
            .map_err(|e| refusal(e, approval_id))?;
        Ok(())
    }

    /// Record that `via`, a client, put a pending request in front of its
    /// person. The client's own account: it changes nothing about the request,
    /// which waits as before.
    ///
    /// # Errors
    ///
    /// As [`ApprovalDesk::resolve`], less the mint: a request past its time
    /// is expired and refused, as an answer to it would be.
    pub fn present(
        &self,
        approval_id: ApprovalRequestId,
        via: Option<String>,
    ) -> Result<(), ApprovalError> {
        let request = self.pending(approval_id)?;
        if lapsed(&request, self.clock.now()) {
            self.expire(approval_id)?;
            return Err(ApprovalError::NotPending { approval_id });
        }
        self.writer.commit(
            self.about(
                &request,
                StreamRef::task(request.task_id),
                DomainEvent::ApprovalPresented(ApprovalPresented {
                    approval_id,
                    presented_via: via,
                }),
                None,
            )?,
            Vec::new(),
        )?;
        Ok(())
    }

    /// The request, if it exists and is still waiting.
    ///
    /// The store's conditional transition is what actually stops a second
    /// answer; this check only lets the common case fail with a clear error
    /// before anything is written.
    fn pending(&self, approval_id: ApprovalRequestId) -> Result<ApprovalRequest, ApprovalError> {
        let request = approval::get(&self.db.reader()?, approval_id)?
            .ok_or(ApprovalError::NotFound(approval_id))?;
        if request.status != ApprovalStatus::Pending {
            return Err(ApprovalError::NotPending { approval_id });
        }
        Ok(request)
    }

    /// The rule an `ALLOWED_POLICY` answer creates.
    ///
    /// An `ALLOW` for exactly the capability and resource asked about, bound to
    /// the principal who was asked, spoken with the user's authority, and
    /// recording its approval. The user layer is the decider's own: that
    /// answers a requirement from the user layer or a weaker one, and never a
    /// system or compiled-safety layer's.
    ///
    /// A question a child asked over its own view is answered for the root
    /// the view was made from: policy is matched against the root, never a
    /// view, so a rule naming a view would never apply, and "always" means the
    /// workspace the person is working in.
    fn standing_rule(&self, request: &ApprovalRequest) -> Result<PolicyRule, ApprovalError> {
        let resource_scope = standing_scope(&self.db, &request.resource_scope)?;
        Ok(PolicyRule {
            id: self.writer.ids().next(),
            scope: PolicyScope::Principal {
                principal_id: request.principal_id,
            },
            effect: PolicyEffect::Allow,
            matcher: PolicyMatcher::Capability {
                capability: request.capability.clone(),
                resource: ResourceMatch::Scope { resource_scope },
            },
            constraints: GrantConstraints::default(),
            source: PolicyLayer::User,
            priority: 0,
            trusted: true,
            approved_by: Some(request.id),
            provenance: None,
            created_at: self.clock.now(),
            revoked_at: None,
        })
    }

    /// An event about `request`, attributed to its identities.
    fn about(
        &self,
        request: &ApprovalRequest,
        stream: StreamRef,
        payload: DomainEvent,
        caused_by: Option<EventId>,
    ) -> Result<NewEvent, ApprovalError> {
        self.about_at(request, stream, payload, caused_by, self.clock.now())
    }

    /// As [`Self::about`], at `at`.
    ///
    /// For an event that creates a record: its time is the record's
    /// `created_at`, which `capability.grant.issued` and `policy.rule.created`
    /// do not repeat because the event's own time is it (`payload.rs`). Reading
    /// the clock twice would make the two disagree.
    fn about_at(
        &self,
        request: &ApprovalRequest,
        stream: StreamRef,
        payload: DomainEvent,
        caused_by: Option<EventId>,
        at: oath_core::time::Timestamp,
    ) -> Result<NewEvent, ApprovalError> {
        let on_task = stream == StreamRef::task(request.task_id);
        let mut event = NewEvent::builder(stream, at, payload)
            .principal(request.principal_id)
            .task(request.task_id)
            .agent(request.requesting_agent_id);
        // On the request's task stream, the event names the task's session,
        // as `approval.requested` does, so the session's clients see a
        // question end however it ends.
        if on_task
            && let Some(task) =
                oath_store::repository::task::get(&self.db.reader()?, request.task_id)?
        {
            event = event.session(task.session_id);
        }
        Ok(match caused_by {
            Some(cause) => event.caused_by(cause),
            None => event,
        }
        .build())
    }
}

/// What a standing rule made by an `ALLOWED_POLICY` answer to a question
/// over `asked` applies to: a view named by the root it was made from, as
/// the rule the desk makes is scoped (`ApprovalDesk`'s `standing_rule`,
/// which reads its scope here and nowhere else). A client shows a person
/// this before they choose the answer, as `PendingApproval.reach[]`, so what
/// they are shown and what is made cannot differ.
///
/// # Errors
///
/// The store's, when a workspace's record cannot be read.
pub fn standing_scope(
    db: &Database,
    asked: &oath_core::capability::ResourceScope,
) -> Result<oath_core::capability::ResourceScope, ApprovalError> {
    Ok(crate::denial::root_scope(db, asked)?)
}

/// Whether `request` is past its `expires_at?` at `now`.
fn lapsed(request: &ApprovalRequest, now: oath_core::time::Timestamp) -> bool {
    request.expires_at.is_some_and(|at| at <= now)
}

/// A resolution in the words a grant's reason uses.
const fn describe(resolution: ApprovalResolution) -> &'static str {
    match resolution {
        ApprovalResolution::Denied => "denied",
        ApprovalResolution::AllowedOnce => "allowed once",
        ApprovalResolution::AllowedTask => "allowed for the task",
        ApprovalResolution::AllowedSession => "allowed for the session",
        ApprovalResolution::AllowedPolicy => "allowed from now on",
    }
}

/// A lost race on the request's status is "no longer pending", not a failure.
fn refusal(error: StoreError, approval_id: ApprovalRequestId) -> ApprovalError {
    match error {
        StoreError::InvalidTransition { .. } => ApprovalError::NotPending { approval_id },
        StoreError::NotFound { .. } => ApprovalError::NotFound(approval_id),
        other => ApprovalError::Store(other),
    }
}
/// Whether `capability` is that of searching the web.
fn is_search(capability: &oath_core::capability::Capability) -> bool {
    capability.to_string() == "web.search"
}

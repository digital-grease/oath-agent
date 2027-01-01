//! The capability broker: grants and policy, decided together.
//!
//! The design gives the broker one job, to evaluate a request "against current
//! grants and policy", answers with exactly one of four outcomes.
//! [`PolicyBroker`] is that broker.
//!
//! # The order of the questions
//!
//! 1. **Can this build enforce the capability at all?** If not, the answer is
//!    `UNSUPPORTED`, before policy or grants are looked at. Which
//!    capabilities count is [`SupportedCapabilities`].
//! 2. **What does policy say?** The restrictive merge of every stored rule for
//!    the capability ([`crate::policy::evaluate`]).
//! 3. **Which grants may answer, given that?**
//!    * `DENY`: none. The answer is `DENIED`, naming the decisive rule, and a
//!      grant already held does not survive it: "Authority is checked against
//!      current policy at use time".
//!    * `REQUIRE_APPROVAL`: only a grant an approval minted. Anything else
//!      would let authority obtained without asking satisfy a rule that says
//!      ask. With none, the answer is `APPROVAL_REQUIRED`.
//!    * `ALLOW`: any grant; with none, the broker mints one under the
//!      decisive rule ("future matching requests can then mint ordinary runtime
//!      grants").
//!    * no applicable rule: any grant except one policy minted, since the
//!      rule that justified it no longer says so. With none, `DENIED`.
//!
//! Silence is never permission. No rule and no grant is a denial.
//!
//! A request whose scope names a wildcard on a public suffix,
//! `*.github.io:443`, is refused `NO_MATCHING_GRANT` after step 1, before
//! any rule is looked at, so no rule mints it and no person is asked it. None
//! is parsed; a grant or a person's standing rule on one, stored before such a
//! scope was refused, is judged unreadable rather than as a match
//! ([`oath_core::capability::ResourceScope::contains`],
//! [`oath_core::capability::PolicyRule::applies_to`]).
//!
//! Two questions no standing answer waives (step 3): a `secrets.reveal`, and
//! a tainted task's open-world send ([`crate::taint`]), whose every verdict but
//! a `DENY` becomes the built-in taint rule's question, answered only by a
//! grant an answer to that question minted for that task, once or for the task.
//!
//! # Effects are committed by the broker
//!
//! Minting a grant is committed here, with its event, before the broker answers
//! `AUTHORIZED`.
//!
//! A one-use grant is not spent here: it is held for one operation, an
//! approval's for the call its question was raised for, and answers that
//! operation alone; it is spent in the commit that marks the operation
//! dispatched, or a read's outcome, and ended when the operation is settled
//! unsent. One held for none is held here, by a conditional update
//! (`oath_store` refuses to hold a grant another operation holds), so two
//! requests racing for one answer cannot both be authorized by it: the loser
//! moves on to the next candidate. A request made for no operation has no
//! dispatch to spend at, and spends a one-use grant here, conditionally, as
//! before.
//!
//! # Host grants
//!
//! The grants the host configures for a session are held in memory, held them,
//! and are not stored. They stay that way until policy has a configuration
//! source, at which point they become rules. They take part in every decision
//! exactly as a stored grant does, except that one cannot be spent, so a
//! one-use host grant is refused rather than honoured forever.

use std::collections::BTreeSet;
use std::sync::Arc;

use oath_core::authority::EvidenceAuthority;
use oath_core::capability::{
    ApprovalResolution, ApprovalStatus, BUILT_IN_EVIDENCE_RULE, BUILT_IN_REVEAL_RULE,
    BUILT_IN_SEND_SECRET_RULE, BUILT_IN_TAINT_RULE, Capability, CapabilityGrant, DelegationPolicy,
    GrantConstraints, GrantIssuer, GrantLifetime, GrantStatus, GrantSubject, PolicySubject,
    PolicyTarget, authority_chain_is_live, is_answered_each_time, is_process_only,
};
use oath_core::event::{
    CapabilityApprovalRequired, CapabilityDenied, CapabilityGrantConsumed, CapabilityGrantHeld,
    CapabilityGrantIssued, DomainEvent, NewEvent, StreamRef,
};
use oath_core::ids::{ApprovalRequestId, EventId, GrantId, PolicyRuleId};
use oath_core::time::Clock;
use oath_store::repository::{agent, approval, grant as grant_repo, policy, program_task, task};
use oath_store::{Database, EventWriter, SqliteEventStore, StateMutation, StoreError};

use crate::denial::{NOT_ANOTHER_WAY, already_constrained, constraint_for, describe_resource};

use crate::broker::{AuthorizationDecision, CapabilityBroker, CapabilityRequest, DenialReason};
use crate::grant::mismatch;
use crate::holder::Holder;
use crate::policy::{PolicyVerdict, evaluate};

/// The capabilities this build can enforce.
///
/// `UNSUPPORTED` means the build cannot enforce the capability on this platform
/// at all. A capability is supported when this build has an implementation that
/// enforces it, and nothing else is. The set grows as the sandbox, the network
/// gateway, and the rest land, each adding what it enforces in the same change.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SupportedCapabilities(BTreeSet<Capability>);

impl SupportedCapabilities {
    /// What this build enforces: the filesystem family and `process.exec`,
    /// the capabilities [`crate::capability`] authorizes before it acts, and
    /// `workspace.publish`, which [`crate::isolation`] authorizes before it
    /// writes a change set into its target.
    #[must_use]
    pub fn this_build() -> Self {
        Self::of(&[
            "filesystem.read",
            "filesystem.create",
            "filesystem.write",
            "filesystem.delete",
            "filesystem.rename",
            "process.exec",
            "process.spawn_background",
            "process.signal",
            "workspace.publish",
            // Writing a path a policy classifies as protected, the file tools
            // asking for it and a writable sandbox leaving such a path writable
            // only where it is held.
            "workspace.protected_path_write",
            // Reading a secret path, the file tools asking for it, a search
            // leaving out what is not held standing, and a sandbox masking
            // every one its process was not granted.
            "workspace.secret_path_read",
            "artifact.read",
            // The memory tools and proposing.
            "memory.read",
            "memory.propose",
            // The agent's own working memory.
            "memory.note",
            // Paging a session's own history in.
            "history.read",
            // A session's own agent reading how oath is set up, and why
            // something of its was refused.
            "settings.read",
            // The eval agent's reading of every session's metadata, granted
            // only by the host.
            "history.mine",
            // Delegating to, joining and cancelling a child agent.
            "agents.spawn",
            "agents.cancel",
            // A message between a parent and one of its own children.
            "agents.message",
            // Searching and selecting from the catalog, taking up a skill,
            // invoking an executable one, and calling an MCP tool.
            // `secrets.use` is held by the gateway and by a process for its
            // own operation, never by an agent: an agent that asks for it for
            // itself is answered unsupported whatever a policy file says (see
            // below).
            "integration.catalog.read",
            "integration.skill.read",
            "integration.skill.invoke",
            "integration.mcp.read",
            "integration.mcp.write",
            // Delegating a task to a remote agent, asked about first.
            "integration.a2a.delegate",
            // Giving a task to an agent program this host runs, asked about
            // first.
            "integration.program.delegate",
            // Such a program searching the web itself, asked about first.
            "integration.program.search",
            // An agent's own search of the web, asked about first.
            "web.search",
            // Opening and reading pages in a browser of its own, and working
            // them; a site of the web is the browser's `network.connect`.
            "browser.read",
            "browser.act",
            // A browser of its signed in as its person at a site they signed in
            // to for it, and each change its pages would send there: held by
            // the browser's process, asked about first, and one with a
            // password filled in each time.
            "browser.signed_in",
            "browser.send",
            "browser.send_secret",
            // That a machine of its person's network is trusted by the
            // certificate it made itself.
            "browser.trust",
            // A process's own `secrets.reveal`, the value of a binding declared
            // for revealing put in its environment, asked of the person for
            // each process.
            "secrets.reveal",
            // A process's own `network.connect`, enforced by its egress
            // gateway, which reaches its granted destinations alone.
            "network.connect",
            // And its own `network.lan`, by the same gateway: what it names of
            // its person's own network, at the addresses its question gave.
            "network.lan",
            // A process's own `secrets.use`, the stand-in its gateway swaps for
            // a binding's credential at the binding's destinations alone, asked
            // at each request whether it is still in force. Held by a process
            // for its own operation and never by an agent: one asking for
            // itself is answered unsupported (`PROCESS_ONLY_CAPABILITIES`), as
            // the integration gateway's own grants are the host's to issue.
            "secrets.use",
        ])
    }

    /// Exactly `capabilities`, for a build or a test that enforces a
    /// different set.
    ///
    /// # Panics
    ///
    /// If a name is not a valid capability. The set is written by the build,
    /// not read from anywhere a user could put a typo.
    #[must_use]
    pub fn of(capabilities: &[&str]) -> Self {
        Self(
            capabilities
                .iter()
                .map(|name| name.parse().expect("a built-in capability name is valid"))
                .collect(),
        )
    }

    /// Every capability this build enforces, in order.
    pub fn capabilities(&self) -> impl Iterator<Item = &Capability> {
        self.0.iter()
    }

    /// Whether `capability` can be enforced.
    #[must_use]
    pub fn contains(&self, capability: &Capability) -> bool {
        self.0.contains(capability)
    }
}

/// The broker that decides from stored policy, stored grants, and the host's
/// session grants.
#[derive(Debug)]
pub struct PolicyBroker {
    db: Arc<Database>,
    writer: Arc<EventWriter>,
    clock: Arc<dyn Clock>,
    host_grants: Vec<CapabilityGrant>,
    supported: SupportedCapabilities,
    events: SqliteEventStore,
    /// The checks a person's configuration requires of a pass before a
    /// standing answer publishes it; `None` for a broker given none, which
    /// reads none.
    required: Option<Arc<dyn crate::publication::RequiredChecks>>,
}

/// One grant that might answer a request, and whether it is stored.
struct Candidate<'a> {
    grant: &'a CapabilityGrant,
    stored: bool,
}

/// Why a candidate could not answer, if it could not.
enum Refusal {
    /// It does not cover the request at all.
    NotApplicable,
    /// It would have applied, and carries something this build cannot honour.
    Specific(DenialReason),
    /// Reading or writing the authority state failed.
    Store,
}

impl PolicyBroker {
    /// A broker over `db`, writing through `writer`, with `host_grants` held
    /// for the session.
    #[must_use]
    pub fn new(
        db: Arc<Database>,
        writer: Arc<EventWriter>,
        clock: Arc<dyn Clock>,
        host_grants: Vec<CapabilityGrant>,
        supported: SupportedCapabilities,
    ) -> Self {
        let events = SqliteEventStore::from_writer(&writer);
        Self {
            db,
            writer,
            clock,
            host_grants,
            supported,
            events,
            required: None,
        }
    }

    /// The same broker, asking its person about an agent's publish of a pass
    /// lacking a check `required` says the change set's folder requires,
    /// whose latest run by the verifier is no entry of the pass's evidence
    /// (the latest run the check names decides, as a check's subject's
    /// does), as it asks about a pass without evidence. The runtime gives it to
    /// every broker it builds.
    #[must_use]
    pub fn with_required_checks(
        mut self,
        required: Arc<dyn crate::publication::RequiredChecks>,
    ) -> Self {
        self.required = Some(required);
        self
    }

    /// Evaluate the stored policy for `request`.
    ///
    /// Policy is read from a root, never from a view, and a rule scoped to a
    /// workspace is matched against the root a view was made from, so a
    /// project's `DENY` or `REQUIRE_APPROVAL` reaches what a child does in its
    /// view. Only the evaluation sees the root: the request, and any grant
    /// minted or asked for it, keep the view. What policy says of `request`,
    /// stored rules and built-in alike, a view read as its root, without asking
    /// for, spending or recording anything: for a caller that must refuse on a
    /// `DENY` before it does anything else, as a person's publish does.
    ///
    /// # Errors
    ///
    /// Returns the store's error.
    pub fn policy_verdict(&self, request: &CapabilityRequest) -> Result<PolicyVerdict, StoreError> {
        Ok(self.policy_for(request)?.verdict)
    }

    /// What policy denies `context`'s process of an open way out, asked as each place is reached.
    #[must_use]
    pub fn denied_places(
        self,
        context: &crate::capability::CapabilityContext,
    ) -> Arc<dyn crate::egress::DeniedPlaces> {
        Arc::new(DeniedByPolicy {
            broker: self,
            context: crate::capability::CapabilityContext {
                operation: None,
                ..*context
            },
        })
    }

    /// Whether a rule denies `context`'s holder `capability` over `scope`; one that cannot be read does.
    #[must_use]
    pub fn denies(
        &self,
        context: &crate::capability::CapabilityContext,
        capability: Capability,
        scope: oath_core::capability::ResourceScope,
    ) -> bool {
        let request = CapabilityRequest {
            principal_id: context.principal_id,
            agent_id: context.agent_id,
            task_id: context.task_id,
            session_id: Some(context.session_id),
            workspace_id: Some(context.workspace_id),
            capability,
            resource_scope: scope,
            operation: None,
            process: None,
            launching: None,
            publishing: None,
        };
        self.policy_verdict(&request).map_or(true, |verdict| {
            matches!(verdict, PolicyVerdict::Deny { .. })
        })
    }

    /// Whether a rule denies `context`'s holder `capability` over a place at `port` that it names, rather
    /// than an address; one that cannot be read does.
    fn denies_a_name(
        &self,
        context: &crate::capability::CapabilityContext,
        capability: &Capability,
        port: oath_core::egress::Port,
    ) -> bool {
        use oath_core::capability::{PolicyMatcher, ResourceMatch, ResourceScope};
        use oath_core::egress::NetworkDestination;
        let rules =
            (self.db.reader()).and_then(|reader| policy::list_for_capability(&reader, capability));
        let Ok(rules) = rules else {
            return true;
        };
        let named = rules.iter().flat_map(|rule| match &rule.matcher {
            PolicyMatcher::Capability {
                resource:
                    ResourceMatch::Scope {
                        resource_scope: ResourceScope::Network { destinations },
                    },
                ..
            } if rule.effect == oath_core::capability::PolicyEffect::Deny => &destinations[..],
            _ => &[],
        });
        named
            .filter(|place| {
                place.port() == port && !matches!(place, NetworkDestination::AddressRange { .. })
            })
            .any(|place| {
                let scope = ResourceScope::Network {
                    destinations: vec![place.clone()],
                };
                self.denies(context, capability.clone(), scope)
            })
    }

    fn policy_for(
        &self,
        request: &CapabilityRequest,
    ) -> Result<crate::policy::PolicyEvaluation, StoreError> {
        let reader = self.db.reader()?;
        // The stored rules, and the one the host holds without storing:
        // every publish is asked about.
        let mut rules = policy::list_for_capability(&reader, &request.capability)?;
        rules.extend(oath_core::capability::built_in_rules(&request.capability));
        let workspace_id = request
            .workspace_id
            .map(|id| crate::denial::root_workspace(&self.db, id))
            .transpose()?;
        let resource_scope = crate::denial::root_scope(&self.db, &request.resource_scope)?;
        Ok(evaluate(
            &rules,
            &PolicySubject {
                principal_id: request.principal_id,
                session_id: request.session_id,
                task_id: Some(request.task_id),
                workspace_id,
                target: PolicyTarget::Capability {
                    capability: &request.capability,
                    resource_scope: &resource_scope,
                },
            },
        ))
    }

    fn decide(&self, request: &CapabilityRequest) -> Result<AuthorizationDecision, StoreError> {
        // A request naming a wildcard on a public suffix asks for what no
        // grant may cover, and is refused before any rule could mint it or
        // a person be asked it: none is parsed, so only a scope built in code
        // or stored before such a scope was refused reaches here.
        if unjudged(request) {
            return Ok(AuthorizationDecision::Denied {
                reason: DenialReason::NoMatchingGrant,
            });
        }
        let evaluation = self.policy_for(request)?;
        let reader = self.db.reader()?;
        let holder = crate::holder::holder_of(&self.db, request.agent_id, request.task_id)?;

        // A delegated agent's profile ceiling bounds its authority at use, not
        // only when its grants were derived. Before any grant, any rule that
        // would mint one and any question a person would be asked: a child is
        // never given, by policy or by approval, what its profile may not hold.
        if self.above_ceiling(&holder, request)? {
            return Ok(AuthorizationDecision::Denied {
                reason: DenialReason::AboveProfileCeiling,
            });
        }
        // A child reaches an integration's item only where its delegation
        // handed it, by a grant derived for that item, before any rule or
        // question: a policy that allows, or a person's answer, never gives
        // a child a tool, a skill or an export its parent did not hand it.
        if self.beyond_reach(&holder, request)? {
            return Ok(AuthorizationDecision::Denied {
                reason: DenialReason::NoMatchingGrant,
            });
        }

        // A denial does not look at grants: none survives it.
        if let PolicyVerdict::Deny { rule_id } = evaluation.verdict {
            return Ok(AuthorizationDecision::Denied {
                reason: DenialReason::PolicyDenied { rule_id },
            });
        }

        // `secrets.reveal` is asked of the person for each process, and a change
        // sent with a password filled in each time, and neither is waived by a
        // standing rule: whatever the rules say, it is a question, and only an
        // answer given once answers it. A tainted task's open-world
        // send is asked likewise: only an answer to the taint's own question,
        // once or for the task, answers it.
        let constraint = crate::taint::constraining(&self.db, &self.events, request)?;
        let tainted = constraint.is_some();
        let mut verdict = if is_answered_each_time(&request.capability) {
            each_time_verdict(&request.capability, evaluation.verdict)
        } else if tainted {
            taint_verdict(evaluation.verdict)
        } else {
            evaluation.verdict
        };
        // An agent's publish of a change set whose latest pass has no
        // evidence is asked of its person likewise: only an answer to a
        // question asked for this publish answers it. So is one lacking a check
        // the person's configuration requires of its folder, the latest run the
        // check names deciding, as a check's subject's does.
        let unevidenced =
            crate::publication::unevidenced(&self.db, request, self.required.as_deref())?;
        if unevidenced {
            verdict = evidence_verdict(verdict);
        }
        let evaluation = crate::policy::PolicyEvaluation {
            verdict,
            ..evaluation
        };
        let stored = grant_repo::list_active_for_subject(&reader, holder.subject())?;
        let mut candidates: Vec<Candidate<'_>> = self
            .host_grants
            .iter()
            .map(|grant| Candidate {
                grant,
                stored: false,
            })
            .chain(stored.iter().map(|grant| Candidate {
                grant,
                stored: true,
            }))
            .filter(|c| {
                (eligible(c.grant, &evaluation.verdict) || self.answered_above(c.grant, request))
                    && answers_each_time(c, request)
                    && answers_a_search(c, request)
                    && self.answers_constraint(c, request, constraint.as_ref())
                    // The rule's question is open only while nobody answered
                    // it for this publish ([`crate::publication::unevidenced`]),
                    // so no grant held answers it: a standing one, a task's or
                    // a session's from an earlier question, or a host's.
                    && !unevidenced
            })
            .collect();
        // Spend nothing that need not be spent: a standing grant answers
        // before a one-use grant is consumed for the same request. Stable, so
        // otherwise host grants first and stored grants in mint order.
        candidates.sort_by_key(|c| c.grant.lifetime == GrantLifetime::OneUse);

        let mut refusal = DenialReason::NoMatchingGrant;
        for candidate in &candidates {
            match self.try_use(candidate, &holder, request, &evaluation.verdict) {
                // A request made for a process is answered by the agent's
                // grant and held by the process: its own grant, derived from
                // the one that answered.
                Ok(grant_id) if request.process.is_some() => {
                    let derived = under(candidate.grant, &evaluation.verdict);
                    return self.mint_for_process(
                        request,
                        derived_issuer(candidate),
                        candidate.stored.then_some(grant_id),
                        derived.constraints,
                    );
                }
                Ok(grant_id) => return Ok(AuthorizationDecision::Authorized { grant_id }),
                Err(Refusal::NotApplicable) => {}
                Err(Refusal::Specific(reason)) => refusal = reason,
                Err(Refusal::Store) => {
                    return Ok(AuthorizationDecision::Denied {
                        reason: DenialReason::StoreUnavailable,
                    });
                }
            }
        }

        Ok(match evaluation.verdict {
            PolicyVerdict::RequireApproval { rule_id } => {
                // After a person has said no to this capability and resource in
                // this task, do not ask again. Checked only here, where the
                // answer would otherwise be a question: a grant already held
                // answered above, and a policy that no longer asks has nothing
                // to suppress.
                match self.denied_before(request)? {
                    Some(approval_id) => AuthorizationDecision::Denied {
                        reason: DenialReason::ApprovalDenied { approval_id },
                    },
                    None => {
                        self.asked(request, rule_id);
                        AuthorizationDecision::ApprovalRequired
                    }
                }
            }
            // A rule's grant for a process's request is the process's, for
            // that operation alone, and never the agent's standing one.
            PolicyVerdict::Allow {
                rule_id,
                constraints,
            } if request.process.is_some() => {
                self.mint_for_process(request, GrantIssuer::Policy { rule_id }, None, constraints)?
            }
            PolicyVerdict::Allow {
                rule_id,
                constraints,
            } => self.mint(&holder, request, rule_id, constraints)?,
            PolicyVerdict::NoApplicableRule | PolicyVerdict::Deny { .. } => {
                AuthorizationDecision::Denied { reason: refusal }
            }
        })
    }

    /// Use `candidate` for `request`, spending it if it is one-use.
    fn try_use(
        &self,
        candidate: &Candidate<'_>,
        holder: &Holder,
        request: &CapabilityRequest,
        verdict: &PolicyVerdict,
    ) -> Result<GrantId, Refusal> {
        let grant = candidate.grant;
        match mismatch(
            &under(grant, verdict),
            holder.subject(),
            request,
            self.clock.now(),
        ) {
            None => {}
            Some(DenialReason::NoMatchingGrant) => return Err(Refusal::NotApplicable),
            Some(other) => return Err(Refusal::Specific(other)),
        }
        // A derived grant is usable only while its whole authority chain is. A
        // revoked, spent or lapsed ancestor disables it here, whether or not
        // anything marked it.
        if grant.parent_grant_id.is_some() && !self.chain_is_live(grant)? {
            return Err(Refusal::NotApplicable);
        }
        match grant.lifetime {
            // Bounded by the session the subject agent works in, and by
            // `expires_at`, which `mismatch` has already checked.
            GrantLifetime::Session | GrantLifetime::TimeLease => Ok(grant.id),
            // Reached only under an ALLOW (`eligible`), so the rule it was
            // minted under, or a stronger one, still says yes.
            GrantLifetime::PersistentPolicyDerived => Ok(grant.id),
            GrantLifetime::Task => self.task_grant_is_live(grant, request),
            // An approval's one-use grant answers the request it was raised
            // for or the equivalent next execution, so only in the task that
            // asked, and only while that task is live: an approval answered
            // after its task ended does not carry into another one. It answers
            // the operation it is held for and no other, and one held for none
            // is held for this request's operation; it is spent when that
            // operation is dispatched, not here.
            GrantLifetime::OneUse if candidate.stored => {
                if matches!(grant.issued_by, GrantIssuer::Approval { .. }) {
                    self.task_grant_is_live(grant, request)?;
                }
                match held_use(grant, request) {
                    HeldUse::Held => Ok(grant.id),
                    HeldUse::Hold(operation_id) => self.hold(grant, request, operation_id),
                    HeldUse::SpendNow => self.spend(grant, request),
                    HeldUse::Elsewhere => Err(Refusal::NotApplicable),
                }
            }
            // A one-use grant held only in memory cannot be spent durably, so
            // honouring it would honour it forever. An operation or turn grant
            // names no operation or turn to be bounded by.
            _ => Err(Refusal::Specific(DenialReason::unenforceable("lifetime"))),
        }
    }

    /// Whether `request` reaches past its agent's profile ceiling. Only an
    /// agent with a parent is held to it here: a root's authority is what
    /// its host configures. A child whose profile cannot be read is held to
    /// nothing, which is to say refused.
    ///
    /// A program's task is held to what its role may hold
    /// ([`crate::program_agent::ceiling`]), whoever delegated it.
    fn above_ceiling(
        &self,
        holder: &Holder,
        request: &CapabilityRequest,
    ) -> Result<bool, StoreError> {
        if let Some(task) = holder.program() {
            return Ok(!crate::program_agent::ceiling::ceiling(task.role)
                .allowed
                .contains(&request.capability));
        }
        let reader = self.db.reader()?;
        let Some(agent) = agent::get_agent(&reader, request.agent_id)? else {
            return Ok(false);
        };
        if agent.lineage.parent_agent_id.is_none() {
            return Ok(false);
        }
        Ok(
            agent::get_profile(&reader, agent.profile_id)?.is_none_or(|profile| {
                !profile
                    .capability_ceiling
                    .allowed
                    .contains(&request.capability)
            }),
        )
    }

    /// Whether `request`, a delegated agent's for an integration's item
    /// ([`crate::delegation::ITEM_ONLY`]), reaches past what its delegation
    /// handed it: no live grant of the capability derived for it by
    /// delegation covers the item asked for. A root's reach is its host's to
    /// configure, and is never held to this, as [`Self::above_ceiling`] reads
    /// an agent with no record as one with no parent.
    /// A program's task is held to it as a child is.
    fn beyond_reach(
        &self,
        holder: &Holder,
        request: &CapabilityRequest,
    ) -> Result<bool, StoreError> {
        if !crate::delegation::item_only(&request.capability) {
            return Ok(false);
        }
        let reader = self.db.reader()?;
        if holder.program().is_none()
            && agent::get_agent(&reader, request.agent_id)?
                .is_none_or(|agent| agent.lineage.parent_agent_id.is_none())
        {
            return Ok(false);
        }
        let now = self.clock.now();
        let held = grant_repo::list_active_for_subject(&reader, holder.subject())?;
        for grant in &held {
            let handed = matches!(grant.issued_by, GrantIssuer::Delegation { .. })
                && grant.capability == request.capability
                && grant.expires_at.is_none_or(|at| at > now)
                && grant.resource_scope.contains(&request.resource_scope);
            if handed
                && authority_chain_is_live(grant, now, |id| grant_repo::get(&reader, id))
                    .unwrap_or(false)
            {
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// Whether every ancestor of `grant` is still `ACTIVE` and unexpired, by
    /// the one rule every check at use shares
    /// ([`oath_core::capability::authority_chain_is_live`]); a store that
    /// cannot be read refuses.
    fn chain_is_live(&self, grant: &CapabilityGrant) -> Result<bool, Refusal> {
        let reader = self.db.reader().map_err(|_| Refusal::Store)?;
        authority_chain_is_live(grant, self.clock.now(), |id| grant_repo::get(&reader, id))
            .map_err(|_| Refusal::Store)
    }

    /// A task grant lives while the task it was issued for does.
    ///
    /// "Task cancellation/completion invalidates it." a grant no task field, so the binding is
    /// read from what minted it: the approval that answered a task's request
    /// (`ApprovalRequest.task_id` is required), or, for a grant delegated to a child, the task
    /// the child was admitted for, and to a program, the task it was given. A task grant with neither behind it names no task, and is
    /// refused.
    fn task_grant_is_live(
        &self,
        grant: &CapabilityGrant,
        request: &CapabilityRequest,
    ) -> Result<GrantId, Refusal> {
        let reader = self.db.reader().map_err(|_| Refusal::Store)?;
        let issued_for = match (grant.issued_by, grant.subject) {
            (GrantIssuer::Approval { approval_id }, _) => approval::get(&reader, approval_id)
                .map_err(|_| Refusal::Store)?
                .map(|a| a.task_id),
            (GrantIssuer::Delegation { .. }, GrantSubject::Agent(holder)) => {
                agent::get_agent(&reader, holder)
                    .map_err(|_| Refusal::Store)?
                    .map(|instance| instance.task_id)
            }
            (GrantIssuer::Delegation { .. }, GrantSubject::ProgramTask(holder)) => {
                program_task::get(&reader, holder)
                    .map_err(|_| Refusal::Store)?
                    .map(|task| task.task_id)
            }
            _ => return Err(Refusal::Specific(DenialReason::unenforceable("lifetime"))),
        };
        if issued_for != Some(request.task_id) {
            return Err(Refusal::NotApplicable);
        }
        let live = task::get_state(&reader, request.task_id)
            .map_err(|_| Refusal::Store)?
            .is_some_and(|state| !state.status.is_terminal());
        if live {
            Ok(grant.id)
        } else {
            Err(Refusal::NotApplicable)
        }
    }

    /// Hold a stored one-use grant held for none for `operation_id`, or
    /// learn that another request held it first.
    fn hold(
        &self,
        grant: &CapabilityGrant,
        request: &CapabilityRequest,
        operation_id: oath_core::ids::OperationId,
    ) -> Result<GrantId, Refusal> {
        let event = attribute(
            NewEvent::builder(
                StreamRef::capability(grant.id),
                self.clock.now(),
                DomainEvent::CapabilityGrantHeld(CapabilityGrantHeld {
                    grant_id: grant.id,
                    operation_id,
                }),
            ),
            request,
        );
        match self.writer.commit(
            event,
            vec![StateMutation::HoldCapabilityGrant {
                grant_id: grant.id,
                operation_id,
            }],
        ) {
            Ok(_) => Ok(grant.id),
            // Lost the race: another request holds it now. Not this one's
            // authority, and not a failure of the store.
            Err(StoreError::InvalidTransition { .. } | StoreError::NotFound { .. }) => {
                Err(Refusal::NotApplicable)
            }
            Err(_) => Err(Refusal::Store),
        }
    }

    /// Spend a stored one-use grant, or learn that someone else already did.
    fn spend(
        &self,
        grant: &CapabilityGrant,
        request: &CapabilityRequest,
    ) -> Result<GrantId, Refusal> {
        let event = attribute(
            NewEvent::builder(
                StreamRef::capability(grant.id),
                self.clock.now(),
                DomainEvent::CapabilityGrantConsumed(CapabilityGrantConsumed {
                    grant_id: grant.id,
                }),
            ),
            request,
        );
        match self.writer.commit(
            event,
            vec![StateMutation::ConsumeCapabilityGrant { grant_id: grant.id }],
        ) {
            Ok(_) => Ok(grant.id),
            // Lost the race: another request spent it first. Not this one's
            // authority any more, and not a failure of the store.
            Err(StoreError::InvalidTransition { .. } | StoreError::NotFound { .. }) => {
                Err(Refusal::NotApplicable)
            }
            Err(_) => Err(Refusal::Store),
        }
    }

    /// Mint a grant under an `ALLOW` for exactly what was requested.
    ///
    /// Narrow by construction: the grant covers the requested
    /// resource, not the rule's matcher, is not delegable, and carries the
    /// intersection of every honoured allow's constraints.
    fn mint(
        &self,
        holder: &Holder,
        request: &CapabilityRequest,
        rule_id: PolicyRuleId,
        constraints: GrantConstraints,
    ) -> Result<AuthorizationDecision, StoreError> {
        let minted = CapabilityGrant {
            id: self.writer.ids().next(),
            principal_id: request.principal_id,
            subject: holder.subject(),
            capability: request.capability.clone(),
            resource_scope: request.resource_scope.clone(),
            constraints,
            issued_by: GrantIssuer::Policy { rule_id },
            reason: format!("minted on use under policy rule {rule_id}"),
            parent_grant_id: None,
            lifetime: GrantLifetime::PersistentPolicyDerived,
            delegation_policy: DelegationPolicy::default(),
            created_at: self.clock.now(),
            expires_at: None,
            consumed_at: None,
            held_for_operation_id: None,
            status: GrantStatus::Active,
        };
        // A bound the rule set carries and this build cannot enforce would make
        // the minted grant one that authorizes nothing. Refuse now, saying so,
        // rather than store a grant that can never be used.
        if let Some(reason) = mismatch(&minted, holder.subject(), request, self.clock.now()) {
            return Ok(AuthorizationDecision::Denied { reason });
        }
        let event = attribute(
            NewEvent::builder(
                StreamRef::capability(minted.id),
                minted.created_at,
                DomainEvent::CapabilityGrantIssued(CapabilityGrantIssued::from(&minted)),
            ),
            request,
        );
        self.writer.commit(
            event,
            vec![StateMutation::InsertCapabilityGrant(Box::new(
                minted.clone(),
            ))],
        )?;
        Ok(AuthorizationDecision::Authorized {
            grant_id: minted.id,
        })
    }

    /// Mint the grant a process holds for the request made for it: the
    /// `PROCESS` subject, the capability and resource asked for and nothing
    /// wider, the `OPERATION` lifetime, from the operation's authorization
    /// to its process's end, naming that operation in
    /// `held_for_operation_id`, which the grant sweep finds it by and which
    /// no dispatch spends. `issued_by` is the authority it was issued under:
    /// the rule that minted it, or the issuer of the agent's grant that
    /// answered, which `parent` then names when it is stored.
    ///
    /// A request made for a process but for no operation names nothing to
    /// bound the grant by, and is refused as unenforceable.
    fn mint_for_process(
        &self,
        request: &CapabilityRequest,
        issued_by: GrantIssuer,
        parent: Option<GrantId>,
        constraints: GrantConstraints,
    ) -> Result<AuthorizationDecision, StoreError> {
        let (Some(process_id), Some(operation)) = (request.process, request.operation) else {
            return Ok(AuthorizationDecision::Denied {
                reason: DenialReason::unenforceable("lifetime"),
            });
        };
        let reason = match parent {
            Some(parent) => format!(
                "held by process {process_id} for operation {}, under grant {parent}",
                operation.operation_id
            ),
            None => format!(
                "held by process {process_id} for operation {}, minted under {}",
                operation.operation_id,
                match issued_by {
                    GrantIssuer::Policy { rule_id } => format!("policy rule {rule_id}"),
                    GrantIssuer::Approval { approval_id } => format!("approval {approval_id}"),
                    GrantIssuer::Delegation { parent_grant_id } => {
                        format!("grant {parent_grant_id}")
                    }
                    _ => "an issuer this build does not name".to_owned(),
                }
            ),
        };
        let minted = CapabilityGrant {
            id: self.writer.ids().next(),
            principal_id: request.principal_id,
            subject: GrantSubject::Process(process_id),
            capability: request.capability.clone(),
            resource_scope: request.resource_scope.clone(),
            constraints,
            issued_by,
            reason,
            parent_grant_id: parent,
            lifetime: GrantLifetime::Operation,
            delegation_policy: DelegationPolicy::default(),
            created_at: self.clock.now(),
            expires_at: None,
            consumed_at: None,
            held_for_operation_id: Some(operation.operation_id),
            status: GrantStatus::Active,
        };
        if let Some(reason) = mismatch(&minted, minted.subject, request, self.clock.now()) {
            return Ok(AuthorizationDecision::Denied { reason });
        }
        let event = attribute(
            NewEvent::builder(
                StreamRef::capability(minted.id),
                minted.created_at,
                DomainEvent::CapabilityGrantIssued(CapabilityGrantIssued::from(&minted)),
            ),
            request,
        );
        self.writer.commit(
            event,
            vec![StateMutation::InsertCapabilityGrant(Box::new(
                minted.clone(),
            ))],
        )?;
        Ok(AuthorizationDecision::Authorized {
            grant_id: minted.id,
        })
    }
}

/// Whether `request`'s scope cannot be judged: one naming a wildcard on a
/// public suffix
/// ([`oath_core::capability::ResourceScope::public_suffix_wildcard`]).
fn unjudged(request: &CapabilityRequest) -> bool {
    request.resource_scope.public_suffix_wildcard().is_some()
}

/// `verdict` for a `secrets.reveal` or a `browser.send_secret`: a question where
/// an `ALLOW` would have minted, unless a rule denies it. The compiled-safety
/// rule already asks every time and no approved `ALLOW` answers it; this keeps
/// that true should one ever be written at that layer.
fn each_time_verdict(
    capability: &oath_core::capability::Capability,
    verdict: PolicyVerdict,
) -> PolicyVerdict {
    match verdict {
        PolicyVerdict::Deny { rule_id } => PolicyVerdict::Deny { rule_id },
        PolicyVerdict::RequireApproval { rule_id } => PolicyVerdict::RequireApproval { rule_id },
        PolicyVerdict::Allow { .. } => PolicyVerdict::RequireApproval {
            rule_id: if capability.to_string() == "browser.send_secret" {
                BUILT_IN_SEND_SECRET_RULE
            } else {
                BUILT_IN_REVEAL_RULE
            },
        },
        // Nothing applies only to a request over nothing, which nothing
        // covers either.
        PolicyVerdict::NoApplicableRule => PolicyVerdict::NoApplicableRule,
    }
}

/// `verdict` for a tainted task's open-world send: the built-in taint rule's
/// question wherever a rule would have allowed or asked, so neither a person's
/// standing answer, which a user-layer `ALLOW` records, nor a policy file's
/// `ALLOW` waives it; a `DENY` stands. No applicable rule stays a refusal, as
/// for a reveal: nothing covers it.
fn taint_verdict(verdict: PolicyVerdict) -> PolicyVerdict {
    match verdict {
        PolicyVerdict::Deny { rule_id } => PolicyVerdict::Deny { rule_id },
        PolicyVerdict::Allow { .. } | PolicyVerdict::RequireApproval { .. } => {
            PolicyVerdict::RequireApproval {
                rule_id: BUILT_IN_TAINT_RULE,
            }
        }
        PolicyVerdict::NoApplicableRule => PolicyVerdict::NoApplicableRule,
    }
}

/// `verdict` for an agent's publish of a change set whose latest pass has
/// no evidence: the built-in evidence rule's question wherever a rule would
/// have allowed or asked, so neither a person's standing answer nor a policy
/// file's `ALLOW` waives it; a `DENY` stands. No applicable rule stays a
/// refusal: nothing covers it.
fn evidence_verdict(verdict: PolicyVerdict) -> PolicyVerdict {
    match verdict {
        PolicyVerdict::Deny { rule_id } => PolicyVerdict::Deny { rule_id },
        PolicyVerdict::Allow { .. } | PolicyVerdict::RequireApproval { .. } => {
            PolicyVerdict::RequireApproval {
                rule_id: BUILT_IN_EVIDENCE_RULE,
            }
        }
        PolicyVerdict::NoApplicableRule => PolicyVerdict::NoApplicableRule,
    }
}

impl PolicyBroker {
    /// Whether `candidate` may answer a tainted task's open-world send: only a
    /// stored grant a person's answer to a question the taint rule asked
    /// minted, for this very task, once or for the task. A standing answer, a
    /// session's, a host's grant, one a delegation derived, and an answer given
    /// before the task was tainted or to another task do not, so no answer
    /// outlives the task it was given in. A store that cannot be read answers
    /// nothing.
    fn answers_constraint(
        &self,
        candidate: &Candidate<'_>,
        request: &CapabilityRequest,
        constraint: Option<&crate::taint::Constraint>,
    ) -> bool {
        let Some(constraint) = constraint else {
            return true;
        };
        let GrantIssuer::Approval { approval_id } = candidate.grant.issued_by else {
            return false;
        };
        if !candidate.stored
            || !matches!(
                candidate.grant.lifetime,
                GrantLifetime::OneUse | GrantLifetime::Task
            )
        {
            return false;
        }
        self.db
            .reader()
            .ok()
            .and_then(|reader| approval::get(&reader, approval_id).ok().flatten())
            .is_some_and(|asked| {
                asked.taint.is_some()
                    && asked.task_id == request.task_id
                    // One given before a secret was read was given to a task that held none.
                    && constraint.was_so(&self.events, &asked).unwrap_or(false)
            })
    }

    /// Whether `grant`, a delegated agent's of a search of the web, came down from a person's
    /// answer to the agent that gave it its task: that answer covers the work it is part of.
    /// One from a grant nobody answered for does not waive the question.
    fn answered_above(&self, grant: &CapabilityGrant, request: &CapabilityRequest) -> bool {
        if request.capability.to_string() != "web.search" {
            return false;
        }
        let Ok(reader) = self.db.reader() else {
            return false;
        };
        let mut above = grant.parent_grant_id;
        while let Some(id) = above {
            let Ok(Some(parent)) = grant_repo::get(&reader, id) else {
                return false;
            };
            if matches!(parent.issued_by, GrantIssuer::Approval { .. }) {
                return true;
            }
            above = parent.parent_grant_id;
        }
        false
    }
}

/// Whether `candidate` may answer `request` as far as a search of the web goes: an
/// answer given once was given to the words it was asked with, and answers the call
/// that asked them alone. One released since, its call never sent, is asked again,
/// since a search's scope names who answers and none of its words.
fn answers_a_search(candidate: &Candidate<'_>, request: &CapabilityRequest) -> bool {
    request.capability.to_string() != "web.search"
        || candidate.grant.lifetime != GrantLifetime::OneUse
        || (candidate.grant.held_for_operation_id.is_some()
            && candidate.grant.held_for_operation_id
                == request.operation.map(|binding| binding.operation_id))
}

/// Whether `candidate` may answer `request` as far as what is asked each time
/// goes ([`is_answered_each_time`]): for a reveal, only a stored answer a person gave once, held for this
/// request's own operation, the call it was asked for, so the value is asked
/// for each process and no task's, session's or host's grant waives the
/// question. An answer held for no operation answers no reveal: recovery
/// releases a one-use answer whose call was never sent for the continuing
/// turn's equivalent call, and a reveal's scope names only its binding, not the
/// command, so a released answer would hand the value to whichever process next
/// names the binding. A change sent with a password filled in is alike: its
/// scope names only where it goes. Any grant for any other capability.
fn answers_each_time(candidate: &Candidate<'_>, request: &CapabilityRequest) -> bool {
    !is_answered_each_time(&request.capability)
        || (candidate.stored
            && candidate.grant.lifetime == GrantLifetime::OneUse
            && matches!(candidate.grant.issued_by, GrantIssuer::Approval { .. })
            && candidate.grant.held_for_operation_id.is_some()
            && candidate.grant.held_for_operation_id
                == request.operation.map(|binding| binding.operation_id))
}

/// The issuer a process's grant derived from `candidate` names: the
/// candidate's own, so the record says under whose authority the process
/// holds it, with the candidate as its parent. A candidate that was itself
/// delegated is named as the issuer, since storage holds a delegated
/// grant's issuer and parent to be one grant.
fn derived_issuer(candidate: &Candidate<'_>) -> GrantIssuer {
    match candidate.grant.issued_by {
        GrantIssuer::Delegation { .. } => GrantIssuer::Delegation {
            parent_grant_id: candidate.grant.id,
        },
        other => other,
    }
}

/// How a one-use grant answers a request, by the operation it is held for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HeldUse {
    /// Held for this request's operation: it answers, and is spent when the
    /// operation is dispatched.
    Held,
    /// Held for none: this request's operation holds it, by a conditional
    /// update another request may win.
    Hold(oath_core::ids::OperationId),
    /// Held for none, and the request is made for no operation, which has no
    /// dispatch to spend it at: spent now, as every build before did.
    SpendNow,
    /// Held for another operation: it answers nothing else.
    Elsewhere,
}

fn held_use(grant: &CapabilityGrant, request: &CapabilityRequest) -> HeldUse {
    let asking = request.operation.map(|binding| binding.operation_id);
    match (grant.held_for_operation_id, asking) {
        (Some(held), Some(asking)) if held == asking => HeldUse::Held,
        (Some(_), _) => HeldUse::Elsewhere,
        (None, Some(asking)) => HeldUse::Hold(asking),
        (None, None) => HeldUse::SpendNow,
    }
}

/// `grant` as current policy lets it answer: under an `ALLOW`, bounded by the
/// constraints of every honoured rule as well as its own.
///
/// "Authority is checked against current policy at use time", intersects every
/// term. A grant held before a rule tightened, a host grant or one an earlier
/// rule minted, otherwise answers with only the bounds it was issued with, and
/// the same request would be refused or allowed depending on nothing but
/// whether a grant predated the rule.
fn under(grant: &CapabilityGrant, verdict: &PolicyVerdict) -> CapabilityGrant {
    let mut bounded = grant.clone();
    if let PolicyVerdict::Allow { constraints, .. } = verdict {
        bounded.constraints = grant.constraints.intersect(*constraints);
    }
    bounded
}

/// Whether a grant may answer at all under `verdict`.
fn eligible(grant: &CapabilityGrant, verdict: &PolicyVerdict) -> bool {
    let policy_minted = grant.lifetime == GrantLifetime::PersistentPolicyDerived;
    match verdict {
        PolicyVerdict::Deny { .. } => false,
        PolicyVerdict::RequireApproval { .. } => {
            matches!(grant.issued_by, GrantIssuer::Approval { .. }) && !policy_minted
        }
        PolicyVerdict::Allow { .. } => true,
        PolicyVerdict::NoApplicableRule => !policy_minted,
    }
}

/// Attach a request's identities to an event about it.
fn attribute(builder: oath_core::event::NewEventBuilder, request: &CapabilityRequest) -> NewEvent {
    let builder = builder
        .principal(request.principal_id)
        .task(request.task_id)
        .agent(request.agent_id);
    // A refusal of an operation is caused by the event that requested it:
    // causation is stated, never inferred from order.
    let builder = match request.operation {
        Some(operation) => builder.caused_by(operation.requested_by),
        None => builder,
    };
    let builder = match request.session_id {
        Some(session_id) => builder.session(session_id),
        None => builder,
    };
    match request.workspace_id {
        Some(workspace_id) => builder.workspace(workspace_id),
        None => builder,
    }
    .build()
}

impl PolicyBroker {
    /// The approval a person denied for this capability and resource
    /// anywhere in this task's tree, the most recent if there are several:
    /// suppression is keyed by the tree's root task, so neither a child nor
    /// its parent is asked again what a person refused the other.
    fn denied_before(
        &self,
        request: &CapabilityRequest,
    ) -> Result<Option<ApprovalRequestId>, StoreError> {
        let reader = self.db.reader()?;
        // A view's files are its root's: a person who refused the parent a
        // read of the workspace refused its child the same read of a view of
        // it.
        let resource = crate::denial::root_scope(&self.db, &request.resource_scope)?;
        let mut denied = Vec::new();
        for task_id in crate::denial::task_tree(&self.db, request.task_id)? {
            for a in approval::list_for_task(&reader, task_id)? {
                if a.status == ApprovalStatus::Resolved
                    && a.resolution == Some(ApprovalResolution::Denied)
                    && a.capability == request.capability
                    && crate::denial::root_scope(&self.db, &a.resource_scope)? == resource
                {
                    denied.push(a);
                }
            }
        }
        Ok(denied
            .into_iter()
            .max_by_key(|a| a.created_at)
            .map(|a| a.id))
    }

    /// Record an `APPROVAL_REQUIRED` answer (`capability.approval_required`).
    ///
    /// A record that fails to commit does not change the answer: the request
    /// still needs an approval whether or not the ledger heard about it.
    fn asked(&self, request: &CapabilityRequest, rule_id: PolicyRuleId) {
        let event = attribute(
            NewEvent::builder(
                StreamRef::task(request.task_id),
                self.clock.now(),
                DomainEvent::CapabilityApprovalRequired(CapabilityApprovalRequired {
                    agent_id: request.agent_id,
                    task_id: request.task_id,
                    capability: request.capability.clone(),
                    resource_scope: request.resource_scope.clone(),
                    rule_id,
                    operation_id: request.operation.map(|o| o.operation_id),
                }),
            ),
            request,
        );
        if let Err(error) = self.writer.commit(event, Vec::new()) {
            tracing::warn!(%error, "could not record capability.approval_required");
        }
    }

    /// Record a `DENIED` answer (`capability.denied`), and, for a policy
    /// denial, the constraint it establishes.
    ///
    /// A store that could not be read cannot be written either, so a
    /// `STORE_UNAVAILABLE` denial is not recorded; it is still a denial. A
    /// person's earlier denial already established its constraint, so a
    /// suppressed repeat records the event and nothing more.
    fn refused(&self, request: &CapabilityRequest, reason: &DenialReason) {
        if *reason == DenialReason::StoreUnavailable {
            return;
        }
        let event_id: EventId = self.writer.ids().next();
        let mut mutations = Vec::new();
        if let DenialReason::PolicyDenied { rule_id } = reason {
            match already_constrained(
                &self.db,
                &self.events,
                request.task_id,
                &request.capability,
                &request.resource_scope,
            ) {
                Ok(true) => {}
                Ok(false) => mutations.push(StateMutation::InsertTaskConstraint(Box::new(
                    constraint_for(
                        self.writer.ids().next(),
                        request.task_id,
                        event_id,
                        EvidenceAuthority::ToolDirectObservation,
                        format!(
                            "{} on {} is denied by policy rule {rule_id}. {NOT_ANOTHER_WAY}",
                            request.capability,
                            describe_resource(&request.resource_scope),
                        ),
                        self.clock.now(),
                    ),
                ))),
                Err(error) => {
                    tracing::warn!(%error, "could not check for an existing denial constraint");
                }
            }
        }
        let event = attribute(
            NewEvent::builder(
                StreamRef::task(request.task_id),
                self.clock.now(),
                DomainEvent::CapabilityDenied(CapabilityDenied {
                    agent_id: request.agent_id,
                    task_id: request.task_id,
                    capability: request.capability.clone(),
                    resource_scope: request.resource_scope.clone(),
                    reason: reason.clone(),
                    operation_id: request.operation.map(|o| o.operation_id),
                }),
            )
            .id(event_id),
            request,
        );
        if let Err(error) = self.writer.commit(event, mutations) {
            tracing::warn!(%error, "could not record capability.denied");
        }
    }
}

impl PolicyBroker {
    /// Whether a grant held now answers `request` without being spent.
    ///
    /// The same questions [`PolicyBroker::decide`] asks, in the same order,
    /// with every effect removed: no spending, no minting, no event. A store
    /// that cannot be read holds nothing.
    fn standing(&self, request: &CapabilityRequest) -> Result<bool, StoreError> {
        // A delegated agent holds nothing past its ceiling or its reach,
        // whatever it was minted. Nothing held answers a request on a public
        // suffix's wildcard, since no scope covers one, and with no rule to
        // mint, nothing here need refuse it first.
        let holder = crate::holder::holder_of(&self.db, request.agent_id, request.task_id)?;
        if self.above_ceiling(&holder, request)? || self.beyond_reach(&holder, request)? {
            return Ok(false);
        }
        let mut evaluation = self.policy_for(request)?;
        let constraint = crate::taint::constraining(&self.db, &self.events, request)?;
        if constraint.is_some() {
            evaluation.verdict = taint_verdict(evaluation.verdict);
        }
        let unevidenced =
            crate::publication::unevidenced(&self.db, request, self.required.as_deref())?;
        if unevidenced {
            evaluation.verdict = evidence_verdict(evaluation.verdict);
        }
        let reader = self.db.reader()?;
        if let PolicyVerdict::Deny { .. } = evaluation.verdict {
            return Ok(false);
        }
        let stored = grant_repo::list_active_for_subject(&reader, holder.subject())?;
        let now = self.clock.now();
        let host = self.host_grants.iter().map(|grant| (grant, false));
        for (grant, is_stored) in host.chain(stored.iter().map(|grant| (grant, true))) {
            let candidate = Candidate {
                grant,
                stored: is_stored,
            };
            if !(eligible(grant, &evaluation.verdict) || self.answered_above(grant, request))
                || !self.answers_constraint(&candidate, request, constraint.as_ref())
                || unevidenced
                || mismatch(
                    &under(grant, &evaluation.verdict),
                    holder.subject(),
                    request,
                    now,
                )
                .is_some()
            {
                continue;
            }
            let standing = match grant.lifetime {
                GrantLifetime::Session
                | GrantLifetime::TimeLease
                | GrantLifetime::PersistentPolicyDerived => true,
                GrantLifetime::Task => self.task_grant_is_live(grant, request).is_ok(),
                // Spent by the operation it authorizes, or bounded by one this
                // query does not name.
                _ => false,
            };
            let chain_live =
                grant.parent_grant_id.is_none() || matches!(self.chain_is_live(grant), Ok(true));
            if standing && chain_live {
                return Ok(true);
            }
        }
        Ok(false)
    }
}

impl PolicyBroker {
    /// Whether [`PolicyBroker::decide`] would authorize `request`, asking the
    /// same questions with every effect removed: a one-use grant counts as it
    /// would be spent, and an allow as it would mint, but nothing is spent,
    /// minted, asked or recorded.
    fn would_authorize(&self, request: &CapabilityRequest) -> Result<bool, StoreError> {
        // As [`Self::decide`]: refused on a public suffix's wildcard, and
        // past a delegated agent's ceiling or reach, before anything else is
        // asked.
        let holder = crate::holder::holder_of(&self.db, request.agent_id, request.task_id)?;
        if unjudged(request)
            || self.above_ceiling(&holder, request)?
            || self.beyond_reach(&holder, request)?
        {
            return Ok(false);
        }
        let mut evaluation = self.policy_for(request)?;
        let constraint = crate::taint::constraining(&self.db, &self.events, request)?;
        if is_answered_each_time(&request.capability) {
            evaluation.verdict = each_time_verdict(&request.capability, evaluation.verdict);
        } else if constraint.is_some() {
            evaluation.verdict = taint_verdict(evaluation.verdict);
        }
        let unevidenced =
            crate::publication::unevidenced(&self.db, request, self.required.as_deref())?;
        if unevidenced {
            evaluation.verdict = evidence_verdict(evaluation.verdict);
        }
        let reader = self.db.reader()?;
        if let PolicyVerdict::Deny { .. } = evaluation.verdict {
            return Ok(false);
        }
        let stored = grant_repo::list_active_for_subject(&reader, holder.subject())?;
        let now = self.clock.now();
        let host = self.host_grants.iter().map(|grant| (grant, false));
        for (grant, is_stored) in host.chain(stored.iter().map(|grant| (grant, true))) {
            let candidate = Candidate {
                grant,
                stored: is_stored,
            };
            if !(eligible(grant, &evaluation.verdict) || self.answered_above(grant, request))
                || !answers_each_time(&candidate, request)
                || !answers_a_search(&candidate, request)
                || !self.answers_constraint(&candidate, request, constraint.as_ref())
                || unevidenced
                || mismatch(
                    &under(grant, &evaluation.verdict),
                    holder.subject(),
                    request,
                    now,
                )
                .is_some()
            {
                continue;
            }
            if grant.parent_grant_id.is_some() && !matches!(self.chain_is_live(grant), Ok(true)) {
                continue;
            }
            let usable = match grant.lifetime {
                GrantLifetime::Session
                | GrantLifetime::TimeLease
                | GrantLifetime::PersistentPolicyDerived => true,
                GrantLifetime::Task => self.task_grant_is_live(grant, request).is_ok(),
                GrantLifetime::OneUse if is_stored => {
                    (!matches!(grant.issued_by, GrantIssuer::Approval { .. })
                        || self.task_grant_is_live(grant, request).is_ok())
                        && held_use(grant, request) != HeldUse::Elsewhere
                }
                _ => false,
            };
            if usable {
                return Ok(true);
            }
        }
        Ok(matches!(evaluation.verdict, PolicyVerdict::Allow { .. }))
    }
}

/// [`PolicyBroker::denied_places`].
struct DeniedByPolicy {
    broker: PolicyBroker,
    context: crate::capability::CapabilityContext,
}

impl crate::egress::DeniedPlaces for DeniedByPolicy {
    fn denies(
        &self,
        requested: &oath_core::egress::NetworkDestination,
        address: std::net::IpAddr,
    ) -> bool {
        use oath_core::egress::{AddressRange, NetworkDestination};
        let address = oath_core::address::canonical(address);
        let capability = if oath_core::address::on_own_network(address) {
            "network.lan"
        } else {
            "network.connect"
        };
        let capability: Capability = capability
            .parse()
            .expect("a built-in capability name is valid");
        let prefix = if address.is_ipv4() { 32 } else { 128 };
        let Ok(range) = AddressRange::new(address, prefix) else {
            return true;
        };
        let port = requested.port();
        // What a rule denies by name may be at any address, so one asked for by its address alone is
        // denied where there is such a rule: by the name it is judged.
        if matches!(requested, NetworkDestination::AddressRange { .. })
            && self.broker.denies_a_name(&self.context, &capability, port)
        {
            return true;
        }
        [
            requested.clone(),
            NetworkDestination::AddressRange { range, port },
        ]
        .into_iter()
        .any(|place| {
            let scope = oath_core::capability::ResourceScope::Network {
                destinations: vec![place],
            };
            self.broker.denies(&self.context, capability.clone(), scope)
        })
    }
}

impl CapabilityBroker for PolicyBroker {
    fn preview(&self, request: &CapabilityRequest) -> Option<bool> {
        if !self.supported.contains(&request.capability)
            || (is_process_only(&request.capability) && request.process.is_none())
        {
            return Some(false);
        }
        // A store that cannot be read would refuse; say so.
        Some(self.would_authorize(request).unwrap_or(false))
    }

    fn holds(&self, request: &CapabilityRequest) -> bool {
        // A process holds what it names, for its own operation, and nothing
        // standing: no view is derived from these.
        if !self.supported.contains(&request.capability) || is_process_only(&request.capability) {
            return false;
        }
        self.standing(request).unwrap_or_else(|error| {
            tracing::warn!(%error, capability = %request.capability,
                "authority state unavailable; holding nothing");
            false
        })
    }

    fn authorize(&self, request: &CapabilityRequest) -> AuthorizationDecision {
        if !self.supported.contains(&request.capability) {
            return AuthorizationDecision::Unsupported;
        }
        // No agent holds a process's own capabilities: asked for no
        // process, there is nothing that could hold what would be minted.
        if is_process_only(&request.capability) && request.process.is_none() {
            return AuthorizationDecision::Unsupported;
        }
        let decision = match self.decide(request) {
            Ok(decision) => decision,
            Err(error) => {
                tracing::warn!(%error, capability = %request.capability,
                    "authority state unavailable; refusing");
                AuthorizationDecision::Denied {
                    reason: DenialReason::StoreUnavailable,
                }
            }
        };
        if let AuthorizationDecision::Denied { reason } = &decision {
            self.refused(request, reason);
        }
        decision
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Whatever a rule says, an agent's publish of a pass without evidence is
    // the evidence rule's question; a denial stands, and nothing applying stays
    // nothing.
    #[test]
    fn an_unevidenced_publish_that_would_be_allowed_or_asked_is_the_evidence_rules_question() {
        let rule_id = PolicyRuleId::generate();
        let asked = PolicyVerdict::RequireApproval {
            rule_id: BUILT_IN_EVIDENCE_RULE,
        };
        assert_eq!(
            evidence_verdict(PolicyVerdict::Allow {
                rule_id,
                constraints: GrantConstraints::default(),
            }),
            asked
        );
        assert_eq!(
            evidence_verdict(PolicyVerdict::RequireApproval { rule_id }),
            asked
        );
        assert_eq!(
            evidence_verdict(PolicyVerdict::Deny { rule_id }),
            PolicyVerdict::Deny { rule_id }
        );
        assert_eq!(
            evidence_verdict(PolicyVerdict::NoApplicableRule),
            PolicyVerdict::NoApplicableRule
        );
    }

    // Whatever a rule says, a reveal that would have been allowed is a
    // question; a denial stands.
    #[test]
    fn a_reveal_that_would_be_allowed_is_asked_and_a_denial_stands() {
        let rule_id = PolicyRuleId::generate();
        assert_eq!(
            each_time_verdict(
                &"secrets.reveal".parse().unwrap(),
                PolicyVerdict::Allow {
                    rule_id,
                    constraints: GrantConstraints::default(),
                }
            ),
            PolicyVerdict::RequireApproval {
                rule_id: BUILT_IN_REVEAL_RULE
            }
        );
        let send = "browser.send_secret".parse().unwrap();
        assert_eq!(
            each_time_verdict(
                &send,
                PolicyVerdict::Allow {
                    rule_id,
                    constraints: GrantConstraints::default(),
                }
            ),
            PolicyVerdict::RequireApproval {
                rule_id: BUILT_IN_SEND_SECRET_RULE
            }
        );
        assert_eq!(
            each_time_verdict(&send, PolicyVerdict::Deny { rule_id }),
            PolicyVerdict::Deny { rule_id }
        );
        assert_eq!(
            each_time_verdict(&send, PolicyVerdict::RequireApproval { rule_id }),
            PolicyVerdict::RequireApproval { rule_id }
        );
    }
}

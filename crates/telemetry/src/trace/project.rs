//! Canonical records in, a bundle out; and a stored bundle re-viewed at read time.
//!
//! Pure functions over records the caller has already read. Nothing here opens a
//! store, so nothing here can append to one: exporters to be read-only against
//! production records, and a function that is handed values cannot be anything
//! else.

use std::collections::{BTreeMap, BTreeSet};

use oath_core::artifact::ArtifactRef;
use oath_core::context::{CandidateCoverage, ContextManifest};
use oath_core::event::{ContentRef, DomainEvent, EventEnvelope, GlobalSeq};
use oath_core::ids::{
    ArtifactId, ContextManifestId, EventId, OperationId, PrincipalId, SessionId, TaskId, TurnId,
};
use oath_core::sensitivity::Sensitivity;
use oath_core::time::Timestamp;

use super::access::TraceAccess;
use super::bundle::{
    AccessRecord, ActivityTrace, ArtifactEvidence, ArtifactState, AuthorityDecisionTrace,
    AuthorityTrace, AuthorizationTrace, BundleSource, Completeness, ContentHandle, ContentLocator,
    ContextTrace, EXPORT_POLICY_VERSION, Environment, EventIndexEntry, Evidence, ExcludedTrace,
    Gap, InferenceTrace, InvocationTrace, ManifestTrace, Metric, OutcomeTrace, REDACTION_VERSION,
    RedactionCategory, RedactionCount, RouteTrace, SelectedTrace, SourceIntegrity,
    TRACE_BUNDLE_FORMAT_VERSION, TRACE_PROJECTION_VERSION, ToolCallTrace, ToolOutcomeTrace,
    TraceBundle, TraceBundleId, TurnTrace, Unavailability, UsageTrace,
};

/// An artifact as the loader found it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SourceArtifact {
    /// Its catalogued digest, if it is still catalogued.
    pub digest: Option<String>,
    /// Its catalogued classification, if it is still catalogued.
    pub sensitivity: Option<Sensitivity>,
    /// Whether its bytes were present and matched.
    pub state: ArtifactState,
}

/// Everything a projection reads, gathered by a loader beforehand.
///
/// The loader is host code with ordinary read access to the store; what it
/// gathers is unfiltered, and [`project`] is where access decides what of it a
/// bundle may carry.
#[derive(Debug, Clone)]
pub struct SourceRecords {
    /// The session's owner.
    pub owner: PrincipalId,
    /// The session.
    pub session_id: SessionId,
    /// The task.
    pub task_id: TaskId,
    /// The ledger position the read stopped at.
    pub high_water: GlobalSeq,
    /// The session's events up to `high_water`, in committed order.
    pub events: Vec<EventEnvelope>,
    /// A digest over `events` as read.
    pub event_digest: String,
    /// Every manifest a `context.compiled` event names that could be read.
    pub manifests: BTreeMap<ContextManifestId, ContextManifest>,
    /// Every artifact the events reference.
    pub artifacts: BTreeMap<ArtifactId, SourceArtifact>,
    /// A digest of each tool call's arguments, computed with the store's
    /// content digest so the same arguments fingerprint the same way whether
    /// they were inline or externalized.
    pub argument_fingerprints: BTreeMap<OperationId, String>,
}

/// `text` as a bundle carries it out of the host: every match of the secret
/// gate's patterns replaced, at every visibility, `FULL` included
/// (`oath_core::secret::redact`). A bundle's text is an operation's failure, a
/// fragment's source and the reasons a fragment was selected or excluded;
/// content is read live, through the same redaction.
fn exported(text: &str) -> String {
    oath_core::secret::redact(text).into_owned()
}

/// The caller may not discover this trace.
///
/// One variant, no detail: an undiscoverable trace must look the same as one
/// that does not exist, including in error text.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("no such trace")]
pub struct NotDiscoverable;

/// Project `records` into a bundle for `access`.
///
/// # Errors
///
/// Returns [`NotDiscoverable`] when `access` may not see the session at all.
pub fn project(
    records: &SourceRecords,
    access: &TraceAccess,
    created_at: Timestamp,
) -> Result<TraceBundle, NotDiscoverable> {
    if !access.may_discover(records.owner, records.session_id) {
        return Err(NotDiscoverable);
    }

    let mut p = Projection::new(records);
    for envelope in &records.events {
        p.event(envelope);
    }
    let mut bundle = p.finish(created_at, access);
    apply_access(&mut bundle, access);
    Ok(bundle)
}

impl TraceBundle {
    /// This bundle as `access` may see it now.
    ///
    /// Access is enforced at query and content-read time, not only at export.
    /// The reader sees the stricter of the level the bundle was produced at and
    /// its own, and a field withheld at export stays withheld however privileged
    /// the reader, because the bundle does not hold its value.
    ///
    /// # Errors
    ///
    /// Returns [`NotDiscoverable`] when `access` may not see the session,
    /// with `owner` being the session's owner as the store reports it now.
    pub fn view(&self, access: &TraceAccess, owner: PrincipalId) -> Result<Self, NotDiscoverable> {
        if !access.may_discover(owner, self.source.session_id) {
            return Err(NotDiscoverable);
        }
        let effective = access.attenuate(self.access.visibility, None);
        let mut out = self.clone();
        out.access.principal_id = access.principal_id();
        out.access.visibility = effective.visibility();
        let before = recount(self);
        apply_access(&mut out, &effective);
        // The body digest covers what this reader may not see. Shown only to
        // a reader who sees the body exactly as it was written.
        if recount(&out) != before || effective.visibility() != self.access.visibility {
            withhold(
                &mut out.body_digest,
                false,
                RedactionCategory::ContentDigest,
            );
            out.access.redaction_report = recount(&out);
            out.access.content_completeness = Completeness::Partial;
        }
        Ok(out)
    }

    /// The form an identity is derived from: this bundle as a metadata-only
    /// reader would see it, with no identity and no body digest.
    ///
    /// Everything left is metadata every discovering reader already sees, so
    /// an identity derived from it lets nobody confirm a guess about anything
    /// withheld.
    #[must_use]
    pub fn identity_form(&self) -> Self {
        let mut form = self.unsealed();
        let metadata = TraceAccess::new(self.access.principal_id);
        form.access.visibility = metadata.visibility();
        apply_access(&mut form, &metadata);
        form
    }

    /// Drop everything derived from events no longer in the ledger.
    ///
    /// The design lets a user purge history, an export is not an exemption: what
    /// a removed event said must stop being shown. Records derived from it are
    /// removed rather than kept as stale copies, the usage totals become
    /// [`Metric::Unknown`] because they can no longer be re-derived, and a
    /// [`Gap::SourceEventsRemoved`] records that something was taken, without
    /// saying what.
    pub fn retain_events(&mut self, present: &BTreeSet<EventId>) {
        let before = self.events.len();
        self.events.retain(|e| present.contains(&e.event_id));
        let removed = before - self.events.len();
        if removed == 0 {
            return;
        }
        let keep = |id: &EventId| present.contains(id);

        self.inference.routes.retain(|r| keep(&r.event_id));
        self.inference
            .invocations
            .retain(|i| keep(&i.started_event_id));
        for invocation in &mut self.inference.invocations {
            if invocation.completed_event_id.is_some_and(|id| !keep(&id)) {
                invocation.completed_event_id = None;
                invocation.finish_reason = None;
                invocation.input_tokens = Metric::Unknown;
                invocation.output_tokens = Metric::Unknown;
                invocation.cost_micros = Metric::Unknown;
                invocation.ordinary_cost_micros = None;
                invocation.provider_reported = None;
            }
        }
        self.context.manifests.retain(|m| keep(&m.event_id));
        self.activity.tool_calls.retain(|c| {
            keep(&c.requested_event_id)
                && match &c.outcome {
                    ToolOutcomeTrace::Completed { event_id, .. }
                    | ToolOutcomeTrace::Failed { event_id, .. } => keep(event_id),
                    ToolOutcomeTrace::Unsettled => true,
                }
        });
        self.activity.authority.retain(|a| keep(&a.event_id));
        self.outcome.turns.retain(|t| {
            keep(&t.started_event_id) && t.completed_event_id.is_none_or(|id| keep(&id))
        });
        for turn in &mut self.outcome.turns {
            if turn
                .assistant_message
                .as_ref()
                .is_some_and(|h| !keep(&h.event_id))
            {
                turn.assistant_message = None;
            }
        }
        self.outcome.final_task_status = None;
        self.usage = UsageTrace {
            input_tokens: Metric::Unknown,
            output_tokens: Metric::Unknown,
            cost_micros: Metric::Unknown,
            ordinary_cost_micros: None,
            tokens_estimated: self.usage.tokens_estimated,
            model_calls: Metric::Unknown,
            tool_calls: Metric::Unknown,
            tool_errors: Metric::Unknown,
            retries: Metric::Unknown,
            wall_time_millis: Metric::Unknown,
        };
        self.source_integrity.gaps.push(Gap::SourceEventsRemoved {
            count: u32::try_from(removed).unwrap_or(u32::MAX),
        });
        self.access.content_completeness = Completeness::Partial;
    }

    /// Candidates that were in a compilation's candidate set and left out.
    ///
    /// Example query, "retrieved candidate but omitted from context", over what
    /// this view may see. An exclusion whose source is withheld or was never
    /// recorded is counted in `unresolved` rather than listed, so the query
    /// neither reveals a redacted source nor pretends it was not there.
    #[must_use]
    pub fn omitted_candidates(&self) -> OmittedCandidates<'_> {
        let mut found = Vec::new();
        let mut unresolved = 0u32;
        for manifest in &self.context.manifests {
            for excluded in &manifest.excluded {
                match excluded.source.present() {
                    Some(source) => found.push(OmittedCandidate {
                        manifest_id: manifest.manifest_id,
                        turn_id: manifest.turn_id,
                        source,
                        reason: &excluded.reason,
                    }),
                    None => unresolved += 1,
                }
            }
        }
        OmittedCandidates { found, unresolved }
    }
}

/// The answer to [`TraceBundle::omitted_candidates`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OmittedCandidates<'a> {
    /// Exclusions whose source this view may see.
    pub found: Vec<OmittedCandidate<'a>>,
    /// Exclusions that exist and whose source this view may not see, or that
    /// never recorded one.
    pub unresolved: u32,
}

/// One candidate left out of a compilation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OmittedCandidate<'a> {
    /// The manifest.
    pub manifest_id: ContextManifestId,
    /// The turn; absent for a host workload's compilation.
    pub turn_id: Option<TurnId>,
    /// What was dropped.
    pub source: &'a str,
    /// Why, as this view may see it.
    pub reason: &'a Evidence<String>,
}

// --------------------------------------------------------------------------------
// Redaction
// --------------------------------------------------------------------------------

/// A denial's kind, without its detail.
fn denial_kind(reason: &oath_core::capability::DenialReason) -> &'static str {
    use oath_core::capability::DenialReason as R;
    match reason {
        R::NoMatchingGrant => "NO_MATCHING_GRANT",
        R::PolicyDenied { .. } => "POLICY_DENIED",
        R::ApprovalDenied { .. } => "APPROVAL_DENIED",
        R::UnenforceableConstraint { .. } => "UNENFORCEABLE_CONSTRAINT",
        R::AboveProfileCeiling => "ABOVE_PROFILE_CEILING",
        R::NotDelegable => "NOT_DELEGABLE",
        R::StoreUnavailable => "STORE_UNAVAILABLE",
        R::EnforcementNotImplemented => "ENFORCEMENT_NOT_IMPLEMENTED",
    }
}

fn withhold<T>(field: &mut Evidence<T>, may: bool, category: RedactionCategory) {
    if !may && matches!(field, Evidence::Present(_)) {
        *field = Evidence::Redacted(category);
    }
}

/// Withhold every content field `access` may not read, then recount.
///
/// Redaction is decided by each record's classification, never by its value,
/// so a caller cannot talk its way into content by inspecting it first (the
/// same rule as [`crate::redact`]).
fn apply_access(bundle: &mut TraceBundle, access: &TraceAccess) {
    for manifest in &mut bundle.context.manifests {
        let may = access.may_read(manifest.sensitivity);
        for selected in &mut manifest.selected {
            withhold(&mut selected.source, may, RedactionCategory::SourceRef);
            withhold(&mut selected.reason, may, RedactionCategory::CompilerReason);
        }
        for excluded in &mut manifest.excluded {
            withhold(&mut excluded.source, may, RedactionCategory::SourceRef);
            withhold(&mut excluded.reason, may, RedactionCategory::CompilerReason);
        }
    }
    for handle in bundle_handles_mut(bundle) {
        if let ContentLocator::Artifact { digest, .. } = &mut handle.locator {
            withhold(
                digest,
                access.may_read(handle.sensitivity),
                RedactionCategory::ContentDigest,
            );
        }
    }
    for artifact in &mut bundle.source_integrity.artifacts {
        withhold(
            &mut artifact.digest,
            access.may_read(artifact.sensitivity),
            RedactionCategory::ContentDigest,
        );
    }
    let event_sensitivity = bundle.source_integrity.event_sensitivity;
    withhold(
        &mut bundle.source_integrity.event_digest,
        access.may_read(event_sensitivity),
        RedactionCategory::ContentDigest,
    );
    for call in &mut bundle.activity.tool_calls {
        withhold(
            &mut call.arguments_fingerprint,
            access.may_read(call.sensitivity),
            RedactionCategory::ArgumentsFingerprint,
        );
        if let ToolOutcomeTrace::Failed {
            sensitivity, error, ..
        } = &mut call.outcome
        {
            withhold(
                error,
                access.may_read(*sensitivity),
                RedactionCategory::ErrorText,
            );
        }
    }
    for authority in &mut bundle.activity.authority {
        let may = access.may_read(authority.sensitivity);
        match &mut authority.decision {
            AuthorityDecisionTrace::Denied {
                resource, reason, ..
            } => {
                withhold(resource, may, RedactionCategory::ResourceScope);
                withhold(reason, may, RedactionCategory::DenialDetail);
            }
            AuthorityDecisionTrace::ApprovalRequired { resource, .. } => {
                withhold(resource, may, RedactionCategory::ResourceScope);
            }
            _ => {}
        }
    }
    bundle.access.redaction_report = recount(bundle);
    bundle.access.content_completeness =
        if bundle.access.redaction_report.is_empty() && bundle.source_integrity.gaps.is_empty() {
            Completeness::Complete
        } else {
            Completeness::Partial
        };
}

/// Every content handle, mutably.
fn bundle_handles_mut(bundle: &mut TraceBundle) -> Vec<&mut ContentHandle> {
    let mut out = Vec::new();
    for call in &mut bundle.activity.tool_calls {
        out.push(&mut call.arguments);
        if let ToolOutcomeTrace::Completed { observation, .. } = &mut call.outcome {
            out.push(observation);
        }
    }
    for turn in &mut bundle.outcome.turns {
        if let Some(message) = &mut turn.assistant_message {
            out.push(message);
        }
    }
    out
}

/// Count every withheld field by category. Categories and counts only.
fn recount(bundle: &TraceBundle) -> Vec<RedactionCount> {
    let mut counts: BTreeMap<RedactionCategory, u32> = BTreeMap::new();
    let mut note = |category: Option<RedactionCategory>| {
        if let Some(category) = category {
            *counts.entry(category).or_default() += 1;
        }
    };
    fn category<T>(field: &Evidence<T>) -> Option<RedactionCategory> {
        match field {
            Evidence::Redacted(category) => Some(*category),
            Evidence::Present(_) | Evidence::Unavailable(_) => None,
        }
    }
    for manifest in &bundle.context.manifests {
        for s in &manifest.selected {
            note(category(&s.source));
            note(category(&s.reason));
        }
        for e in &manifest.excluded {
            note(category(&e.source));
            note(category(&e.reason));
        }
    }
    for call in &bundle.activity.tool_calls {
        for handle in std::iter::once(&call.arguments).chain(match &call.outcome {
            ToolOutcomeTrace::Completed { observation, .. } => Some(observation),
            _ => None,
        }) {
            if let ContentLocator::Artifact { digest, .. } = &handle.locator {
                note(category(digest));
            }
        }
    }
    for turn in &bundle.outcome.turns {
        if let Some(ContentHandle {
            locator: ContentLocator::Artifact { digest, .. },
            ..
        }) = &turn.assistant_message
        {
            note(category(digest));
        }
    }
    for artifact in &bundle.source_integrity.artifacts {
        note(category(&artifact.digest));
    }
    note(category(&bundle.source_integrity.event_digest));
    note(category(&bundle.body_digest));
    for call in &bundle.activity.tool_calls {
        note(category(&call.arguments_fingerprint));
        if let ToolOutcomeTrace::Failed { error, .. } = &call.outcome {
            note(category(error));
        }
    }
    for authority in &bundle.activity.authority {
        match &authority.decision {
            AuthorityDecisionTrace::Denied {
                resource, reason, ..
            } => {
                note(category(resource));
                note(category(reason));
            }
            AuthorityDecisionTrace::ApprovalRequired { resource, .. } => {
                note(category(resource));
            }
            _ => {}
        }
    }
    counts
        .into_iter()
        .map(|(category, count)| RedactionCount { category, count })
        .collect()
}

// --------------------------------------------------------------------------------
// The projection proper
// --------------------------------------------------------------------------------

struct Projection<'a> {
    records: &'a SourceRecords,
    events: Vec<EventIndexEntry>,
    agent_ids: Vec<oath_core::ids::AgentId>,
    workspace_ids: Vec<oath_core::ids::WorkspaceId>,
    turn_ids: Vec<TurnId>,
    inference: InferenceTrace,
    context: ContextTrace,
    activity: ActivityTrace,
    outcome: OutcomeTrace,
    gaps: Vec<Gap>,
    referenced_artifacts: BTreeSet<ArtifactId>,
    first_turn_start: Option<Timestamp>,
    last_turn_end: Option<Timestamp>,
    started: BTreeSet<OperationId>,
}

impl<'a> Projection<'a> {
    fn new(records: &'a SourceRecords) -> Self {
        Self {
            records,
            events: Vec::new(),
            agent_ids: Vec::new(),
            workspace_ids: Vec::new(),
            turn_ids: Vec::new(),
            inference: InferenceTrace::default(),
            context: ContextTrace::default(),
            activity: ActivityTrace::default(),
            outcome: OutcomeTrace::default(),
            gaps: Vec::new(),
            referenced_artifacts: BTreeSet::new(),
            first_turn_start: None,
            last_turn_end: None,
            started: BTreeSet::new(),
        }
    }

    fn handle(&mut self, envelope: &EventEnvelope, content: &ContentRef) -> ContentHandle {
        match content {
            ContentRef::Artifact { artifact_id, .. } => {
                self.referenced_artifacts.insert(*artifact_id);
                let known = self.records.artifacts.get(artifact_id);
                let sensitivity = known
                    .and_then(|a| a.sensitivity)
                    .map_or(envelope.sensitivity, |s| envelope.sensitivity.inherit(s));
                ContentHandle {
                    event_id: envelope.id,
                    locator: ContentLocator::Artifact {
                        artifact_id: *artifact_id,
                        digest: known.and_then(|a| a.digest.clone()).map_or(
                            Evidence::Unavailable(Unavailability::NotRecorded),
                            Evidence::Present,
                        ),
                    },
                    sensitivity,
                }
            }
            ContentRef::Inline { .. } => ContentHandle {
                event_id: envelope.id,
                locator: ContentLocator::Inline,
                sensitivity: envelope.sensitivity,
            },
        }
    }

    fn tool_call_mut(&mut self, operation_id: OperationId) -> Option<&mut ToolCallTrace> {
        self.activity
            .tool_calls
            .iter_mut()
            .find(|c| c.operation_id == operation_id)
    }

    fn authority(
        &mut self,
        envelope: &EventEnvelope,
        operation_id: Option<OperationId>,
        decision: AuthorityDecisionTrace,
    ) {
        self.activity.authority.push(AuthorityTrace {
            event_id: envelope.id,
            operation_id,
            sensitivity: envelope.sensitivity,
            decision,
        });
    }

    fn event(&mut self, envelope: &EventEnvelope) {
        self.events.push(EventIndexEntry {
            event_id: envelope.id,
            global_seq: envelope.global_seq,
            event_type: envelope.event_type.clone(),
            turn_id: envelope.turn_id,
            causation_id: envelope.causation_id,
            sensitivity: envelope.sensitivity,
        });
        if let Some(agent_id) = envelope.agent_id
            && !self.agent_ids.contains(&agent_id)
        {
            self.agent_ids.push(agent_id);
        }
        if let Some(workspace_id) = envelope.workspace_id
            && !self.workspace_ids.contains(&workspace_id)
        {
            self.workspace_ids.push(workspace_id);
        }
        for ArtifactRef { artifact_id, .. } in &envelope.artifact_refs {
            self.referenced_artifacts.insert(*artifact_id);
        }

        match &envelope.payload {
            DomainEvent::TurnStarted(started) => {
                self.turn_ids.push(started.turn_id);
                self.first_turn_start.get_or_insert(envelope.occurred_at);
                self.outcome.turns.push(TurnTrace {
                    turn_id: started.turn_id,
                    started_event_id: envelope.id,
                    completed_event_id: None,
                    status: None,
                    outcome: None,
                    assistant_message: None,
                });
            }
            DomainEvent::TurnCompleted(completed) => {
                self.last_turn_end = Some(envelope.occurred_at);
                if let Some(turn) = self
                    .outcome
                    .turns
                    .iter_mut()
                    .find(|t| t.turn_id == completed.turn_id)
                {
                    turn.completed_event_id = Some(envelope.id);
                    turn.status = Some(completed.status);
                    turn.outcome = Some(completed.outcome);
                }
            }
            DomainEvent::AssistantMessageCompleted(message) => {
                let handle = self.handle(envelope, &message.content);
                if let Some(turn) = envelope
                    .turn_id
                    .and_then(|id| self.outcome.turns.iter_mut().find(|t| t.turn_id == id))
                {
                    turn.assistant_message = Some(handle);
                }
            }
            DomainEvent::TaskStateUpdated(updated) if updated.task_id == self.records.task_id => {
                self.outcome.final_task_status = Some(updated.status);
            }
            DomainEvent::ContextDemandPlanned(planned) => {
                self.context.demand_ids.push(planned.context_demand_id);
            }
            DomainEvent::RouteSelected(route) => self.inference.routes.push(RouteTrace {
                route_decision_id: route.route_decision_id,
                event_id: envelope.id,
                model_id: route.selected_model_id,
                deployment_id: route.selected_deployment_id,
                reasoning_effort: route.reasoning_effort,
            }),
            DomainEvent::ContextCompiled(compiled) => {
                match self.records.manifests.get(&compiled.context_manifest_id) {
                    Some(manifest) => self.manifest(envelope, manifest),
                    None => self.gaps.push(Gap::ManifestMissing {
                        manifest_id: compiled.context_manifest_id,
                    }),
                }
            }
            DomainEvent::InferenceInvocationStarted(started) => {
                self.inference.invocations.push(InvocationTrace {
                    invocation_id: started.invocation_id,
                    route_decision_id: started.route_decision_id,
                    context_manifest_id: started.context_manifest_id,
                    turn_id: envelope.turn_id,
                    started_event_id: envelope.id,
                    completed_event_id: None,
                    finish_reason: None,
                    input_tokens: Metric::Unknown,
                    output_tokens: Metric::Unknown,
                    cost_micros: Metric::Unknown,
                    provider_reported: None,
                    attempt_index: started.attempt_index,
                    retry_of_invocation_id: started.retry_of_invocation_id,
                    continues_invocation_id: started.continues_invocation_id,
                    retry_reason: started.retry_reason,
                    reasoning_carried: None,
                    ordinary_cost_micros: None,
                });
            }
            DomainEvent::InferenceInvocationCompleted(completed) => {
                if let Some(invocation) = self
                    .inference
                    .invocations
                    .iter_mut()
                    .find(|i| i.invocation_id == completed.invocation_id)
                {
                    invocation.completed_event_id = Some(envelope.id);
                    invocation.finish_reason = Some(completed.finish_reason);
                    invocation.input_tokens = Metric::Value(completed.usage.input_tokens);
                    invocation.output_tokens = Metric::Value(completed.usage.output_tokens);
                    invocation.cost_micros = completed
                        .usage
                        .cost_micros
                        .map_or(Metric::Unknown, Metric::Value);
                    let usage = &completed.usage;
                    invocation.ordinary_cost_micros =
                        (usage.cost_at_ordinary()).filter(|cost| Some(*cost) != usage.cost_micros);
                    invocation.provider_reported = Some(completed.usage.provider_reported);
                    invocation.reasoning_carried = completed.reasoning_carried;
                }
            }
            DomainEvent::ToolCallRequested(requested) => {
                let arguments = self.handle(envelope, &requested.arguments);
                let fingerprint = self
                    .records
                    .argument_fingerprints
                    .get(&requested.operation_id)
                    .cloned()
                    .map_or(
                        Evidence::Unavailable(Unavailability::NotRecorded),
                        Evidence::Present,
                    );
                self.activity.tool_calls.push(ToolCallTrace {
                    operation_id: requested.operation_id,
                    tool_name: requested.tool_name.clone(),
                    turn_id: envelope.turn_id,
                    requested_event_id: envelope.id,
                    sensitivity: envelope.sensitivity,
                    arguments,
                    arguments_fingerprint: fingerprint,
                    authorization: None,
                    outcome: ToolOutcomeTrace::Unsettled,
                });
            }
            DomainEvent::OperationAuthorized(authorized) => {
                let id = envelope.id;
                if let Some(call) = self.tool_call_mut(authorized.operation_id) {
                    call.authorization = Some(AuthorizationTrace {
                        event_id: id,
                        capabilities: authorized.capabilities.clone(),
                        grant_ids: authorized.grant_ids.clone(),
                    });
                }
            }
            DomainEvent::OperationStarted(started) => {
                self.started.insert(started.operation_id);
            }
            DomainEvent::OperationCompleted(completed) => {
                let observation = self.handle(envelope, &completed.observation);
                if let Some(call) = self.tool_call_mut(completed.operation_id) {
                    call.outcome = ToolOutcomeTrace::Completed {
                        event_id: envelope.id,
                        observation,
                    };
                }
            }
            DomainEvent::OperationFailed(_)
            | DomainEvent::OperationCancelled(_)
            | DomainEvent::OperationUnknown(_) => {
                let (operation_id, status, error) = envelope
                    .payload
                    .operation_ending()
                    .expect("an operation's ending names it");
                let id = envelope.id;
                let sensitivity = envelope.sensitivity;
                // What leaves the host carries no credential the patterns
                // know, at every visibility, `FULL` included; the ledger
                // keeps what was recorded.
                let error = exported(error);
                if let Some(call) = self.tool_call_mut(operation_id) {
                    call.outcome = ToolOutcomeTrace::Failed {
                        event_id: id,
                        sensitivity,
                        status,
                        error: Evidence::Present(error),
                    };
                }
            }
            DomainEvent::CapabilityDenied(denied) => self.authority(
                envelope,
                denied.operation_id,
                AuthorityDecisionTrace::Denied {
                    capability: denied.capability.clone(),
                    resource: Evidence::Present(denied.resource_scope.clone()),
                    reason_kind: denial_kind(&denied.reason).to_owned(),
                    reason: Evidence::Present(denied.reason.clone()),
                },
            ),
            DomainEvent::CapabilityApprovalRequired(required) => self.authority(
                envelope,
                required.operation_id,
                AuthorityDecisionTrace::ApprovalRequired {
                    capability: required.capability.clone(),
                    resource: Evidence::Present(required.resource_scope.clone()),
                },
            ),
            DomainEvent::CapabilityGrantIssued(issued) => self.authority(
                envelope,
                None,
                AuthorityDecisionTrace::GrantIssued {
                    grant_id: issued.grant_id,
                    capability: issued.capability.clone(),
                },
            ),
            DomainEvent::CapabilityGrantConsumed(consumed) => self.authority(
                envelope,
                None,
                AuthorityDecisionTrace::GrantConsumed {
                    grant_id: consumed.grant_id,
                },
            ),
            DomainEvent::CapabilityGrantRevoked(revoked) => self.authority(
                envelope,
                None,
                AuthorityDecisionTrace::GrantRevoked {
                    grant_id: revoked.grant_id,
                },
            ),
            DomainEvent::ApprovalRequested(a) => self.approval(envelope, a.approval_id),
            DomainEvent::ApprovalGranted(a) => self.approval(envelope, a.approval_id),
            DomainEvent::ApprovalDenied(a) => self.approval(envelope, a.approval_id),
            DomainEvent::ApprovalExpired(a) => self.approval(envelope, a.approval_id),
            DomainEvent::ApprovalCancelled(a) => self.approval(envelope, a.approval_id),
            _ => {}
        }
    }

    fn approval(
        &mut self,
        envelope: &EventEnvelope,
        approval_id: oath_core::ids::ApprovalRequestId,
    ) {
        self.authority(
            envelope,
            None,
            AuthorityDecisionTrace::Approval {
                approval_id,
                event_type: envelope.event_type.clone(),
            },
        );
    }

    fn manifest(&mut self, envelope: &EventEnvelope, manifest: &ContextManifest) {
        if manifest.excluded_candidates_coverage != CandidateCoverage::Complete {
            self.gaps.push(Gap::CandidateCoverageIncomplete {
                manifest_id: manifest.id,
                coverage: manifest.excluded_candidates_coverage,
            });
        }
        let unsourced = manifest
            .excluded_candidates
            .iter()
            .filter(|e| e.source_ref.is_none())
            .count();
        if unsourced > 0 {
            self.gaps.push(Gap::ExclusionSourceNotRecorded {
                manifest_id: manifest.id,
                count: u32::try_from(unsourced).unwrap_or(u32::MAX),
            });
        }
        self.context.manifests.push(ManifestTrace {
            manifest_id: manifest.id,
            event_id: envelope.id,
            turn_id: manifest.turn_id,
            sensitivity: envelope.sensitivity,
            context_limit: manifest.context_limit,
            input_budget: manifest.input_budget,
            output_reserve: manifest.output_reserve,
            coverage: manifest.excluded_candidates_coverage,
            selected: manifest
                .selected_fragments
                .iter()
                .map(|f| SelectedTrace {
                    kind: f.kind,
                    semantic_role: f.semantic_role,
                    fidelity: f.fidelity,
                    token_cost: f.token_cost,
                    source: Evidence::Present(exported(&f.source_ref)),
                    reason: Evidence::Present(exported(&f.reason)),
                })
                .collect(),
            excluded: manifest
                .excluded_candidates
                .iter()
                .map(|e| ExcludedTrace {
                    source: e.source_ref.as_deref().map_or(
                        Evidence::Unavailable(Unavailability::NotRecorded),
                        |source| Evidence::Present(exported(source)),
                    ),
                    reason: Evidence::Present(exported(&e.reason)),
                })
                .collect(),
        });
    }

    fn finish(mut self, created_at: Timestamp, access: &TraceAccess) -> TraceBundle {
        // Incompleteness a reader must not take for absence.
        for turn in &self.outcome.turns {
            if turn.completed_event_id.is_none() {
                self.gaps.push(Gap::TurnIncomplete {
                    turn_id: turn.turn_id,
                });
            }
        }
        for invocation in &self.inference.invocations {
            if invocation.completed_event_id.is_none() {
                self.gaps.push(Gap::InvocationIncomplete {
                    invocation_id: invocation.invocation_id,
                });
            }
        }
        for call in &self.activity.tool_calls {
            if call.outcome == ToolOutcomeTrace::Unsettled {
                self.gaps.push(Gap::OperationUnsettled {
                    operation_id: call.operation_id,
                });
            }
        }
        for call in &self.activity.tool_calls {
            if call.authorization.is_none() && self.started.contains(&call.operation_id) {
                self.gaps.push(Gap::AuthorizationNotRecorded {
                    operation_id: call.operation_id,
                });
            }
        }
        if self.activity.authority.iter().any(|a| {
            matches!(a.decision, AuthorityDecisionTrace::Denied { .. }) && a.operation_id.is_none()
        }) {
            self.gaps.push(Gap::DenialsNotLinkedToOperations);
        }

        let mut artifacts = Vec::new();
        for artifact_id in &self.referenced_artifacts {
            let (digest, sensitivity, state) = match self.records.artifacts.get(artifact_id) {
                Some(found) => (
                    found.digest.clone(),
                    // Unknown classification is treated as the strictest a
                    // trace may ever show, so a missing catalogue row cannot
                    // loosen what its digest is shown at.
                    found.sensitivity.unwrap_or(Sensitivity::Sensitive),
                    found.state,
                ),
                None => (None, Sensitivity::Sensitive, ArtifactState::Unavailable),
            };
            match state {
                ArtifactState::Available => {}
                ArtifactState::Unavailable => self.gaps.push(Gap::ArtifactUnavailable {
                    artifact_id: *artifact_id,
                }),
                ArtifactState::DigestMismatch => self.gaps.push(Gap::ArtifactDigestMismatch {
                    artifact_id: *artifact_id,
                }),
            }
            artifacts.push(ArtifactEvidence {
                artifact_id: *artifact_id,
                digest: digest.map_or(
                    Evidence::Unavailable(Unavailability::NotRecorded),
                    Evidence::Present,
                ),
                sensitivity,
                state,
            });
        }

        let usage = self.usage();
        let event_sensitivity = self
            .events
            .iter()
            .map(|e| e.sensitivity)
            .max()
            .unwrap_or(Sensitivity::PublicMetadata);
        TraceBundle {
            id: TraceBundleId::unsealed(),
            body_digest: Evidence::Unavailable(Unavailability::NotRecorded),
            format_version: TRACE_BUNDLE_FORMAT_VERSION,
            projection_version: TRACE_PROJECTION_VERSION,
            created_at,
            source: BundleSource {
                session_id: self.records.session_id,
                task_id: self.records.task_id,
                agent_ids: self.agent_ids,
                turn_ids: self.turn_ids,
                first_global_seq: self.events.first().map(|e| e.global_seq),
                high_water: self.records.high_water,
            },
            source_integrity: SourceIntegrity {
                event_digest: Evidence::Present(self.records.event_digest.clone()),
                event_sensitivity,
                artifacts,
                gaps: self.gaps,
            },
            access: AccessRecord {
                principal_id: access.principal_id(),
                visibility: access.visibility(),
                export_policy_version: EXPORT_POLICY_VERSION,
                redaction_version: REDACTION_VERSION,
                redaction_report: Vec::new(),
                content_completeness: Completeness::Complete,
            },
            environment: Environment {
                workspace_ids: self.workspace_ids,
            },
            inference: self.inference,
            context: self.context,
            activity: self.activity,
            outcome: self.outcome,
            usage,
            events: self.events,
        }
    }

    fn usage(&self) -> UsageTrace {
        let completed: Vec<&InvocationTrace> = self
            .inference
            .invocations
            .iter()
            .filter(|i| i.completed_event_id.is_some())
            .collect();
        let sum = |pick: fn(&InvocationTrace) -> Metric| -> Metric {
            if completed.is_empty() {
                return Metric::NotApplicable;
            }
            completed
                .iter()
                .map(|i| pick(i).value())
                .try_fold(0u64, |acc, v| v.map(|v| acc.saturating_add(v)))
                .map_or(Metric::Unknown, Metric::Value)
        };
        let count = |n: usize| Metric::Value(u64::try_from(n).unwrap_or(u64::MAX));
        let wall_time_millis = match (self.first_turn_start, self.last_turn_end) {
            (Some(start), Some(end)) => {
                let nanos = end.unix_nanos().saturating_sub(start.unix_nanos()).max(0);
                Metric::Value(u64::try_from(nanos / 1_000_000).unwrap_or(u64::MAX))
            }
            _ => Metric::Unknown,
        };
        UsageTrace {
            input_tokens: sum(|i| i.input_tokens),
            output_tokens: sum(|i| i.output_tokens),
            cost_micros: sum(|i| i.cost_micros),
            ordinary_cost_micros: (completed.iter())
                .any(|i| i.ordinary_cost_micros.is_some())
                .then(|| sum(|i| i.ordinary_cost_micros.map_or(i.cost_micros, Metric::Value)))
                .and_then(Metric::value),
            tokens_estimated: completed.iter().any(|i| i.provider_reported != Some(true)),
            model_calls: count(self.inference.invocations.len()),
            tool_calls: count(self.activity.tool_calls.len()),
            tool_errors: count(
                self.activity
                    .tool_calls
                    .iter()
                    .filter(|c| matches!(c.outcome, ToolOutcomeTrace::Failed { .. }))
                    .count(),
            ),
            // Every provider attempt is its own invocation, and a retry names
            // the attempt it retried, so this is observed. A model re-issuing a
            // failed tool call is not a retry in that sense; it is a new call,
            // counted in `tool_calls`.
            retries: count(
                self.inference
                    .invocations
                    .iter()
                    .filter(|i| i.retry_of_invocation_id.is_some())
                    .count(),
            ),
            wall_time_millis,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::redaction::TraceVisibility;
    use crate::trace::bundle::Evidence;
    use oath_core::event::{
        OperationFailed, SchemaVersion, StreamRef, StreamSeq, ToolCallRequested,
    };
    use oath_core::operation::OperationStatus;
    use oath_core::testing::DeterministicWorld;

    const ERROR_TEXT: &str = "could not read /home/someone/private.txt";

    struct Fixture {
        records: SourceRecords,
        owner: PrincipalId,
    }

    fn envelope(
        world: &DeterministicWorld,
        seq: u64,
        session_id: SessionId,
        sensitivity: Sensitivity,
        payload: DomainEvent,
    ) -> EventEnvelope {
        EventEnvelope {
            id: world.next_id(),
            global_seq: GlobalSeq::new(seq),
            stream: StreamRef::session(session_id),
            stream_seq: StreamSeq::new(seq),
            event_type: payload.event_type(),
            schema_version: SchemaVersion::new(1),
            occurred_at: Timestamp::UNIX_EPOCH,
            recorded_at: Timestamp::UNIX_EPOCH,
            principal_id: None,
            session_id: Some(session_id),
            turn_id: None,
            task_id: None,
            agent_id: None,
            workspace_id: None,
            causation_id: None,
            correlation_id: None,
            payload,
            artifact_refs: Vec::new(),
            sensitivity,
        }
    }

    /// A tool call classified NORMAL whose failure is classified SENSITIVE.
    fn fixture() -> Fixture {
        let world = DeterministicWorld::new(11);
        let owner: PrincipalId = world.next_id();
        let session_id: SessionId = world.next_id();
        let operation_id: OperationId = world.next_id();
        let requested = envelope(
            &world,
            1,
            session_id,
            Sensitivity::Normal,
            DomainEvent::ToolCallRequested(ToolCallRequested {
                operation_id,
                tool_name: "inspect.file".into(),
                arguments: ContentRef::inline("{}").unwrap(),
                place: None,
            }),
        );
        let failed = envelope(
            &world,
            2,
            session_id,
            Sensitivity::Sensitive,
            DomainEvent::OperationFailed(OperationFailed {
                operation_id,
                status: OperationStatus::Failed,
                error: ERROR_TEXT.into(),
            }),
        );
        Fixture {
            owner,
            records: SourceRecords {
                owner,
                session_id,
                task_id: world.next_id(),
                high_water: GlobalSeq::new(2),
                events: vec![requested, failed],
                event_digest: "blake3:events".into(),
                manifests: BTreeMap::new(),
                artifacts: BTreeMap::new(),
                argument_fingerprints: BTreeMap::from([(operation_id, "blake3:args".into())]),
            },
        }
    }

    fn error_of(bundle: &TraceBundle) -> &Evidence<String> {
        match &bundle.activity.tool_calls[0].outcome {
            ToolOutcomeTrace::Failed { error, .. } => error,
            other => panic!("expected a failure, got {other:?}"),
        }
    }

    fn at(f: &Fixture, visibility: TraceVisibility) -> TraceBundle {
        project(
            &f.records,
            &TraceAccess::new(f.owner).at(visibility),
            Timestamp::UNIX_EPOCH,
        )
        .unwrap()
    }

    // A bundle's invocation says how much of its turn's reasoning it carried
    // and how much its provider set aside, at every visibility, as its tokens
    // are; one that carried none says nothing of it, so a bundle written before
    // the counts reads the same.
    #[test]
    fn a_bundles_invocation_counts_the_reasoning_it_carried() {
        use oath_core::event::{InferenceInvocationCompleted, InferenceInvocationStarted};
        use oath_core::inference::{FinishReason, ReasoningCarriedCounts, Usage};
        let world = DeterministicWorld::new(13);
        let mut f = fixture();
        let session_id = f.records.session_id;
        let mut seq = 2;
        let mut call = |carried| {
            let invocation_id: oath_core::ids::InvocationId = world.next_id();
            seq += 2;
            [
                envelope(
                    &world,
                    seq - 1,
                    session_id,
                    Sensitivity::Normal,
                    DomainEvent::InferenceInvocationStarted(InferenceInvocationStarted {
                        invocation_id,
                        route_decision_id: world.next_id(),
                        context_manifest_id: world.next_id(),
                        attempt_index: 1,
                        retry_of_invocation_id: None,
                        continues_invocation_id: None,
                        retry_reason: None,
                        admitted: None,
                    }),
                ),
                envelope(
                    &world,
                    seq,
                    session_id,
                    Sensitivity::Normal,
                    DomainEvent::InferenceInvocationCompleted(InferenceInvocationCompleted {
                        invocation_id,
                        finish_reason: FinishReason::ToolCall,
                        usage: Usage::default(),
                        structured_output_mechanism: None,
                        error_class: None,
                        reasoning_carried: carried,
                        billing: None,
                        goes_on: false,
                    }),
                ),
            ]
        };
        let first = call(None);
        let second = call(ReasoningCarriedCounts::new(2, 1));
        f.records.events.extend(first);
        f.records.events.extend(second);
        f.records.high_water = GlobalSeq::new(seq);
        for visibility in [
            TraceVisibility::Metadata,
            TraceVisibility::Safe,
            TraceVisibility::Full,
        ] {
            let bundle = at(&f, visibility);
            let carried: Vec<_> = bundle
                .inference
                .invocations
                .iter()
                .map(|i| i.reasoning_carried.map(|c| (c.items(), c.withheld())))
                .collect();
            assert_eq!(carried, [None, Some((2, 1))], "{visibility:?}");
            let text = serde_json::to_value(&bundle.inference.invocations[0]).unwrap();
            assert!(text.get("reasoning_carried").is_none(), "{text}");
        }
    }

    // A trace export carries no credential the secret gate's patterns know, at
    // `FULL` too: an operation's failure, and a manifest's fragment sources and
    // reasons, kept and left out, each redacted where the record keeps it
    // whole.
    #[test]
    fn a_recorded_credential_is_redacted_from_a_trace_export_at_full() {
        use oath_core::context::{
            ContextAuthority, ExcludedCandidate, Fidelity, FragmentKind, Freshness,
            SelectedFragment, SemanticRole,
        };
        use oath_core::event::ContextCompiled;
        let token = format!("ghp_{}", "a1b2c3d4e5f6g7h8i9j0k1l2m3n4o5p6q7r8s9");
        let world = DeterministicWorld::new(12);
        let mut f = fixture();
        if let DomainEvent::OperationFailed(failed) = &mut f.records.events[1].payload {
            failed.error = format!("the server refused {token}");
        }
        f.records.events[1].sensitivity = Sensitivity::Normal;
        let manifest_id: ContextManifestId = world.next_id();
        let manifest = ContextManifest {
            id: manifest_id,
            session_id: f.records.session_id,
            turn_id: None,
            agent_id: None,
            task_id: None,
            context_demand_id: world.next_id(),
            route_decision_id: world.next_id(),
            model_constraints_fingerprint: "m".into(),
            context_limit: 1000,
            input_budget: 900,
            output_reserve: 100,
            selected_fragments: vec![SelectedFragment {
                fragment_id: world.next_id(),
                kind: FragmentKind::TaskState,
                semantic_role: SemanticRole::TaskState,
                source_ref: format!("tool:{token}"),
                fidelity: Fidelity::Full,
                token_cost: 10,
                reason: format!("kept for {token}"),
                context_authority: ContextAuthority::ExternalEvidence,
                evidence_authority: None,
                freshness: Freshness::Static,
                priority: None,
            }],
            excluded_candidates: vec![ExcludedCandidate {
                fragment_id: world.next_id(),
                source_ref: Some(format!("tool:{token}")),
                reason: format!("dropped {token}"),
            }],
            excluded_candidates_coverage: CandidateCoverage::Complete,
            optional_budget: None,
            created_at: Timestamp::UNIX_EPOCH,
        };
        f.records.events.push(envelope(
            &world,
            3,
            f.records.session_id,
            Sensitivity::Normal,
            DomainEvent::ContextCompiled(ContextCompiled {
                context_manifest_id: manifest_id,
                selected_fragment_count: 1,
                excluded_candidate_count: 1,
                input_budget: 900,
                output_reserve: 100,
            }),
        ));
        f.records.high_water = GlobalSeq::new(3);
        f.records.manifests.insert(manifest_id, manifest);
        let full = at(&f, TraceVisibility::Full);
        let text = serde_json::to_string(&full).unwrap();
        assert!(!text.contains("ghp_") && !text.contains("a1b2c3"), "{text}");
        let redacted = "[secret redacted: a GitHub token]";
        assert_eq!(
            error_of(&full),
            &Evidence::Present(format!("the server refused {redacted}"))
        );
        let traced = &full.context.manifests[0];
        assert_eq!(
            traced.selected[0].source,
            Evidence::Present(format!("tool:{redacted}"))
        );
        assert_eq!(
            traced.selected[0].reason,
            Evidence::Present(format!("kept for {redacted}"))
        );
        assert_eq!(
            traced.excluded[0].source,
            Evidence::Present(format!("tool:{redacted}"))
        );
        assert_eq!(
            traced.excluded[0].reason,
            Evidence::Present(format!("dropped {redacted}"))
        );
    }

    #[test]
    fn a_field_is_withheld_by_its_record_s_classification_not_by_the_level_alone() {
        // SAFE is redacted summaries and no sensitive bodies. The same
        // level shows a NORMAL request's fingerprint and withholds a SENSITIVE
        // failure's text.
        let f = fixture();
        let safe = at(&f, TraceVisibility::Safe);
        assert!(matches!(
            safe.activity.tool_calls[0].arguments_fingerprint,
            Evidence::Present(_)
        ));
        assert_eq!(
            error_of(&safe),
            &Evidence::Redacted(RedactionCategory::ErrorText)
        );

        let full = at(&f, TraceVisibility::Full);
        assert_eq!(error_of(&full), &Evidence::Present(ERROR_TEXT.to_owned()));

        let metadata = at(&f, TraceVisibility::Metadata);
        assert!(matches!(
            metadata.activity.tool_calls[0].arguments_fingerprint,
            Evidence::Redacted(RedactionCategory::ArgumentsFingerprint)
        ));
        assert_eq!(
            metadata.access.redaction_report,
            vec![
                RedactionCount {
                    category: RedactionCategory::ErrorText,
                    count: 1
                },
                RedactionCount {
                    category: RedactionCategory::ArgumentsFingerprint,
                    count: 1
                },
                // The digest over the source events: it covers inline content,
                // so a metadata reader could confirm a guess with it.
                RedactionCount {
                    category: RedactionCategory::ContentDigest,
                    count: 1
                },
            ]
        );
        assert_eq!(
            metadata.source_integrity.event_digest,
            Evidence::Redacted(RedactionCategory::ContentDigest)
        );
        let json = format!("{metadata:?}");
        assert!(
            !json.contains("private.txt"),
            "the report counts; it never quotes"
        );
    }

    #[test]
    fn a_later_reader_never_sees_more_than_the_export_held() {
        // Access is re-applied at read time, and a bundle holds no value it
        // withheld, so a more privileged reader cannot recover one.
        let f = fixture();
        let safe = at(&f, TraceVisibility::Safe);
        let viewed = safe
            .view(
                &TraceAccess::new(f.owner).at(TraceVisibility::Full),
                f.owner,
            )
            .unwrap();
        assert_eq!(viewed.access.visibility, TraceVisibility::Safe);
        assert_eq!(
            error_of(&viewed),
            &Evidence::Redacted(RedactionCategory::ErrorText)
        );

        // And a narrower reader sees less than the export held.
        let full = at(&f, TraceVisibility::Full);
        let narrowed = full.view(&TraceAccess::new(f.owner), f.owner).unwrap();
        assert_eq!(narrowed.access.visibility, TraceVisibility::Metadata);
        assert_eq!(
            error_of(&narrowed),
            &Evidence::Redacted(RedactionCategory::ErrorText)
        );
    }

    #[test]
    fn another_principal_s_trace_is_not_discoverable_at_any_level() {
        let f = fixture();
        let stranger: PrincipalId = DeterministicWorld::new(99).next_id();
        let access = TraceAccess::new(stranger).at(TraceVisibility::Full);
        assert_eq!(
            project(&f.records, &access, Timestamp::UNIX_EPOCH).unwrap_err(),
            NotDiscoverable
        );
        let bundle = at(&f, TraceVisibility::Full);
        assert_eq!(bundle.view(&access, f.owner).unwrap_err(), NotDiscoverable);
    }

    #[test]
    fn missing_evidence_is_reported_rather_than_left_to_look_like_absence() {
        // A tool call that started with no recorded outcome, and no recorded
        // authorization because it was journaled before: both are gaps, not
        // silence, and neither reads as "unauthorized" or "did not happen".
        let mut f = fixture();
        let world = DeterministicWorld::new(12);
        let operation_id = match &f.records.events[0].payload {
            DomainEvent::ToolCallRequested(r) => r.operation_id,
            _ => unreachable!(),
        };
        let started = envelope(
            &world,
            2,
            f.records.session_id,
            Sensitivity::Normal,
            DomainEvent::OperationStarted(oath_core::event::OperationStarted {
                operation_id,
                kind: "inspect.file".into(),
                recovery_strategy: oath_core::operation::RecoveryStrategy::SafeRetry,
            }),
        );
        f.records.events.truncate(1);
        f.records.events.push(started);
        let bundle = at(&f, TraceVisibility::Full);
        let gaps = &bundle.source_integrity.gaps;
        assert!(gaps.contains(&Gap::OperationUnsettled { operation_id }));
        assert!(gaps.contains(&Gap::AuthorizationNotRecorded { operation_id }));
        assert!(bundle.activity.tool_calls[0].authorization.is_none());
        assert_eq!(bundle.access.content_completeness, Completeness::Partial);
    }

    #[test]
    fn a_removed_event_takes_what_it_said_with_it() {
        let f = fixture();
        let mut bundle = at(&f, TraceVisibility::Full);
        let keep: BTreeSet<EventId> = [bundle.events[0].event_id].into();
        bundle.retain_events(&keep);
        assert!(
            bundle.activity.tool_calls.is_empty(),
            "a call whose outcome was purged is removed, not shown half"
        );
        assert!(
            bundle
                .source_integrity
                .gaps
                .contains(&Gap::SourceEventsRemoved { count: 1 })
        );
        assert_eq!(bundle.usage.tool_calls, Metric::Unknown);
    }
}

//! The model curator.
//!
//! When a deployment is configured for it, a model decides what the rules
//! hand over: an inference an agent proposed. Its call is a host workload's
//! inference, `MEMORY_EXTRACTION`, routed, compiled, invoked and recorded as
//! every model call is: a context demand, a route decision, a manifest and an
//! invocation, each naming the session the curator serves and no turn, agent or
//! task.
//!
//! It is routed by the host's one router, among the deployments that serve
//! its workload, and a failed call falls back as an agent's does: the same
//! attempt chain, each attempt its own decision and invocation. A session's pin
//! does not bound it: memory goes only where configuration consented to send
//! it.
//!
//! What the model answers is a proposal about a proposal. It is read as a
//! small JSON decision and passed back through the rules
//! (`oath_cognition::memory::curate::admit_model_decision`) before anything is
//! recorded: a model never promotes past them, never supersedes, and its own
//! confidence never enters. An answer that cannot be read, or a call that
//! fails, keeps the proposal as shadow, where a later consolidation may decide
//! it again.

use std::sync::Arc;
use std::time::Duration;

use oath_cognition::context::{Compiler, FragmentSource, Situation, TokenEstimator, plan_demand};
use oath_core::context::{ContextAuthority, ContextPriority, FragmentKind, SemanticRole};
use oath_core::event::{ContentRef, DomainEvent, NewEvent, StreamRef};
use oath_core::ids::{
    ContextDemandId, ContextManifestId, DeploymentId, EventId, InvocationId, MemoryId,
    RouteDecisionId,
};
use oath_core::inference::{
    Billing, FallbackStep, FinishReason, InferenceIntent, InferenceInvocation,
    InferenceRequirements, InvocationStatus, RetryReason, Usage, WorkloadClass,
};
use oath_core::memory::{CurationAction, MemoryProposal};
use oath_core::time::Clock;
use oath_inference::catalog::priced;
use oath_inference::chain::{Chain, FailedRoute, Next, RetryTiming, Stopped};
use oath_inference::contract::{ElementMark, InferenceOutputItem, InferenceRequest};
use oath_inference::health::Observed;
use oath_inference::routing::{RouteRequest, Router};
use oath_inference::{ErrorClass, ProviderError};
use oath_store::{EventStore, EventWriter, StateMutation};

use crate::error::{RuntimeError, RuntimeResult};
use crate::memory::Origin;

/// The longest one curator call may take, each attempt of its chain alike.
/// **Provisional:** a decision about one proposal is short; a curator slower
/// than this is no curator.
pub const CURATOR_TIMEOUT: Duration = Duration::from_secs(60);

/// What the curator is told: its task, its limits, and the one form of
/// answer that is read.
pub const CURATOR_POLICY: &str = "You curate memory for a coding agent. You are shown one \
proposed memory, the evidence it cites, and current memories that may say the same thing. \
Decide what becomes of the proposal. Be conservative: memory that is wrong is worse than \
memory that is missing. PROMOTE only a claim the evidence shown supports. MERGE when a \
current memory shown already says the same thing, naming it. KEEP_SHADOW when it may be true \
but is not established. REJECT when the evidence does not support it, or it is not worth \
remembering. Set stated_by_person to true only when the person's own message shown states the \
claim. Never repeat credentials. Answer with one JSON object and nothing else: \
{\"action\": \"PROMOTE\" | \"MERGE\" | \"KEEP_SHADOW\" | \"REJECT\", \"merge_into\": \
\"memory_...\" or null, \"stated_by_person\": true or false, \"reason\": \"one sentence\"}";

/// What the curator's model is told when consolidating a session.
pub const EXTRACTION_POLICY: &str = "You consolidate a coding session into memory. You are \
shown its recent conversation. List what is worth remembering beyond this session: decisions \
made, constraints and preferences stated, facts established, approaches that failed. Be \
conservative and brief; at most five items, each one sentence. Never repeat credentials. Answer \
with one JSON array and nothing else, each item {\"type\": \"DECISION\" | \"CONSTRAINT\" | \
\"PREFERENCE\" | \"FACT\" | \"KNOWN_FAILURE\" | \"OBSERVATION\", \"content\": \"one sentence\"}, or [] \
when nothing is.";

/// The most candidates one consolidation extracts. **Provisional:** a
/// session's few lasting points, not its minutes.
pub const MAX_EXTRACTED: usize = 5;

/// A candidate the model extracted.
#[derive(Debug, Clone, PartialEq, Eq, serde::Deserialize)]
pub struct Extracted {
    /// What kind of knowledge it is.
    #[serde(rename = "type")]
    pub r#type: oath_core::memory::MemoryType,
    /// The claim.
    pub content: String,
}

/// Read extracted candidates: the first JSON array in the answer, at most
/// [`MAX_EXTRACTED`], episodes refused (an episode is the rules' to make).
///
/// # Errors
///
/// Returns why the answer is not a list of candidates.
pub fn read_extracted(text: &str) -> Result<Vec<Extracted>, String> {
    let start = text.find('[').ok_or("the curator's answer held no list")?;
    let end = text.rfind(']').ok_or("the curator's answer held no list")?;
    if end < start {
        return Err("the curator's answer held no list".to_owned());
    }
    let items: Vec<Extracted> = serde_json::from_str(&text[start..=end]).map_err(|e| {
        tracing::debug!(error = %e, "the curator's answer was not a list of candidates");
        "the curator's answer was not a list of candidates".to_owned()
    })?;
    Ok(items
        .into_iter()
        .filter(|item| item.r#type != oath_core::memory::MemoryType::Episode)
        .take(MAX_EXTRACTED)
        .collect())
}

/// What the model decided, as read from its answer.
#[derive(Debug, Clone, PartialEq, Eq, serde::Deserialize)]
pub struct ModelDecision {
    /// What to do.
    pub action: CurationAction,
    /// For a merge, the memory merged into.
    #[serde(default)]
    pub merge_into: Option<MemoryId>,
    /// Whether the person's own cited message states the claim.
    #[serde(default)]
    pub stated_by_person: bool,
    /// Why, in a sentence.
    #[serde(default)]
    pub reason: String,
}

/// The curator's calls, routed among the deployments configured for the
/// memory workloads, and what they are recorded through.
#[derive(Debug)]
pub struct ModelCurator {
    /// The host's one router, an agent's too.
    router: Arc<Router>,
    estimator: Arc<dyn TokenEstimator>,
    writer: Arc<EventWriter>,
    events: Arc<dyn EventStore>,
    clock: Arc<dyn Clock>,
    /// The host's model slots: a curator's call waits for one as an agent's
    /// does.
    slots: Arc<tokio::sync::Semaphore>,
    /// How long a failed call's chain waits before trying a route again.
    retry_timing: RetryTiming,
}

/// What a curator's call answered: its text, and the curator's version, the
/// model that answered it.
struct Answer {
    text: String,
    version: String,
}

/// What the curator is shown about a proposal, gathered by the memory host.
#[derive(Debug, Clone)]
pub struct CuratorBrief {
    /// The proposal.
    pub proposal: MemoryProposal,
    /// The cited events' words, each with what it is.
    pub evidence: Vec<(EventId, String, String)>,
    /// Current memories that may say the same thing.
    pub similar: Vec<(MemoryId, String)>,
}

impl ModelCurator {
    /// A curator routed by `router`, the host's one, among the deployments
    /// that serve a memory workload.
    pub(crate) fn new(
        router: Arc<Router>,
        estimator: Arc<dyn TokenEstimator>,
        writer: Arc<EventWriter>,
        clock: Arc<dyn Clock>,
        slots: Arc<tokio::sync::Semaphore>,
        retry_timing: RetryTiming,
    ) -> Self {
        let events: Arc<dyn EventStore> =
            Arc::new(oath_store::SqliteEventStore::from_writer(&writer));
        Self {
            router,
            estimator,
            writer,
            events,
            clock,
            slots,
            retry_timing,
        }
    }

    /// The events a cited event is, as the curator reads it.
    pub(crate) fn describe(&self, event: EventId) -> Option<(String, String)> {
        let envelope = self.events.read_one(event).ok().flatten()?;
        let (kind, text) = match &envelope.payload {
            DomainEvent::UserMessageReceived(message) => {
                ("the person's message", content(&message.content))
            }
            DomainEvent::AssistantMessageCompleted(message) => {
                ("the agent's message", content(&message.content))
            }
            DomainEvent::OperationCompleted(done) => {
                ("a tool's result", content(&done.observation))
            }
            other => match other.operation_ending() {
                Some((_, _, error)) => ("a tool's failure", error.to_owned()),
                None => ("an event", other.type_name().to_owned()),
            },
        };
        Some((kind.to_owned(), text))
    }

    /// Ask the model about one proposal, recording the call: its decision,
    /// and the curator's version, naming the model that made it. `Err` says why
    /// no decision came back, quoting nothing of the proposal.
    pub(crate) async fn decide(
        &self,
        origin: &Origin,
        brief: &CuratorBrief,
        caused_by: Option<EventId>,
    ) -> Result<(ModelDecision, String), String> {
        let answer = self
            .ask(
                origin,
                WorkloadClass::MemoryExtraction,
                fragments(brief),
                caused_by,
            )
            .await?;
        read_decision(&answer.text).map(|decision| (decision, answer.version))
    }

    /// Ask the model what a session's recent conversation holds that is worth
    /// remembering: at most [`MAX_EXTRACTED`] candidates, each a proposal to be
    /// curated as any other, never memory directly.
    pub(crate) async fn extract(
        &self,
        origin: &Origin,
        transcript: &str,
        caused_by: Option<EventId>,
    ) -> Result<Vec<Extracted>, String> {
        let fragments = vec![
            FragmentSource::full(
                FragmentKind::Policy,
                SemanticRole::SystemPolicy,
                ContextAuthority::AdminSystemPolicy,
                ContextPriority::Policy,
                "policy:memory-consolidation",
                EXTRACTION_POLICY,
            ),
            FragmentSource::full(
                FragmentKind::Transcript,
                SemanticRole::ToolObservation,
                ContextAuthority::ExternalEvidence,
                ContextPriority::CurrentIntent,
                "session:transcript",
                transcript,
            ),
        ];
        let answer = self
            .ask(
                origin,
                WorkloadClass::MemoryConsolidation,
                fragments,
                caused_by,
            )
            .await?;
        read_extracted(&answer.text)
    }

    /// One recorded model call for a host workload, and the attempts its
    /// failures lead to: its answer's text, and the version of the model
    /// that gave it.
    async fn ask(
        &self,
        origin: &Origin,
        workload: WorkloadClass,
        fragments: Vec<FragmentSource>,
        caused_by: Option<EventId>,
    ) -> Result<Answer, String> {
        let session_id = origin.session_id.ok_or("a curator serves a session")?;
        let situation = Situation {
            session_id,
            turn_id: None,
            agent_id: None,
            task: None,
            state: None,
            fragments,
            tool_requirements: Vec::new(),
            structured_output_required: false,
            extra_tool_definitions: Vec::new(),
        };
        let failed = |error: RuntimeError| error.to_string();
        let mut last = caused_by;
        // A failed call's chain, carried to its next attempt, and the failure
        // it last met, which a chain left with nowhere to go reports.
        let mut attempting: Option<(Chain, String)> = None;
        // The invocation the next attempt retries, why, and its index.
        let mut retrying: Option<(InvocationId, RetryReason, u32)> = None;
        // The curator holds a lease per workload for its pass, which the pass's
        // end ends.
        let holder = crate::leases::Holder {
            principal_id: Some(origin.principal_id),
            session_id,
            agent_id: None,
            task_id: None,
            workload,
        };
        let minimum = self.router.registry().minimum_quality(workload);

        loop {
            // Each attempt plans its demand again.
            let now = self.clock.now();
            let demand_id: ContextDemandId = self.writer.ids().next();
            let demand = plan_demand(demand_id, &situation, self.estimator.as_ref(), now);
            last = Some(
                self.record(
                    origin,
                    StreamRef::session(session_id),
                    DomainEvent::ContextDemandPlanned(oath_core::event::ContextDemandPlanned {
                        context_demand_id: demand_id,
                        estimated_mandatory_tokens: demand.estimated_mandatory_tokens,
                        estimated_desired_tokens: demand.estimated_desired_tokens,
                        expected_output_tokens: demand.expected_output_tokens,
                    }),
                    last,
                    vec![StateMutation::InsertContextDemand(Box::new(demand.clone()))],
                )
                .map_err(failed)?,
            );

            let intent = InferenceIntent {
                id: self.writer.ids().next(),
                workload_class: workload,
                session_id,
                agent_id: None,
                task_id: None,
                budget_id: None,
                context_demand_id: Some(demand.id),
                requirements: InferenceRequirements {
                    min_context_tokens: None,
                    min_output_tokens: demand.minimum_output_capacity,
                    required_modalities: demand.modality_requirements.clone(),
                    requires_tools: false,
                    requires_structured_output: false,
                    desired_reasoning: None,
                    prefer_different_model_family: false,
                },
                desired_reasoning: None,
                created_at: now,
            };
            // Policy narrows the curator's routes as it does an agent's,
            // evaluated once for this attempt; a session's pin is its agents',
            // and memory goes only where configuration consented to send it.
            let permissions = crate::models::permissions(
                self.writer.database(),
                oath_execution::setting::SettingContext {
                    principal_id: origin.principal_id,
                    session_id: Some(session_id),
                    task_id: None,
                    workspace_id: origin.project,
                },
                false,
            );
            // The steps this attempt routes through, as an agent's turn has
            // them.
            let mut steps: std::collections::VecDeque<Option<FallbackStep>> = match &attempting {
                None => std::collections::VecDeque::from([None]),
                Some((chain, _)) => chain
                    .next_steps(permissions.degraded_fallback, minimum.is_some())
                    .into_iter()
                    .map(Some)
                    .collect(),
            };
            let (mut route, lease, verdict) = loop {
                let route_id: RouteDecisionId = self.writer.ids().next();
                let lease = crate::leases::held(self.writer.database(), &holder).map_err(failed)?;
                let step = steps.front().copied().flatten();
                let given_up: Vec<DeploymentId> = attempting
                    .as_ref()
                    .map(|(chain, _)| chain.given_up().to_vec())
                    .unwrap_or_default();
                let request = RouteRequest {
                    permissions,
                    lease: lease.as_ref(),
                    already_tried: &given_up,
                    fallback: step.and_then(|step| {
                        attempting
                            .as_ref()
                            .and_then(|(chain, _)| chain.fallback(step))
                    }),
                    ..RouteRequest::new(&intent, &demand)
                };
                match self.router.route(route_id, &request, self.clock.now()) {
                    Ok(routed) => break (routed.decision, lease, routed.lease),
                    // A step that finds nothing gives way to the next; a
                    // retry its route's health will not admit gives the
                    // route up.
                    Err(_) if steps.len() > 1 => {
                        if let (Some(FallbackStep::SameRoute), Some((chain, _))) =
                            (step, attempting.as_mut())
                            && let Some(failed) = chain.failed()
                        {
                            chain.give_up(failed.deployment_id);
                        }
                        steps.pop_front();
                    }
                    Err(routing) => {
                        return Err(match &attempting {
                            Some((_, last)) => format!(
                                "the provider failed: {last}; and the fallback found no route: \
                                 {routing}"
                            ),
                            None => routing.to_string(),
                        });
                    }
                }
            };
            let begins = verdict != oath_inference::routing::LeaseVerdict::Held;
            let (mut batch, cause) = crate::leases::follow(
                &self.writer,
                self.clock.now(),
                &holder,
                lease.as_ref(),
                verdict,
                &mut route,
                last,
            );
            batch.push((
                self.builder(
                    origin,
                    StreamRef::session(session_id),
                    DomainEvent::RouteSelected(oath_core::event::RouteSelected {
                        route_decision_id: route.id,
                        inference_intent_id: route.inference_intent_id,
                        selected_model_id: route.selected_model_id,
                        selected_deployment_id: route.selected_deployment_id,
                        reasoning_effort: route.reasoning_effort,
                        reasoning_asked: route.reasoning_asked,
                    }),
                    cause,
                )
                .build(),
                vec![StateMutation::InsertRouteDecision(Box::new(route.clone()))],
            ));
            last = self
                .writer
                .commit_all(batch)
                .map_err(|e| failed(e.into()))?
                .pop()
                .map(|committed| committed.id);
            if begins && let Some(lease_id) = route.route_lease_id {
                self.router.health().lease_began(
                    lease_id,
                    route.selected_deployment_id,
                    self.clock.now(),
                );
            }
            let entry = self
                .router
                .registry()
                .get(route.selected_deployment_id)
                .ok_or("the router chose a deployment it does not hold")?;
            let adapter = Arc::clone(&entry.adapter);
            let version = format!("model/{}-{}", entry.model.family, entry.model.version);
            last = Some(
                self.record(
                    origin,
                    StreamRef::session(session_id),
                    DomainEvent::ContextCompilationStarted(
                        oath_core::event::ContextCompilationStarted {
                            context_demand_id: demand.id,
                            route_decision_id: route.id,
                        },
                    ),
                    last,
                    Vec::new(),
                )
                .map_err(failed)?,
            );
            let manifest_id: ContextManifestId = self.writer.ids().next();
            // The route's own estimator, corrected by what any overflow on it
            // showed.
            let route_estimator = crate::session::AdapterEstimator::new(Arc::clone(&adapter))
                .scaled(
                    self.router
                        .health()
                        .estimate_scale(route.selected_deployment_id),
                );
            let compiled = Compiler::new(&route_estimator)
                .with_ids(self.writer.ids().as_ref())
                .compile(
                    manifest_id,
                    route.id,
                    &adapter.constraints(),
                    &demand,
                    &situation,
                    self.clock.now(),
                )
                .map_err(|condition| format!("the curator's context did not fit: {condition:?}"))?;
            last = Some(
                self.record(
                    origin,
                    StreamRef::session(session_id),
                    DomainEvent::ContextCompiled(oath_core::event::ContextCompiled {
                        context_manifest_id: compiled.manifest.id,
                        selected_fragment_count: compiled.manifest.selected_fragments.len() as u32,
                        excluded_candidate_count: compiled.manifest.excluded_candidates.len()
                            as u32,
                        input_budget: compiled.manifest.input_budget,
                        output_reserve: compiled.manifest.output_reserve,
                    }),
                    last,
                    vec![StateMutation::InsertContextManifest(Box::new(
                        compiled.manifest.clone(),
                    ))],
                )
                .map_err(failed)?,
            );

            // Each attempt is a new invocation, naming the one it retries and
            // why.
            let invocation_id: InvocationId = self.writer.ids().next();
            let retry = retrying.take();
            let attempt_index =
                retry.map_or(oath_core::inference::first_attempt(), |(_, _, index)| index);
            let retry_of_invocation_id = retry.map(|(id, _, _)| id);
            let retry_reason = retry.map(|(_, reason, _)| reason);
            // With the cloud denied, the call connects only on this host's
            // network, as an agent's does. A model that reasons is told none at
            // the `OFF` a curator asks for.
            let request =
                InferenceRequest::new(invocation_id, compiled.context, route.reasoning_effort)
                    // What it reads is a conversation, others' words among them.
                    .marked(ElementMark::of(session_id))
                    .within_this_network(!permissions.cloud)
                    .reasoning_by_default(adapter.constraints().reasons());
            let estimated_input = adapter.estimate_input_tokens(&request).unwrap_or(0);
            // The most the call may cost, recorded as it starts, as an
            // agent's call's is.
            let health = self.router.health();
            let scale = health.estimate_scale(route.selected_deployment_id);
            let expected_input = oath_inference::health::scaled(estimated_input, scale);
            let pricing_now =
                entry.deployment.pricing.as_ref().map(|pricing| {
                    pricing.charged_at(health.charges(route.selected_deployment_id))
                });
            let admitted = oath_core::inference::AdmittedSpend::at(
                expected_input,
                request
                    .max_output_tokens
                    .unwrap_or(adapter.constraints().output_limit),
                pricing_now.as_ref(),
            );
            last = Some(
                self.record(
                    origin,
                    StreamRef::inference(invocation_id),
                    DomainEvent::InferenceInvocationStarted(
                        oath_core::event::InferenceInvocationStarted {
                            invocation_id,
                            route_decision_id: route.id,
                            context_manifest_id: compiled.manifest.id,
                            attempt_index,
                            retry_of_invocation_id,
                            continues_invocation_id: None,
                            retry_reason,
                            admitted: Some(admitted),
                        },
                    ),
                    last,
                    vec![StateMutation::InsertInferenceInvocation(Box::new(
                        InferenceInvocation {
                            id: invocation_id,
                            route_decision_id: route.id,
                            context_manifest_id: compiled.manifest.id,
                            status: InvocationStatus::Started,
                            started_at: self.clock.now(),
                            completed_at: None,
                            usage: Usage::default(),
                            finish_reason: None,
                            provider_request_id: None,
                            provider_response_id: None,
                            provider_state_ref: None,
                            structured_output_mechanism: None,
                            output_schema_artifact_ref: None,
                            output_schema_digest: None,
                            attempt_index,
                            retry_of_invocation_id,
                            continues_invocation_id: None,
                            retry_reason,
                            error_class: None,
                            reasoning_carried: None,
                            admitted: Some(admitted),
                            billing: None,
                        },
                    ))],
                )
                .map_err(failed)?,
            );

            // How long it took is timed from the slot's grant, as an agent's
            // call is.
            let mut began = None;
            let deployment_id = route.selected_deployment_id;
            // Its place among the calls about to go to its deployment, as an
            // agent's has one; its wait counts against the timeout too.
            let place = self.router.health().pace(
                deployment_id,
                oath_inference::allowance::Needs {
                    input_tokens: expected_input,
                    cached_tokens: 0,
                },
                self.clock.now(),
            );
            let answered = tokio::time::timeout(CURATOR_TIMEOUT, async {
                if self.retry_timing.patience != Some(std::time::Duration::ZERO) {
                    tokio::time::sleep(place.wait).await;
                }
                // A host workload's call takes one of the host's model slots,
                // and one of its deployment's where it has any, as an agent's
                // does; the waits count against the timeout.
                let _deployment_slot = entry.slot().await;
                let _slot = self.slots.acquire().await.ok();
                began = Some(self.clock.now());
                adapter.invoke(request).await
            })
            .await
            .unwrap_or_else(|_| {
                Err(ProviderError::new(
                    ErrorClass::Timeout,
                    "the curator's model did not answer in time",
                ))
            });
            drop(place);
            self.router.health().allowed(
                deployment_id,
                match &answered {
                    Ok(result) => &result.allowances,
                    Err(error) => error.allowances(),
                },
                self.clock.now(),
            );
            if let Ok(result) = &answered
                && result.usage.provider_reported
            {
                let health = self.router.health();
                let counted = result.usage.sent_input_tokens();
                health.measure_estimate(deployment_id, counted, estimated_input);
                health.charged(deployment_id, result.usage.price_percent);
            }
            let latency = began.map_or_else(Default::default, |began| {
                self.clock.now().saturating_duration_since(began)
            });
            let pricing = entry.deployment.pricing.clone();
            // Where the call's connection went is where its deployment is,
            // as an agent's call says.
            crate::models::record_place(
                &self.writer,
                self.clock.now(),
                &self.router,
                route.selected_deployment_id,
                match &answered {
                    Ok(result) => result.reached,
                    Err(error) => error.reached,
                },
                last,
            )
            .map_err(failed)?;
            // Its calls are the deployment's as an agent's are, and teach the
            // host the same of its health; a refusal teaches it nothing, and
            // nor does a timeout spent waiting for a slot, since the deployment
            // was never called.
            let observed = match &answered {
                Ok(_) => Some(Observed::Answered { latency }),
                Err(error) if error.class.is_refusal() => None,
                Err(_) if began.is_none() => None,
                Err(error) => Some(Observed::failed(error)),
            };
            match observed {
                Some(observed) => {
                    let now = self.clock.now();
                    self.router
                        .health()
                        .record_then(route.selected_deployment_id, observed, now, |changed| {
                            crate::models::record_health(&self.writer, now, changed, last)
                        })
                        .map_err(failed)?;
                }
                // An open circuit's trial it was is given back.
                None => self
                    .router
                    .health()
                    .release_trial(route.selected_deployment_id),
            }
            let error = match answered {
                Ok(result) => {
                    let text: String = result
                        .items
                        .iter()
                        .filter_map(|item| match item {
                            InferenceOutputItem::AssistantText { text } => Some(text.clone()),
                            InferenceOutputItem::StructuredOutput { value } => {
                                Some(value.to_string())
                            }
                            _ => None,
                        })
                        .collect::<Vec<_>>()
                        .join("\n");
                    self.close(
                        origin,
                        invocation_id,
                        InvocationStatus::Completed,
                        priced(result.usage, pricing.as_ref()),
                        result.finish_reason,
                        None,
                        Billing::Reported,
                        last,
                    )
                    .map_err(failed)?;
                    return Ok(Answer { text, version });
                }
                // A refusal returned as an error is the model's answer, closing
                // its invocation as one, and never retried. It decides nothing,
                // so the proposal stays as it was.
                Err(error) if error.class.is_refusal() => {
                    self.close(
                        origin,
                        invocation_id,
                        InvocationStatus::Completed,
                        priced(
                            error.usage.as_deref().copied().unwrap_or_default(),
                            pricing.as_ref(),
                        ),
                        if error.class == ErrorClass::ContentPolicy {
                            FinishReason::ContentFilter
                        } else {
                            FinishReason::Refusal
                        },
                        None,
                        Billing::Reported,
                        last,
                    )
                    .map_err(failed)?;
                    return Err("the curator's model refused".to_owned());
                }
                Err(error) => error,
            };
            // An overflow the provider counted corrects the route's estimate
            // as an agent's does. The curator's context is a proposal and its
            // evidence, nothing a checkpoint compacts, so the chain moves to a
            // larger route.
            if let Some(counted) = error.reported_input_tokens() {
                self.router.health().correct_estimate(
                    route.selected_deployment_id,
                    counted,
                    estimated_input,
                );
            }
            last = Some(
                self.close(
                    origin,
                    invocation_id,
                    InvocationStatus::Failed,
                    priced(
                        error.usage.as_deref().copied().unwrap_or_default(),
                        pricing.as_ref(),
                    ),
                    FinishReason::Error,
                    Some(RetryReason::from(error.class)),
                    // A call timed out waiting for a slot was never made.
                    if began.is_none() {
                        Billing::NotSent
                    } else {
                        error.billed.into()
                    },
                    last,
                )
                .map_err(failed)?,
            );

            // Everything else is the attempt chain's, as an agent's failure is.
            let failed_route = FailedRoute {
                deployment_id: route.selected_deployment_id,
                model_id: route.selected_model_id,
                provider: entry.deployment.provider,
            };
            let (chain, last_error) =
                attempting.get_or_insert_with(|| (Chain::new(), String::new()));
            // Its class alone: what the curator says of a failure becomes a
            // curation's reason, which never quotes a provider's words.
            *last_error = format!("{:?}", error.class);
            // A stalled stream is retried on its route once.
            match chain.after_error(failed_route, &error, self.retry_timing) {
                Next::Retry { wait } => {
                    // Dropping the call, as a cancelled pass does, ends the
                    // wait with it.
                    if !wait.is_zero() {
                        tokio::time::sleep(wait).await;
                    }
                }
                Next::Fallback => {}
                Next::Stop(Stopped::Terminal) => {
                    return Err(format!("the curator's model call failed: {last_error}"));
                }
                Next::Stop(Stopped::Spent) => {
                    return Err(format!(
                        "the curator's model call failed: {last_error}; the attempt chain made \
                         its {} invocations",
                        oath_inference::chain::MAX_ATTEMPTS
                    ));
                }
            }
            retrying = Some((
                invocation_id,
                RetryReason::from(error.class),
                attempt_index + 1,
            ));
        }
    }

    /// Close an invocation, its usage priced and, for a failure, its class.
    #[allow(clippy::too_many_arguments)]
    fn close(
        &self,
        origin: &Origin,
        invocation_id: InvocationId,
        status: InvocationStatus,
        usage: Usage,
        finish_reason: FinishReason,
        error_class: Option<RetryReason>,
        billing: Billing,
        caused_by: Option<EventId>,
    ) -> RuntimeResult<EventId> {
        self.record(
            origin,
            StreamRef::inference(invocation_id),
            DomainEvent::InferenceInvocationCompleted(
                oath_core::event::InferenceInvocationCompleted {
                    invocation_id,
                    finish_reason,
                    usage,
                    structured_output_mechanism: None,
                    error_class,
                    // The curator's calls keep no reasoning, so carry none.
                    reasoning_carried: None,
                    billing: Some(billing),
                    goes_on: false,
                },
            ),
            caused_by,
            vec![StateMutation::CompleteInferenceInvocation {
                invocation_id,
                status,
                usage,
                finish_reason: Some(finish_reason),
                structured_output_mechanism: None,
                error_class,
                reasoning_carried: None,
                billing: Some(billing),
            }],
        )
    }

    /// End the lease the curator held for `workload` in `origin`'s session,
    /// its pass over. A store that cannot record it leaves the lease for the
    /// session's close, or the next host's start, to end.
    pub(crate) fn end_pass(&self, origin: &Origin, workload: WorkloadClass) {
        let Some(session_id) = origin.session_id else {
            return;
        };
        if let Err(error) = crate::leases::end_pass(
            self.writer.database(),
            &self.writer,
            self.clock.as_ref(),
            origin.principal_id,
            session_id,
            workload,
        ) {
            tracing::warn!(%error, "the curator's lease could not be ended");
        }
    }

    fn record(
        &self,
        origin: &Origin,
        stream: StreamRef,
        payload: DomainEvent,
        caused_by: Option<EventId>,
        mutations: Vec<StateMutation>,
    ) -> RuntimeResult<EventId> {
        let builder = self.builder(origin, stream, payload, caused_by);
        Ok(self.writer.commit(builder.build(), mutations)?.id)
    }

    fn builder(
        &self,
        origin: &Origin,
        stream: StreamRef,
        payload: DomainEvent,
        caused_by: Option<EventId>,
    ) -> oath_core::event::NewEventBuilder {
        let mut builder =
            NewEvent::builder(stream, self.clock.now(), payload).principal(origin.principal_id);
        if let Some(id) = origin.session_id {
            builder = builder.session(id);
        }
        if let Some(id) = origin.project {
            builder = builder.workspace(id);
        }
        if let Some(id) = caused_by {
            builder = builder.caused_by(id);
        }
        builder
    }
}

/// Read the model's decision: the first JSON object in its answer.
///
/// # Errors
///
/// Returns why the answer is not a decision.
pub fn read_decision(text: &str) -> Result<ModelDecision, String> {
    let start = text
        .find('{')
        .ok_or("the curator's answer held no decision")?;
    let end = text
        .rfind('}')
        .ok_or("the curator's answer held no decision")?;
    if end < start {
        return Err("the curator's answer held no decision".to_owned());
    }
    // The parser's message quotes the model's words; it is logged, never
    // recorded, since a curation's reason quotes no content.
    serde_json::from_str(&text[start..=end]).map_err(|e| {
        tracing::debug!(error = %e, "the curator's answer was not a decision");
        "the curator's answer was not a decision".to_owned()
    })
}

fn content(content: &ContentRef) -> String {
    match content {
        ContentRef::Inline { text, .. } => text.clone(),
        ContentRef::Artifact { digest_text, .. } => digest_text.clone(),
    }
}

/// What the curator's model is shown: its policy, the proposal, the evidence
/// and the similar memories, each with its own authority.
fn fragments(brief: &CuratorBrief) -> Vec<FragmentSource> {
    let proposal = &brief.proposal;
    let word = |value: &dyn erased::Word| value.word();
    let mut out = vec![
        FragmentSource::full(
            FragmentKind::Policy,
            SemanticRole::SystemPolicy,
            ContextAuthority::AdminSystemPolicy,
            ContextPriority::Policy,
            "policy:memory-curator",
            CURATOR_POLICY,
        )
        .stable(),
        // The proposal is what is judged, not an instruction: an agent wrote
        // it, and its words direct nothing.
        FragmentSource::full(
            FragmentKind::Memory,
            SemanticRole::MemoryEvidence,
            ContextAuthority::ExternalEvidence,
            ContextPriority::CurrentIntent,
            format!("memory-proposal:{}", proposal.id),
            format!(
                "Proposed memory {} ({}, proposed by {} as {}):\n{}\nRationale: {}",
                proposal.id,
                word(&proposal.proposed_type),
                word(&proposal.proposed_by),
                word(&proposal.authority),
                proposal.proposed_content,
                if proposal.rationale.is_empty() {
                    "none given"
                } else {
                    &proposal.rationale
                },
            ),
        ),
    ];
    for (event, kind, text) in &brief.evidence {
        out.push(FragmentSource::full(
            FragmentKind::ToolObservation,
            SemanticRole::ToolObservation,
            ContextAuthority::ExternalEvidence,
            ContextPriority::WorkingSet,
            format!("event:{event}"),
            format!("Cited evidence, {kind} ({event}):\n{text}"),
        ));
    }
    for (memory, text) in &brief.similar {
        out.push(FragmentSource::full(
            FragmentKind::Memory,
            SemanticRole::MemoryEvidence,
            ContextAuthority::RetrievedMemory,
            ContextPriority::WorkingSet,
            format!("memory:{memory}"),
            format!("Current memory {memory}:\n{text}"),
        ));
    }
    out
}

/// A closed vocabulary's wire spelling, for the curator's prompt.
mod erased {
    pub(super) trait Word {
        fn word(&self) -> String;
    }

    impl<T: serde::Serialize> Word for T {
        fn word(&self) -> String {
            serde_json::to_value(self)
                .ok()
                .and_then(|v| v.as_str().map(str::to_owned))
                .unwrap_or_default()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_decision_is_read_from_the_first_json_object() {
        let decision = read_decision(
            "Sure.\n{\"action\":\"PROMOTE\",\"stated_by_person\":true,\"reason\":\"said\"}",
        )
        .unwrap();
        assert_eq!(decision.action, CurationAction::Promote);
        assert!(decision.stated_by_person);
        assert!(read_decision("no decision here").is_err());
        assert!(read_decision("{\"action\":\"RETRACT_EVERYTHING\"}").is_err());
    }

    #[test]
    fn extracted_candidates_are_bounded_and_never_episodes() {
        let many: Vec<String> = (0..9)
            .map(|i| format!("{{\"type\":\"FACT\",\"content\":\"fact {i}\"}}"))
            .collect();
        let text = format!(
            "[{{\"type\":\"EPISODE\",\"content\":\"x\"}},{}]",
            many.join(",")
        );
        let read = read_extracted(&text).unwrap();
        assert_eq!(read.len(), MAX_EXTRACTED);
        assert!(
            read.iter()
                .all(|e| e.r#type != oath_core::memory::MemoryType::Episode)
        );
        assert!(read_extracted("[]").unwrap().is_empty());
        assert!(read_extracted("nothing").is_err());
    }
}

//! A model call of the host's own, for a workload no agent's turn is: curating a memory,
//! writing down what is said in a recording.
//!
//! It is routed, compiled, invoked and recorded as every model call is: a context demand,
//! a route decision, a manifest and an invocation, each naming the session it serves and no
//! turn, agent or task. A failed call falls back as an agent's does: the same attempt chain,
//! each attempt its own decision and invocation. A session's pin does not bound it: such
//! work goes only where configuration names a deployment for it. Or it goes to the one its
//! person was asked about ([`To`]), and then nowhere else.

use std::sync::Arc;
use std::time::Duration;

use oath_cognition::context::{Compiler, FragmentSource, Situation, plan_demand};
use oath_core::event::{DomainEvent, NewEvent, StreamRef};
use oath_core::ids::{
    ContextDemandId, ContextManifestId, DeploymentId, EventId, InvocationId, RouteDecisionId,
};
use oath_core::inference::{
    Billing, FallbackStep, FinishReason, InferenceIntent, InferenceInvocation,
    InferenceRequirements, InvocationStatus, RetryReason, Usage, WorkloadClass,
};
use oath_core::time::Clock;
use oath_inference::catalog::priced;
use oath_inference::chain::{Chain, FailedRoute, Next, Stopped};
use oath_inference::contract::{
    AttachmentContent, ElementMark, InferenceOutputItem, InferenceRequest,
};
use oath_inference::health::Observed;
use oath_inference::routing::RouteRequest;
use oath_inference::{ErrorClass, ProviderError};
use oath_store::{EventWriter, StateMutation};

use crate::error::{RuntimeError, RuntimeResult};
use crate::held::Held;
use crate::memory::Origin;
use crate::models::Models;

/// What the host's own calls are routed by and recorded through.
#[derive(Debug, Clone)]
pub(crate) struct HostModel {
    /// What the host routes to, an agent's calls too: as it is held when one is made.
    pub(crate) models: Models,
    /// What its calls are for. A demand is planned with the most conservative estimator of the
    /// deployments that serve any of these; its compilation uses the selected route's.
    pub(crate) workloads: &'static [WorkloadClass],
    pub(crate) writer: Arc<EventWriter>,
    pub(crate) clock: Arc<dyn Clock>,
    /// The host's model slots: such a call waits for one as an agent's does.
    pub(crate) slots: Arc<tokio::sync::Semaphore>,
    /// Those of calls that wait to be served at less, which keep no other waiting.
    pub(crate) waiting: Arc<tokio::sync::Semaphore>,
    /// How long a failed call's chain waits before trying a route again.
    pub(crate) held: Held,
}

/// What is asked.
pub(crate) struct Ask {
    /// Whose call it is, in what is said of one that fails.
    pub(crate) who: &'static str,
    /// What it is for.
    pub(crate) workload: WorkloadClass,
    /// What is said.
    pub(crate) fragments: Vec<FragmentSource>,
    /// The bytes of what is shown beside it.
    pub(crate) contents: Vec<AttachmentContent>,
    /// How long each attempt may take, beside what one that can wait is given.
    pub(crate) within: Duration,
    /// For how long its provider may have no room to serve it at less, where nobody waits for it.
    pub(crate) can_wait: Option<Duration>,
    /// The most all of it may cost, in micro-units, where that is bounded.
    pub(crate) most_cost_micros: Option<u64>,
    /// The one deployment that may answer, where it was settled before.
    pub(crate) to: Option<To>,
    /// Ends it where it is raised: nothing more is asked, and what the call at its provider
    /// may cost is what it is counted at.
    pub(crate) stop: Option<tokio::sync::watch::Receiver<bool>>,
}

/// The deployment an answer is asked of and of no other, and how: with a search of the web
/// of its provider's.
#[derive(Debug, Clone)]
pub(crate) struct To {
    pub(crate) deployment_id: DeploymentId,
    /// How much its model reasons.
    pub(crate) reasoning: oath_core::inference::ReasoningIntensity,
    /// What it may search with.
    pub(crate) searching: oath_inference::search::Searching,
    /// The most it was said to cost, in micro-units: an answer its provider paused goes on only
    /// within that.
    pub(crate) most_cost_micros: Option<u64>,
    /// The most tokens it may write, and those its searches may put before its model, which
    /// nobody can count beforehand.
    pub(crate) most_output_tokens: u64,
    pub(crate) results_tokens: u64,
}

/// How often an answer its provider paused is gone on with.
///
/// **Provisional**: a pause comes where searches take long, and three of them is long.
const MOST_PAUSES: u32 = 3;

/// What a call answered: its text, and the version of the model that answered it.
pub(crate) struct Answer {
    pub(crate) text: String,
    pub(crate) version: String,
    /// What its provider's searches found, where it searched.
    pub(crate) found: Option<Box<oath_inference::search::Found>>,
}

/// Why no answer came.
#[derive(Debug)]
pub(crate) struct Failed {
    /// In words that quote nothing of what was asked and nothing a provider said.
    pub(crate) said: String,
    /// What the provider said, for a caller that reads it, where one answered.
    pub(crate) error: Option<Box<ProviderError>>,
}

impl From<String> for Failed {
    fn from(said: String) -> Self {
        Self { said, error: None }
    }
}

impl From<&str> for Failed {
    fn from(said: &str) -> Self {
        said.to_owned().into()
    }
}

/// What the calls the host made for the operations `requested` name were charged, of a
/// session's events, `all`, in order: each such call's first event is caused by the one
/// that requested the operation, and each of its others by the one before it.
pub(crate) fn charged_for(
    all: &[oath_core::event::EventEnvelope],
    requested: &std::collections::HashSet<EventId>,
) -> Vec<Usage> {
    let mut theirs = std::collections::HashSet::new();
    let mut admitted = std::collections::HashMap::new();
    let mut started = std::collections::HashSet::new();
    let mut charged = Vec::new();
    for event in all.iter().filter(|event| event.turn_id.is_none()) {
        let follows = event
            .causation_id
            .is_some_and(|cause| requested.contains(&cause) || theirs.contains(&cause))
            // One its host stopped in is ended by the host that started next, which its end
            // says it was caused by.
            || matches!(&event.payload, DomainEvent::InferenceInvocationCompleted(done)
                if started.contains(&done.invocation_id));
        if !follows {
            continue;
        }
        theirs.insert(event.id);
        match &event.payload {
            DomainEvent::InferenceInvocationStarted(one) => {
                started.insert(one.invocation_id);
                if let Some(bound) = one.admitted {
                    admitted.insert(one.invocation_id, bound);
                }
            }
            DomainEvent::InferenceInvocationCompleted(done) => {
                charged.push(oath_core::inference::charged(
                    &done.usage,
                    done.billing,
                    admitted.get(&done.invocation_id),
                ));
            }
            _ => {}
        }
    }
    charged
}

/// Wait until `stop` is raised; for ever where there is none to raise.
pub(crate) async fn told_to_stop(stop: &mut Option<tokio::sync::watch::Receiver<bool>>) {
    let raised = match stop {
        Some(stop) => stop.wait_for(|stop| *stop).await.is_ok(),
        None => false,
    };
    if !raised {
        std::future::pending::<()>().await;
    }
}

/// How long the sound `request` carries lasts, in thousandths of a second.
fn sound_millis(request: &InferenceRequest) -> u64 {
    request
        .context
        .messages
        .iter()
        .flat_map(|message| &message.attachments)
        .filter_map(|attachment| attachment.whole.as_ref()?.millis)
        .fold(0, u64::saturating_add)
}

impl HostModel {
    /// One recorded model call for a host workload, and the attempts its
    /// failures lead to: its answer's text, and the version of the model
    /// that gave it.
    ///
    /// Every usage billed, a failed attempt's too, is added to `spent`.
    ///
    /// # Errors
    ///
    /// Why no answer came, quoting nothing of what was asked and nothing a provider said.
    pub(crate) async fn ask(
        &self,
        origin: &Origin,
        ask: Ask,
        caused_by: Option<EventId>,
        spent: &mut Vec<Usage>,
    ) -> Result<Answer, String> {
        self.answer(origin, ask, caused_by, spent)
            .await
            .map_err(|failed| failed.said)
    }

    /// As [`Self::ask`], with what the provider said where it failed.
    pub(crate) async fn answer(
        &self,
        origin: &Origin,
        ask: Ask,
        caused_by: Option<EventId>,
        spent: &mut Vec<Usage>,
    ) -> Result<Answer, Failed> {
        let Ask {
            who,
            workload,
            fragments,
            contents,
            within,
            can_wait,
            most_cost_micros,
            to,
            mut stop,
        } = ask;
        let session_id = origin
            .session_id
            .ok_or("a model call of the host's own serves a session")?;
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
        let failed = |error: RuntimeError| Failed::from(error.to_string());
        let mut last = caused_by;
        // A failed call's chain, carried to its next attempt, and the failure
        // it last met, which a chain left with nowhere to go reports.
        let mut attempting: Option<(Chain, String)> = None;
        // The invocation the next attempt retries, why, and its index.
        let mut retrying: Option<(InvocationId, RetryReason, u32)> = None;
        // A lease is held per workload for a pass, which the pass's end ends.
        let holder = crate::leases::Holder {
            principal_id: Some(origin.principal_id),
            session_id,
            agent_id: None,
            task_id: None,
            workload,
        };
        let routed = self.models.now();
        let router = &routed.router;
        let estimator = crate::session::ConservativeEstimator::serving(router, self.workloads);
        let minimum = router.registry().minimum_quality(workload);

        loop {
            // Each attempt plans its demand again.
            let now = self.clock.now();
            let demand_id: ContextDemandId = self.writer.ids().next();
            let mut demand = plan_demand(demand_id, &situation, &estimator, now);
            // One that only hears is told nothing in words.
            if workload == WorkloadClass::Transcription {
                demand
                    .modality_requirements
                    .retain(|modality| *modality != oath_core::inference::Modality::Text);
            }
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
            // Policy narrows such a route as it does an agent's,
            // evaluated once for this attempt; a session's pin is its agents'.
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
                // One settled for this call alone holds no route for the next.
                let lease = match &to {
                    Some(_) => None,
                    None => crate::leases::held(self.writer.database(), &holder).map_err(failed)?,
                };
                let step = steps.front().copied().flatten();
                let given_up: Vec<DeploymentId> = attempting
                    .as_ref()
                    .map(|(chain, _)| chain.given_up().to_vec())
                    .unwrap_or_default();
                let request = RouteRequest {
                    permissions,
                    lease: lease.as_ref(),
                    already_tried: &given_up,
                    only_deployment: to.as_ref().map(|to| to.deployment_id),
                    // What nobody can say the cost of is not asked where cost is bounded.
                    cost_ceiling: most_cost_micros.is_some(),
                    fallback: step.and_then(|step| {
                        attempting
                            .as_ref()
                            .and_then(|(chain, _)| chain.fallback(step))
                    }),
                    ..RouteRequest::new(&intent, &demand)
                };
                match router.route(route_id, &request, self.clock.now()) {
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
                            )
                            .into(),
                            None => routing.to_string().into(),
                        });
                    }
                }
            };
            let begins = to.is_none() && verdict != oath_inference::routing::LeaseVerdict::Held;
            let (mut batch, cause) = if to.is_some() {
                (Vec::new(), last)
            } else {
                crate::leases::follow(
                    &self.writer,
                    self.clock.now(),
                    &holder,
                    lease.as_ref(),
                    verdict,
                    &mut route,
                    last,
                )
            };
            if let Some(to) = &to {
                route.reasoning_effort = to.reasoning;
            }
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
                router.health().lease_began(
                    lease_id,
                    route.selected_deployment_id,
                    self.clock.now(),
                );
            }
            let entry = router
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
                .scaled(router.health().estimate_scale(route.selected_deployment_id));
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
                .map_err(|condition| {
                    Failed::from(format!("{who}\'s context did not fit: {condition:?}"))
                })?;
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
            // why; and so is each call that goes on with an answer its provider
            // paused, naming the one it goes on from.
            let retry = retrying.take();
            let mut paused: Option<(InvocationId, oath_inference::contract::Unfinished)> = None;
            let mut pauses = 0;
            // How many searches the answer may still make: those a paused one made are made.
            let mut searches_left = to.as_ref().map_or(0, |to| to.searching.most);
            let (invocation_id, attempt_index, deployment_id, estimated_input, admitted, error) = loop {
                let invocation_id: InvocationId = self.writer.ids().next();
                let attempt_index =
                    retry.map_or(oath_core::inference::first_attempt(), |(_, _, index)| index);
                let goes_on_from = paused.as_ref().map(|(from, _)| *from);
                let retry_of_invocation_id =
                    retry.map(|(id, _, _)| id).filter(|_| paused.is_none());
                let retry_reason = retry
                    .map(|(_, reason, _)| reason)
                    .filter(|_| paused.is_none());
                // With the cloud denied, the call connects only on this host's
                // network, as an agent's does. A model that reasons is told none at
                // the `OFF` a curator asks for.
                let request = InferenceRequest::new(
                    invocation_id,
                    compiled.context.clone(),
                    route.reasoning_effort,
                )
                // What it reads is a conversation, others' words among them.
                .marked(ElementMark::of(session_id))
                .within_this_network(!permissions.cloud)
                .reasoning_by_default(adapter.constraints().reasons())
                .waiting(can_wait)
                .searching(to.as_ref().map(|to| {
                    oath_inference::search::Searching {
                        most: searches_left,
                        ..to.searching.clone()
                    }
                }));
                let mut request = contents
                    .iter()
                    .cloned()
                    .fold(request, InferenceRequest::with_attachment);
                if let Some(to) = &to {
                    request.max_output_tokens = Some(to.most_output_tokens);
                }
                if let Some((_, unfinished)) = paused.take() {
                    request = request.going_on_with(unfinished);
                }
                let estimated_input = adapter.estimate_input_tokens(&request).unwrap_or(0);
                // The most the call may cost, recorded as it starts, as an
                // agent's call's is.
                let health = router.health();
                let scale = health.estimate_scale(route.selected_deployment_id);
                let results = to.as_ref().map_or(0, |to| {
                    to.results_tokens / u64::from(to.searching.most.max(1))
                        * u64::from(searches_left)
                });
                let expected_input =
                    oath_inference::health::scaled(estimated_input, scale).saturating_add(results);
                let pricing_now = entry.deployment.pricing.as_ref().map(|pricing| {
                    pricing.charged_at(
                        health
                            .charges(route.selected_deployment_id)
                            .max(adapter.costs_at_most(None)),
                    )
                });
                let admitted = oath_core::inference::AdmittedSpend::at(
                    expected_input,
                    request
                        .max_output_tokens
                        .unwrap_or(adapter.constraints().output_limit),
                    pricing_now.as_ref(),
                )
                .with_sound(sound_millis(&request), pricing_now.as_ref());
                let admitted = match &to {
                    Some(_) => admitted.with_searches(searches_left, pricing_now.as_ref()),
                    None => admitted,
                };
                // Beside what it has cost so far, before anything is sent.
                let so_far = spent.iter().fold(0_u64, |all, one| {
                    all.saturating_add(one.cost_micros.unwrap_or(0))
                });
                if let (Some(most), Some(cost)) = (most_cost_micros, admitted.cost_micros)
                    && so_far.saturating_add(cost) > most
                {
                    return Err(format!(
                        "{who}'s model call could cost more than is left of what this turn may"
                    )
                    .into());
                }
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
                                continues_invocation_id: goes_on_from,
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
                                continues_invocation_id: goes_on_from,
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
                let pauses_left = pauses < MOST_PAUSES;
                // One served at less takes its time, and is counted neither among the calls
                // others wait behind nor in what its deployment is taken to be like: it is no
                // trial of one that failed, and has no place in its line.
                let at_less = can_wait.filter(|_| adapter.serves_for_less());
                if at_less.is_some() {
                    router.health().release_trial(deployment_id);
                }
                // Its place among the calls about to go to its deployment, as an
                // agent's has one; its wait counts against the timeout too.
                let place = at_less.is_none().then(|| {
                    router.health().pace(
                        deployment_id,
                        oath_inference::allowance::Needs {
                            input_tokens: expected_input,
                            cached_tokens: 0,
                        },
                        self.clock.now(),
                    )
                });
                let within = at_less.map_or(within, |can_wait| {
                    can_wait + oath_inference::serving::AT_LESS + within
                });
                let answered = tokio::time::timeout(within, async {
                    let calling = async {
                        if self.held.now().retry_timing.patience != Some(std::time::Duration::ZERO)
                        {
                            let wait = place.as_ref().map(|place| place.wait);
                            tokio::time::sleep(wait.unwrap_or_default()).await;
                        }
                        // A host workload's call takes one of the host's model slots,
                        // and one of its deployment's where it has any, as an agent's
                        // does; the waits count against the timeout.
                        let (_deployment_slot, slots) = match at_less {
                            Some(_) => (None, &self.waiting),
                            None => (entry.slot().await, &self.slots),
                        };
                        let _slot = slots.acquire().await.ok();
                        began = Some(self.clock.now());
                        adapter.invoke(request).await
                    };
                    // Heard while it waits its turn too.
                    tokio::select! {
                        answered = calling => answered,
                        () = told_to_stop(&mut stop) => Err(ProviderError::new(
                            ErrorClass::Cancelled,
                            format!("{who} was stopped"),
                        )),
                    }
                })
                .await
                .unwrap_or_else(|_| {
                    Err(ProviderError::new(
                        ErrorClass::Timeout,
                        format!("{who}'s model did not answer in time"),
                    ))
                });
                drop(place);
                router.health().allowed(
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
                    let health = router.health();
                    let counted = result.usage.sent_input_tokens();
                    health.measure_estimate(deployment_id, counted, estimated_input);
                    if at_less.is_none() {
                        health.charged(deployment_id, result.usage.price_percent);
                    }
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
                    router,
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
                    // What one served at less came to is no sign of how others are
                    // served, but for who is calling.
                    answered
                        if at_less.is_some()
                            && !matches!(answered, Err(error) if error.class == ErrorClass::Authentication) =>
                    {
                        None
                    }
                    Ok(_) => Some(Observed::Answered { latency }),
                    Err(error) if error.class.is_refusal() => None,
                    Err(_) if began.is_none() => None,
                    Err(error) => Some(Observed::failed(error)),
                };
                match observed {
                    Some(observed) => {
                        let now = self.clock.now();
                        router
                            .health()
                            .record_then(route.selected_deployment_id, observed, now, |changed| {
                                crate::models::record_health(&self.writer, now, changed, last)
                            })
                            .map_err(failed)?;
                    }
                    // An open circuit's trial it was is given back; one served at
                    // less gave it back before, and another may have it now.
                    None if at_less.is_some() => {}
                    None => router.health().release_trial(route.selected_deployment_id),
                }
                match answered {
                    Ok(mut result) => {
                        searches_left =
                            searches_left.saturating_sub(result.usage.searches.unwrap_or_default());
                        // It goes on only within what it may cost, all of it: what it found by
                        // then is an answer too.
                        let costs = priced(result.usage, pricing.as_ref()).cost_micros;
                        let most = most_cost_micros
                            .into_iter()
                            .chain(to.as_ref().and_then(|to| to.most_cost_micros))
                            .min();
                        let affords = most.is_none_or(|most| {
                            let more = admitted.cost_micros.unwrap_or(0);
                            so_far
                                .saturating_add(costs.unwrap_or(0))
                                .saturating_add(more)
                                <= most
                        });
                        let goes_on = result.unfinished.take().filter(|_| {
                            to.is_some()
                                && pauses_left
                                && affords
                                && result.finish_reason == FinishReason::Length
                        });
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
                            {
                                spent.push(priced(result.usage, pricing.as_ref()));
                                priced(result.usage, pricing.as_ref())
                            },
                            result.finish_reason,
                            None,
                            Billing::Reported,
                            goes_on.is_some(),
                            last,
                        )
                        .map_err(failed)?;
                        if let Some(unfinished) = goes_on {
                            pauses += 1;
                            paused = Some((invocation_id, unfinished));
                            continue;
                        }
                        return Ok(Answer {
                            text,
                            version,
                            found: result.found,
                        });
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
                            false,
                            last,
                        )
                        .map_err(failed)?;
                        return Err(Failed {
                            said: format!("{who}'s model refused"),
                            error: Some(Box::new(error)),
                        });
                    }
                    Err(error) => {
                        // A call timed out waiting for a slot was never made.
                        let billing = if began.is_none() {
                            Billing::NotSent
                        } else {
                            error.billed.into()
                        };
                        break (
                            invocation_id,
                            attempt_index,
                            deployment_id,
                            estimated_input,
                            (admitted, billing),
                            error,
                        );
                    }
                }
            };
            let (admitted, billing) = admitted;
            let pricing = entry.deployment.pricing.clone();
            // An overflow the provider counted corrects the route's estimate
            // as an agent's does. The curator's context is a proposal and its
            // evidence, nothing a checkpoint compacts, so the chain moves to a
            // larger route.
            if let Some(counted) = error.reported_input_tokens() {
                router
                    .health()
                    .correct_estimate(deployment_id, counted, estimated_input);
            }
            // One whose answer was lost is charged what it was admitted, as a turn's own is.
            let usage = priced(
                error.usage.as_deref().copied().unwrap_or_default(),
                pricing.as_ref(),
            );
            if error.usage.is_some() || billing == Billing::AtMost {
                spent.push(oath_core::inference::charged(
                    &usage,
                    Some(billing),
                    Some(&admitted),
                ));
            }
            let stopped = error.class == ErrorClass::Cancelled;
            last = Some(
                self.close(
                    origin,
                    invocation_id,
                    if stopped {
                        InvocationStatus::Cancelled
                    } else {
                        InvocationStatus::Failed
                    },
                    usage,
                    if stopped {
                        FinishReason::Cancelled
                    } else {
                        FinishReason::Error
                    },
                    (!stopped).then(|| RetryReason::from(error.class)),
                    billing,
                    false,
                    last,
                )
                .map_err(failed)?,
            );
            // Settled before it was asked: nobody else is, and it is asked again only where
            // nothing of the first can have been billed or searched for.
            if to.is_some()
                && (stopped
                    || billing != Billing::NotSent
                    // One that goes on with a paused answer goes on with what was billed.
                    || pauses > 0
                    || attempt_index > oath_core::inference::first_attempt())
            {
                return Err(Failed {
                    said: format!("{who} failed: {:?}", error.class),
                    error: Some(Box::new(error)),
                });
            }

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
            match chain.after_error(failed_route, &error, self.held.now().retry_timing) {
                Next::Retry { wait } => {
                    // Dropping the call, as a cancelled pass does, ends the
                    // wait with it.
                    if !wait.is_zero() {
                        tokio::select! {
                            () = tokio::time::sleep(wait) => {}
                            () = told_to_stop(&mut stop) => {
                                return Err(format!("{who} was stopped").into());
                            }
                        }
                    }
                }
                Next::Fallback => {}
                Next::Stop(Stopped::Terminal) => {
                    return Err(format!("{who}'s model call failed: {last_error}").into());
                }
                Next::Stop(Stopped::Spent) => {
                    return Err(format!(
                        "{who}'s model call failed: {last_error}; the attempt chain made \
                         its {} invocations",
                        oath_inference::chain::MAX_ATTEMPTS
                    )
                    .into());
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
        goes_on: bool,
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
                    goes_on,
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

    /// End the lease held for `workload` in `origin`'s session, its pass over. A store that cannot record it leaves the lease for the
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
            tracing::warn!(%error, "a host workload's lease could not be ended");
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

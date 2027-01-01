//! Deterministic route selection.
//!
//! Routing is deterministic policy, not model judgement. V1 is a deterministic hard filter and a
//! static quality score, route changes to be auditable.
//!
//! The design is what makes that last part real: every decision records the candidates it
//! *excluded* and why. A router that reports only its winner cannot be debugged, because the
//! interesting question when routing goes wrong is always about the candidate that should have
//! won.
//!
//! # Order of operations
//!
//! ```text
//! hard filter          eliminate candidates that cannot satisfy the request:
//!      ↓               the fallback step's, what it serves, what it can do,
//!      ↓               its lifecycle, a price a cost ceiling needs, policy,
//!      ↓               a person's pin, and its health: a cooldown, an open
//!      ↓               circuit, a rejected credential
//! score                its model's configured quality for the workload,
//!      ↓               discounted by its expected cost and its observed
//!      ↓               latency as configured, while it is degraded, and
//!      ↓               for a verifier where its model is of the
//!      ↓               implementer's family
//! local first          a local candidate within the configured margin wins
//!      ↓
//! deterministic tie    configuration order
//!      ↓
//! stability            a held lease keeps its route unless that route is
//!                      excluded or another scores at least a fifth higher
//! ```
//!
//! Hard policy is never softened by scoring. A candidate eliminated by the filter does not come
//! back because it scored well.
//!
//! # What is not here yet
//!
//! Quota has no milestone yet, and learned routing none either. [`Router::reconsider`] exists
//! because needs it — a compilation that cannot fit must be able to send the loop back to
//! routing — and it is a re-filter rather than a fallback chain.

use oath_core::context::ContextDemand;
use oath_core::ids::{DeploymentId, RouteDecisionId};
use oath_core::inference::{
    CandidateScore, InferenceIntent, LeaseEndReason, ModelConstraints, ModelLifecycle, PolicyTag,
    ProviderKind, ReasoningIntensity, RouteDecision, RouteExclusion, RouteLease,
};
use oath_core::session::{RoutePin, RoutePinKind};
use oath_core::time::Timestamp;

use std::sync::Arc;

use oath_core::ids::ModelId;
use oath_core::inference::{FallbackStep, HealthState};

use crate::catalog::{ModelRegistry, RegisteredDeployment};
use crate::health::{Admission, Health, severity};

/// The reason the one candidate there was is excluded, as an error's words end;
/// nothing where there were several, each with its own.
fn only_reason(exclusions: &[RouteExclusion]) -> String {
    match exclusions {
        [one] => format!(": {}", one.reason),
        _ => String::new(),
    }
}

/// Why no route could be selected.
#[derive(Debug, Clone, PartialEq, thiserror::Error)]
pub enum RoutingError {
    /// Every candidate was eliminated by the hard filter.
    ///
    /// Carries the exclusions and their reasons, because "no route" with no
    /// explanation is the least actionable failure a runtime can report.
    #[error(
        "no deployment satisfies the request; {} candidate(s) excluded{}",
        exclusions.len(),
        only_reason(exclusions)
    )]
    NoCandidate {
        /// What was considered, and why each was excluded.
        exclusions: Vec<RouteExclusion>,
    },

    /// Every candidate that could have served was excluded by a policy
    /// setting or a person's pin, which a turn reports as policy blocking it
    /// rather than as a failure.
    #[error(
        "policy or the session's pin leaves no deployment; {} candidate(s) excluded",
        exclusions.len()
    )]
    PolicyBlocked {
        /// What was considered, and why each was excluded.
        exclusions: Vec<RouteExclusion>,
    },

    /// The registry holds nothing at all.
    #[error("no deployment is registered")]
    EmptyRegistry,
}

/// What policy permits for one invocation, decided before routing.
///
/// The router does not read policy itself: it is a pure function of the
/// registry and the request, so the caller evaluates policy and passes the
/// answer in. The default permits nothing, which is the safe direction for
/// every field; [`RoutingPermissions::SILENCE`] is what policy answers when no
/// rule speaks.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RoutingPermissions {
    /// Whether a candidate that cannot natively honour a requested schema may
    /// answer it by fallback parsing.
    pub structured_output_fallback: bool,
    /// Whether a deployment reached in the cloud may be routed to
    /// (`inference.routing.cloud`). Denied, only one reached at a loopback or a
    /// private address remains.
    pub cloud: bool,
    /// Whether Anthropic's deployments may be (`inference.provider.anthropic`).
    pub anthropic: bool,
    /// Whether OpenAI's may be (`inference.provider.openai`).
    pub openai: bool,
    /// Whether Google's may be (`inference.provider.google`).
    pub google: bool,
    /// Whether a compatible server's may be
    /// (`inference.provider.openai_compatible`).
    pub openai_compatible: bool,
    /// Whether a fallback may reach a model below the workload's minimum
    /// quality (`inference.routing.degraded_fallback`).
    pub degraded_fallback: bool,
}

impl RoutingPermissions {
    /// Nothing permitted: only the scripted model, which sends nothing
    /// anywhere, can be routed to.
    pub const NONE: Self = Self {
        structured_output_fallback: false,
        cloud: false,
        anthropic: false,
        openai: false,
        google: false,
        openai_compatible: false,
        degraded_fallback: false,
    };

    /// What policy answers when no rule speaks: every provider and the
    /// cloud, and neither fallback parsing nor a degraded fallback.
    pub const SILENCE: Self = Self {
        structured_output_fallback: false,
        cloud: true,
        anthropic: true,
        openai: true,
        google: true,
        openai_compatible: true,
        degraded_fallback: false,
    };

    /// Whether `provider`'s deployments may be routed to. The scripted model
    /// is never subject to a provider setting, since it sends nothing.
    #[must_use]
    pub const fn provider(&self, provider: ProviderKind) -> bool {
        match provider {
            ProviderKind::Anthropic => self.anthropic,
            ProviderKind::Openai => self.openai,
            ProviderKind::Google => self.google,
            ProviderKind::OpenaiCompatible => self.openai_compatible,
            ProviderKind::Scripted => true,
        }
    }
}

/// What a host prefers among the candidates the hard filter leaves:
/// configuration, never policy, so a preference never excludes anything.
///
/// Both are whole percentages, so that no floating-point comparison decides
/// a route.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RoutingPreferences {
    /// How much of a candidate's quality its expected cost may take, as a
    /// percentage: the most expensive candidate loses this share, the free
    /// one none.
    pub cost_weight: u32,
    /// How much of what is left its observed latency may take, as a
    /// percentage: the slowest candidate loses this share, and one not yet
    /// seen to answer none.
    pub latency_weight: u32,
    /// Within what percentage of the best candidate's score a local one is
    /// chosen instead. Zero chooses on score alone.
    pub local_first_margin: u32,
}

impl Default for RoutingPreferences {
    fn default() -> Self {
        Preset::Balanced.preferences()
    }
}

/// A named set of preferences, which compiles into weights and nothing else.
///
/// **Provisional**, each preset's numbers: presets and not their values.
/// `offline` and `private` are policy, `inference.routing.cloud` denied, not
/// preferences.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Preset {
    /// Quality first, with cost a modest discount. The default.
    Balanced,
    /// Quality alone.
    Frontier,
    /// Cost weighed heavily.
    Cheap,
    /// Balanced, with observed latency weighed heavily.
    Fast,
    /// Balanced, with a local candidate chosen within a quarter of the best.
    LocalFirst,
}

impl Preset {
    /// The preset a configuration names, by its name.
    #[must_use]
    pub fn from_name(name: &str) -> Option<Self> {
        match name {
            "balanced" => Some(Self::Balanced),
            "frontier" => Some(Self::Frontier),
            "cheap" => Some(Self::Cheap),
            "fast" => Some(Self::Fast),
            "local-first" => Some(Self::LocalFirst),
            _ => None,
        }
    }

    /// What it compiles into.
    #[must_use]
    pub const fn preferences(self) -> RoutingPreferences {
        let (cost_weight, latency_weight, local_first_margin) = match self {
            Self::Balanced => (20, 0, 0),
            Self::Frontier => (0, 0, 0),
            Self::Cheap => (80, 0, 0),
            Self::Fast => (20, 60, 0),
            Self::LocalFirst => (20, 0, 25),
        };
        RoutingPreferences {
            cost_weight,
            latency_weight,
            local_first_margin,
        }
    }
}

/// One routing question: what is asked, and what constrains the answer.
#[derive(Debug, Clone)]
pub struct RouteRequest<'a> {
    /// What the invocation is for and needs.
    pub intent: &'a InferenceIntent,
    /// The pre-route demand.
    pub demand: &'a ContextDemand,
    /// The output schema, where one is required.
    pub schema: Option<&'a serde_json::Value>,
    /// What policy permits.
    pub permissions: RoutingPermissions,
    /// The session's pin, which a route must keep within.
    pub pin: Option<&'a RoutePin>,
    /// Whether a cost ceiling applies, so that a deployment whose cost
    /// cannot be known cannot be chosen.
    pub cost_ceiling: bool,
    /// Deployments already tried for this invocation.
    pub already_tried: &'a [DeploymentId],
    /// Deployments this invocation's chain has called without keeping an
    /// answer, though no step excludes them: one whose overflowing context
    /// was compacted for it again. A plan among them holds the chain off
    /// deployments billed per token, as one it gave up does.
    pub called: &'a [DeploymentId],
    /// The lease that holds this workload's route for its holder, if one
    /// does: its route is kept unless a reason ends it.
    pub lease: Option<&'a RouteLease>,
    /// The fallback step a failed attempt asks for, if one failed.
    pub fallback: Option<Fallback>,
    /// For a verifier, the model family of the implementer whose change set
    /// it checks, which its route is preferred away: a soft preference that
    /// never excludes a candidate.
    pub other_family_than: Option<&'a str>,
    /// The one model that may answer, by its configured name: the one its
    /// person named to answer where another declined.
    pub only_model: Option<&'a str>,
    /// The one deployment that may answer, whatever it is named to serve: one
    /// settled before the call, which its person was asked about by name.
    pub only_deployment: Option<DeploymentId>,
}

/// What a decision after a failure is restricted: the step, and the route that
/// failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Fallback {
    /// The step.
    pub step: FallbackStep,
    /// The deployment that failed.
    pub deployment_id: DeploymentId,
    /// Its model.
    pub model_id: ModelId,
    /// Its provider.
    pub provider: ProviderKind,
}

/// How much of its score a degraded deployment keeps, in percent.
///
/// **Provisional** (deployment score): a deployment a quarter of whose recent
/// calls failed loses a quarter of its score, so an equal healthy one is
/// preferred and a much better degraded one still wins.
pub const DEGRADED_KEEPS: u64 = 75;

/// How much of its score a verifier's candidate keeps where its model is of
/// the implementer's family, in percent.
///
/// **Provisional**: another family's model is chosen over the implementer's
/// unless the implementer's family scores at least a quarter higher, so that
/// diversity is preferred and never bought with a much weaker model. It
/// never excludes a candidate, and never raises a verdict's authority.
pub const SAME_FAMILY_KEEPS: u64 = 80;

/// A route chosen, and what it means for the lease the request held.
#[derive(Debug, Clone, PartialEq)]
pub struct Routed {
    /// The decision, naming the held lease where it kept its route.
    pub decision: RouteDecision,
    /// What became of the held lease.
    pub lease: LeaseVerdict,
}

/// A deployment that would serve a request once a limit that passes by itself
/// has ([`Router::returning`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Returning {
    /// The deployment.
    pub deployment_id: DeploymentId,
    /// The limit: its rate, or its provider's load.
    pub class: crate::error::ErrorClass,
    /// When it is worth trying again.
    pub at: Timestamp,
    /// Whether its provider said how long, rather than the host guessing.
    pub said: bool,
}

/// What a decision did to the lease its request held.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LeaseVerdict {
    /// None was held: the decision's route begins one.
    Unheld,
    /// The lease keeps its route, and the decision names it.
    Held,
    /// The lease ends for this reason, and the decision's route begins
    /// another.
    Ended(LeaseEndReason),
}

/// How much higher another candidate must score than a lease's route to
/// end it, in percent ("material score advantage").
///
/// **Provisional.** A fifth, settles: well above the few percent a price or a
/// quality figure moves by when it is edited, so a lease does not churn on a
/// small change, and below the gap between two tiers of one family, so a
/// materially better configured route is taken.
pub const BETTER_ROUTE_MARGIN: u64 = 20;

impl<'a> RouteRequest<'a> {
    /// A request permitting nothing, pinned to nothing, with no ceiling.
    #[must_use]
    pub const fn new(intent: &'a InferenceIntent, demand: &'a ContextDemand) -> Self {
        Self {
            intent,
            demand,
            schema: None,
            permissions: RoutingPermissions::NONE,
            pin: None,
            cost_ceiling: false,
            already_tried: &[],
            called: &[],
            lease: None,
            fallback: None,
            other_family_than: None,
            only_model: None,
            only_deployment: None,
        }
    }
}

/// How a route will produce a value for `schema`.
#[must_use]
pub fn output_mechanism(
    adapter: &dyn crate::contract::ProviderAdapter,
    schema: &serde_json::Value,
) -> oath_core::inference::StructuredOutputMechanism {
    if adapter.natively_represents(schema) {
        oath_core::inference::StructuredOutputMechanism::ProviderConstrained
    } else {
        oath_core::inference::StructuredOutputMechanism::FallbackParsed
    }
}

/// The deterministic router.
#[derive(Debug)]
pub struct Router {
    registry: ModelRegistry,
    health: Arc<Health>,
}

/// Why a candidate was excluded, and whether policy did it.
enum Excluded {
    /// It cannot do what is asked, or is not configured to.
    Unfit(String),
    /// A policy setting forbids it.
    Forbidden(String),
    /// The session's pin keeps routing elsewhere.
    Pinned(String),
    /// Its health keeps it from being routed to now.
    Unhealthy(String),
}

/// A candidate the hard filter admitted.
struct Viable<'r> {
    entry: &'r RegisteredDeployment,
    effort: ReasoningIntensity,
    order: usize,
    quality: u32,
    cost: Option<u64>,
    /// Its observed median latency, if it was seen to answer.
    latency: Option<std::time::Duration>,
    health: HealthState,
    /// Whether it is reached at a loopback or a private address.
    local: bool,
}

/// Scores are a model's quality in thousandths, so a discount of a whole
/// percentage of a relative cost in thousandths stays an integer.
const SCORE_SCALE: u64 = 1_000;

impl Router {
    /// A router over `registry`.
    #[must_use]
    pub fn new(registry: ModelRegistry) -> Self {
        let router = Self {
            registry,
            health: Arc::new(Health::new()),
        };
        router.mark_credentials();
        router
    }

    /// Tell the health this router reads which of its deployments are on a
    /// plan, and whose, and which are given access that is renewed.
    fn mark_credentials(&self) {
        for entry in self.registry.deployments() {
            self.health.reached_by(
                entry.id(),
                entry.plan_account.as_deref(),
                entry.renewed_credential,
                (entry.reached_by.as_ref()).and_then(|by| by.now.clone()),
            );
        }
    }

    /// Whether `entry` is reached at a loopback or a private address: where
    /// its last connection went, as this host saw it, or else where it was
    /// recorded. A deployment whose place is not known is not local.
    fn is_local(&self, entry: &RegisteredDeployment) -> bool {
        matches!(
            self.health
                .place(entry.id())
                .or_else(|| entry.deployment.place()),
            Some(PolicyTag::Local | PolicyTag::Lan)
        )
    }

    /// Whether a call routed to `deployment` stays on this host's network:
    /// the scripted model, in the host's own process, which sends nothing
    /// anywhere, or a deployment reached at a loopback or a private address.
    /// What an image classed `SENSITIVE` or `SECRET_ADJACENT` is shown only to,
    /// and `artifact.view` judges its route. One the registry does not hold
    /// does not.
    #[must_use]
    pub fn keeps_on_host(&self, deployment: DeploymentId) -> bool {
        self.registry
            .get(deployment)
            .is_some_and(|entry| stays_on_host(entry.deployment.provider, self.is_local(entry)))
    }

    /// Whether this decision keeps off deployments billed per token: once its
    /// chain has tried a deployment on a plan, or while a paused plan would
    /// have won this route; unless the session's pin leaves out every
    /// deployment on a plan, which is the person choosing who serves.
    fn holds_paid(&self, request: &RouteRequest<'_>, minimum: Option<u32>, now: Timestamp) -> bool {
        let deployments = self.registry.deployments();
        let tried_a_plan = request
            .already_tried
            .iter()
            .chain(request.called)
            .any(|id| {
                self.registry
                    .get(*id)
                    .is_some_and(|e| e.plan_account.is_some())
            });
        let plan_paused = !tried_a_plan && self.paused_plan_would_serve(request, minimum, now);
        let pin_leaves_out_plans = request.pin.is_some_and(|pin| {
            !deployments.iter().any(|e| {
                e.plan_account.is_some()
                    && match pin.kind {
                        RoutePinKind::Model => pin.target == e.model.name,
                        RoutePinKind::Provider => pin.target == e.deployment.provider.config_name(),
                    }
            })
        });
        (tried_a_plan || plan_paused) && !pin_leaves_out_plans
    }

    /// Whether a deployment on a paused plan would have won this route were
    /// it not paused: the work that is the plan's, which its limit must not
    /// move to a deployment billed per token. Every candidate is judged as the
    /// route judges it, its hard requirements, policy and pin included, and
    /// scored as healthy, so work a plan would never have served, or would have
    /// lost, is not held. No trial is claimed.
    fn paused_plan_would_serve(
        &self,
        request: &RouteRequest<'_>,
        minimum: Option<u32>,
        now: Timestamp,
    ) -> bool {
        let paused = |entry: &RegisteredDeployment| {
            entry
                .plan_account
                .as_deref()
                .is_some_and(|account| self.health.plan_paused(account, now))
        };
        let deployments = self.registry.deployments();
        if !deployments.iter().any(&paused) {
            return false;
        }
        let mut shadow: Vec<Viable<'_>> = deployments
            .iter()
            .enumerate()
            .filter_map(|(order, entry)| {
                let constraints = self.constraints_of(entry);
                let local = self.is_local(entry);
                if exclusion(entry, &constraints, request, minimum, local).is_some() {
                    return None;
                }
                Some(Viable {
                    entry,
                    effort: effective_reasoning(&constraints, request.intent)?,
                    order,
                    quality: quality(entry, request.intent),
                    cost: expected_cost(entry, request.demand, local),
                    latency: self.health.latency(entry.id()),
                    health: HealthState::Healthy,
                    local,
                })
            })
            .collect();
        let schema_required = request.intent.requirements.requires_structured_output
            || request.demand.structured_output_required;
        if schema_required && shadow.iter().any(|v| native(v.entry, request.schema)) {
            shadow.retain(|v| native(v.entry, request.schema));
        }
        let scores = score(
            &shadow,
            self.registry.preferences(),
            request.other_family_than,
        );
        shadow
            .iter()
            .zip(&scores)
            .max_by_key(|(v, score)| (**score, std::cmp::Reverse(v.order)))
            .is_some_and(|(v, _)| paused(v.entry))
    }

    /// The same router, reading `health`, which a host shares among every
    /// router it runs.
    #[must_use]
    pub fn with_health(mut self, health: Arc<Health>) -> Self {
        self.health = health;
        self.mark_credentials();
        self
    }

    /// What this host has observed of its deployments.
    #[must_use]
    pub fn health(&self) -> &Arc<Health> {
        &self.health
    }

    /// What `entry` can do as this host routes and compiles for it: what
    /// it declares, its window narrowed to the one it was seen to serve
    /// where a call showed it cut a prompt short without saying so.
    #[must_use]
    pub fn constraints_of(&self, entry: &RegisteredDeployment) -> ModelConstraints {
        let mut constraints = entry.adapter.constraints();
        constraints.context_limit = self
            .health
            .context_limit(entry.id(), constraints.context_limit);
        constraints
    }

    /// The deployments it may choose from.
    #[must_use]
    pub const fn registry(&self) -> &ModelRegistry {
        &self.registry
    }

    /// Choose a route for `intent`, given the pre-route `demand`, with
    /// nothing permitted and no pin.
    ///
    /// # Errors
    ///
    /// As [`Router::route`].
    pub fn select(
        &self,
        id: RouteDecisionId,
        intent: &InferenceIntent,
        demand: &ContextDemand,
        now: Timestamp,
    ) -> Result<RouteDecision, RoutingError> {
        self.route(id, &RouteRequest::new(intent, demand), now)
            .map(|routed| routed.decision)
    }

    /// Choose a route, ignoring deployments that have already been tried.
    ///
    /// When final compilation returns `ContextUnsatisfied`, the loop returns
    /// the condition to routing so another compatible route can be considered.
    /// Excluding the route that failed is what stops that becoming a loop.
    ///
    /// # Errors
    ///
    /// As [`Router::route`].
    pub fn reconsider(
        &self,
        id: RouteDecisionId,
        intent: &InferenceIntent,
        demand: &ContextDemand,
        already_tried: &[DeploymentId],
        now: Timestamp,
    ) -> Result<RouteDecision, RoutingError> {
        let mut request = RouteRequest::new(intent, demand);
        request.already_tried = already_tried;
        self.route(id, &request, now).map(|routed| routed.decision)
    }

    /// The deployment that could serve `request` soonest, once the limit that
    /// alone holds it out passes: one that meets everything else asked, whether
    /// or not the attempts so far gave it up, since what it was given up for is
    /// what passes. Nothing where no deployment would, however long a turn
    /// waited, and none that a plan's work may not be moved to.
    #[must_use]
    pub fn returning(&self, request: &RouteRequest<'_>, now: Timestamp) -> Option<Returning> {
        let minimum = self.registry.minimum_quality(request.intent.workload_class);
        let hold_paid = self.holds_paid(request, minimum, now);
        let afresh = RouteRequest {
            already_tried: &[],
            fallback: None,
            ..request.clone()
        };
        self.registry
            .deployments()
            .iter()
            .filter(|entry| {
                let local = self.is_local(entry);
                !(hold_paid && entry.billed_per_token(local))
                    && exclusion(entry, &self.constraints_of(entry), &afresh, minimum, local)
                        .is_none()
            })
            .filter_map(|entry| {
                let passing = self.health.returns(entry.id(), now)?;
                Some(Returning {
                    deployment_id: entry.id(),
                    class: passing.class,
                    at: passing.at,
                    said: passing.said,
                })
            })
            .min_by_key(|returning| returning.at)
    }

    /// Choose a route for `request`, keeping the route of the lease it holds
    /// unless one reasons ends it.
    ///
    /// # Errors
    ///
    /// Returns [`RoutingError::PolicyBlocked`] when policy or a pin excluded
    /// every candidate that could otherwise have served,
    /// [`RoutingError::NoCandidate`] carrying every exclusion reason, or
    /// [`RoutingError::EmptyRegistry`].
    pub fn route(
        &self,
        id: RouteDecisionId,
        request: &RouteRequest<'_>,
        now: Timestamp,
    ) -> Result<Routed, RoutingError> {
        if self.registry.is_empty() {
            return Err(RoutingError::EmptyRegistry);
        }
        let intent = request.intent;
        let mut exclusions: Vec<RouteExclusion> = Vec::new();
        let mut viable: Vec<Viable<'_>> = Vec::new();
        let mut forbidden = false;
        // Why the held lease's route cannot be kept, once that is known.
        let held = request.lease.map(|lease| lease.deployment_id);
        let mut held_ends: Option<LeaseEndReason> = None;
        // Open circuits whose one trial this decision claimed; all but the
        // winner's are given back.
        let mut trials: Vec<DeploymentId> = Vec::new();
        let minimum = self.registry.minimum_quality(intent.workload_class);
        let hold_paid = self.holds_paid(request, minimum, now);

        for (order, entry) in self.registry.deployments().iter().enumerate() {
            let constraints = self.constraints_of(entry);
            let local = self.is_local(entry);
            if hold_paid && entry.billed_per_token(local) {
                // Owner: a plan's limit never moves work to a deployment billed
                // per token.
                if held == Some(entry.id()) {
                    held_ends = Some(LeaseEndReason::RequirementsChanged);
                }
                exclusions.push(RouteExclusion {
                    model_id: entry.model_id(),
                    deployment_id: entry.id(),
                    reason: "PLAN_HOLDS: the work is a ChatGPT plan's, which reached its \
                             limit or failed, and it is never moved to a deployment billed per \
                             token"
                        .to_owned(),
                });
                continue;
            }
            // Health is asked last, so a trial is claimed only by a
            // candidate everything else admits.
            let judged = exclusion(entry, &constraints, request, minimum, local).map_or_else(
                || match self.health.admit(entry.id(), now) {
                    Admission::Admitted(state) => {
                        if state == HealthState::OpenCircuit {
                            trials.push(entry.id());
                        }
                        Ok(state)
                    }
                    Admission::Refused(reason) => Err(Excluded::Unhealthy(reason)),
                },
                Err,
            );
            match judged {
                Err(excluded) => {
                    let (reason, ends) = match excluded {
                        Excluded::Unfit(reason) => (reason, LeaseEndReason::RequirementsChanged),
                        // A policy setting is among the hard requirements a
                        // decision reads, so one that now forbids a held route
                        // changed what its task requires.
                        Excluded::Forbidden(reason) => {
                            forbidden = true;
                            (reason, LeaseEndReason::RequirementsChanged)
                        }
                        Excluded::Pinned(reason) => {
                            forbidden = true;
                            (reason, LeaseEndReason::Pin)
                        }
                        // A rejected credential failed its route; anything
                        // else is its health.
                        Excluded::Unhealthy(reason) => {
                            let ends = if reason.starts_with("CREDENTIAL_FAILED") {
                                LeaseEndReason::RouteFailed
                            } else {
                                LeaseEndReason::Health
                            };
                            (reason, ends)
                        }
                    };
                    if held == Some(entry.id()) {
                        // A route already attempted for this invocation
                        // failed it, whatever else would now exclude it.
                        held_ends = Some(if request.already_tried.contains(&entry.id()) {
                            LeaseEndReason::RouteFailed
                        } else {
                            ends
                        });
                    }
                    exclusions.push(RouteExclusion {
                        model_id: entry.model_id(),
                        deployment_id: entry.id(),
                        reason,
                    });
                }
                Ok(health) => viable.push(Viable {
                    entry,
                    effort: effective_reasoning(&constraints, intent)
                        .expect("the hard filter admitted a supported level"),
                    order,
                    quality: quality(entry, intent),
                    cost: expected_cost(entry, request.demand, local),
                    latency: self.health.latency(entry.id()),
                    health,
                    local,
                }),
            }
        }

        // Native structured output is preferred wherever a route can provide
        // it. A candidate admitted only because fallback parsing is permitted
        // gives way to any that can constrain natively, and the decision says
        // so rather than letting a score decide it quietly.
        let schema_required = intent.requirements.requires_structured_output
            || request.demand.structured_output_required;
        if schema_required && viable.iter().any(|v| native(v.entry, request.schema)) {
            let (native, fallback): (Vec<_>, Vec<_>) = viable
                .into_iter()
                .partition(|v| native(v.entry, request.schema));
            for v in fallback {
                if held == Some(v.entry.id()) {
                    held_ends = Some(LeaseEndReason::RequirementsChanged);
                }
                exclusions.push(RouteExclusion {
                    model_id: v.entry.model_id(),
                    deployment_id: v.entry.id(),
                    reason: "admitted only by fallback parsing, and a candidate that \
                             constrains its output natively is available"
                        .to_owned(),
                });
            }
            viable = native;
        }

        // A worker goes to a deployment its person named for workers, where one can
        // serve it, and otherwise where the conversation does.
        let named = |v: &Viable<'_>| v.entry.deployment.names(intent.workload_class);
        if intent.workload_class == oath_core::inference::WorkloadClass::AgentSubtask
            && viable.iter().any(&named)
        {
            let (workers, others): (Vec<_>, Vec<_>) = viable.into_iter().partition(&named);
            for v in others {
                if held == Some(v.entry.id()) {
                    held_ends = Some(LeaseEndReason::RequirementsChanged);
                }
                exclusions.push(RouteExclusion {
                    model_id: v.entry.model_id(),
                    deployment_id: v.entry.id(),
                    reason: "a deployment named for AGENT_SUBTASK invocations can serve this one"
                        .to_owned(),
                });
            }
            viable = workers;
        }

        if viable.is_empty() {
            for trial in trials {
                self.health.release_trial(trial);
            }
            return Err(if forbidden {
                RoutingError::PolicyBlocked { exclusions }
            } else {
                RoutingError::NoCandidate { exclusions }
            });
        }

        let preferences = self.registry.preferences();
        let scores = score(&viable, preferences, request.other_family_than);
        let candidate_scores = viable
            .iter()
            .zip(&scores)
            .map(|(v, score)| CandidateScore {
                model_id: v.entry.model_id(),
                deployment_id: v.entry.id(),
                #[allow(clippy::cast_precision_loss)]
                score: *score as f64 / SCORE_SCALE as f64,
            })
            .collect();

        // Highest score wins; configuration order breaks a tie. Both halves
        // are total orders over integers.
        let best = |admit: &dyn Fn(&Viable<'_>) -> bool| {
            viable
                .iter()
                .zip(&scores)
                .filter(|(v, _)| admit(v))
                .max_by_key(|(v, score)| (**score, std::cmp::Reverse(v.order)))
                .map(|(v, score)| (v, *score))
        };
        let (mut winner, mut winner_score) = best(&|_| true).expect("a viable candidate");
        // A local candidate within the margin of the best is chosen instead of
        // it.
        if preferences.local_first_margin > 0
            && !winner.local
            && let Some((local, local_score)) = best(&|v| v.local)
            && u128::from(local_score) * 100
                >= u128::from(winner_score)
                    * u128::from(100 - preferences.local_first_margin.min(100))
        {
            winner = local;
            winner_score = local_score;
        }

        // A lease keeps its route against anything short of a material
        // advantage. Its route is viable here, or `held_ends` says why not; one
        // no longer in the registry changed with what the host was configured
        // to route among.
        let lease = match request.lease {
            None => LeaseVerdict::Unheld,
            Some(lease) => match held_ends {
                Some(reason) => LeaseVerdict::Ended(reason),
                None => match viable
                    .iter()
                    .position(|v| v.entry.id() == lease.deployment_id)
                {
                    None => LeaseVerdict::Ended(LeaseEndReason::RequirementsChanged),
                    // Its deployment now worse than it began.
                    Some(at)
                        if severity(viable[at].health) > severity(self.health.began(lease.id)) =>
                    {
                        LeaseVerdict::Ended(LeaseEndReason::Health)
                    }
                    Some(at) if viable[at].entry.id() == winner.entry.id() => LeaseVerdict::Held,
                    Some(at) => {
                        let held_score = scores[at];
                        if u128::from(winner_score) * 100
                            >= u128::from(held_score) * u128::from(100 + BETTER_ROUTE_MARGIN)
                            && winner_score > held_score
                        {
                            LeaseVerdict::Ended(LeaseEndReason::BetterRoute)
                        } else {
                            winner = &viable[at];
                            LeaseVerdict::Held
                        }
                    }
                },
            },
        };

        for trial in trials {
            if trial != winner.entry.id() {
                self.health.release_trial(trial);
            }
        }

        Ok(Routed {
            decision: RouteDecision {
                id,
                inference_intent_id: intent.id,
                selected_model_id: winner.entry.model_id(),
                selected_deployment_id: winner.entry.id(),
                // The selected binding is recorded, never its material.
                selected_credential_binding_id: winner.entry.credential_binding_id,
                candidate_scores,
                exclusions,
                reasoning_effort: winner.effort,
                // A preference shapes the level asked, never a requirement's:
                // it is recorded where it did, so a level met by the nearest
                // one is told apart.
                reasoning_asked: intent
                    .requirements
                    .desired_reasoning
                    .is_none()
                    .then_some(intent.desired_reasoning)
                    .flatten(),
                route_lease_id: match lease {
                    LeaseVerdict::Held => request.lease.map(|lease| lease.id),
                    LeaseVerdict::Unheld | LeaseVerdict::Ended(_) => None,
                },
                policy_version: self.policy_version(request),
                created_at: now,
                fallback_step: request.fallback.map(|fallback| fallback.step),
            },
            lease,
        })
    }

    /// The digest of everything a decision read: the catalog and the
    /// preferences configuration declared, what policy permitted, the pin,
    /// whether a ceiling applied, the lease and the fallback step. Health is an
    /// observation, not policy, and its part in a decision is in its exclusions
    /// and scores.
    fn policy_version(&self, request: &RouteRequest<'_>) -> String {
        let p = request.permissions;
        let preferences = self.registry.preferences();
        let pin = request
            .pin
            .map_or_else(String::new, |pin| format!("{:?}:{}", pin.kind, pin.target));
        let lease = request
            .lease
            .map_or_else(String::new, |lease| lease.deployment_id.to_string());
        let step = request.fallback.map_or_else(String::new, |f| {
            format!("{:?}:{}:{}", f.step, f.deployment_id, f.model_id)
        });
        let minimum = self
            .registry
            .minimum_quality(request.intent.workload_class)
            .map_or_else(String::new, |m| m.to_string());
        let read = format!(
            "catalog={}\ncost_weight={}\nlatency_weight={}\nlocal_first_margin={}\n\
             fallback={}\ncloud={}\n\
             anthropic={}\nopenai={}\ngoogle={}\nopenai_compatible={}\npin={pin}\nceiling={}\n\
             lease={lease}\nbetter_route_margin={BETTER_ROUTE_MARGIN}\n\
             degraded_fallback={}\nminimum_quality={minimum}\nstep={step}\n\
             degraded_keeps={DEGRADED_KEEPS}",
            self.registry.digest(),
            preferences.cost_weight,
            preferences.latency_weight,
            preferences.local_first_margin,
            p.structured_output_fallback,
            p.cloud,
            p.anthropic,
            p.openai,
            p.google,
            p.openai_compatible,
            request.cost_ceiling,
            p.degraded_fallback,
        );
        format!("blake3:{}", blake3::hash(read.as_bytes()).to_hex())
    }
}

/// Why `entry` is excluded from `request`, if it is. What it serves and can
/// do is asked first, then what policy and the pin allow, so that a request
/// nothing could serve is never reported as policy's doing.
fn exclusion(
    entry: &RegisteredDeployment,
    constraints: &ModelConstraints,
    request: &RouteRequest<'_>,
    minimum: Option<u32>,
    local: bool,
) -> Option<Excluded> {
    let intent = request.intent;
    if request.already_tried.contains(&entry.id()) {
        return Some(Excluded::Unfit(
            "already attempted for this invocation, and given up".to_owned(),
        ));
    }
    if let Some(only) = request.only_model
        && entry.model.name != only
    {
        return Some(Excluded::Unfit(format!(
            "`{only}` answers here, named for when another model declined"
        )));
    }
    if request
        .only_deployment
        .is_some_and(|only| only != entry.id())
    {
        return Some(Excluded::Unfit(
            "another answers this, settled before it was asked".to_owned(),
        ));
    }
    if let Some(fallback) = request.fallback
        && let Some(excluded) = outside_step(entry, intent, fallback, minimum, request.permissions)
    {
        return Some(excluded);
    }
    // A deployment serves only what its configuration names, and a memory
    // workload only where it is named, since naming it is consent to send
    // memory there.
    if request.only_deployment.is_none() && !entry.deployment.serves(intent.workload_class) {
        return Some(Excluded::Unfit(format!(
            "it does not serve {} invocations",
            workload_name(intent.workload_class)
        )));
    }
    if let Some(reason) = hard_filter(
        constraints,
        native(entry, request.schema),
        intent,
        request.demand,
        request.permissions,
    ) {
        return Some(Excluded::Unfit(reason));
    }
    // A context carrying an image classed `SENSITIVE` or `SECRET_ADJACENT` goes
    // only where it stays on this host's network, a hard filter at every step,
    // a pin's included; a privacy requirement, never an authorization.
    if request.demand.local_deployment_required && !stays_on_host(entry.deployment.provider, local)
    {
        return Some(Excluded::Unfit(LOCAL_REQUIRED.to_owned()));
    }
    let pinned_here = request
        .pin
        .is_some_and(|pin| pin.kind == RoutePinKind::Model && pin.target == entry.model.name);
    // A disabled model is never routed to, and a deprecated one only where a
    // person pinned it.
    match entry.model.lifecycle_status {
        ModelLifecycle::Active => {}
        ModelLifecycle::Deprecated if pinned_here => {}
        ModelLifecycle::Deprecated => {
            return Some(Excluded::Unfit(
                "its model is deprecated, and routed to only where pinned".to_owned(),
            ));
        }
        _ => {
            return Some(Excluded::Unfit(
                "its model is not to be routed to".to_owned(),
            ));
        }
    }
    // "budget impossible".
    if request.cost_ceiling && expected_cost(entry, request.demand, local).is_none() {
        return Some(Excluded::Unfit(
            "PRICE_UNKNOWN: a cost ceiling applies, and it has no configured price".to_owned(),
        ));
    }
    let provider = entry.deployment.provider;
    if !request.permissions.provider(provider) {
        return Some(Excluded::Forbidden(format!(
            "the policy setting inference.provider.{} denies it",
            provider.config_name()
        )));
    }
    if !request.permissions.cloud && provider != ProviderKind::Scripted && !local {
        return Some(Excluded::Forbidden(
            "the policy setting inference.routing.cloud denies it, and it is not reached at \
             a loopback or a private address"
                .to_owned(),
        ));
    }
    // A pin is hard; nothing outside it is a candidate.
    if let Some(pin) = request.pin {
        let within = match pin.kind {
            RoutePinKind::Model => pin.target == entry.model.name,
            RoutePinKind::Provider => pin.target == provider.config_name(),
        };
        if !within {
            return Some(Excluded::Pinned(format!(
                "the session is pinned to {} `{}`",
                match pin.kind {
                    RoutePinKind::Model => "model",
                    RoutePinKind::Provider => "provider",
                },
                pin.target
            )));
        }
    }
    None
}

/// Why a deployment is excluded from a decision whose context carries an
/// image classed `SENSITIVE` or `SECRET_ADJACENT` and is not reached on this
/// host's network: recorded with the decision, and read by the loop to withhold
/// the image when nothing local can take it.
pub const LOCAL_REQUIRED: &str = "LOCAL_REQUIRED: the context carries an image classed SENSITIVE, \
     shown only to a model this host reaches at a loopback or a private address, and it is not \
     reached there";

/// Whether a call to a deployment of `provider`, reached at a loopback or a
/// private address where `local`, stays on this host's network: the
/// scripted model always, as the cloud policy exempts it.
const fn stays_on_host(provider: ProviderKind, local: bool) -> bool {
    local || matches!(provider, ProviderKind::Scripted)
}

/// Why `entry` is outside `fallback`'s step, if it is: the same route again,
/// then its model on another deployment of its provider, then through another
/// provider, then any model at or above the workload's minimum quality, and
/// below it only where policy permits.
fn outside_step(
    entry: &RegisteredDeployment,
    intent: &InferenceIntent,
    fallback: Fallback,
    minimum: Option<u32>,
    permissions: RoutingPermissions,
) -> Option<Excluded> {
    let same_model = entry.model_id() == fallback.model_id;
    let same_provider = entry.deployment.provider == fallback.provider;
    if fallback.step != FallbackStep::SameRoute && entry.id() == fallback.deployment_id {
        return Some(Excluded::Unfit(
            "it is the route that failed, which the fallback has moved past".to_owned(),
        ));
    }
    let outside = match fallback.step {
        FallbackStep::SameRoute => (entry.id() != fallback.deployment_id)
            .then_some("the fallback retries the route that failed"),
        FallbackStep::SameModelDeployment => (!same_model || !same_provider).then_some(
            "the fallback's step is the failed route's model on another deployment of its \
             provider",
        ),
        FallbackStep::SameModelProvider => (!same_model || same_provider)
            .then_some("the fallback's step is the failed route's model through another provider"),
        FallbackStep::CompatibleModel => minimum
            .is_some_and(|m| quality(entry, intent) < m)
            .then_some(
                "below the workload's minimum quality, which only a permitted degraded \
                 fallback reaches",
            ),
        FallbackStep::DegradedModel => {
            if !permissions.degraded_fallback {
                return Some(Excluded::Forbidden(
                    "the policy setting inference.routing.degraded_fallback does not permit \
                     a model below the workload's minimum quality"
                        .to_owned(),
                ));
            }
            None
        }
    };
    outside.map(|reason| Excluded::Unfit(reason.to_owned()))
}

/// Its model's configured quality for the workload, or the registered
/// default where none is configured.
fn quality(entry: &RegisteredDeployment, intent: &InferenceIntent) -> u32 {
    crate::catalog::score_for(&entry.model.benchmark_scores, intent.workload_class)
        .unwrap_or(entry.quality)
}

/// What one invocation is expected to cost, in micro-units, from the
/// demand's planned tokens and the configured price. A deployment with no
/// price costs nothing where it sends nothing off the host's network; anywhere
/// else its cost is unknown.
fn expected_cost(entry: &RegisteredDeployment, demand: &ContextDemand, local: bool) -> Option<u64> {
    // A plan pays, not the turn.
    if entry.plan_account.is_some() {
        return Some(0);
    }
    let Some(pricing) = &entry.deployment.pricing else {
        return (entry.deployment.provider == ProviderKind::Scripted || local).then_some(0);
    };
    let input = u128::from(
        demand
            .estimated_mandatory_tokens
            .saturating_add(demand.estimated_desired_tokens),
    );
    let pricing = pricing.of_prompt(u64::try_from(input).unwrap_or(u64::MAX));
    let output = u128::from(demand.expected_output_tokens);
    let micros = (input * u128::from(pricing.input_micros_per_mtok)
        + output * u128::from(pricing.output_micros_per_mtok))
        / 1_000_000;
    Some(u64::try_from(micros).unwrap_or(u64::MAX))
}

/// `value` relative to `most`, in thousandths: `most` itself is the whole
/// scale, and nothing is nothing.
fn relative(value: u128, most: u128) -> u64 {
    if most == 0 {
        return 0;
    }
    u64::try_from((value * u128::from(SCORE_SCALE) / most).min(u128::from(SCORE_SCALE)))
        .expect("at most the scale")
}

/// Each viable candidate's score: its quality, in thousandths, less the
/// configured share of it for its cost relative to the dearest candidate's,
/// then the configured share of what is left for its observed latency
/// relative to the slowest candidate's. A candidate whose cost is unknown
/// is taken as the dearest; one whose latency is unknown is taken as the
/// fastest, as an `UNKNOWN` deployment routes as a healthy one, since a host
/// must try a route once to learn anything of it.
fn score(
    viable: &[Viable<'_>],
    preferences: RoutingPreferences,
    other_family_than: Option<&str>,
) -> Vec<u64> {
    let dearest = viable.iter().filter_map(|v| v.cost).max().unwrap_or(0);
    let slowest = viable
        .iter()
        .filter_map(|v| v.latency)
        .max()
        .unwrap_or_default();
    let cost_weight = u64::from(preferences.cost_weight.min(100));
    let latency_weight = u64::from(preferences.latency_weight.min(100));
    viable
        .iter()
        .map(|v| {
            let cost = v.cost.map_or(SCORE_SCALE, |cost| {
                relative(u128::from(cost), u128::from(dearest))
            });
            let latency = v.latency.map_or(0, |latency| {
                relative(latency.as_micros(), slowest.as_micros())
            });
            let kept = 100 * SCORE_SCALE - cost_weight * cost;
            let score = u64::from(v.quality) * kept / 100;
            let score =
                score * (100 * SCORE_SCALE - latency_weight * latency) / (100 * SCORE_SCALE);
            // Deployment score: a degraded deployment loses part of its score,
            // and an unknown one routes as healthy does.
            let score = if v.health == HealthState::Degraded {
                score * DEGRADED_KEEPS / 100
            } else {
                score
            };
            // A verifier prefers a family other than its implementer's.
            if other_family_than.is_some_and(|family| v.entry.model.family == family) {
                score * SAME_FAMILY_KEEPS / 100
            } else {
                score
            }
        })
        .collect()
}

/// A workload class by its durable name.
fn workload_name(workload: oath_core::inference::WorkloadClass) -> String {
    serde_json::to_value(workload)
        .ok()
        .and_then(|v| v.as_str().map(str::to_owned))
        .unwrap_or_else(|| format!("{workload:?}"))
}

/// Whether `entry` can natively constrain its output to the requested schema.
///
/// Per schema where there is one: a provider may constrain output in general
/// and not support every keyword a schema uses. With no schema in hand, the
/// deployment's general claim.
fn native(entry: &RegisteredDeployment, schema: Option<&serde_json::Value>) -> bool {
    match schema {
        Some(schema) => entry.adapter.natively_represents(schema),
        None => entry.adapter.constraints().supports_structured_output,
    }
}

/// Why `constraints` cannot satisfy the request, or `None` if they can.
///
/// Hard filter. Every check here is a *capability* question the deployment
/// either answers or does not; nothing here is a preference, which is what keeps
/// true.
fn hard_filter(
    constraints: &ModelConstraints,
    natively_constrains: bool,
    intent: &InferenceIntent,
    demand: &ContextDemand,
    permissions: RoutingPermissions,
) -> Option<String> {
    let requirements = &intent.requirements;

    let reserve = demand
        .minimum_output_capacity
        .unwrap_or(demand.expected_output_tokens);
    if reserve > constraints.output_limit {
        return Some(format!(
            "output limit {} is below the {reserve} tokens the invocation reserves",
            constraints.output_limit
        ));
    }
    let needed = demand.estimated_mandatory_tokens.saturating_add(reserve);
    if needed > constraints.context_limit {
        return Some(format!(
            "context limit {} cannot hold {needed} mandatory tokens plus the output reserve",
            constraints.context_limit
        ));
    }
    if let Some(minimum) = requirements.min_context_tokens
        && constraints.context_limit < minimum
    {
        return Some(format!(
            "context limit {} is below the required {minimum}",
            constraints.context_limit
        ));
    }
    if let Some(minimum) = requirements.min_output_tokens
        && constraints.output_limit < minimum
    {
        return Some(format!(
            "output limit {} is below the required {minimum}",
            constraints.output_limit
        ));
    }
    if (requirements.requires_tools || !demand.tool_requirements.is_empty())
        && !constraints.supports_tools
    {
        return Some("the deployment does not support tool calling".to_owned());
    }
    // The one entry policy can change, and only in one direction.
    if (requirements.requires_structured_output || demand.structured_output_required)
        && !natively_constrains
        && !permissions.structured_output_fallback
    {
        return Some(
            "the deployment cannot constrain output to the schema, and fallback parsing \
             is not permitted"
                .to_owned(),
        );
    }
    for modality in requirements
        .required_modalities
        .iter()
        .chain(demand.modality_requirements.iter())
    {
        if !constraints.supported_modalities.contains(modality) {
            return Some(format!("the deployment does not accept {modality:?}"));
        }
    }
    if effective_reasoning(constraints, intent).is_none() {
        return Some(match requirements.desired_reasoning {
            Some(level) => format!("the deployment does not support reasoning level {level:?}"),
            None => "the deployment advertises no reasoning level".to_owned(),
        });
    }
    None
}

/// The reasoning level this deployment will actually be asked for.
///
/// "Adapters map only to the levels a provider actually supports. Unsupported
/// levels are **not** silently invented unless policy explicitly permits
/// approximation."
///
/// Three sources, in order:
///
/// 1. A level the agent's profile requires, [`InferenceRequirements`]'
///    `desired_reasoning`, is never approximated: a deployment that does not
///    advertise it is eliminated, and it is the router's job to find one
///    that does rather than to quietly ask for something else.
/// 2. A level a person prefers, the intent's own `desired_reasoning`, for
///    their session or as their host's default, is met exactly where the
///    deployment advertises it and otherwise by the nearest level it does
///    ([`ModelConstraints::nearest_reasoning`]). That is the approximation
///    where policy explicitly permits it, the person's level being that policy;
///    the decision records the level preferred beside the level asked. A
///    preference never eliminates a candidate that advertises any level, and
///    never changes which is chosen.
/// 3. With neither, the lowest advertised level, which asks for the least
///    rather than assuming a level nobody expressed: a host workload, and a
///    host built with no default.
fn effective_reasoning(
    constraints: &ModelConstraints,
    intent: &InferenceIntent,
) -> Option<ReasoningIntensity> {
    if let Some(required) = intent.requirements.desired_reasoning {
        return constraints.supports_reasoning(required).then_some(required);
    }
    match intent.desired_reasoning {
        Some(preferred) => constraints.nearest_reasoning(preferred),
        None => constraints.supported_reasoning.iter().copied().min(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::catalog::RegisteredDeployment;
    use crate::scripted::ScriptedModel;
    use oath_core::ids::{
        AgentId, ContextDemandId, DeploymentId, InferenceIntentId, ModelId, SessionId, TurnId,
    };
    use oath_core::inference::{
        DeploymentDescriptor, InferenceRequirements, Modality, ModelDescriptor, WorkloadClass,
    };
    use oath_core::session::{RoutePin, RoutePinKind};
    use std::sync::Arc;

    fn entry(constraints: ModelConstraints, quality: u32) -> RegisteredDeployment {
        let model_id = ModelId::generate();
        RegisteredDeployment::new(
            ModelDescriptor {
                id: model_id,
                name: "scripted".into(),
                family: "scripted".into(),
                version: "1".into(),
                provider_agnostic_name: None,
                modalities: constraints.supported_modalities.clone(),
                context_limit: constraints.context_limit,
                output_limit: constraints.output_limit,
                capability_claims: Vec::new(),
                benchmark_scores: Vec::new(),
                lifecycle_status: oath_core::inference::ModelLifecycle::Active,
                config_digest: None,
            },
            DeploymentDescriptor {
                id: DeploymentId::generate(),
                name: "scripted".into(),
                model_id,
                provider: oath_core::inference::ProviderKind::Scripted,
                provider_model: String::new(),
                endpoint: "in-process".into(),
                region: None,
                credential_pool_id: None,
                service_tier: None,
                policy_tags: Vec::new(),
                credential_binding_id: None,
                context_override: None,
                slots: None,
                local_network: false,
                pricing: None,
                workloads: Vec::new(),
                status: oath_core::inference::DeploymentStatus::Available,
                config_digest: None,
            },
            Arc::new(ScriptedModel::new(Vec::new()).with_constraints(constraints)),
        )
        .with_quality(quality)
    }

    fn constraints(context_limit: u64, tools: bool) -> ModelConstraints {
        ModelConstraints {
            context_limit,
            output_limit: 8_192,
            supported_modalities: vec![Modality::Text],
            supported_reasoning: vec![ReasoningIntensity::Off, ReasoningIntensity::Medium],
            supports_tools: tools,
            supports_structured_output: true,
            image_long_edge: None,
        }
    }

    fn intent(requirements: InferenceRequirements) -> InferenceIntent {
        InferenceIntent {
            session_id: oath_core::ids::SessionId::generate(),
            id: InferenceIntentId::generate(),
            workload_class: WorkloadClass::AgentForeground,
            agent_id: None,
            task_id: None,
            budget_id: None,
            context_demand_id: None,
            desired_reasoning: requirements.desired_reasoning,
            requirements,
            created_at: Timestamp::UNIX_EPOCH,
        }
    }

    fn demand(mandatory: u64, tools: Vec<String>) -> ContextDemand {
        ContextDemand {
            id: ContextDemandId::generate(),
            session_id: SessionId::generate(),
            turn_id: Some(TurnId::generate()),
            agent_id: Some(AgentId::generate()),
            task_id: None,
            mandatory_semantic_roles: Vec::new(),
            estimated_mandatory_tokens: mandatory,
            estimated_desired_tokens: 0,
            expected_output_tokens: 2_048,
            minimum_output_capacity: Some(2_048),
            modality_requirements: vec![Modality::Text],
            tool_requirements: tools,
            structured_output_required: false,
            local_deployment_required: false,
            stable_prefix_fingerprint: None,
            cache_affinity_hint: None,
            created_at: Timestamp::UNIX_EPOCH,
        }
    }

    fn unconstrained(quality: u32) -> RegisteredDeployment {
        let mut c = constraints(128_000, true);
        c.supports_structured_output = false;
        entry(c, quality)
    }

    fn schema_demand() -> ContextDemand {
        let mut d = demand(100, Vec::new());
        d.structured_output_required = true;
        d
    }

    // A deployment seen to serve a smaller window than it declares is routed
    // for the one it serves, so a demand that needs more goes to a larger
    // route, and its constraints say the narrower window to the compiler too.
    #[test]
    fn a_deployment_seen_to_serve_a_smaller_window_is_routed_for_it() {
        let narrow = entry(constraints(32_000, true), 90);
        let wide = entry(constraints(128_000, true), 50);
        let (narrow_id, wide_id) = (narrow.id(), wide.id());
        let router = Router::new(ModelRegistry::new(vec![narrow, wide]));
        let chosen = |router: &Router| {
            router
                .select(
                    RouteDecisionId::generate(),
                    &intent(InferenceRequirements::default()),
                    &demand(10_000, Vec::new()),
                    Timestamp::UNIX_EPOCH,
                )
                .unwrap()
        };
        assert_eq!(chosen(&router).selected_deployment_id, narrow_id);
        router.health().served_window(narrow_id, 32_000, 8_000);
        let decision = chosen(&router);
        assert_eq!(decision.selected_deployment_id, wide_id);
        assert!(
            decision
                .exclusions
                .iter()
                .any(|e| e.deployment_id == narrow_id && e.reason.contains("context limit 8000")),
            "{:?}",
            decision.exclusions
        );
        let narrowed = router
            .registry()
            .get(narrow_id)
            .map(|entry| router.constraints_of(entry).context_limit);
        assert_eq!(narrowed, Some(8_000));
    }

    // A deployment serves only the workloads it names, and memory only where
    // named, since naming one is consent to send memory content to it.
    #[test]
    fn a_deployment_serves_only_its_workloads_and_memory_only_where_named() {
        let any = entry(constraints(128_000, true), 50);
        let mut memory = entry(constraints(128_000, true), 90);
        memory.deployment.workloads = vec![WorkloadClass::MemoryExtraction];
        let (any_id, memory_id) = (any.id(), memory.id());
        let router = Router::new(ModelRegistry::new(vec![any, memory]));

        let foreground = router
            .select(
                RouteDecisionId::generate(),
                &intent(InferenceRequirements::default()),
                &demand(100, Vec::new()),
                Timestamp::UNIX_EPOCH,
            )
            .unwrap();
        assert_eq!(
            foreground.selected_deployment_id, any_id,
            "despite scoring lower"
        );
        assert!(
            foreground
                .exclusions
                .iter()
                .any(|e| e.deployment_id == memory_id && e.reason.contains("AGENT_FOREGROUND"))
        );

        let mut curation = intent(InferenceRequirements::default());
        curation.workload_class = WorkloadClass::MemoryExtraction;
        let decision = router
            .select(
                RouteDecisionId::generate(),
                &curation,
                &demand(100, Vec::new()),
                Timestamp::UNIX_EPOCH,
            )
            .unwrap();
        assert_eq!(decision.selected_deployment_id, memory_id);
        assert!(
            decision
                .exclusions
                .iter()
                .any(|e| e.deployment_id == any_id)
        );
    }

    // A worker goes to a deployment named for workers, though the conversation's own
    // is better; where none is, or it cannot serve the call, to the conversation's,
    // one set aside for the conversation among them; and the conversation never goes
    // to a worker's.
    #[test]
    fn a_worker_goes_where_workers_are_named_and_otherwise_where_the_conversation_does() {
        let mut talks = entry(constraints(128_000, true), 90);
        talks.deployment.workloads = vec![WorkloadClass::AgentForeground];
        let mut works = entry(constraints(64_000, true), 10);
        works.deployment.workloads = vec![WorkloadClass::AgentSubtask];
        let (talks_id, works_id) = (talks.id(), works.id());
        let chosen = |entries: Vec<RegisteredDeployment>, class, tokens| {
            let mut intent = intent(InferenceRequirements::default());
            intent.workload_class = class;
            Router::new(ModelRegistry::new(entries)).select(
                RouteDecisionId::generate(),
                &intent,
                &demand(tokens, Vec::new()),
                Timestamp::UNIX_EPOCH,
            )
        };
        let both = || vec![talks.clone(), works.clone()];
        let worker = chosen(both(), WorkloadClass::AgentSubtask, 100).unwrap();
        assert_eq!(worker.selected_deployment_id, works_id);
        assert!(
            worker
                .exclusions
                .iter()
                .any(|e| e.deployment_id == talks_id && e.reason.contains("AGENT_SUBTASK"))
        );
        let conversation = chosen(both(), WorkloadClass::AgentForeground, 100).unwrap();
        assert_eq!(conversation.selected_deployment_id, talks_id);
        let too_long = chosen(both(), WorkloadClass::AgentSubtask, 100_000).unwrap();
        assert_eq!(too_long.selected_deployment_id, talks_id);
        let alone = chosen(vec![talks.clone()], WorkloadClass::AgentSubtask, 100).unwrap();
        assert_eq!(alone.selected_deployment_id, talks_id);
        assert!(chosen(vec![works.clone()], WorkloadClass::AgentForeground, 100).is_err());
    }

    /// A deployment of `provider`, reached `at` and priced per million
    /// input and output tokens, of a model named `model`.
    fn placed(
        provider: oath_core::inference::ProviderKind,
        at: Option<oath_core::inference::PolicyTag>,
        price: Option<(u64, u64)>,
        model: &str,
        quality: u32,
    ) -> RegisteredDeployment {
        let mut entry = entry(constraints(128_000, true), quality);
        entry.deployment.provider = provider;
        entry.deployment.policy_tags = at.into_iter().collect();
        entry.deployment.pricing = price.map(|(input, output)| oath_core::inference::Pricing {
            effective_from: Timestamp::UNIX_EPOCH,
            input_micros_per_mtok: input,
            output_micros_per_mtok: output,
            cached_input_micros_per_mtok: None,
            cache_write_micros_per_mtok: None,
            lasting_cache_write_micros_per_mtok: None,
            reasoning_micros_per_mtok: None,
            sound_minute_micros: None,
            long: None,
            search_thousand_micros: None,
        });
        entry.model.name = model.into();
        entry
    }

    fn cloud(model: &str, quality: u32) -> RegisteredDeployment {
        placed(
            oath_core::inference::ProviderKind::Anthropic,
            Some(oath_core::inference::PolicyTag::Cloud),
            Some((3_000_000, 15_000_000)),
            model,
            quality,
        )
    }

    fn lan(model: &str, quality: u32) -> RegisteredDeployment {
        placed(
            oath_core::inference::ProviderKind::OpenaiCompatible,
            Some(oath_core::inference::PolicyTag::Lan),
            None,
            model,
            quality,
        )
    }

    // A verifier prefers a family other than its implementer's, softly: an
    // equal model of another family wins, a much better one of the
    // implementer's still does, and nothing is excluded for its family.
    #[test]
    fn a_verifier_prefers_another_family_and_never_excludes_its_implementers() {
        let of = |family: &str, quality: u32| {
            let mut e = entry(constraints(128_000, true), quality);
            e.model.family = family.into();
            e
        };
        let decide = |router: &Router, family: Option<&str>| {
            let intent = intent(InferenceRequirements::default());
            let demand = demand(1_000, Vec::new());
            router
                .route(
                    RouteDecisionId::generate(),
                    &RouteRequest {
                        permissions: RoutingPermissions::SILENCE,
                        other_family_than: family,
                        ..RouteRequest::new(&intent, &demand)
                    },
                    Timestamp::UNIX_EPOCH,
                )
                .unwrap()
                .decision
        };
        let same = of("alpha", 100);
        let other = of("beta", 100);
        let (same_id, other_id) = (same.id(), other.id());
        let router = Router::new(ModelRegistry::new(vec![same, other]));
        assert_eq!(decide(&router, None).selected_deployment_id, same_id);
        let chosen = decide(&router, Some("alpha"));
        assert_eq!(chosen.selected_deployment_id, other_id);
        assert!(
            chosen.exclusions.is_empty(),
            "a preference excludes nothing"
        );

        let much_better = of("alpha", 130);
        let better_id = much_better.id();
        let router = Router::new(ModelRegistry::new(vec![much_better, of("beta", 100)]));
        assert_eq!(
            decide(&router, Some("alpha")).selected_deployment_id,
            better_id
        );
    }

    fn route_with(
        router: &Router,
        permissions: RoutingPermissions,
        pin: Option<&RoutePin>,
    ) -> Result<RouteDecision, RoutingError> {
        let intent = intent(InferenceRequirements::default());
        let demand = demand(1_000, Vec::new());
        router
            .route(
                RouteDecisionId::generate(),
                &RouteRequest {
                    permissions,
                    pin,
                    ..RouteRequest::new(&intent, &demand)
                },
                Timestamp::UNIX_EPOCH,
            )
            .map(|routed| routed.decision)
    }

    fn pin(kind: RoutePinKind, target: &str) -> RoutePin {
        RoutePin {
            kind,
            target: target.into(),
            principal_id: oath_core::principal::LOCAL_USER,
            set_at: Timestamp::UNIX_EPOCH,
        }
    }

    // A provider's setting denied removes its deployments, and a turn left with
    // none is blocked by policy, not failed; the scripted model is never
    // subject to it.
    #[test]
    fn a_denied_provider_is_excluded_and_leaving_none_is_policys_doing() {
        let router = Router::new(ModelRegistry::new(vec![cloud("sonnet", 100)]));
        let denied = RoutingPermissions {
            anthropic: false,
            ..RoutingPermissions::SILENCE
        };
        let Err(RoutingError::PolicyBlocked { exclusions }) = route_with(&router, denied, None)
        else {
            panic!("expected policy to block");
        };
        assert!(
            exclusions[0]
                .reason
                .contains("inference.provider.anthropic")
        );
        let scripted = Router::new(ModelRegistry::new(vec![entry(
            constraints(128_000, true),
            1,
        )]));
        assert!(route_with(&scripted, RoutingPermissions::NONE, None).is_ok());
    }

    // With the cloud denied, only a deployment reached at a loopback or a
    // private address remains, and every cloud one is recorded excluded.
    #[test]
    fn with_the_cloud_denied_only_a_local_deployment_is_routed_to() {
        let local = lan("qwen", 10);
        let wanted = local.id();
        let router = Router::new(ModelRegistry::new(vec![cloud("sonnet", 100), local]));
        let denied = RoutingPermissions {
            cloud: false,
            ..RoutingPermissions::SILENCE
        };
        let decision = route_with(&router, denied, None).unwrap();
        assert_eq!(decision.selected_deployment_id, wanted);
        assert!(
            decision.exclusions[0]
                .reason
                .contains("inference.routing.cloud")
        );
        // A deployment whose place is not known is not taken as local.
        let unplaced = placed(
            oath_core::inference::ProviderKind::OpenaiCompatible,
            None,
            None,
            "qwen",
            10,
        );
        let router = Router::new(ModelRegistry::new(vec![unplaced]));
        assert!(matches!(
            route_with(&router, denied, None),
            Err(RoutingError::PolicyBlocked { .. })
        ));
    }

    // Where a deployment is is where its last connection went. A name recorded
    // in the cloud that a connection found on this host's network is routed to
    // with the cloud denied, and one recorded on the network that a connection
    // found outside it no longer is.
    #[test]
    fn where_a_connection_went_decides_over_where_the_endpoint_suggested() {
        use oath_core::inference::PolicyTag;
        let named = cloud("sonnet", 100);
        let on_network = lan("qwen", 10);
        let (named_id, on_network_id) = (named.id(), on_network.id());
        let router = Router::new(ModelRegistry::new(vec![named, on_network]));
        let denied = RoutingPermissions {
            cloud: false,
            ..RoutingPermissions::SILENCE
        };
        let reached = |id, place| {
            router
                .health()
                .reached(id, place, None, |_| Ok::<(), ()>(()))
                .unwrap();
        };
        reached(named_id, PolicyTag::Lan);
        assert_eq!(
            route_with(&router, denied, None)
                .unwrap()
                .selected_deployment_id,
            named_id,
            "the better model, found on this host's network"
        );
        reached(named_id, PolicyTag::Cloud);
        reached(on_network_id, PolicyTag::Cloud);
        let blocked = route_with(&router, denied, None).unwrap_err();
        assert!(
            matches!(&blocked, RoutingError::PolicyBlocked { exclusions } if exclusions.len() == 2),
            "{blocked:?}"
        );
    }

    // A pin is hard. A model pin keeps to that model, a provider pin to that
    // provider, and one nothing satisfies blocks rather than escaping.
    #[test]
    fn a_pin_keeps_routing_within_it_and_one_nothing_satisfies_blocks() {
        let haiku = cloud("haiku", 10);
        let qwen = lan("qwen", 20);
        let (haiku_id, qwen_id) = (haiku.id(), qwen.id());
        let router = Router::new(ModelRegistry::new(vec![cloud("sonnet", 100), haiku, qwen]));
        let silence = RoutingPermissions::SILENCE;
        let to_haiku = pin(RoutePinKind::Model, "haiku");
        assert_eq!(
            route_with(&router, silence, Some(&to_haiku))
                .unwrap()
                .selected_deployment_id,
            haiku_id
        );
        let to_compatible = pin(RoutePinKind::Provider, "openai_compatible");
        assert_eq!(
            route_with(&router, silence, Some(&to_compatible))
                .unwrap()
                .selected_deployment_id,
            qwen_id
        );
        let nowhere = pin(RoutePinKind::Model, "opus");
        assert!(matches!(
            route_with(&router, silence, Some(&nowhere)),
            Err(RoutingError::PolicyBlocked { .. })
        ));
    }

    // A disabled model is never routed to; a deprecated one only where a person
    // pinned it.
    #[test]
    fn a_disabled_model_is_never_routed_to_and_a_deprecated_one_only_when_pinned() {
        let mut old = cloud("old", 100);
        old.model.lifecycle_status = ModelLifecycle::Deprecated;
        let mut off = cloud("off", 100);
        off.model.lifecycle_status = ModelLifecycle::Disabled;
        let current = cloud("current", 10);
        let (old_id, current_id) = (old.id(), current.id());
        let router = Router::new(ModelRegistry::new(vec![old, off, current]));
        let silence = RoutingPermissions::SILENCE;
        assert_eq!(
            route_with(&router, silence, None)
                .unwrap()
                .selected_deployment_id,
            current_id
        );
        let to_old = pin(RoutePinKind::Model, "old");
        assert_eq!(
            route_with(&router, silence, Some(&to_old))
                .unwrap()
                .selected_deployment_id,
            old_id
        );
        let to_off = pin(RoutePinKind::Model, "off");
        assert!(route_with(&router, silence, Some(&to_off)).is_err());
    }

    // A model's configured quality for the workload decides, and the registered
    // default stands where it configures none.
    #[test]
    fn a_models_quality_for_the_workload_decides() {
        let mut strong = cloud("strong", 1);
        strong.model.benchmark_scores = vec![oath_core::inference::WorkloadScore {
            workload_class: WorkloadClass::AgentForeground,
            score: 200,
        }];
        let wanted = strong.id();
        let router = Router::new(
            ModelRegistry::new(vec![cloud("default", 100), strong])
                .with_preferences(Preset::Frontier.preferences()),
        );
        assert_eq!(
            route_with(&router, RoutingPermissions::SILENCE, None)
                .unwrap()
                .selected_deployment_id,
            wanted
        );
    }

    // Cost is a preference. Weighted, a cheaper candidate of near quality wins;
    // unweighted, quality alone decides.
    #[test]
    fn cost_weighs_as_configured_and_never_excludes() {
        let dear = cloud("dear", 100);
        let mut cheap = cloud("cheap", 90);
        cheap
            .deployment
            .pricing
            .as_mut()
            .unwrap()
            .input_micros_per_mtok = 300_000;
        cheap
            .deployment
            .pricing
            .as_mut()
            .unwrap()
            .output_micros_per_mtok = 1_500_000;
        let (dear_id, cheap_id) = (dear.id(), cheap.id());
        let both = || vec![dear.clone(), cheap.clone()];
        let balanced = Router::new(ModelRegistry::new(both()));
        let decision = route_with(&balanced, RoutingPermissions::SILENCE, None).unwrap();
        assert_eq!(decision.selected_deployment_id, cheap_id);
        assert_eq!(
            decision.candidate_scores.len(),
            2,
            "the dearer is scored, not excluded"
        );
        let frontier = Router::new(
            ModelRegistry::new(both()).with_preferences(Preset::Frontier.preferences()),
        );
        assert_eq!(
            route_with(&frontier, RoutingPermissions::SILENCE, None)
                .unwrap()
                .selected_deployment_id,
            dear_id
        );
    }

    // Latency is a preference, weighed only where configured. Under `fast`, a
    // near candidate seen to answer quicker wins; one never seen to answer is
    // not counted slow, since it must be tried once for anything to be known of
    // it; and no weight leaves quality to decide.
    #[test]
    fn observed_latency_weighs_as_configured_and_never_excludes() {
        use std::time::Duration;
        let answered = |health: &Health, id, millis| {
            health.record(
                id,
                crate::health::Observed::Answered {
                    latency: Duration::from_millis(millis),
                },
                Timestamp::UNIX_EPOCH,
            );
        };
        let slow = cloud("slow", 100);
        let quick = cloud("quick", 90);
        let (slow_id, quick_id) = (slow.id(), quick.id());
        let routed = |preferences: RoutingPreferences, health: Arc<Health>| {
            let router = Router::new(
                ModelRegistry::new(vec![slow.clone(), quick.clone()]).with_preferences(preferences),
            )
            .with_health(health);
            route_with(&router, RoutingPermissions::SILENCE, None).unwrap()
        };

        let health = Arc::new(Health::new());
        answered(&health, slow_id, 8_000);
        answered(&health, quick_id, 1_000);
        let fast = routed(Preset::Fast.preferences(), Arc::clone(&health));
        assert_eq!(fast.selected_deployment_id, quick_id);
        assert_eq!(fast.candidate_scores.len(), 2, "the slower is scored");
        assert_eq!(
            routed(Preset::Balanced.preferences(), Arc::clone(&health)).selected_deployment_id,
            slow_id,
            "unweighted, quality decides"
        );

        let unseen = Arc::new(Health::new());
        answered(&unseen, quick_id, 1_000);
        assert_eq!(
            routed(Preset::Fast.preferences(), unseen).selected_deployment_id,
            slow_id,
            "a deployment never seen to answer is not counted slow"
        );
    }

    // A local candidate within the margin of the best wins, and one outside it
    // does not.
    #[test]
    fn a_local_candidate_within_the_margin_is_chosen() {
        let frontier = Preset::Frontier.preferences();
        let local_first = RoutingPreferences {
            local_first_margin: 25,
            ..frontier
        };
        let near = lan("qwen", 80);
        let near_id = near.id();
        let router = |local: RegisteredDeployment, preferences| {
            Router::new(
                ModelRegistry::new(vec![cloud("sonnet", 100), local]).with_preferences(preferences),
            )
        };
        assert_eq!(
            route_with(
                &router(near.clone(), local_first),
                RoutingPermissions::SILENCE,
                None
            )
            .unwrap()
            .selected_deployment_id,
            near_id
        );
        assert_ne!(
            route_with(&router(near, frontier), RoutingPermissions::SILENCE, None)
                .unwrap()
                .selected_deployment_id,
            near_id
        );
        let far = lan("tiny", 50);
        let far_id = far.id();
        assert_ne!(
            route_with(&router(far, local_first), RoutingPermissions::SILENCE, None)
                .unwrap()
                .selected_deployment_id,
            far_id
        );
    }

    // Under a cost ceiling, a cloud deployment with no price is excluded, since
    // its cost could not be enforced; a local one costs nothing.
    #[test]
    fn under_a_cost_ceiling_an_unpriced_cloud_deployment_is_excluded() {
        let unpriced = placed(
            oath_core::inference::ProviderKind::Anthropic,
            Some(oath_core::inference::PolicyTag::Cloud),
            None,
            "sonnet",
            100,
        );
        let local = lan("qwen", 10);
        let local_id = local.id();
        let router = Router::new(ModelRegistry::new(vec![unpriced, local]));
        let intent = intent(InferenceRequirements::default());
        let demand = demand(1_000, Vec::new());
        let decision = router
            .route(
                RouteDecisionId::generate(),
                &RouteRequest {
                    permissions: RoutingPermissions::SILENCE,
                    cost_ceiling: true,
                    ..RouteRequest::new(&intent, &demand)
                },
                Timestamp::UNIX_EPOCH,
            )
            .unwrap()
            .decision;
        assert_eq!(decision.selected_deployment_id, local_id);
        assert!(decision.exclusions[0].reason.starts_with("PRICE_UNKNOWN"));
    }

    // A decision's policy version is the digest of what it read, so the same
    // configuration and policy give the same one, and a change to either gives
    // another.
    #[test]
    fn a_decisions_policy_version_is_the_digest_of_what_it_read() {
        let registry = ModelRegistry::new(vec![cloud("sonnet", 100)]).with_digest("blake3:aa");
        let router = Router::new(registry.clone());
        let silence = RoutingPermissions::SILENCE;
        let first = route_with(&router, silence, None).unwrap().policy_version;
        assert_eq!(
            first,
            route_with(&router, silence, None).unwrap().policy_version
        );
        let no_openai = RoutingPermissions {
            openai: false,
            ..silence
        };
        assert_ne!(
            first,
            route_with(&router, no_openai, None).unwrap().policy_version
        );
        let pinned = pin(RoutePinKind::Model, "sonnet");
        assert_ne!(
            first,
            route_with(&router, silence, Some(&pinned))
                .unwrap()
                .policy_version
        );
        let other = Router::new(registry.with_digest("blake3:bb"));
        assert_ne!(
            first,
            route_with(&other, silence, None).unwrap().policy_version
        );
    }

    #[test]
    fn a_candidate_that_cannot_constrain_output_is_excluded_by_default() {
        // Exclusion is the default; permission is explicit.
        let router = Router::new(ModelRegistry::new(vec![unconstrained(90)]));
        let refused = router
            .select(
                RouteDecisionId::generate(),
                &intent(InferenceRequirements::default()),
                &schema_demand(),
                Timestamp::UNIX_EPOCH,
            )
            .unwrap_err();
        let RoutingError::NoCandidate { exclusions } = refused else {
            panic!("expected an exclusion");
        };
        assert!(
            exclusions[0]
                .reason
                .contains("fallback parsing is not permitted")
        );
    }

    #[test]
    fn permission_admits_a_candidate_that_must_be_parsed() {
        let only = unconstrained(90);
        let wanted = only.id();
        let router = Router::new(ModelRegistry::new(vec![only]));
        let decision = router
            .route(
                RouteDecisionId::generate(),
                &RouteRequest {
                    permissions: RoutingPermissions {
                        structured_output_fallback: true,
                        ..RoutingPermissions::NONE
                    },
                    ..RouteRequest::new(&intent(InferenceRequirements::default()), &schema_demand())
                },
                Timestamp::UNIX_EPOCH,
            )
            .unwrap()
            .decision;
        assert_eq!(decision.selected_deployment_id, wanted);
    }

    #[test]
    fn a_native_route_is_preferred_to_a_better_scoring_fallback_one() {
        // Native structured output is preferred wherever a route can provide
        // it, and the decision records why the other lost.
        let parsed = unconstrained(99);
        let parsed_id = parsed.id();
        let native = entry(constraints(128_000, true), 10);
        let wanted = native.id();
        let router = Router::new(ModelRegistry::new(vec![parsed, native]));
        let decision = router
            .route(
                RouteDecisionId::generate(),
                &RouteRequest {
                    permissions: RoutingPermissions {
                        structured_output_fallback: true,
                        ..RoutingPermissions::NONE
                    },
                    ..RouteRequest::new(&intent(InferenceRequirements::default()), &schema_demand())
                },
                Timestamp::UNIX_EPOCH,
            )
            .unwrap()
            .decision;
        assert_eq!(decision.selected_deployment_id, wanted);
        assert!(
            decision
                .exclusions
                .iter()
                .any(|e| e.deployment_id == parsed_id
                    && e.reason.contains("constrains its output natively"))
        );
        assert!(
            !decision
                .candidate_scores
                .iter()
                .any(|c| c.deployment_id == parsed_id)
        );
    }

    #[test]
    fn without_a_schema_the_permission_changes_nothing() {
        let parsed = unconstrained(99);
        let wanted = parsed.id();
        let native = entry(constraints(128_000, true), 10);
        let router = Router::new(ModelRegistry::new(vec![parsed, native]));
        let decision = router
            .route(
                RouteDecisionId::generate(),
                &RouteRequest {
                    permissions: RoutingPermissions {
                        structured_output_fallback: true,
                        ..RoutingPermissions::NONE
                    },
                    ..RouteRequest::new(
                        &intent(InferenceRequirements::default()),
                        &demand(100, Vec::new()),
                    )
                },
                Timestamp::UNIX_EPOCH,
            )
            .unwrap()
            .decision;
        assert_eq!(
            decision.selected_deployment_id, wanted,
            "score decides as before"
        );
    }

    #[test]
    fn the_highest_scoring_viable_deployment_wins() {
        let weak = entry(constraints(128_000, true), 10);
        let strong = entry(constraints(128_000, true), 90);
        let wanted = strong.id();
        let router = Router::new(ModelRegistry::new(vec![weak, strong]));

        let decision = router
            .select(
                RouteDecisionId::generate(),
                &intent(InferenceRequirements::default()),
                &demand(100, Vec::new()),
                Timestamp::UNIX_EPOCH,
            )
            .unwrap();
        assert_eq!(decision.selected_deployment_id, wanted);
        assert!(decision.policy_version.starts_with("blake3:"));
    }

    #[test]
    fn a_tie_is_broken_by_registration_order() {
        // Deterministic policy needs a total order. Without this, two equally
        // scored deployments would route by whatever the iterator felt like.
        let first = entry(constraints(128_000, true), 50);
        let second = entry(constraints(128_000, true), 50);
        let wanted = first.id();
        let router = Router::new(ModelRegistry::new(vec![first, second]));
        for _ in 0..4 {
            let decision = router
                .select(
                    RouteDecisionId::generate(),
                    &intent(InferenceRequirements::default()),
                    &demand(100, Vec::new()),
                    Timestamp::UNIX_EPOCH,
                )
                .unwrap();
            assert_eq!(decision.selected_deployment_id, wanted);
        }
    }

    #[test]
    fn every_candidate_is_recorded_with_its_exclusion_reason() {
        // Routing is inspectable, or it is not debuggable.
        let small = entry(constraints(1_000, true), 100);
        let usable = entry(constraints(128_000, true), 10);
        let small_id = small.id();
        let router = Router::new(ModelRegistry::new(vec![small, usable]));

        let decision = router
            .select(
                RouteDecisionId::generate(),
                &intent(InferenceRequirements::default()),
                &demand(5_000, Vec::new()),
                Timestamp::UNIX_EPOCH,
            )
            .unwrap();

        assert_eq!(decision.candidate_scores.len(), 1);
        assert_eq!(decision.exclusions.len(), 1);
        assert!(
            decision
                .candidate_scores
                .iter()
                .all(|c| c.deployment_id != small_id),
            "an excluded deployment is not also scored"
        );
        let excluded = decision
            .exclusions
            .iter()
            .find(|c| c.deployment_id == small_id)
            .unwrap();
        assert!(
            excluded.reason.contains("context limit"),
            "an exclusion says which check failed"
        );
    }

    #[test]
    fn hard_policy_is_not_softened_by_a_high_score() {
        // 52. The excluded deployment scores nine times higher and still loses,
        // because it cannot do what was asked.
        let no_tools = entry(constraints(128_000, false), 900);
        let tools = entry(constraints(128_000, true), 100);
        let wanted = tools.id();
        let router = Router::new(ModelRegistry::new(vec![no_tools, tools]));

        let decision = router
            .select(
                RouteDecisionId::generate(),
                &intent(InferenceRequirements {
                    requires_tools: true,
                    ..Default::default()
                }),
                &demand(100, vec!["inspect.file".into()]),
                Timestamp::UNIX_EPOCH,
            )
            .unwrap();
        assert_eq!(decision.selected_deployment_id, wanted);
    }

    #[test]
    fn an_unsupported_reasoning_level_excludes_rather_than_approximates() {
        // Unsupported levels are not silently invented. The candidate supports
        // OFF and MEDIUM; asking for MAX must not quietly become MEDIUM.
        let only = entry(constraints(128_000, true), 100);
        let router = Router::new(ModelRegistry::new(vec![only]));
        let error = router
            .select(
                RouteDecisionId::generate(),
                &intent(InferenceRequirements {
                    desired_reasoning: Some(ReasoningIntensity::Max),
                    ..Default::default()
                }),
                &demand(100, Vec::new()),
                Timestamp::UNIX_EPOCH,
            )
            .unwrap_err();
        match error {
            RoutingError::NoCandidate { exclusions } => {
                assert!(exclusions[0].reason.contains("reasoning level"));
            }
            other => panic!("expected no candidate, got {other}"),
        }
    }

    #[test]
    fn a_supported_reasoning_level_is_requested_exactly() {
        let only = entry(constraints(128_000, true), 100);
        let router = Router::new(ModelRegistry::new(vec![only]));
        let decision = router
            .select(
                RouteDecisionId::generate(),
                &intent(InferenceRequirements {
                    desired_reasoning: Some(ReasoningIntensity::Medium),
                    ..Default::default()
                }),
                &demand(100, Vec::new()),
                Timestamp::UNIX_EPOCH,
            )
            .unwrap();
        assert_eq!(decision.reasoning_effort, ReasoningIntensity::Medium);
    }

    #[test]
    fn asking_for_nothing_asks_for_the_least() {
        // A profile that expresses no reasoning requirement should not have one
        // chosen for it, and the cheapest advertised level is the closest thing
        // to not choosing.
        let only = entry(constraints(128_000, true), 100);
        let router = Router::new(ModelRegistry::new(vec![only]));
        let decision = router
            .select(
                RouteDecisionId::generate(),
                &intent(InferenceRequirements::default()),
                &demand(100, Vec::new()),
                Timestamp::UNIX_EPOCH,
            )
            .unwrap();
        assert_eq!(decision.reasoning_effort, ReasoningIntensity::Off);
        assert_eq!(decision.reasoning_asked, None);
    }

    /// An intent a person's level shapes: their preference, with no
    /// requirement of a profile's.
    fn preferring(level: ReasoningIntensity) -> InferenceIntent {
        InferenceIntent {
            desired_reasoning: Some(level),
            ..intent(InferenceRequirements::default())
        }
    }

    // Approximation, the person's policy: a preferred level the deployment does
    // not offer is met by the nearest it does, and the decision records the
    // level preferred beside the level asked.
    #[test]
    fn a_preferred_level_is_met_exactly_or_by_the_nearest_offered_and_recorded() {
        let only = entry(constraints(128_000, true), 100);
        let router = Router::new(ModelRegistry::new(vec![only]));
        for (preferred, asked) in [
            (ReasoningIntensity::Medium, ReasoningIntensity::Medium),
            (ReasoningIntensity::Max, ReasoningIntensity::Medium),
            (ReasoningIntensity::High, ReasoningIntensity::Medium),
            (ReasoningIntensity::Minimal, ReasoningIntensity::Off),
            (ReasoningIntensity::Off, ReasoningIntensity::Off),
        ] {
            let decision = router
                .select(
                    RouteDecisionId::generate(),
                    &preferring(preferred),
                    &demand(100, Vec::new()),
                    Timestamp::UNIX_EPOCH,
                )
                .unwrap();
            assert_eq!(decision.reasoning_effort, asked, "{preferred:?}");
            assert_eq!(decision.reasoning_asked, Some(preferred), "{preferred:?}");
        }
    }

    // A preference is how the chosen deployment is asked to reason, never
    // which is chosen: the better one is chosen though it does not reason, and
    // asked for the level it has.
    #[test]
    fn a_preferred_level_never_changes_the_deployment_chosen() {
        let plain = entry(
            ModelConstraints {
                supported_reasoning: vec![ReasoningIntensity::Off],
                ..constraints(128_000, true)
            },
            100,
        );
        let plain_id = plain.id();
        let reasoning = entry(constraints(128_000, true), 10);
        let router = Router::new(ModelRegistry::new(vec![reasoning, plain]));
        let decision = router
            .select(
                RouteDecisionId::generate(),
                &preferring(ReasoningIntensity::Medium),
                &demand(100, Vec::new()),
                Timestamp::UNIX_EPOCH,
            )
            .unwrap();
        assert_eq!(decision.selected_deployment_id, plain_id);
        assert_eq!(decision.reasoning_effort, ReasoningIntensity::Off);
        assert_eq!(decision.reasoning_asked, Some(ReasoningIntensity::Medium));
        assert!(decision.exclusions.is_empty(), "{:?}", decision.exclusions);
    }

    // A level the profile requires stands over the person's preference, and is
    // never approximated.
    #[test]
    fn a_level_the_profile_requires_stands_over_a_preference_and_is_never_approximated() {
        let only = entry(constraints(128_000, true), 100);
        let router = Router::new(ModelRegistry::new(vec![only]));
        let required = |level| InferenceIntent {
            desired_reasoning: Some(ReasoningIntensity::High),
            ..intent(InferenceRequirements {
                desired_reasoning: Some(level),
                ..Default::default()
            })
        };
        let decision = router
            .select(
                RouteDecisionId::generate(),
                &required(ReasoningIntensity::Medium),
                &demand(100, Vec::new()),
                Timestamp::UNIX_EPOCH,
            )
            .unwrap();
        assert_eq!(decision.reasoning_effort, ReasoningIntensity::Medium);
        assert_eq!(decision.reasoning_asked, None, "no preference shaped it");
        let error = router
            .select(
                RouteDecisionId::generate(),
                &required(ReasoningIntensity::Max),
                &demand(100, Vec::new()),
                Timestamp::UNIX_EPOCH,
            )
            .unwrap_err();
        assert!(
            matches!(&error, RoutingError::NoCandidate { exclusions }
                if exclusions[0].reason.contains("reasoning level Max")),
            "{error}"
        );
    }

    // A deployment advertising no level at all is excluded under a
    // preference as without one: there is nothing to approximate to.
    #[test]
    fn a_deployment_advertising_no_level_is_excluded_under_a_preference_too() {
        let none = entry(
            ModelConstraints {
                supported_reasoning: Vec::new(),
                ..constraints(128_000, true)
            },
            100,
        );
        let router = Router::new(ModelRegistry::new(vec![none]));
        let error = router
            .select(
                RouteDecisionId::generate(),
                &preferring(ReasoningIntensity::Medium),
                &demand(100, Vec::new()),
                Timestamp::UNIX_EPOCH,
            )
            .unwrap_err();
        assert!(
            matches!(&error, RoutingError::NoCandidate { exclusions }
                if exclusions[0].reason.contains("advertises no reasoning level")),
            "{error}"
        );
    }

    #[test]
    fn reconsidering_skips_what_already_failed() {
        // A compilation that cannot fit sends the loop back to routing.
        // Handing back the same route would make that a loop.
        let first = entry(constraints(16_000, true), 100);
        let second = entry(constraints(128_000, true), 10);
        let first_id = first.id();
        let second_id = second.id();
        let router = Router::new(ModelRegistry::new(vec![first, second]));

        let initial = router
            .select(
                RouteDecisionId::generate(),
                &intent(InferenceRequirements::default()),
                &demand(100, Vec::new()),
                Timestamp::UNIX_EPOCH,
            )
            .unwrap();
        assert_eq!(initial.selected_deployment_id, first_id);

        let again = router
            .reconsider(
                RouteDecisionId::generate(),
                &intent(InferenceRequirements::default()),
                &demand(100, Vec::new()),
                &[first_id],
                Timestamp::UNIX_EPOCH,
            )
            .unwrap();
        assert_eq!(again.selected_deployment_id, second_id);
        assert!(
            again
                .exclusions
                .iter()
                .find(|c| c.deployment_id == first_id)
                .unwrap()
                .reason
                .contains("already attempted")
        );
    }

    #[test]
    fn an_empty_registry_is_a_distinct_failure() {
        // "Nothing is configured" and "nothing qualified" call for different
        // responses from an operator.
        let router = Router::new(ModelRegistry::default());
        assert_eq!(
            router
                .select(
                    RouteDecisionId::generate(),
                    &intent(InferenceRequirements::default()),
                    &demand(100, Vec::new()),
                    Timestamp::UNIX_EPOCH,
                )
                .unwrap_err(),
            RoutingError::EmptyRegistry
        );
    }

    /// A lease holding `entry`'s route.
    fn lease_on(entry: &RegisteredDeployment) -> RouteLease {
        RouteLease {
            id: oath_core::ids::RouteLeaseId::generate(),
            session_id: SessionId::generate(),
            agent_id: Some(AgentId::generate()),
            task_id: None,
            workload_class: WorkloadClass::AgentForeground,
            model_id: entry.model_id(),
            deployment_id: entry.id(),
            started_at: Timestamp::UNIX_EPOCH,
            ended_at: None,
            end_reason: None,
        }
    }

    fn route_held(
        router: &Router,
        lease: Option<&RouteLease>,
        mandatory: u64,
        permissions: RoutingPermissions,
        pin: Option<&RoutePin>,
        already_tried: &[DeploymentId],
    ) -> Routed {
        let intent = intent(InferenceRequirements::default());
        let demand = demand(mandatory, Vec::new());
        router
            .route(
                RouteDecisionId::generate(),
                &RouteRequest {
                    permissions,
                    pin,
                    already_tried,
                    lease,
                    ..RouteRequest::new(&intent, &demand)
                },
                Timestamp::UNIX_EPOCH,
            )
            .unwrap()
    }

    // A lease does not switch for a small score difference. Another candidate
    // must score at least a fifth higher, and the decision that keeps the route
    // names the lease.
    #[test]
    fn a_held_route_is_kept_against_anything_short_of_a_fifth_better() {
        let held = entry(constraints(128_000, true), 100);
        let lease = lease_on(&held);
        let close = entry(constraints(128_000, true), 119);
        let router = Router::new(ModelRegistry::new(vec![held, close]));
        let kept = route_held(
            &router,
            Some(&lease),
            100,
            RoutingPermissions::NONE,
            None,
            &[],
        );
        assert_eq!(kept.lease, LeaseVerdict::Held);
        assert_eq!(kept.decision.selected_deployment_id, lease.deployment_id);
        assert_eq!(kept.decision.route_lease_id, Some(lease.id));

        let held = entry(constraints(128_000, true), 100);
        let lease = lease_on(&held);
        let better = entry(constraints(128_000, true), 120);
        let better_id = better.id();
        let router = Router::new(ModelRegistry::new(vec![held, better]));
        let moved = route_held(
            &router,
            Some(&lease),
            100,
            RoutingPermissions::NONE,
            None,
            &[],
        );
        assert_eq!(
            moved.lease,
            LeaseVerdict::Ended(LeaseEndReason::BetterRoute)
        );
        assert_eq!(moved.decision.selected_deployment_id, better_id);
        assert_eq!(moved.decision.route_lease_id, None, "it begins another");
    }

    // "requirements change": a held route that can no longer hold what the task
    // now needs ends its lease, and the decision chooses afresh among what can.
    #[test]
    fn a_held_route_that_no_longer_meets_the_requirements_ends_its_lease() {
        let held = entry(constraints(16_000, true), 100);
        let lease = lease_on(&held);
        let roomy = entry(constraints(128_000, true), 50);
        let roomy_id = roomy.id();
        let router = Router::new(ModelRegistry::new(vec![held, roomy]));
        let routed = route_held(
            &router,
            Some(&lease),
            15_000,
            RoutingPermissions::NONE,
            None,
            &[],
        );
        assert_eq!(
            routed.lease,
            LeaseVerdict::Ended(LeaseEndReason::RequirementsChanged)
        );
        assert_eq!(routed.decision.selected_deployment_id, roomy_id);
    }

    // A policy setting is among the requirements a decision reads: one that now
    // forbids a held route ends its lease as a changed requirement, since the
    // closed reasons name no other.
    #[test]
    fn a_setting_that_now_forbids_a_held_route_ends_its_lease_as_changed_requirements() {
        let held = cloud("sonnet", 100);
        let lease = lease_on(&held);
        let local = lan("qwen", 10);
        let local_id = local.id();
        let router = Router::new(ModelRegistry::new(vec![held, local]));
        let denied = RoutingPermissions {
            cloud: false,
            ..RoutingPermissions::SILENCE
        };
        let routed = route_held(&router, Some(&lease), 100, denied, None, &[]);
        assert_eq!(
            routed.lease,
            LeaseVerdict::Ended(LeaseEndReason::RequirementsChanged)
        );
        assert_eq!(routed.decision.selected_deployment_id, local_id);
    }

    // A person's pin elsewhere ends the lease, as `PIN`.
    #[test]
    fn a_pin_elsewhere_ends_a_lease_as_pinned() {
        let held = cloud("sonnet", 100);
        let lease = lease_on(&held);
        let other = cloud("haiku", 10);
        let other_id = other.id();
        let router = Router::new(ModelRegistry::new(vec![held, other]));
        let to_haiku = pin(RoutePinKind::Model, "haiku");
        let routed = route_held(
            &router,
            Some(&lease),
            100,
            RoutingPermissions::SILENCE,
            Some(&to_haiku),
            &[],
        );
        assert_eq!(routed.lease, LeaseVerdict::Ended(LeaseEndReason::Pin));
        assert_eq!(routed.decision.selected_deployment_id, other_id);
    }

    // A route that failed its invocation ends its lease as `ROUTE_FAILED`,
    // whatever else would now exclude it.
    #[test]
    fn a_held_route_already_attempted_ends_its_lease_as_failed() {
        let held = entry(constraints(128_000, true), 100);
        let lease = lease_on(&held);
        let other = entry(constraints(128_000, true), 10);
        let router = Router::new(ModelRegistry::new(vec![held, other]));
        let routed = route_held(
            &router,
            Some(&lease),
            100,
            RoutingPermissions::NONE,
            None,
            &[lease.deployment_id],
        );
        assert_eq!(
            routed.lease,
            LeaseVerdict::Ended(LeaseEndReason::RouteFailed)
        );
        assert_ne!(routed.decision.selected_deployment_id, lease.deployment_id);
    }

    // A decision made with no lease begins one; one made under a lease
    // read it, so its policy version differs.
    #[test]
    fn a_decision_with_no_lease_begins_one_and_a_held_one_is_part_of_what_it_read() {
        let only = entry(constraints(128_000, true), 100);
        let lease = lease_on(&only);
        let router = Router::new(ModelRegistry::new(vec![only]));
        let fresh = route_held(&router, None, 100, RoutingPermissions::NONE, None, &[]);
        assert_eq!(fresh.lease, LeaseVerdict::Unheld);
        assert_eq!(fresh.decision.route_lease_id, None);
        let held = route_held(
            &router,
            Some(&lease),
            100,
            RoutingPermissions::NONE,
            None,
            &[],
        );
        assert_eq!(held.lease, LeaseVerdict::Held);
        assert_ne!(fresh.decision.policy_version, held.decision.policy_version);
    }

    // Over: local-first is a preference in scoring, and a lease is kept against
    // a local candidate that does not score a fifth higher.
    #[test]
    fn local_first_does_not_take_a_held_route_from_its_lease() {
        let held = cloud("sonnet", 100);
        let lease = lease_on(&held);
        let local = lan("qwen", 95);
        let router = Router::new(ModelRegistry::new(vec![held, local]).with_preferences(
            RoutingPreferences {
                local_first_margin: 25,
                ..Preset::Frontier.preferences()
            },
        ));
        let routed = route_held(
            &router,
            Some(&lease),
            100,
            RoutingPermissions::SILENCE,
            None,
            &[],
        );
        assert_eq!(routed.lease, LeaseVerdict::Held);
        assert_eq!(routed.decision.selected_deployment_id, lease.deployment_id);
    }

    /// `of`'s model on a deployment of `provider`.
    fn twin(
        of: &RegisteredDeployment,
        provider: oath_core::inference::ProviderKind,
    ) -> RegisteredDeployment {
        let mut twin = entry(constraints(128_000, true), of.quality);
        twin.model = of.model.clone();
        twin.deployment.model_id = of.model.id;
        twin.deployment.provider = provider;
        twin
    }

    fn failing(class: crate::error::ErrorClass) -> crate::health::Observed {
        crate::health::Observed::Failed {
            class,
            retry_after_ms: None,
            resumes_at: None,
        }
    }

    fn route_after(
        router: &Router,
        fallback: Fallback,
        permissions: RoutingPermissions,
        given_up: &[DeploymentId],
    ) -> Result<RouteDecision, RoutingError> {
        let intent = intent(InferenceRequirements::default());
        let demand = demand(100, Vec::new());
        router
            .route(
                RouteDecisionId::generate(),
                &RouteRequest {
                    permissions,
                    already_tried: given_up,
                    fallback: Some(fallback),
                    ..RouteRequest::new(&intent, &demand)
                },
                Timestamp::UNIX_EPOCH,
            )
            .map(|routed| routed.decision)
    }

    fn fallback_from(failed: &RegisteredDeployment, step: FallbackStep) -> Fallback {
        Fallback {
            step,
            deployment_id: failed.id(),
            model_id: failed.model_id(),
            provider: failed.deployment.provider,
        }
    }

    // A cooling deployment, an open circuit and a rejected credential are
    // excluded with their reasons; a degraded one is a candidate that scores
    // less.
    #[test]
    fn health_excludes_what_cannot_be_called_and_discounts_what_is_degraded() {
        use crate::error::ErrorClass;
        let cooling = entry(constraints(128_000, true), 100);
        let open = entry(constraints(128_000, true), 100);
        let rejected = entry(constraints(128_000, true), 100);
        let degraded = entry(constraints(128_000, true), 120);
        let healthy = entry(constraints(128_000, true), 100);
        let (cooling_id, open_id, rejected_id, degraded_id, healthy_id) = (
            cooling.id(),
            open.id(),
            rejected.id(),
            degraded.id(),
            healthy.id(),
        );
        let health = Arc::new(Health::new());
        let now = Timestamp::UNIX_EPOCH;
        health.record(cooling_id, failing(ErrorClass::RateLimit), now);
        for _ in 0..crate::health::OPEN_AFTER {
            health.record(open_id, failing(ErrorClass::Overloaded), now);
        }
        health.record(rejected_id, failing(ErrorClass::Authentication), now);
        for _ in 0..crate::health::DEGRADED_FAILURES {
            health.record(degraded_id, failing(ErrorClass::Overloaded), now);
            health.record(
                degraded_id,
                crate::health::Observed::Answered {
                    latency: std::time::Duration::ZERO,
                },
                now,
            );
        }
        let router = Router::new(ModelRegistry::new(vec![
            cooling, open, rejected, degraded, healthy,
        ]))
        .with_health(health);
        let decision = route_with(&router, RoutingPermissions::NONE, None).unwrap();
        // 120 degraded keeps 90, below a healthy 100.
        assert_eq!(decision.selected_deployment_id, healthy_id);
        let reason = |id| {
            decision
                .exclusions
                .iter()
                .find(|e| e.deployment_id == id)
                .map(|e| e.reason.clone())
                .unwrap_or_default()
        };
        assert!(reason(cooling_id).starts_with("COOLDOWN"));
        assert!(reason(open_id).starts_with("OPEN_CIRCUIT"));
        assert!(reason(rejected_id).starts_with("CREDENTIAL_FAILED"));
        assert!(
            decision
                .candidate_scores
                .iter()
                .any(|c| c.deployment_id == degraded_id),
            "degraded is a candidate, not an exclusion"
        );
    }

    // After a failure the same model is sought on another deployment of its
    // provider, then through another provider, then any model at or above the
    // workload's minimum.
    #[test]
    fn fallback_keeps_to_inf_014s_order() {
        use oath_core::inference::ProviderKind;
        let failed = entry(constraints(128_000, true), 100);
        let sibling = twin(&failed, ProviderKind::Scripted);
        let elsewhere = twin(&failed, ProviderKind::OpenaiCompatible);
        let other = entry(constraints(128_000, true), 500);
        let (sibling_id, elsewhere_id, other_id) = (sibling.id(), elsewhere.id(), other.id());
        let router = Router::new(ModelRegistry::new(vec![
            failed.clone(),
            sibling,
            elsewhere,
            other,
        ]));
        let all = RoutingPermissions::SILENCE;

        let step = |step| fallback_from(&failed, step);
        let same_route = route_after(&router, step(FallbackStep::SameRoute), all, &[]).unwrap();
        assert_eq!(same_route.selected_deployment_id, failed.id());
        assert_eq!(same_route.fallback_step, Some(FallbackStep::SameRoute));
        let second =
            route_after(&router, step(FallbackStep::SameModelDeployment), all, &[]).unwrap();
        assert_eq!(
            second.selected_deployment_id, sibling_id,
            "despite the other's score"
        );
        let third = route_after(&router, step(FallbackStep::SameModelProvider), all, &[]).unwrap();
        assert_eq!(third.selected_deployment_id, elsewhere_id);
        let fourth = route_after(&router, step(FallbackStep::CompatibleModel), all, &[]).unwrap();
        assert_eq!(fourth.selected_deployment_id, other_id);
        assert!(
            fourth
                .exclusions
                .iter()
                .any(|e| e.deployment_id == failed.id() && e.reason.contains("route that failed"))
        );
    }

    /// A decision for a context that carries an image classed `SENSITIVE`,
    /// requiring a local route where `local`, at `fallback`'s step if any.
    fn route_sensitive(
        router: &Router,
        local: bool,
        fallback: Option<Fallback>,
        pin: Option<&RoutePin>,
        given_up: &[DeploymentId],
    ) -> Result<RouteDecision, RoutingError> {
        let intent = intent(InferenceRequirements::default());
        let mut demand = demand(100, Vec::new());
        demand.local_deployment_required = local;
        router
            .route(
                RouteDecisionId::generate(),
                &RouteRequest {
                    permissions: RoutingPermissions {
                        degraded_fallback: true,
                        ..RoutingPermissions::SILENCE
                    },
                    pin,
                    already_tried: given_up,
                    fallback,
                    ..RouteRequest::new(&intent, &demand)
                },
                Timestamp::UNIX_EPOCH,
            )
            .map(|routed| routed.decision)
    }

    fn excluded_as_not_local(error: &RoutingError, id: DeploymentId) -> bool {
        let (RoutingError::NoCandidate { exclusions } | RoutingError::PolicyBlocked { exclusions }) =
            error
        else {
            return false;
        };
        exclusions
            .iter()
            .any(|e| e.deployment_id == id && e.reason.starts_with("LOCAL_REQUIRED"))
    }

    // A context carrying an image classed `SENSITIVE` is routed only where it
    // stays on this host's network. A deployment reached in the cloud and one
    // whose place is not known are excluded, each recorded with its reason,
    // however much better they score; one at a loopback, one at a private
    // address and the scripted model are kept. A cloud name a connection found
    // on this host's network is kept, and a private one a connection found
    // outside it is not; `keeps_on_host` says the same. Without the requirement
    // the cloud wins, so the filter is what decides.
    #[test]
    fn a_context_carrying_a_sensitive_image_is_routed_only_where_it_stays_on_the_host() {
        use oath_core::inference::{PolicyTag, ProviderKind};
        let far = cloud("sonnet", 900);
        let unplaced = placed(ProviderKind::Anthropic, None, None, "opus", 800);
        let loopback = placed(
            ProviderKind::OpenaiCompatible,
            Some(PolicyTag::Local),
            None,
            "qwen",
            40,
        );
        let private = lan("llama", 50);
        let scripted = entry(constraints(128_000, true), 30);
        let ids = [
            far.id(),
            unplaced.id(),
            loopback.id(),
            private.id(),
            scripted.id(),
        ];
        let [far_id, unplaced_id, loopback_id, private_id, scripted_id] = ids;
        let router = Router::new(ModelRegistry::new(vec![
            far, unplaced, loopback, private, scripted,
        ]));

        assert_eq!(
            route_sensitive(&router, false, None, None, &[])
                .unwrap()
                .selected_deployment_id,
            far_id
        );
        let decision = route_sensitive(&router, true, None, None, &[]).unwrap();
        assert_eq!(decision.selected_deployment_id, private_id);
        for id in [far_id, unplaced_id] {
            assert!(
                decision
                    .exclusions
                    .iter()
                    .any(|e| e.deployment_id == id && e.reason.starts_with("LOCAL_REQUIRED")),
                "{:?}",
                decision.exclusions
            );
            assert!(!router.keeps_on_host(id));
        }
        for id in [loopback_id, private_id, scripted_id] {
            assert!(
                decision
                    .candidate_scores
                    .iter()
                    .any(|c| c.deployment_id == id),
                "{:?}",
                decision.candidate_scores
            );
            assert!(router.keeps_on_host(id));
        }
        assert!(!router.keeps_on_host(DeploymentId::generate()));

        // Where a connection went decides over where its endpoint suggested.
        let reached = |id, place| {
            router
                .health()
                .reached(id, place, None, |_| Ok::<(), ()>(()))
                .unwrap();
        };
        reached(far_id, PolicyTag::Lan);
        reached(private_id, PolicyTag::Cloud);
        let decision = route_sensitive(&router, true, None, None, &[]).unwrap();
        assert_eq!(decision.selected_deployment_id, far_id);
        assert!(router.keeps_on_host(far_id));
        assert!(!router.keeps_on_host(private_id));
        assert!(
            decision
                .exclusions
                .iter()
                .any(|e| e.deployment_id == private_id && e.reason.starts_with("LOCAL_REQUIRED"))
        );
    }

    // A context carrying an image classed `SENSITIVE` stays on this host's
    // network at every fallback step. After a private deployment fails, each
    // step that would reach the cloud, its model elsewhere at its provider,
    // through another provider, another model and one below the minimum, finds
    // no candidate, saying why of each; without the requirement each step
    // reaches it. The same route again is still taken.
    #[test]
    fn a_sensitive_image_stays_on_the_host_at_every_fallback_step() {
        use oath_core::inference::{PolicyTag, ProviderKind};
        let failed = placed(
            ProviderKind::Anthropic,
            Some(PolicyTag::Lan),
            None,
            "m",
            100,
        );
        let placed_twin = |provider| {
            let mut twin = twin(&failed, provider);
            twin.deployment.policy_tags = vec![PolicyTag::Cloud];
            twin
        };
        let sibling = placed_twin(ProviderKind::Anthropic);
        let elsewhere = placed_twin(ProviderKind::Openai);
        let other = cloud("other", 500);
        let weak = cloud("weak", 40);
        let (sibling_id, elsewhere_id, other_id, weak_id) =
            (sibling.id(), elsewhere.id(), other.id(), weak.id());
        let router = Router::new(
            ModelRegistry::new(vec![failed.clone(), sibling, elsewhere, other, weak])
                .with_minimum_quality(vec![oath_core::inference::WorkloadScore {
                    workload_class: WorkloadClass::AgentForeground,
                    score: 80,
                }]),
        );
        let step = |step| Some(fallback_from(&failed, step));

        let again = route_sensitive(&router, true, step(FallbackStep::SameRoute), None, &[]);
        assert_eq!(again.unwrap().selected_deployment_id, failed.id());
        for (at, cloud_id, given_up) in [
            (FallbackStep::SameModelDeployment, sibling_id, vec![]),
            (FallbackStep::SameModelProvider, elsewhere_id, vec![]),
            (FallbackStep::CompatibleModel, other_id, vec![]),
            (
                FallbackStep::DegradedModel,
                weak_id,
                vec![sibling_id, elsewhere_id, other_id],
            ),
        ] {
            let without = route_sensitive(&router, false, step(at), None, &given_up).unwrap();
            assert_eq!(without.selected_deployment_id, cloud_id, "{at:?}");
            let with = route_sensitive(&router, true, step(at), None, &given_up).unwrap_err();
            assert!(excluded_as_not_local(&with, cloud_id), "{at:?}: {with:?}");
        }
    }

    // A person's pin to a cloud deployment is no way round the requirement:
    // with only the cloud inside the pin, nothing is a candidate, the pinned
    // deployment excluded as not local; the loop then withholds the image.
    #[test]
    fn a_pin_to_a_cloud_deployment_does_not_take_a_sensitive_image_there() {
        let far = cloud("sonnet", 100);
        let near = lan("qwen", 10);
        let far_id = far.id();
        let router = Router::new(ModelRegistry::new(vec![far, near]));
        let pinned = pin(RoutePinKind::Model, "sonnet");
        assert_eq!(
            route_sensitive(&router, false, None, Some(&pinned), &[])
                .unwrap()
                .selected_deployment_id,
            far_id
        );
        let blocked = route_sensitive(&router, true, None, Some(&pinned), &[]).unwrap_err();
        assert!(excluded_as_not_local(&blocked, far_id), "{blocked:?}");
    }

    // Fifth step: below the workload's minimum only where
    // `inference.routing.degraded_fallback` permits.
    #[test]
    fn below_the_minimum_only_a_permitted_degraded_fallback_reaches() {
        let failed = entry(constraints(128_000, true), 100);
        let weak = entry(constraints(128_000, true), 40);
        let weak_id = weak.id();
        let router = Router::new(
            ModelRegistry::new(vec![failed.clone(), weak]).with_minimum_quality(vec![
                oath_core::inference::WorkloadScore {
                    workload_class: WorkloadClass::AgentForeground,
                    score: 80,
                },
            ]),
        );
        let given_up = [failed.id()];
        let compatible = route_after(
            &router,
            fallback_from(&failed, FallbackStep::CompatibleModel),
            RoutingPermissions::SILENCE,
            &given_up,
        );
        assert!(
            matches!(&compatible, Err(RoutingError::NoCandidate { exclusions })
                if exclusions.iter().any(|e| e.deployment_id == weak_id
                    && e.reason.contains("minimum quality"))),
            "{compatible:?}"
        );
        let unpermitted = route_after(
            &router,
            fallback_from(&failed, FallbackStep::DegradedModel),
            RoutingPermissions::SILENCE,
            &given_up,
        );
        assert!(matches!(
            unpermitted,
            Err(RoutingError::PolicyBlocked { .. })
        ));
        let permitted = route_after(
            &router,
            fallback_from(&failed, FallbackStep::DegradedModel),
            RoutingPermissions {
                degraded_fallback: true,
                ..RoutingPermissions::SILENCE
            },
            &given_up,
        )
        .unwrap();
        assert_eq!(permitted.selected_deployment_id, weak_id);
        assert_eq!(permitted.fallback_step, Some(FallbackStep::DegradedModel));
    }

    // A lease ends `HEALTH` when its deployment is worse than it began,
    // `UNKNOWN` counting as `HEALTHY`; and one excluded by its health ends the
    // same way.
    #[test]
    fn a_lease_ends_when_its_deployment_is_worse_than_it_began() {
        use crate::error::ErrorClass;
        let held = entry(constraints(128_000, true), 100);
        let lease = lease_on(&held);
        let held_id = held.id();
        let health = Arc::new(Health::new());
        let router = Router::new(ModelRegistry::new(vec![
            held,
            entry(constraints(128_000, true), 10),
        ]))
        .with_health(Arc::clone(&health));
        health.lease_began(lease.id, held_id, Timestamp::UNIX_EPOCH);
        assert_eq!(
            route_held(
                &router,
                Some(&lease),
                100,
                RoutingPermissions::NONE,
                None,
                &[]
            )
            .lease,
            LeaseVerdict::Held
        );
        let now = Timestamp::UNIX_EPOCH;
        for _ in 0..crate::health::DEGRADED_FAILURES {
            health.record(held_id, failing(ErrorClass::Overloaded), now);
            health.record(
                held_id,
                crate::health::Observed::Answered {
                    latency: std::time::Duration::ZERO,
                },
                now,
            );
        }
        assert_eq!(
            route_held(
                &router,
                Some(&lease),
                100,
                RoutingPermissions::NONE,
                None,
                &[]
            )
            .lease,
            LeaseVerdict::Ended(LeaseEndReason::Health)
        );
        health.record(held_id, failing(ErrorClass::RateLimit), now);
        assert_eq!(
            route_held(
                &router,
                Some(&lease),
                100,
                RoutingPermissions::NONE,
                None,
                &[]
            )
            .lease,
            LeaseVerdict::Ended(LeaseEndReason::Health),
            "cooling, it is excluded"
        );
    }

    // An open circuit past its hold admits one trial, which only the decision
    // that chose it keeps.
    #[test]
    fn an_open_circuits_trial_is_kept_only_by_the_decision_that_chose_it() {
        use crate::error::ErrorClass;
        let open = entry(constraints(128_000, true), 10);
        let best = entry(constraints(128_000, true), 100);
        let open_id = open.id();
        let health = Arc::new(Health::new());
        let long_ago = Timestamp::UNIX_EPOCH;
        for _ in 0..crate::health::OPEN_AFTER {
            health.record(open_id, failing(ErrorClass::Overloaded), long_ago);
        }
        let later = long_ago.saturating_add(crate::health::OPEN_HOLD);
        let router =
            Router::new(ModelRegistry::new(vec![open, best])).with_health(Arc::clone(&health));
        let intent = intent(InferenceRequirements::default());
        let demand = demand(100, Vec::new());
        let chosen = router
            .route(
                RouteDecisionId::generate(),
                &RouteRequest::new(&intent, &demand),
                later,
            )
            .unwrap();
        assert_ne!(chosen.decision.selected_deployment_id, open_id);
        assert!(
            matches!(health.admit(open_id, later), Admission::Admitted(_)),
            "given back, so the trial is still there to take"
        );
    }

    /// Every provider and the cloud permitted, as a person who configured
    /// OpenAI's deployments has.
    const OPEN: RoutingPermissions = RoutingPermissions {
        structured_output_fallback: false,
        cloud: true,
        anthropic: true,
        openai: true,
        google: true,
        openai_compatible: true,
        degraded_fallback: false,
    };

    fn open_route(
        router: &Router,
        tried: &[DeploymentId],
        pin: Option<&RoutePin>,
        now: Timestamp,
    ) -> Result<RouteDecision, RoutingError> {
        let request_intent = intent(InferenceRequirements::default());
        let request_demand = demand(100, Vec::new());
        let mut request = RouteRequest::new(&request_intent, &request_demand);
        request.permissions = OPEN;
        request.already_tried = tried;
        request.pin = pin;
        router
            .route(RouteDecisionId::generate(), &request, now)
            .map(|routed| routed.decision)
    }

    /// A deployment of `name`, on a plan of `account`, priced, or free.
    fn billed(
        name: &str,
        plan: Option<&str>,
        price: Option<(u64, u64)>,
        quality: u32,
    ) -> RegisteredDeployment {
        let mut e = entry(constraints(128_000, true), quality);
        e.model.name = format!("{name}-model");
        e.deployment.name = name.to_owned();
        if plan.is_some() || price.is_some() {
            e.deployment.provider = oath_core::inference::ProviderKind::Openai;
            e.deployment.policy_tags = vec![oath_core::inference::PolicyTag::Cloud];
        }
        e.deployment.pricing = price.map(|(input, output)| oath_core::inference::Pricing {
            effective_from: Timestamp::UNIX_EPOCH,
            input_micros_per_mtok: input,
            output_micros_per_mtok: output,
            cached_input_micros_per_mtok: None,
            cache_write_micros_per_mtok: None,
            lasting_cache_write_micros_per_mtok: None,
            reasoning_micros_per_mtok: None,
            sound_minute_micros: None,
            long: None,
            search_thousand_micros: None,
        });
        match plan {
            Some(account) => e.on_plan(account),
            None => e,
        }
    }

    fn excluded_for(decision: &RouteDecision, id: DeploymentId, why: &str) -> bool {
        decision
            .exclusions
            .iter()
            .any(|e| e.deployment_id == id && e.reason.starts_with(why))
    }

    // A plan costs a turn nothing, so a cost preference favours it, and only a
    // deployment billed per token is so.
    #[test]
    fn a_plan_costs_a_turn_nothing_and_is_not_billed_per_token() {
        let plan = billed("plan", Some("chatgpt"), None, 100);
        let paid = billed("paid", None, Some((1_000_000, 2_000_000)), 100);
        let zero = billed("zero", None, Some((0, 0)), 100);
        let unpriced = billed("unpriced", None, None, 100);
        let mut unpriced_cloud = billed("cloud", None, Some((0, 0)), 100);
        unpriced_cloud.deployment.pricing = None;
        assert!(!plan.billed_per_token(false));
        assert!(paid.billed_per_token(false));
        assert!(!zero.billed_per_token(false));
        assert!(!unpriced.billed_per_token(false), "scripted is free");
        assert!(
            unpriced_cloud.billed_per_token(false),
            "a price unknown is a price"
        );
        assert!(
            !unpriced_cloud.billed_per_token(true),
            "unless it is on this network"
        );
        let plan_id = plan.id();
        let registry = ModelRegistry::new(vec![paid, plan]).with_preferences(RoutingPreferences {
            cost_weight: 80,
            latency_weight: 0,
            local_first_margin: 0,
        });
        let decision =
            open_route(&Router::new(registry), &[], None, Timestamp::UNIX_EPOCH).unwrap();
        assert_eq!(decision.selected_deployment_id, plan_id);
    }

    // Owner: once a chain has tried a plan, it never falls back to a deployment
    // billed per token; another plan or a free one may serve, and with none the
    // call fails.
    #[test]
    fn a_chain_that_tried_a_plan_never_falls_back_to_a_paid_deployment() {
        let plan = billed("plan", Some("chatgpt"), None, 100);
        let paid = billed("paid", None, Some((1_000_000, 2_000_000)), 200);
        let zero = billed("zero", None, Some((0, 0)), 50);
        let (plan_id, paid_id, zero_id) = (plan.id(), paid.id(), zero.id());
        let router = Router::new(ModelRegistry::new(vec![plan, paid, zero]));
        let decision = open_route(&router, &[plan_id], None, Timestamp::UNIX_EPOCH).unwrap();
        assert_eq!(
            decision.selected_deployment_id, zero_id,
            "though the paid one scores higher"
        );
        assert!(excluded_for(&decision, paid_id, "PLAN_HOLDS"));

        let plan = billed("plan", Some("chatgpt"), None, 100);
        let paid = billed("paid", None, Some((1_000_000, 2_000_000)), 200);
        let (plan_id, paid_id) = (plan.id(), paid.id());
        let only_paid = Router::new(ModelRegistry::new(vec![plan, paid]));
        assert!(
            open_route(&only_paid, &[plan_id], None, Timestamp::UNIX_EPOCH).is_err(),
            "with nothing but a paid deployment left, the call fails"
        );
        // A plan called and compacted for, though not given up, holds the
        // chain's later routes off the paid one too.
        let request_intent = intent(InferenceRequirements::default());
        let request_demand = demand(100, Vec::new());
        let mut request = RouteRequest::new(&request_intent, &request_demand);
        request.permissions = OPEN;
        let called = [plan_id];
        request.called = &called;
        let routed = only_paid
            .route(RouteDecisionId::generate(), &request, Timestamp::UNIX_EPOCH)
            .unwrap();
        assert_eq!(routed.decision.selected_deployment_id, plan_id);
        assert!(
            excluded_for(&routed.decision, paid_id, "PLAN_HOLDS"),
            "an overflow on the plan counts as having tried it"
        );
        // A chain that tried only paid deployments is held by nothing.
        let free_first = billed("zero", None, Some((0, 0)), 100);
        let paid = billed("paid", None, Some((1_000_000, 2_000_000)), 200);
        let (free_id, paid_id) = (free_first.id(), paid.id());
        let decision = open_route(
            &Router::new(ModelRegistry::new(vec![free_first, paid])),
            &[free_id],
            None,
            Timestamp::UNIX_EPOCH,
        )
        .unwrap();
        assert_eq!(decision.selected_deployment_id, paid_id);
    }

    // A plan's limit pauses every deployment on its account, and while it is
    // paused a new route keeps off deployments billed per token too, unless the
    // person's pin leaves out every plan.
    #[test]
    fn a_plans_limit_pauses_its_account_and_holds_new_routes_off_paid_ones() {
        let now = Timestamp::UNIX_EPOCH;
        let plan = billed("plan", Some("chatgpt"), None, 300);
        let other = billed("plan-two", Some("chatgpt"), None, 90);
        let paid = billed("paid", None, Some((1_000_000, 2_000_000)), 200);
        let zero = billed("zero", None, Some((0, 0)), 10);
        let (plan_id, other_id, paid_id, zero_id) = (plan.id(), other.id(), paid.id(), zero.id());
        let router = Router::new(ModelRegistry::new(vec![plan, other, paid, zero]));
        router.health().record(
            plan_id,
            crate::health::Observed::Failed {
                class: crate::error::ErrorClass::UsageLimit,
                retry_after_ms: None,
                resumes_at: None,
            },
            now,
        );
        assert!(router.health().plan_paused("chatgpt", now));
        let decision = open_route(&router, &[], None, now).unwrap();
        assert_eq!(decision.selected_deployment_id, zero_id);
        assert!(excluded_for(&decision, plan_id, "PLAN_LIMIT"));
        assert!(
            excluded_for(&decision, other_id, "PLAN_LIMIT"),
            "the whole account"
        );
        assert!(excluded_for(&decision, paid_id, "PLAN_HOLDS"));

        // Pinned to the paid deployment's model, which no plan serves: the
        // person chose who serves.
        let pin = RoutePin {
            kind: RoutePinKind::Model,
            target: "paid-model".into(),
            principal_id: oath_core::principal::LOCAL_USER,
            set_at: now,
        };
        let pinned = open_route(&router, &[], Some(&pin), now).unwrap();
        assert_eq!(pinned.selected_deployment_id, paid_id);

        // Past the pause the plan serves again.
        let later = now.saturating_add(crate::health::PLAN_PAUSE);
        assert!(!router.health().plan_paused("chatgpt", later));
        let decision = open_route(&router, &[], None, later).unwrap();
        assert_ne!(decision.selected_deployment_id, zero_id);
    }

    // A paused plan holds off paid deployments only the work it would have
    // served; work it would have lost, or could never serve under the session's
    // policy, goes where it always went.
    #[test]
    fn a_paused_plan_holds_only_the_work_that_was_its_own() {
        let now = Timestamp::UNIX_EPOCH;
        let plan = billed("plan", Some("chatgpt"), None, 100);
        let mut paid = billed("paid", None, Some((1_000_000, 2_000_000)), 400);
        paid.deployment.provider = oath_core::inference::ProviderKind::Anthropic;
        let (plan_id, paid_id) = (plan.id(), paid.id());
        let router = Router::new(ModelRegistry::new(vec![plan, paid]));
        router.health().record(
            plan_id,
            crate::health::Observed::Failed {
                class: crate::error::ErrorClass::UsageLimit,
                retry_after_ms: None,
                resumes_at: None,
            },
            now,
        );
        // The paid one wins this work with the plan healthy, so the plan's
        // pause moves nothing.
        let decision = open_route(&router, &[], None, now).unwrap();
        assert_eq!(decision.selected_deployment_id, paid_id);

        // A plan that would win, under a policy that denies OpenAI, would
        // never have served the session: nothing is held for it.
        let plan = billed("plan", Some("chatgpt"), None, 900);
        let mut paid = billed("paid", None, Some((1_000_000, 2_000_000)), 100);
        paid.deployment.provider = oath_core::inference::ProviderKind::Anthropic;
        let (plan_id, paid_id) = (plan.id(), paid.id());
        let router = Router::new(ModelRegistry::new(vec![plan, paid]));
        router.health().record(
            plan_id,
            crate::health::Observed::Failed {
                class: crate::error::ErrorClass::UsageLimit,
                retry_after_ms: None,
                resumes_at: None,
            },
            now,
        );
        let request_intent = intent(InferenceRequirements::default());
        let request_demand = demand(100, Vec::new());
        let mut request = RouteRequest::new(&request_intent, &request_demand);
        request.permissions = RoutingPermissions {
            openai: false,
            ..OPEN
        };
        let routed = router
            .route(RouteDecisionId::generate(), &request, now)
            .unwrap();
        assert_eq!(routed.decision.selected_deployment_id, paid_id);
        // With OpenAI allowed, the same work is the plan's and is held.
        assert!(open_route(&router, &[], None, now).is_err());
    }

    // On a plan, or one a cloud identity is given, a refused credential holds
    // the deployment and then admits one trial, so a person who signs in again,
    // or whose identity is good again, is served without a restart; a key's is
    // refused until the restart.
    #[test]
    fn a_renewed_credential_refused_lifts_and_a_keys_does_not() {
        let now = Timestamp::UNIX_EPOCH;
        let plan = billed("plan", Some("chatgpt"), None, 100);
        let workload = billed("workload", None, Some((1, 1)), 100).with_renewed_credential();
        let paid = billed("paid", None, Some((1, 1)), 100);
        let (plan_id, workload_id, paid_id) = (plan.id(), workload.id(), paid.id());
        let router = Router::new(ModelRegistry::new(vec![plan, workload, paid]));
        for id in [plan_id, workload_id, paid_id] {
            router.health().record(
                id,
                crate::health::Observed::Failed {
                    class: crate::error::ErrorClass::Authentication,
                    retry_after_ms: None,
                    resumes_at: None,
                },
                now,
            );
        }
        for id in [plan_id, workload_id] {
            assert!(
                matches!(
                    router.health().admit(id, now),
                    crate::health::Admission::Refused(why) if why.contains("its credential was refused")
                ),
                "one refusal is not said to be many failures"
            );
        }
        assert!(matches!(
            router.health().admit(
                workload_id,
                now.saturating_add(crate::health::RENEWED_CREDENTIAL_HOLD)
            ),
            crate::health::Admission::Admitted(HealthState::OpenCircuit)
        ));
        let later = now.saturating_add(crate::health::PLAN_CREDENTIAL_HOLD);
        assert!(matches!(
            router.health().admit(plan_id, now),
            crate::health::Admission::Refused(_)
        ));
        assert!(matches!(
            router.health().admit(plan_id, later),
            crate::health::Admission::Admitted(HealthState::OpenCircuit)
        ));
        assert!(matches!(
            router.health().admit(paid_id, later),
            crate::health::Admission::Refused(why) if why.starts_with("CREDENTIAL_FAILED")
        ));
    }
}

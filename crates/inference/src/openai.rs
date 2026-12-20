//! The second live provider adapter: OpenAI's Responses API.
//!
//! It is held to the rules [`crate::anthropic`] is, each enforced here rather
//! than trusted upstream: the deployment is the host's, configured by its
//! operator, and nothing a workspace contains can name a model or a
//! capability; the credential is resolved per call through a resolver and
//! goes nowhere but the `Authorization` header; and the transport refuses
//! plain HTTP to anything but a loopback address.
//!
//! What makes it a second provider rather than a second rendering is where it
//! differs from the first, which is what a second adapter to prove the contract
//! survives:
//!
//! * **Rendering.** The system policy and the agent contract are the
//!   request's `instructions`; everything else is one user input item, as
//!   the first adapter has it.
//! * **No provider state.** `store` is `false`, so nothing of a call is kept
//!   at the provider for a later one to build on, and a switch of route
//!   abandons nothing.
//! * **Reasoning** is its `reasoning.effort`, `MINIMAL` to `HIGH`. `OFF` is
//!   `none` to a model that reasons, one the request says reasons unless
//!   told not to ([`InferenceRequest::reasons_by_default`]), since leaving
//!   the setting out asks for the model's own default, which need not be
//!   none; to one that does not reason it sends no setting (as amended). A
//!   model that cannot turn its reasoning off refuses `none`, and the probe's
//!   `reasoning.off` checks, sent with `none` once a higher level answered,
//!   record `OFF` unsupported. A level it does not map is refused, never
//!   approximated. Its reasoning items are private and never become output
//!   items.
//! * **Reasoning state.** Where a request keeps it, an answer's reasoning
//!   items, encrypted by the provider, are the result's opaque
//!   [`ReasoningState`], each with the call it came right before, and a later
//!   call of the turn sends them back verbatim right before those calls, as
//!   OpenAI asks, to the same deployment alone and only where the answer's
//!   calls are sent whole. The host keeps them in memory for the turn and never
//!   stores them; a call without them is answered from the same context. A
//!   request keeping state that asks a level above `OFF` includes
//!   `reasoning.encrypted_content`. A server that refuses a call for its state
//!   is sent it again without, and once that is answered the adapter asks for
//!   and sends no state again. What the provider set aside of what was sent,
//!   its `input_transformations`, is the result's [`ReasoningCarried`].
//! * **Output** is a list of items, messages and function calls apart, a
//!   refusal as a content part of its own, and a response cut short says why
//!   in `incomplete_details`.
//! * **Structured output** is strict JSON Schema under `text.format`, whose
//!   rules differ from the first provider's: every property required, every
//!   object closed, and fewer keywords.
//! * **Usage** counts cached input inside its input and reasoning inside its
//!   output. [`Usage`] keeps cached input apart, so it is taken out of the
//!   input here; reasoning is billed as output, so it is not reported apart.
//!
//! # Images
//!
//! An image `artifact.view` shows the model is an `input_image` part of the
//! user input, a data URL of its bytes, right after the text of the result that
//! showed it, to a deployment that declares `IMAGE`, on a key or on a plan
//! alike; one that does not is refused it. An image past the native long edge
//! its deployment's model declares is scaled to it ([`crate::scale`]); with
//! none declared nothing is scaled, and no bound on many images applies, which
//! this API documents none of.
//!
//! # What is not here yet
//!
//! Documents. Prompt-cache keys.
//!
//! # Streaming
//!
//! The answer is read as the Responses API streams it: output text and a
//! function call's arguments as they arrive, and at `response.completed`,
//! `response.incomplete` or `response.failed` the response that event carries,
//! read by the same code as a whole answer. Its items are each item the stream
//! delivered whole, `response.output_item.done`, in its order, then each of
//! that response's the stream did not deliver, so an answer is never less than
//! what was streamed of it: a server may end its stream with a response that
//! lists fewer items than it streamed. Reasoning is not streamed as text, as it
//! is not shown.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use http::header::{HeaderName, HeaderValue};
use oath_core::ids::InvocationId;
use oath_core::inference::{FinishReason, ModelConstraints, ReasoningIntensity, Usage};
use serde_json::{Value, json};

use crate::contract::{
    InferenceOutputItem, InferenceRequest, InferenceResult, InferenceStream, ProviderAdapter,
    ReasoningCarried, ReasoningState, ReasoningUnkept, StreamEvent, ToolCall,
};
use crate::credential::{CredentialBinding, CredentialResolver, Secret, TokenError, TokenSource};
use crate::error::{ErrorClass, ProviderError};
use crate::http::{HttpResponse, HttpTransport, Reach};
use crate::wire::{
    Images, Pairing, Part, Rendered, answers, bounded, measured, reach, reached_through,
    refused_as_asked, split, tool_names, transport_error,
};

/// A part of a user message as the Responses API takes it: an image as a
/// data URL of its bytes, as the API documents one.
fn input_part(part: Part) -> Value {
    input_part_ref(&part)
}

/// As [`input_part`], borrowing the part.
fn input_part_ref(part: &Part) -> Value {
    match part {
        Part::Text(text) => json!({ "type": "input_text", "text": text }),
        Part::Image { media_type, data } => json!({
            "type": "input_image",
            "image_url": format!("data:{media_type};base64,{data}"),
            "detail": "auto",
        }),
    }
}

/// The Responses API endpoint.
pub const DEFAULT_ENDPOINT: &str = "https://api.openai.com/v1/responses";

/// How long one call may take, when the deployment names no limit.
///
/// **Provisional**, as the first adapter's: a long answer at a high effort
/// can take minutes, and ten bounds a hung connection without cutting off an
/// ordinary one.
pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(600);

/// The name a structured output's schema is sent under. The API asks for
/// one; nothing reads it back.
const SCHEMA_NAME: &str = "result";

/// The namespace a plan's request offers its tools in, the form OpenAI's
/// plan route takes them.
pub const PLAN_NAMESPACE: &str = "host";

/// What a request includes so that a reasoning item comes back with its
/// encrypted reasoning: the default where nothing is stored, and still
/// accepted, so a server that returns it only when asked returns it.
pub const REASONING_STATE_INCLUDE: &str = "reasoning.encrypted_content";

/// A call's body, rendered, and what it says of reasoning state.
struct Rendering {
    body: Value,
    /// The rendered tool names, back to the catalogue's.
    names: HashMap<String, String>,
    /// Whether the answer's reasoning is kept for the turn's next call.
    keep: bool,
    /// How many items of earlier answers' reasoning it carries.
    carried: usize,
    /// What those take of the window, as each state counts itself.
    carried_tokens: u64,
    /// The id of each item it carries, with which of the turn's model calls
    /// left it: what a withheld item the provider reports is read against.
    carried_ids: Vec<(String, u32)>,
    /// Whether it asks for the answer's reasoning state.
    asked: bool,
    /// Whether its request keeps reasoning and its server refused the
    /// state, so it asks for none.
    refused: bool,
}

impl Rendering {
    /// Whether it carries reasoning state or asks for any: what a server
    /// that does not know it may refuse it for.
    const fn uses_state(&self) -> bool {
        self.asked || self.carried > 0
    }
}

/// What the reading of an answer keeps of its reasoning, and what the call
/// carried of earlier answers'.
#[derive(Debug, Clone)]
struct Kept {
    keep: bool,
    carried: usize,
    carried_ids: Vec<(String, u32)>,
    refused: bool,
}

impl From<&Rendering> for Kept {
    fn from(rendering: &Rendering) -> Self {
        Self {
            keep: rendering.keep,
            carried: rendering.carried,
            carried_ids: rendering.carried_ids.clone(),
            refused: rendering.refused,
        }
    }
}

/// How a call is paid for, and so what is sent with it.
enum Access {
    /// An API key, resolved at each call.
    Key(Arc<dyn CredentialResolver>),
    /// A person's ChatGPT plan, its access renewed by the host.
    Plan(Arc<dyn TokenSource>),
}

/// One configured Responses deployment, as the operator declared it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpenaiDeployment {
    /// The model name the API is asked for. Never a default of this crate's.
    pub model: String,
    /// The Responses endpoint.
    pub endpoint: String,
    /// What the operator declares the model can do (a claim until the provider
    /// contract suite proves it).
    pub constraints: ModelConstraints,
    /// The credential the deployment uses.
    pub binding: CredentialBinding,
    /// How long one call may take.
    pub timeout: Duration,
}

/// The Responses adapter.
///
/// `Debug` is written by hand: it shows the deployment and nothing of the
/// resolver, so no credential source can leak material through a log line
/// about the adapter (invariant 5).
pub struct OpenaiAdapter {
    deployment: OpenaiDeployment,
    access: Access,
    transport: Arc<dyn HttpTransport>,
    inflight: Arc<Mutex<HashMap<InvocationId, tokio::sync::oneshot::Sender<()>>>>,
    bounds: crate::sse::StreamBounds,
    /// Whether its server refused reasoning state, so it asks for none and
    /// sends none for the rest of its life.
    refuses_state: AtomicBool,
}

impl std::fmt::Debug for OpenaiAdapter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OpenaiAdapter")
            .field("deployment", &self.deployment)
            .finish_non_exhaustive()
    }
}

impl OpenaiAdapter {
    /// An adapter for `deployment`, resolving its credential through
    /// `resolver` and sending through `transport`.
    #[must_use]
    pub fn new(
        deployment: OpenaiDeployment,
        resolver: Arc<dyn CredentialResolver>,
        transport: Arc<dyn HttpTransport>,
    ) -> Self {
        Self {
            deployment,
            access: Access::Key(resolver),
            transport,
            inflight: Arc::new(Mutex::new(HashMap::new())),
            bounds: crate::sse::StreamBounds::default(),
            refuses_state: AtomicBool::new(false),
        }
    }

    /// An adapter for `deployment` served on a person's ChatGPT plan, its
    /// access from `plan`. The request is the plan route's: streamed, with no
    /// output limit or sampling parameter, its tools in one namespace.
    #[must_use]
    pub fn on_plan(
        deployment: OpenaiDeployment,
        plan: Arc<dyn TokenSource>,
        transport: Arc<dyn HttpTransport>,
    ) -> Self {
        Self {
            deployment,
            access: Access::Plan(plan),
            transport,
            inflight: Arc::new(Mutex::new(HashMap::new())),
            bounds: crate::sse::StreamBounds::default(),
            refuses_state: AtomicBool::new(false),
        }
    }

    /// Whether it is served on a person's plan.
    #[must_use]
    pub const fn on_a_plan(&self) -> bool {
        matches!(self.access, Access::Plan(_))
    }

    /// The same adapter, its streams held to `bounds` rather than
    /// [`crate::sse::StreamBounds::default`]: a deployment's
    /// `first_event_seconds` and `stall_seconds`.
    #[must_use]
    pub const fn with_stream_bounds(mut self, bounds: crate::sse::StreamBounds) -> Self {
        self.bounds = bounds;
        self
    }

    /// The deployment it serves.
    #[must_use]
    pub const fn deployment(&self) -> &OpenaiDeployment {
        &self.deployment
    }

    /// The request body for `request`, and the map from rendered tool names
    /// back to the catalogue's.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorClass::UnsupportedParameter`] for what this deployment
    /// cannot carry: attachments, a reasoning level it does not map, or a
    /// schema it cannot constrain to; and [`ErrorClass::InvalidToolSchema`]
    /// for tool names that cannot be rendered distinctly.
    pub fn render(
        &self,
        request: &InferenceRequest,
    ) -> Result<(Value, HashMap<String, String>), ProviderError> {
        // Prepared on the calling thread: a caller of this is not on the
        // async executor, where the adapter's own calls prepare off it.
        let prepared = crate::scale::prepare_here(request, self.image_target());
        self.render_with(request, Images::Sent(&prepared), self.carries(request))
            .map(|rendering| (rendering.body, rendering.names))
    }

    /// Whether `request` keeps and carries reasoning state on this adapter:
    /// where it asks to, unless the server refused that state once.
    fn carries(&self, request: &InferenceRequest) -> bool {
        request.keeps_reasoning && !self.refuses_state.load(Ordering::Relaxed)
    }

    /// What a call's images are scaled to: the native edge its model
    /// declares alone, this API documenting no bound on many images.
    fn image_target(&self) -> crate::scale::Target {
        crate::scale::target_for(&self.deployment.constraints, None)
    }

    /// As [`Self::render`], its images written as their call prepared them
    /// or, to be measured, left empty, and reasoning state kept and carried
    /// where `carry`. A request it cannot render is never sent.
    fn render_with(
        &self,
        request: &InferenceRequest,
        images: Images<'_>,
        carry: bool,
    ) -> Result<Rendering, ProviderError> {
        self.rendered_with(request, images, carry)
            .map_err(ProviderError::not_sent)
    }

    /// [`Self::render_with`]'s rendering, its failures not yet marked.
    fn rendered_with(
        &self,
        request: &InferenceRequest,
        images: Images<'_>,
        carry: bool,
    ) -> Result<Rendering, ProviderError> {
        // The stable fragments' end is a cache mark this API takes none of:
        // it caches a byte-identical prefix by itself.
        let Rendered {
            system,
            user,
            pairs,
            ..
        } = split(
            request,
            &self.deployment.constraints,
            images,
            Pairing::Native,
        )?;
        let (tools, names) = tool_names(request)?;
        let constraints = &self.deployment.constraints;
        let max_output_tokens = request
            .max_output_tokens
            .unwrap_or(constraints.output_limit)
            .min(constraints.output_limit);
        let plan = self.on_a_plan();

        // An image is an `input_image` part of the user input after the
        // text of the result that showed it, as a data URL, as the
        // Responses API documents one; the plan route takes the same input.
        let content: Vec<Value> = user.into_iter().map(input_part).collect();
        let mut input = vec![json!({
            "type": "message",
            "role": "user",
            "content": content,
        })];
        // The turn's calls, each answer's in order and then what each
        // returned, as the API's own items. Written by the host from its
        // record, no item's `id`; on the plan route, in the namespace its tools
        // are offered in. An image a result carries follows that answer's
        // outputs in a user message, after a line naming its call.
        //
        // Before each call, the reasoning that led to it, as the provider
        // gave it, where the turn kept that answer's and the answer's calls
        // here are the calls it made, every one, each answer's calls then
        // sent in the order the model made them: opaque state the host holds in
        // memory for the turn alone. Measured, each is counted by its tokens,
        // never by its encrypted text. An answer whose reasoning is carried has
        // its calls in the model's order, its reasoning sent or left out for
        // room, so what precedes a later answer's items does not turn on it
        // (there).
        let (mut carried, mut carried_tokens) = (0, 0);
        let mut carried_ids = Vec::new();
        for answer in answers(&pairs) {
            let names: Vec<&str> = answer.iter().map(|pair| pair.name.as_str()).collect();
            // The answer's calls in the order the model made them, where its
            // reasoning is carried; otherwise as compiled.
            let ordered = answer
                .first()
                .filter(|_| carry)
                .and_then(|first| request.carried_for(first.response))
                .and_then(|kept| kept.state.order(&names).map(|order| (kept, order)));
            let order: Vec<usize> = ordered
                .as_ref()
                .map_or_else(|| (0..answer.len()).collect(), |(_, order)| order.clone());
            let carrying = ordered.filter(|(kept, _)| kept.fits).map(|(kept, order)| {
                carried += kept.state.len();
                carried_tokens += kept.state.tokens();
                carried_ids.extend(kept.state.items().filter_map(|item| {
                    item["id"].as_str().map(|id| (id.to_owned(), kept.response))
                }));
                (&kept.state, order)
            });
            for (position, &at) in order.iter().enumerate() {
                let pair = &answer[at];
                for item in carrying
                    .iter()
                    .flat_map(|(state, _)| state.before(position))
                {
                    input.push(match images {
                        Images::Measured => json!({
                            "type": "reasoning",
                            "id": item["id"],
                            "summary": [],
                        }),
                        Images::Sent(_) => item.clone(),
                    });
                }
                let mut call = json!({
                    "type": "function_call",
                    "call_id": pair.call_id,
                    "name": pair.name,
                    "arguments": pair.arguments,
                });
                if plan {
                    call["namespace"] = Value::String(PLAN_NAMESPACE.to_owned());
                }
                input.push(call);
            }
            let mut shown: Vec<Value> = Vec::new();
            for pair in order.iter().map(|&at| &answer[at]) {
                input.push(json!({
                    "type": "function_call_output",
                    "call_id": pair.call_id,
                    "output": pair.output,
                }));
                if !pair.images.is_empty() {
                    shown.push(json!({
                        "type": "input_text",
                        "text": format!("The image call {} returned:", pair.call_id),
                    }));
                }
                shown.extend(pair.images.iter().map(input_part_ref));
            }
            if !shown.is_empty() {
                input.push(json!({ "type": "message", "role": "user", "content": shown }));
            }
        }
        let mut body = json!({
            "model": self.deployment.model,
            "input": input,
            // Nothing of a call is kept at the provider, so a later call never
            // depends on it.
            "store": false,
        });
        if plan {
            // The plan route takes no output limit and is always streamed: a
            // turn's output ceiling holds it only once the call reports what it
            // used.
            body["stream"] = Value::Bool(true);
        } else {
            body["max_output_tokens"] = json!(max_output_tokens);
        }
        if !system.is_empty() {
            body["instructions"] = Value::String(system.join("\n\n"));
        }
        if !tools.is_empty() {
            let functions: Vec<Value> = tools
                .into_iter()
                .map(|(rendered, tool)| {
                    json!({
                        "type": "function",
                        "name": rendered,
                        "description": tool.description,
                        "parameters": tool.input_schema,
                        // A catalogue's tool schemas are not written to
                        // strict mode's rules, and the host validates a
                        // call's arguments whichever way they came.
                        "strict": false,
                    })
                })
                .collect();
            body["tools"] = if plan {
                json!([{
                    "type": "namespace",
                    "name": PLAN_NAMESPACE,
                    "description": "The host's tools.",
                    "tools": functions,
                }])
            } else {
                Value::Array(functions)
            };
        }
        // A provider-native control, never an instruction. Each level is one of
        // the API's own efforts, so none is approximated: a model without one
        // refuses it, which is how a probe finds the levels it has.
        let effort = match request.reasoning {
            // A model that reasons is told not to, rather than left to its
            // own default.
            ReasoningIntensity::Off if request.reasons_by_default => Some("none"),
            ReasoningIntensity::Off => None,
            ReasoningIntensity::Minimal => Some("minimal"),
            ReasoningIntensity::Low => Some("low"),
            ReasoningIntensity::Medium => Some("medium"),
            ReasoningIntensity::High => Some("high"),
            ReasoningIntensity::Xhigh => Some("xhigh"),
            ReasoningIntensity::Max => Some("max"),
        };
        if let Some(effort) = effort {
            body["reasoning"] = json!({ "effort": effort });
        }
        // The answer's reasoning, asked for where it is kept and the model
        // reasons.
        let asked = carry && effort.is_some_and(|effort| effort != "none");
        if asked {
            body["include"] = json!([REASONING_STATE_INCLUDE]);
        }
        if let Some(schema) = &request.output_schema {
            if !self.natively_represents(schema) {
                return Err(ProviderError::new(
                    ErrorClass::UnsupportedParameter,
                    "the output schema uses a feature this provider cannot constrain to",
                ));
            }
            body["text"] = json!({
                "format": {
                    "type": "json_schema",
                    "name": SCHEMA_NAME,
                    "schema": schema,
                    "strict": true,
                }
            });
        }
        Ok(Rendering {
            body,
            names,
            keep: carry,
            carried,
            carried_tokens,
            carried_ids,
            asked,
            // A request keeping reasoning is rendered without it only once
            // its server refused it.
            refused: request.keeps_reasoning && !carry,
        })
    }

    async fn headers(&self) -> Result<Vec<(HeaderName, HeaderValue)>, ProviderError> {
        let secret = self.credential().await?;
        self.headers_with(&secret)
    }

    /// The bearer this call sends: the binding's key, or the plan's access.
    /// A call without one is never sent.
    async fn credential(&self) -> Result<Secret, ProviderError> {
        self.bearer().await.map_err(ProviderError::not_sent)
    }

    /// [`Self::credential`]'s bearer, its failures not yet marked.
    async fn bearer(&self) -> Result<Secret, ProviderError> {
        Ok(match &self.access {
            Access::Key(resolver) => self
                .deployment
                .binding
                .resolve(resolver.as_ref())
                .map_err(|e| ProviderError::new(ErrorClass::Authentication, e.to_string()))?,
            Access::Plan(plan) => plan.access().await.map_err(|e| match e {
                // The person signs in again; never retried into.
                TokenError::SignedOut(why) => ProviderError::new(ErrorClass::Authentication, why),
                // The issuer could not renew it now: as an outage.
                TokenError::Unavailable(why) => ProviderError::new(ErrorClass::Network, why),
            })?,
        })
    }

    fn headers_with(
        &self,
        secret: &Secret,
    ) -> Result<Vec<(HeaderName, HeaderValue)>, ProviderError> {
        let mut bearer = HeaderValue::from_str(&format!("Bearer {}", secret.expose_to_send()))
            .map_err(|_| {
                ProviderError::new(
                    ErrorClass::Authentication,
                    format!(
                        "credential binding {} holds material that is not a valid header value",
                        self.deployment.binding.name
                    ),
                )
                .not_sent()
            })?;
        // Kept out of any debug rendering of the request, and out of HPACK's
        // dynamic table on HTTP/2.
        bearer.set_sensitive(true);
        Ok(vec![
            (http::header::AUTHORIZATION, bearer),
            (
                http::header::CONTENT_TYPE,
                HeaderValue::from_static("application/json"),
            ),
        ])
    }

    async fn send(&self, request: &InferenceRequest) -> Result<InferenceResult, ProviderError> {
        let prepared = crate::scale::prepare_off_executor(request, self.image_target()).await?;
        let rendering =
            self.render_with(request, Images::Sent(&prepared), self.carries(request))?;
        if !rendering.uses_state() {
            return self.post(request, rendering).await;
        }
        match self.post(request, rendering).await {
            Err(error) if refused_as_asked(&error) => {
                let bare = self.render_with(request, Images::Sent(&prepared), false)?;
                let answered = self.post(request, bare).await;
                self.refused_state(&answered);
                answered
            }
            answered => answered,
        }
    }

    /// Where a call sent again without reasoning state was answered, the
    /// state was what its server refused: it is asked for and sent no more.
    fn refused_state<T>(&self, answered: &Result<T, ProviderError>) {
        if answered.is_ok() {
            self.refuses_state.store(true, Ordering::Relaxed);
        }
    }

    /// Send `rendering`, `request`'s body, unstreamed.
    async fn post(
        &self,
        request: &InferenceRequest,
        rendering: Rendering,
    ) -> Result<InferenceResult, ProviderError> {
        let kept = Kept::from(&rendering);
        let Rendering { body, names, .. } = rendering;
        // Resolved after rendering, so a request this deployment cannot carry
        // never reads the credential at all.
        let headers = self.headers().await?;
        let body = serde_json::to_vec(&body).map_err(|e| {
            ProviderError::new(ErrorClass::InvalidRequest, e.to_string()).not_sent()
        })?;
        let response = self
            .transport
            .post(
                &self.deployment.endpoint,
                headers,
                body,
                self.deployment.timeout,
                reach(Reach::Anywhere, request),
            )
            .await
            .map_err(transport_error)?;
        reached_through(
            &response,
            normalize(
                request,
                &response,
                &names,
                request.output_schema.is_some(),
                false,
                &kept,
            ),
        )
    }
}

/// A plan route's code, normalized, and what a person is told of it; `None` for
/// a code that is not the plan route's.
fn plan_error(code: &str) -> Option<(ErrorClass, &'static str)> {
    Some(match code {
        "subscription_sharing_usage_limit_exceeded" => (
            ErrorClass::UsageLimit,
            "the ChatGPT plan's usage limit was reached; manage usage at \
             https://chatgpt.com/settings/usage",
        ),
        "subscription_sharing_user_not_eligible" => (
            ErrorClass::Authorization,
            "ChatGPT plan use is not available to this account or workspace",
        ),
        "subscription_sharing_route_not_supported" => (
            ErrorClass::Authorization,
            "the ChatGPT plan does not serve this request's route",
        ),
        "chatpass_v2_scope_not_authorized" | "chatpass_v2_invalid_authorization_context" => (
            ErrorClass::Authorization,
            "the account's grant does not allow this; sign in again with `oath model login`",
        ),
        "subscription_sharing_invalid_user" => (
            ErrorClass::Authentication,
            "the ChatGPT account could not be validated; sign in again with `oath model login`",
        ),
        "subscription_sharing_usage_unavailable" | "subscription_sharing_user_unavailable" => (
            ErrorClass::Overloaded,
            "the ChatGPT plan's usage could not be checked now",
        ),
        "subscription_sharing_unsupported_capability" => (
            ErrorClass::UnsupportedParameter,
            "the ChatGPT plan does not support part of this request",
        ),
        _ => return None,
    })
}

/// Whether `schema` is one strict mode can constrain output to.
///
/// From the provider's documentation: the root an object, every object closed
/// with `additionalProperties: false` and naming each of its properties in
/// `required`, no reference, and none of the keywords strict mode does not
/// support. A schema outside that is not refused; it is routed as one this
/// deployment cannot natively represent.
///
/// **Provisional**, as the list of keywords: it is the documented one, kept
/// narrow, since a schema wrongly taken as constrainable fails at the
/// provider while one wrongly refused is only parsed instead.
pub(crate) fn constrainable(schema: &Value) -> bool {
    let root_is_object = schema.get("type").is_some_and(|t| t == "object");
    root_is_object && strict(schema)
}

fn strict(schema: &Value) -> bool {
    const UNSUPPORTED: &[&str] = &[
        "$ref",
        "$dynamicRef",
        "allOf",
        "oneOf",
        "not",
        "if",
        "then",
        "else",
        "dependentRequired",
        "dependentSchemas",
        "patternProperties",
        "unevaluatedProperties",
        "unevaluatedItems",
        "propertyNames",
        "contains",
        "minProperties",
        "maxProperties",
        "minItems",
        "maxItems",
        "uniqueItems",
        "minLength",
        "maxLength",
        "pattern",
        "format",
        "minimum",
        "maximum",
        "exclusiveMinimum",
        "exclusiveMaximum",
        "multipleOf",
    ];
    // A boolean schema is not one strict mode takes.
    let Value::Object(map) = schema else {
        return false;
    };
    if UNSUPPORTED.iter().any(|k| map.contains_key(*k)) {
        return false;
    }
    let is_object = map.get("type").is_some_and(|t| {
        t == "object"
            || t.as_array()
                .is_some_and(|a| a.iter().any(|v| v == "object"))
    }) || map.contains_key("properties");
    if is_object {
        if map.get("additionalProperties") != Some(&Value::Bool(false)) {
            return false;
        }
        let properties = map.get("properties").and_then(Value::as_object);
        let required: Vec<&str> = map
            .get("required")
            .and_then(Value::as_array)
            .map(|r| r.iter().filter_map(Value::as_str).collect())
            .unwrap_or_default();
        if properties.is_some_and(|p| p.keys().any(|k| !required.contains(&k.as_str()))) {
            return false;
        }
    }
    // Only keywords that hold subschemas are walked: a property's *name* is
    // not a keyword, and `const`, `enum`, `default` and `examples` hold data.
    map.iter().all(|(keyword, value)| match keyword.as_str() {
        "properties" | "$defs" | "definitions" => value
            .as_object()
            .is_some_and(|members| members.values().all(strict)),
        "items" => strict(value),
        "additionalProperties" => value == &Value::Bool(false),
        "anyOf" | "prefixItems" => value
            .as_array()
            .is_some_and(|members| members.iter().all(strict)),
        _ => true,
    })
}

/// Turn a response into a normalized result or a normalized error.
fn normalize(
    request: &InferenceRequest,
    response: &HttpResponse,
    names: &HashMap<String, String>,
    schema_requested: bool,
    plan: bool,
    kept: &Kept,
) -> Result<InferenceResult, ProviderError> {
    let request_id = response.header("x-request-id").map(str::to_owned);
    if response.status != 200 {
        return Err(error_from(response, request_id));
    }
    let body: Value = serde_json::from_slice(&response.body)
        .map_err(|e| crate::error::not_json(response, request_id.as_deref(), &e))?;

    // Read first: a 200 response this adapter refuses was still billed, and
    // the refusal carries what it cost, the whole of it, since the response
    // arrived whole.
    let usage = usage_of(&body["usage"], plan);
    normalize_answer(
        request,
        &body,
        names,
        schema_requested,
        request_id,
        usage,
        kept,
    )
    .map_err(|error| error.with_usage(usage).reported())
}

/// The provider's usage, in [`Usage`]'s terms: cached input apart from the
/// rest of the input, which the provider counts within it, and reasoning
/// within output, as the provider bills it.
///
/// On a plan, the call costs nothing per token and says so: zero, told, its
/// source the plan.
fn usage_of(usage: &Value, plan: bool) -> Usage {
    let input = usage["input_tokens"].as_u64().unwrap_or(0);
    let cached = usage["input_tokens_details"]["cached_tokens"].as_u64();
    Usage {
        input_tokens: input.saturating_sub(cached.unwrap_or(0)),
        output_tokens: usage["output_tokens"].as_u64().unwrap_or(0),
        reasoning_tokens: None,
        cached_input_tokens: cached,
        cache_write_tokens: None,
        cost_micros: plan.then_some(0),
        provider_reported: true,
        cost_source: plan.then_some(oath_core::inference::CostSource::Plan),
    }
}

/// The answer of a 200 response, once its usage has been read.
fn normalize_answer(
    request: &InferenceRequest,
    body: &Value,
    names: &HashMap<String, String>,
    schema_requested: bool,
    request_id: Option<String>,
    usage: Usage,
    kept: &Kept,
) -> Result<InferenceResult, ProviderError> {
    match body["status"].as_str().unwrap_or_default() {
        "completed" | "incomplete" => {}
        "failed" => return Err(failed(&body["error"])),
        other => {
            return Err(ProviderError::new(
                ErrorClass::Unknown,
                format!("the response's status is {other:?}, which no request here asks for"),
            ));
        }
    }

    let mut texts: Vec<String> = Vec::new();
    let mut calls: Vec<ToolCall> = Vec::new();
    // Which calls carried no arguments at all, in `calls`' order.
    let mut absent: Vec<bool> = Vec::new();
    let mut unfinished = false;
    let mut refusals: Vec<String> = Vec::new();
    // The reasoning items kept, each with the position of the call it came
    // right before, and those not yet followed by one.
    let mut reasoning: Vec<(usize, Value)> = Vec::new();
    let mut pending: Vec<Value> = Vec::new();
    // What the answer's reasoning was, where none of it is kept, for the
    // reason the result gives.
    let (mut reasoned, mut encrypted) = (false, false);
    for item in body["output"]
        .as_array()
        .map(Vec::as_slice)
        .unwrap_or_default()
    {
        match item["type"].as_str().unwrap_or_default() {
            "message" => {
                // Reasoning that led to text is not kept: the answer's text
                // is never sent back as an item, and nothing the model did
                // not write follows an item that is.
                pending.clear();
                for part in item["content"]
                    .as_array()
                    .map(Vec::as_slice)
                    .unwrap_or_default()
                {
                    match part["type"].as_str().unwrap_or_default() {
                        "output_text" => {
                            texts.push(part["text"].as_str().unwrap_or_default().to_owned());
                        }
                        "refusal" => {
                            refusals.push(bounded(part["refusal"].as_str().unwrap_or_default()));
                        }
                        other => {
                            return Err(ProviderError::new(
                                ErrorClass::Unknown,
                                format!("unexpected message content {other:?}"),
                            ));
                        }
                    }
                }
            }
            "function_call" => {
                // A call the provider has not marked completed may have been
                // cut anywhere.
                if item["status"]
                    .as_str()
                    .is_some_and(|status| status != "completed")
                {
                    unfinished = true;
                }
                let rendered = item["name"].as_str().unwrap_or_default();
                // A plan's tools are offered in one namespace; a call in any
                // other was not offered.
                if item
                    .get("namespace")
                    .and_then(Value::as_str)
                    .is_some_and(|n| n != PLAN_NAMESPACE)
                {
                    return Err(ProviderError::new(
                        ErrorClass::Unknown,
                        format!(
                            "the model called {rendered:?} in a namespace that was not offered"
                        ),
                    ));
                }
                let Some(name) = names.get(rendered) else {
                    return Err(ProviderError::new(
                        ErrorClass::Unknown,
                        format!("the model called {rendered:?}, which was not offered"),
                    ));
                };
                let position = calls.len();
                reasoning.extend(pending.drain(..).map(|item| (position, item)));
                calls.push(ToolCall {
                    call_id: item["call_id"].as_str().unwrap_or_default().to_owned(),
                    name: name.clone(),
                    // The provider sends a call's arguments as a JSON string;
                    // empty ones are given `{}` below, once the finish says
                    // the call was finished, and absent ones never are.
                    arguments: item["arguments"].as_str().unwrap_or_default().to_owned(),
                });
                absent.push(item["arguments"].is_null());
            }
            // Private reasoning is not persisted and never becomes an output
            // item. Its encrypted form is kept, where the request keeps it, as
            // opaque state for the turn's next call alone.
            "reasoning" => {
                reasoned = true;
                let sealed = item["encrypted_content"]
                    .as_str()
                    .is_some_and(|content| !content.is_empty());
                encrypted |= sealed;
                if kept.keep && sealed {
                    pending.push(item.clone());
                }
            }
            other => {
                return Err(ProviderError::new(
                    ErrorClass::Unknown,
                    format!("unexpected output item {other:?}"),
                ));
            }
        }
    }

    let finish_reason = match body["incomplete_details"]["reason"].as_str() {
        None if !refusals.is_empty() => FinishReason::Refusal,
        // A call the provider has not finished is never taken for one it has.
        None if unfinished => FinishReason::Unknown,
        None if !calls.is_empty() => FinishReason::ToolCall,
        None => FinishReason::Stop,
        Some("max_output_tokens") => FinishReason::Length,
        Some("content_filter") => FinishReason::ContentFilter,
        Some(_) => FinishReason::Unknown,
    };
    if matches!(finish_reason, FinishReason::Stop | FinishReason::ToolCall) {
        for (call, absent) in calls.iter_mut().zip(&absent) {
            if !absent && call.arguments.trim().is_empty() {
                "{}".clone_into(&mut call.arguments);
            }
        }
    }

    // Its size is what the provider counted of the answer's reasoning, or,
    // where it said nothing, its encrypted text as text is estimated.
    let counted = body["usage"]["output_tokens_details"]["reasoning_tokens"].as_u64();
    let tokens = counted.unwrap_or_else(|| {
        reasoning
            .iter()
            .map(|(_, item)| {
                (item["encrypted_content"].as_str().unwrap_or_default().len() as u64).div_ceil(3)
            })
            .sum()
    });
    let reasoning_state = ReasoningState::new(
        reasoning,
        calls
            .iter()
            .filter_map(|call| crate::wire::wire_name(&call.name))
            .collect(),
        tokens,
    );
    let reasoning_unkept = if kept.refused {
        Some(ReasoningUnkept::Refused)
    } else {
        (kept.keep && reasoning_state.is_none()).then_some(if !reasoned {
            ReasoningUnkept::Absent { counted }
        } else if !encrypted {
            ReasoningUnkept::Unencrypted
        } else {
            ReasoningUnkept::NotBeforeACall
        })
    };
    let reasoning_carried = (kept.carried > 0).then(|| ReasoningCarried {
        sent: kept.carried,
        withheld: withheld(body),
        let_go: let_go(body, &kept.carried_ids),
    });

    let mut items: Vec<InferenceOutputItem> = Vec::new();
    let text = texts.join("");
    if schema_requested && finish_reason == FinishReason::Stop {
        // The provider returns a constrained value as text. A value that does
        // not parse is not re-parsed or repaired here: it stays text, and the
        // loop records the missing value (no silent downgrade).
        match serde_json::from_str::<Value>(text.trim()) {
            Ok(value) => items.push(InferenceOutputItem::StructuredOutput { value }),
            Err(_) => items.push(InferenceOutputItem::AssistantText { text }),
        }
    } else if !text.is_empty() {
        items.push(InferenceOutputItem::AssistantText { text });
    }
    items.extend(calls.into_iter().map(InferenceOutputItem::ToolCall));
    // A refusal, or an answer the provider's filter stopped, is the model's
    // answer and says so as an item.
    match finish_reason {
        FinishReason::Refusal => items.push(InferenceOutputItem::Refusal {
            message: refusals.join(" "),
        }),
        FinishReason::ContentFilter => items.push(InferenceOutputItem::Refusal {
            message: "the provider's content filter stopped the answer".to_owned(),
        }),
        _ => {}
    }

    Ok(InferenceResult {
        invocation_id: request.invocation_id,
        items,
        finish_reason,
        usage,
        provider_request_id: request_id,
        provider_response_id: body["id"].as_str().map(str::to_owned),
        provider_state: None,
        reasoning_state,
        reasoning_carried,
        reasoning_unkept,
        reached: None,
    })
}

/// Why the provider set aside each reasoning item it was sent, in its
/// words: its `input_transformations`, each item `removed` with a reason.
fn withheld(body: &Value) -> Vec<String> {
    removed(body)
        .map(|change| bounded(change["reason"].as_str().unwrap_or("unsaid")))
        .collect()
}

/// Each of `body`'s `input_transformations` that says a reasoning item was
/// removed.
fn removed(body: &Value) -> impl Iterator<Item = &Value> {
    body["input_transformations"]
        .as_array()
        .map(Vec::as_slice)
        .unwrap_or_default()
        .iter()
        .filter(|change| {
            change["type"]
                .as_str()
                .is_none_or(|kind| kind == "reasoning")
                && change["action"]
                    .as_str()
                    .is_none_or(|action| action == "removed")
        })
}

/// The turn's model calls whose reasoning its caller lets go of: each whose
/// item the provider set aside, as it would again at every call, `carried`
/// naming which call left each item sent; every one sent where a removal
/// names no item.
fn let_go(body: &Value, carried: &[(String, u32)]) -> Vec<u32> {
    let mut let_go: Vec<u32> = Vec::new();
    for change in removed(body) {
        let named: Vec<u32> = match change["id"].as_str() {
            Some(id) => carried
                .iter()
                .filter(|(item, _)| item == id)
                .map(|(_, response)| *response)
                .collect(),
            None => carried.iter().map(|(_, response)| *response).collect(),
        };
        let_go.extend(named);
    }
    let_go.sort_unstable();
    let_go.dedup();
    let_go
}

/// A response that failed with this `error`, normalized by its code.
fn failed(error: &Value) -> ProviderError {
    let code = error["code"].as_str().unwrap_or_default().to_owned();
    if let Some((class, said)) = plan_error(&code) {
        return ProviderError::new(class, with_param(said, error)).with_provider_code(code);
    }
    let class = match code.as_str() {
        "rate_limit_exceeded" => ErrorClass::RateLimit,
        "server_error" => ErrorClass::ProviderInternal,
        _ => ErrorClass::Unknown,
    };
    let mut normalized = ProviderError::new(
        class,
        bounded(error["message"].as_str().unwrap_or("the response failed")),
    );
    if !code.is_empty() {
        normalized = normalized.with_provider_code(code);
    }
    normalized
}

/// What a person is told of a plan error, naming the parameter the plan
/// does not support when the error names one.
fn with_param(said: &str, error: &Value) -> String {
    match error["param"].as_str().filter(|p| !p.is_empty()) {
        Some(param) => format!("{said} ({})", bounded(param)),
        None => said.to_owned(),
    }
}

/// The Responses API's stream, read into its response (module docs).
#[derive(Debug)]
struct ResponsesStream {
    request: InferenceRequest,
    names: HashMap<String, String>,
    schema_requested: bool,
    request_id: Option<String>,
    /// Each function call's id, by its output's index, which its argument
    /// deltas name it by.
    calls: HashMap<u64, String>,
    usage: Usage,
    /// Whether the call is on a plan, so its usage costs nothing per token.
    plan: bool,
    /// What it keeps of the answer's reasoning, and carried of earlier
    /// answers'.
    kept: Kept,
    /// Each item the stream delivered whole, by its index in the answer.
    delivered: BTreeMap<u64, Value>,
}

impl crate::sse::Assembler for ResponsesStream {
    fn usage_so_far(&self) -> Option<Usage> {
        self.usage.provider_reported.then_some(self.usage)
    }

    fn event(
        &mut self,
        event: crate::sse::SseEvent,
    ) -> Result<crate::sse::Assembled, ProviderError> {
        let mut out = crate::sse::Assembled::default();
        let mut data: Value = serde_json::from_str(&event.data).map_err(|_| {
            ProviderError::new(ErrorClass::Unknown, "a streamed event that is not JSON")
        })?;
        let kind = data["type"]
            .as_str()
            .or(event.event.as_deref())
            .unwrap_or_default()
            .to_owned();
        let index = data["output_index"].as_u64().unwrap_or(0);
        match kind.as_str() {
            "response.output_item.added" if data["item"]["type"] == "function_call" => {
                self.calls.insert(
                    index,
                    data["item"]["call_id"]
                        .as_str()
                        .unwrap_or_default()
                        .to_owned(),
                );
            }
            "response.output_text.delta" => {
                out.events.push(StreamEvent::TextDelta {
                    text: data["delta"].as_str().unwrap_or_default().to_owned(),
                });
            }
            "response.function_call_arguments.delta" => {
                if let Some(call_id) = self.calls.get(&index) {
                    out.events.push(StreamEvent::ToolCallDelta {
                        call_id: call_id.clone(),
                        arguments: data["delta"].as_str().unwrap_or_default().to_owned(),
                    });
                }
            }
            "response.output_item.done" => {
                let item = &data["item"];
                let offered = item
                    .get("namespace")
                    .and_then(Value::as_str)
                    .is_none_or(|n| n == PLAN_NAMESPACE);
                if let Some(name) = self
                    .names
                    .get(item["name"].as_str().unwrap_or_default())
                    .filter(|_| offered && item["type"] == "function_call")
                {
                    out.events.push(StreamEvent::ToolCallCompleted(ToolCall {
                        call_id: item["call_id"].as_str().unwrap_or_default().to_owned(),
                        name: name.clone(),
                        arguments: item["arguments"].as_str().unwrap_or_default().to_owned(),
                    }));
                }
                // An item its server gives no index is the next one.
                let at = data["output_index"].as_u64().unwrap_or_else(|| {
                    self.delivered.keys().next_back().map_or(0, |last| last + 1)
                });
                if item.is_object() {
                    self.delivered.insert(at, item.clone());
                }
            }
            "response.completed" | "response.incomplete" | "response.failed" => {
                let mut response = data["response"].take();
                with_delivered(&mut response, std::mem::take(&mut self.delivered));
                let usage = usage_of(&response["usage"], self.plan);
                self.usage = usage;
                out.events.push(StreamEvent::UsageUpdate(usage));
                out.done = Some(
                    normalize_answer(
                        &self.request,
                        &response,
                        &self.names,
                        self.schema_requested,
                        self.request_id.clone(),
                        usage,
                        &self.kept,
                    )
                    // The response arrived whole, and its usage is the whole.
                    .map_err(|error| error.with_usage(usage).reported())?,
                );
            }
            "error" => return Err(failed(&data).with_usage(self.usage)),
            // The rest say what the terminal event carries whole.
            _ => {}
        }
        Ok(out)
    }

    fn ended(self) -> Result<InferenceResult, ProviderError> {
        Err(crate::sse::cut_short().with_usage(self.usage))
    }
}

/// `response`, a stream's last, given the items the stream delivered whole
/// (module docs): those, in their order, then each of its own the stream did
/// not deliver, an item known by its id, or by its place where it has none.
/// An answer is never less than what was streamed of it, as a server may end
/// its stream with a response listing fewer items than it streamed, or
/// listing them with less in them: the live check of 2026-11-21 found the
/// ChatGPT plan's answer, with its call, holding none of the reasoning it was
/// asked to keep.
fn with_delivered(response: &mut Value, delivered: BTreeMap<u64, Value>) {
    if delivered.is_empty() || !response.is_object() {
        return;
    }
    let ids: HashSet<String> = delivered
        .values()
        .filter_map(|item| item["id"].as_str().map(str::to_owned))
        .collect();
    let undelivered: Vec<Value> = response["output"]
        .as_array_mut()
        .map(std::mem::take)
        .unwrap_or_default()
        .into_iter()
        .enumerate()
        .filter(|(at, item)| match item["id"].as_str() {
            Some(id) => !ids.contains(id),
            None => !delivered.contains_key(&(*at as u64)),
        })
        .map(|(_, item)| item)
        .collect();
    response["output"] = Value::Array(delivered.into_values().chain(undelivered).collect());
}

/// The prompt's tokens as an overflow's message counts them, where it does,
/// `... resulted in 130000 tokens`: the number after `resulted in`. Nothing
/// for a message that does not say, which the provider's mostly do not.
fn counted_prompt(message: &str) -> Option<u64> {
    let (_, after) = message.split_once("resulted in")?;
    let digits: String = after
        .trim_start()
        .chars()
        .take_while(char::is_ascii_digit)
        .collect();
    digits.parse().ok()
}

/// A non-200 response, normalized: an error status, which the provider does
/// not bill.
fn error_from(response: &HttpResponse, request_id: Option<String>) -> ProviderError {
    error_said(response, request_id).reported()
}

/// [`error_from`]'s error, its billing not yet marked.
fn error_said(response: &HttpResponse, request_id: Option<String>) -> ProviderError {
    let body: Value = serde_json::from_slice(&response.body).unwrap_or(Value::Null);
    let error = &body["error"];
    let code = error["code"].as_str().unwrap_or_default().to_owned();
    let kind = error["type"].as_str().unwrap_or_default();
    // A plan route refusing admission answers `{"detail": ...}`, diagnostic
    // text rather than a code (OpenAI's errors page).
    let mut message = bounded(
        error["message"]
            .as_str()
            .or_else(|| body["detail"].as_str())
            .unwrap_or_default(),
    );
    if let Some((class, said)) = plan_error(&code) {
        return ProviderError::new(
            class,
            format!(
                "{} ({}){}",
                with_param(said, error),
                response.status,
                request_id
                    .map(|id| format!(", request {id}"))
                    .unwrap_or_default()
            ),
        )
        .with_provider_code(code);
    }
    // Out of memory and an output cap are read in the words, before the status
    // says anything.
    let by_words = crate::error::class_by_words(response.status, &message);
    if let Some((_, said)) = by_words {
        message = format!("{said}: {message}");
    }
    // A `401` with no error of the provider's was likelier refused on the way
    // than by the provider.
    if response.status == 401 && !error.is_object() && message.is_empty() {
        message = crate::error::REFUSED_WITHOUT_ANSWER.to_owned();
    }
    let class = match (response.status, code.as_str()) {
        _ if by_words.is_some() => by_words.map_or(ErrorClass::Unknown, |(class, _)| class),
        // The window is said by the error's code, not its words.
        (400, "context_length_exceeded") => ErrorClass::ContextOverflow,
        (400, _) => ErrorClass::InvalidRequest,
        (401, _) => ErrorClass::Authentication,
        // An account that cannot pay is refused as one without permission, as
        // the Messages API's is: no retry or change to the request fixes it,
        // and another deployment may not share it.
        (402 | 403, _) => ErrorClass::Authorization,
        // An account out of credit is not a rate to wait out: its deployment
        // is no good until a person acts, as with a rejected credential.
        (429, "insufficient_quota") => ErrorClass::Authorization,
        (429, _) => ErrorClass::RateLimit,
        // A model or an endpoint that does not exist is the deployment's.
        (404, _) => ErrorClass::NotFound,
        (413 | 422, _) => ErrorClass::InvalidRequest,
        (502 | 503, _) => ErrorClass::Overloaded,
        (504, _) => ErrorClass::Timeout,
        (500..=599, _) => ErrorClass::ProviderInternal,
        _ => ErrorClass::Unknown,
    };
    let mut normalized = ProviderError::new(
        class,
        format!(
            "{} ({}){}",
            if message.is_empty() {
                "no message"
            } else {
                &message
            },
            response.status,
            request_id
                .map(|id| format!(", request {id}"))
                .unwrap_or_default()
        ),
    );
    let provider_code = if code.is_empty() { kind } else { &code };
    if !provider_code.is_empty() {
        normalized = normalized.with_provider_code(provider_code);
    }
    if class == ErrorClass::ContextOverflow
        && let Some(counted) = counted_prompt(&message)
    {
        normalized = normalized.with_reported_input_tokens(counted);
    }
    let hint = response
        .header("retry-after-ms")
        .and_then(|v| v.trim().parse::<u64>().ok())
        .or_else(|| {
            response
                .header("retry-after")
                .and_then(|v| v.trim().parse::<u64>().ok())
                .map(|seconds| seconds.saturating_mul(1_000))
        });
    if let Some(ms) = hint {
        normalized = normalized.with_retry_after_ms(ms);
    }
    normalized
}

#[async_trait]
impl ProviderAdapter for OpenaiAdapter {
    fn name(&self) -> &str {
        "openai"
    }

    fn provider_kind(&self) -> oath_core::inference::ProviderKind {
        oath_core::inference::ProviderKind::Openai
    }

    fn constraints(&self) -> ModelConstraints {
        self.deployment.constraints.clone()
    }

    fn estimate_input_tokens(&self, request: &InferenceRequest) -> Result<u64, ProviderError> {
        let rendering = self.render_with(request, Images::Measured, self.carries(request))?;
        // Carried reasoning by what it holds, never by its encrypted text.
        Ok(measured(
            request,
            &rendering.body,
            |text| self.estimate_text_tokens(text),
            |attachment| self.estimate_attachment_tokens(attachment),
        )
        .saturating_add(rendering.carried_tokens))
    }

    /// **Provisional**, as the first adapter's: the provider's tokenizer is
    /// not available offline, and one token per three bytes overestimates
    /// ordinary prose and code, which is the safe direction.
    fn estimate_text_tokens(&self, text: &str) -> u64 {
        (text.len() as u64).div_ceil(3)
    }

    fn natively_represents(&self, schema: &Value) -> bool {
        self.deployment.constraints.supports_structured_output && constrainable(schema)
    }

    async fn invoke(&self, request: InferenceRequest) -> Result<InferenceResult, ProviderError> {
        if self.on_a_plan() {
            // The plan route is always streamed: the stream is read whole.
            // Its cancellation is the stream's own.
            use futures_util::StreamExt as _;
            let mut stream = self.stream(request).await?;
            let mut answer = None;
            while let Some(event) = stream.next().await {
                if let StreamEvent::Completed(result) = event? {
                    answer = Some(*result);
                }
            }
            return answer.ok_or_else(crate::sse::cut_short);
        }
        let invocation_id = request.invocation_id;
        let (stop, stopped) = tokio::sync::oneshot::channel();
        self.inflight
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(invocation_id, stop);
        let outcome = tokio::select! {
            result = self.send(&request) => result,
            _ = stopped => Err(ProviderError::new(ErrorClass::Cancelled, "cancelled by the runtime")),
        };
        self.inflight
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(&invocation_id);
        outcome
    }

    async fn stream(&self, request: InferenceRequest) -> Result<InferenceStream, ProviderError> {
        let prepared = crate::scale::prepare_off_executor(&request, self.image_target()).await?;
        let rendering =
            self.render_with(&request, Images::Sent(&prepared), self.carries(&request))?;
        if !rendering.uses_state() {
            return self.open(request, rendering).await;
        }
        // Refused before it streams anything, so sent again whole.
        let again = request.clone();
        match self.open(request, rendering).await {
            Err(error) if refused_as_asked(&error) => {
                let bare = self.render_with(&again, Images::Sent(&prepared), false)?;
                let answered = self.open(again, bare).await;
                self.refused_state(&answered);
                answered
            }
            answered => answered,
        }
    }

    async fn cancel(&self, invocation_id: InvocationId) -> Result<(), ProviderError> {
        if let Some(stop) = self
            .inflight
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(&invocation_id)
        {
            let _ = stop.send(());
        }
        Ok(())
    }
}

impl OpenaiAdapter {
    /// Open `rendering`, `request`'s body, as a stream.
    async fn open(
        &self,
        request: InferenceRequest,
        rendering: Rendering,
    ) -> Result<InferenceStream, ProviderError> {
        let kept = Kept::from(&rendering);
        let Rendering {
            mut body, names, ..
        } = rendering;
        body["stream"] = Value::Bool(true);
        let secret = self.credential().await?;
        let headers = self.headers_with(&secret)?;
        let plan = self.on_a_plan();
        let body = serde_json::to_vec(&body).map_err(|e| {
            ProviderError::new(ErrorClass::InvalidRequest, e.to_string()).not_sent()
        })?;
        let mut response = self
            .transport
            .post_streaming(
                &self.deployment.endpoint,
                headers,
                body,
                self.deployment.timeout,
                reach(Reach::Anywhere, &request),
            )
            .await
            .map_err(transport_error)?;
        let reached = response.peer.map(|peer| crate::http::place_of(peer.ip()));
        let request_id = response.header("x-request-id").map(str::to_owned);
        if response.status != 200 {
            // An error status, which no provider bills, though its body is
            // lost.
            let whole = response
                .collect()
                .await
                .map_err(|e| transport_error(e).reported())?;
            let error = error_from(&whole, request_id).with_reached(reached);
            // A plan's access refused: the next call renews it first.
            if let (Access::Plan(plan), ErrorClass::Authentication) = (&self.access, error.class) {
                plan.refused(&secret).await;
            }
            return Err(error);
        }
        drop(secret);
        if !crate::sse::is_event_stream(&mut response).await {
            let whole = response.collect().await.map_err(transport_error)?;
            let schema_requested = request.output_schema.is_some();
            return reached_through(
                &whole,
                normalize(&request, &whole, &names, schema_requested, plan, &kept),
            )
            .map(crate::sse::answered);
        }
        let invocation_id = request.invocation_id;
        let (stop, stopped) = tokio::sync::oneshot::channel();
        self.inflight
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(invocation_id, stop);
        let inflight = Arc::clone(&self.inflight);
        let schema_requested = request.output_schema.is_some();
        Ok(crate::sse::drive(
            response,
            ResponsesStream {
                request,
                names,
                schema_requested,
                request_id,
                calls: HashMap::new(),
                usage: Usage::default(),
                plan,
                kept,
                delivered: BTreeMap::new(),
            },
            self.deployment.timeout,
            self.bounds,
            stopped,
            Box::new(move || {
                inflight
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .remove(&invocation_id);
            }),
            reached,
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Strict mode's rules, which are not the first provider's.
    #[test]
    fn a_closed_schema_requiring_every_property_is_constrainable() {
        assert!(constrainable(&json!({
            "type": "object",
            "properties": {
                "count": { "type": "integer" },
                "tags": { "type": "array", "items": { "type": "string" } },
                "kind": { "anyOf": [{ "type": "string" }, { "type": "null" }] }
            },
            "required": ["count", "tags", "kind"],
            "additionalProperties": false
        })));
    }

    #[test]
    fn what_strict_mode_cannot_hold_routes_the_schema_as_not_native() {
        for schema in [
            // A property not required, which the first provider accepts.
            json!({ "type": "object", "properties": { "a": { "type": "string" } }, "required": [], "additionalProperties": false }),
            json!({ "type": "object", "properties": {}, "additionalProperties": true }),
            json!({ "type": "object", "properties": {} }),
            json!({ "type": "object", "properties": { "s": { "type": "string", "maxLength": 3 } }, "required": ["s"], "additionalProperties": false }),
            json!({ "type": "object", "properties": { "s": { "type": "string", "format": "email" } }, "required": ["s"], "additionalProperties": false }),
            json!({ "type": "object", "properties": { "x": { "$ref": "#/$defs/x" } }, "required": ["x"], "additionalProperties": false, "$defs": { "x": { "type": "string" } } }),
            // A root that is not an object.
            json!({ "type": "array", "items": { "type": "string" } }),
            json!({ "anyOf": [{ "type": "object", "properties": {}, "additionalProperties": false }] }),
            // A nested object left open.
            json!({ "type": "object", "properties": { "o": { "type": "object", "properties": {} } }, "required": ["o"], "additionalProperties": false }),
        ] {
            assert!(!constrainable(&schema), "{schema}");
        }
    }

    #[test]
    fn property_names_and_data_are_not_mistaken_for_keywords() {
        for schema in [
            json!({ "type": "object", "properties": { "minimum": { "type": "integer" } }, "required": ["minimum"], "additionalProperties": false }),
            json!({ "type": "object", "properties": { "k": { "type": "string", "enum": ["$ref", "pattern"] } }, "required": ["k"], "additionalProperties": false }),
        ] {
            assert!(constrainable(&schema), "{schema}");
        }
    }

    #[test]
    fn usage_keeps_cached_input_apart_and_reasoning_within_output() {
        let usage = usage_of(
            &json!({
                "input_tokens": 1_000,
                "input_tokens_details": { "cached_tokens": 600 },
                "output_tokens": 300,
                "output_tokens_details": { "reasoning_tokens": 200 }
            }),
            false,
        );
        assert_eq!(usage.input_tokens, 400);
        assert_eq!(usage.cached_input_tokens, Some(600));
        assert_eq!(usage.output_tokens, 300);
        assert_eq!(usage.reasoning_tokens, None);
        assert!(usage.provider_reported);
    }

    #[test]
    fn an_overflows_count_is_read_where_its_message_gives_one() {
        assert_eq!(
            counted_prompt(
                "This model's maximum context length is 128000 tokens. However, your messages \
                 resulted in 130512 tokens."
            ),
            Some(130_512)
        );
        assert_eq!(
            counted_prompt("Your input exceeds the context window of this model."),
            None
        );
    }
}

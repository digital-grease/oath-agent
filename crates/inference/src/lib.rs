//! The provider-neutral inference contract.
//!
//! # The rule this crate exists to enforce
//!
//! > The internal inference API belongs to the harness, not to OpenAI,
//! > Anthropic, Google, or an "OpenAI-compatible" wire format.
//!
//! The design says the same thing normatively. Nothing in [`contract`] mirrors a
//! vendor request or response shape; adapters translate semantic intent in both
//! directions.
//!
//! # What this crate ships
//!
//! The [`contract`], and the deterministic [`scripted`] test double that
//! implements it, which the design requires:
//!
//! > The test suite MUST support a provider-neutral scripted/fake model for
//! > deterministic agent-loop testing.
//!
//! Around an adapter is the layer the agent loop needs before it can drive one:
//! a [`catalog`] of registered deployments and a deterministic
//! [`routing::Router`] that produces an auditable
//! [`RouteDecision`](oath_core::inference::RouteDecision) with every candidate it
//! excluded and why. [`script`] gives the scripted model a serialized form, so the
//! CLI can drive a session without a live provider.
//!
//! # The first live provider adapter
//!
//! [`anthropic`] is the Anthropic Messages adapter, over the HTTPS transport in
//! [`http`], with its credential read per call through a resolver from the Secret
//! Service keyring or an environment variable: the credential path the design
//! puts in the inference broker. A live adapter changes what is registered, not
//! what surrounds it. The bindings are [`credential`]'s; the resolver over the
//! keyring and the environment is `oath-execution`'s, shared with the MCP gateway.
//!
//! # Embeddings
//!
//! [`embedding`] holds the provider-neutral `Embedder` contract, an
//! OpenAI-compatible endpoint, and the pinned local model with its verified
//! download. Memory owns what a vector means; this crate only produces one.
//!
//! # Configuration
//!
//! [`configuration`] holds the models and deployments `models.toml` declares, read
//! and checked, with what each declares it can do as its claims. Recording them and
//! building their adapters is the runtime's.
//!
//! Probing, health tracking, stickiness, and the fallback chain are here too:
//! [`routing`]'s router, [`health`], the attempt chain in [`chain`] and its fallback
//! steps in [`fallback`]; quota waits, with credential pools. With them come
//! [`openai`], the second live adapter, speaking OpenAI's Responses API, and
//! [`compatible`], the third, for any server speaking the Chat Completions wire
//! format and assuming nothing from its name.
//!
//! # Streaming
//!
//! The three live adapters stream on the wire: [`sse`] reads a provider's server-sent
//! events, bounded, and each adapter rebuilds its
//! provider's whole answer from them, read by the code that reads an unstreamed one.
//!
//! # The contract suite
//!
//! [`probe`] holds the provider contract suite's checks, written against
//! [`contract::ProviderAdapter`] so that `tests/contracts/` and `oath model probe` run
//! the same ones; recording what a probe found is the runtime's.
//!
//! # A ChatGPT plan
//!
//! [`chatgpt`] holds OpenAI's Sign in with ChatGPT protocol: an authorization attempt
//! under PKCE, its callback checked, the code exchanged, access renewed and revoked,
//! an ID token checked against the issuer's published keys, and an account's models:
//! its registration, fixed endpoints and a plan's models. [`openai`] speaks the
//! Responses API on a key or on a ChatGPT plan through a [`credential::TokenSource`].
//! Keeping an account is the host's, not this crate's.
//!
//! The protocol any authorization server speaks is [`oauth`], the provider-neutral
//! OAuth client, and [`chatgpt`] is OpenAI's profile of it: a remote MCP server's
//! sign-in uses the same client. It is general over a server's endpoints, scopes,
//! resource and callback path, and authenticates its client as the server asks. Its
//! discovery finds a protected resource's authorization server, checks that server's
//! metadata and registers a client, each fetch held to public addresses and the
//! integration's own. Nothing in [`oauth`] is MCP's.
//!
//! # An image beside its result
//!
//! The [`contract`] carries an image's bytes beside the result that showed it, among
//! the call's messages. An image classed `SENSITIVE` or `SECRET_ADJACENT` stays on the
//! host: [`routing`] excludes, at every step and whatever the pin, a deployment not
//! reached at a loopback or a private address from a demand that requires a local
//! route, saying so, and every live adapter confines a call carrying one to this
//! host's network, wherever its deployment's name resolves now.
//!
//! # What no person can see
//!
//! The one split every live adapter renders through removes every character no person
//! can see or that reorders what they see, by `oath_core::text::strip_invisible`: from
//! every fragment's text, the system's included, every tool's description and every
//! string of its schema, each fragment and tool that lost any saying `[N invisible
//! characters removed]`. One boundary for every source, so a history reloaded from the
//! store or compacted is stripped again. What the host recorded is not changed, and
//! the scripted model is given the compiled context, the host's records, as before.
//!
//! # The model's answers
//!
//! Every live adapter reads its provider's finish before its calls, reporting `LENGTH`
//! wherever the provider stopped at its output limit, and gives no call `{}` but a
//! finished one's empty arguments, so a call cut off keeps the arguments it came with;
//! [`compatible`] files a streamed call's deltas by `index`, then its id, then the
//! latest call, sets a name once, reads a frame with no `choices` for its error, and
//! reports a stream that reached `[DONE]` with no finish `UNKNOWN`. [`sse`] ends a
//! stream for going quiet and not for being long, [`sse::StreamBounds`]: its first
//! event and the gap between its answer's events, a comment or a `ping` not counting;
//! past either the call fails `TIMEOUT` marked [`error::StreamBound`], which [`chain`]
//! retries on its route once. [`health::silent_overflow`] judges a Chat Completions
//! server's reported input against the host's estimate, and
//! [`health::Health::context_limit`] keeps the window one was seen to serve, which
//! [`routing::Router::constraints_of`] routes and compiles for; [`probe::window`] is
//! the window probe `oath model probe` runs for one.
//!
//! # A reasoning model's state
//!
//! A request may keep the reasoning an answer leaves and carry earlier answers' back
//! ([`contract::InferenceRequest::keeps_reasoning`], [`contract::CarriedReasoning`]):
//! opaque provider state with no serialized form, which only [`openai`] makes and
//! reads so far. [`probe`]'s `tools.result.<level>.carried` checks a deployment takes
//! it.
//!
//! # Where a sign-in reaches
//!
//! [`oauth`] checks a callback's `iss` against the issuer asked before its code is
//! used (RFC 9207), refusing another, and none from a server whose metadata says it
//! sends one ([`oauth::AuthorizationServer::iss_in_callback`]); and
//! [`oauth::discovery`] reads that advertisement, never fetches a `resource_metadata`
//! off the integration's origin, and gives the origin and the host a person is told
//! the browser and the exchange reach. The fake server of its tests speaks OpenID
//! Connect, its ID tokens signed with the ChatGPT fake's test key.
//!
//! # A credential that is no key
//!
//! [`federation`] exchanges an identity token something else issued for access to
//! Anthropic that lives minutes or hours; an adapter is given such access, or a
//! ChatGPT plan's, by a [`credential::TokenSource`], asked at each call and told when
//! the API refuses what it gave, and sends it as a bearer.
//!
//! # A provider's failure, told and routed
//!
//! A `404`, and the Messages API's streamed `not_found_error`, is
//! [`error::ErrorClass::NotFound`], falling back and opening the deployment's circuit
//! for [`health::NOT_FOUND_HOLD`]; a `402` is `AUTHORIZATION` in every adapter; a
//! `401` with no error of the provider's says a proxy may be removing the credential;
//! a provider's words are read for an out-of-memory and an output cap before its
//! status ([`error::class_by_words`]); a transport's failure names its cause first
//! ([`http::TransportError::Connect`]); and [`error::next_step`] is each class's one
//! line of what to do, with [`error::endpoint_host`] the host an attempt names. The
//! Messages renderer marks two prompt cache breakpoints, the system prompt's last
//! block and the block the stable fragments end in, which the shared renderer's split
//! puts first in every adapter's user input, and sent no image past 2,000 pixels a
//! side in a request of more than 20 ([`anthropic::MANY_IMAGES`]), there being no
//! codec here then to scale one; scales it instead (below). Every failure's words pass
//! the secret gate's patterns as it is built ([`error::ProviderError::new`]), so a key
//! a provider echoes is in no failure an adapter returns; a key of no known shape is
//! the host's to scrub, `oath-runtime`'s, which can reach its resolver.

//! # Drafts for a first run
//!
//! [`known_models`] is the catalog of well-known models, a dated data file embedded
//! in the binary, and [`discovery`] asks an endpoint's own listing what it serves,
//! a compatible server's window read only as its listing's shape says which server
//! it is; the two join in a [`discovery::Draft`], a `models.toml` entry for a
//! person to accept, a limit neither gives left out so the host refuses it until it
//! is filled. Routing reads neither.
//!
//! # Images scaled
//!
//! [`scale`] decodes and scales an image with the `image` crate, PNG, JPEG, GIF and
//! lossy WebP alone (a WebP holding a lossless stream, its image's or its alpha's,
//! is never decoded), in-process, bounded before it decodes
//! ([`scale::MAX_DECODE_BYTES`], everything decoding and scaling the image holds,
//! worked out from its header), one decode at a time, never on a worker of the
//! async executor. Every adapter sends an image past its model's native long edge
//! (`ModelConstraints::image_long_edge`, a model's `image_long_edge` in
//! `models.toml`, drafted from [`known_models`]) at that edge, never up, where the
//! copy is smaller than the image, and the Messages adapter, past
//! [`anthropic::MANY_IMAGES`] images, none past [`anthropic::MANY_IMAGES_SIDE`]. A
//! copy is kept in [`scale::ScaledImages`], so an image is scaled once and gives
//! the same bytes at every call and after a restart. An image that does not decode
//! is withheld, a line saying why in its place; so is an image the host does not
//! decode, a lossless WebP or one whose decoding and scaling cannot fit within the
//! bound, where the many-image bound requires a copy of it, which goes as its own
//! bytes where only the native edge asks for one; a copy the many-image bound
//! requires that is past [`oath_core::image::MAX_VIEW_BYTES`]; and any copy that
//! would take the call's images past [`oath_core::image::MAX_CALL_IMAGE_BYTES`],
//! the images sent as their own bytes counted first.
#![forbid(unsafe_code)]

pub mod access;
pub mod allowance;
pub mod anthropic;
pub mod aws;
pub mod catalog;
pub mod chain;
pub mod chatgpt;
mod codes;
pub mod compatible;
pub mod configuration;
pub mod connection;
pub mod contract;
pub mod credential;
pub mod discovery;
pub mod embedding;
pub mod error;
pub mod fallback;
pub mod federation;
pub mod files;
mod fitting;
pub mod google;
pub mod google_credentials;
pub mod health;
pub mod http;
pub mod known_models;
pub mod oauth;
pub mod openai;
pub mod places;
pub mod probe;
pub mod routing;
pub mod scale;
pub mod script;
pub mod scripted;
pub mod search;
pub mod serving;
pub mod socket;
pub mod sse;
pub mod transcription;
pub mod validation;
mod wire;

pub use catalog::{ModelRegistry, RegisteredDeployment};
pub use contract::{
    InferenceOutputItem, InferenceRequest, InferenceResult, InferenceStream, ModelConstraints,
    ProviderAdapter, SemanticContext, SemanticMessage, StreamEvent, ToolCall, ToolDescriptor,
};
pub use error::{Billed, ErrorClass, ProviderError, Retryability};
pub use routing::{Router, RoutingError, RoutingPermissions, output_mechanism};
pub use script::{ScriptFile, ScriptedTurnFile};
pub use scripted::{ScriptedModel, ScriptedResponse, ScriptedTurn};

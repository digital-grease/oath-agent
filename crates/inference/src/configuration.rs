//! The models and deployments a host's configuration declares.
//!
//! ```toml
//! schema_version = 1
//!
//! [models.sonnet]
//! family = "claude"
//! version = "4.5"
//! context_limit = 200000
//! output_limit = 64000
//! modalities = ["TEXT", "IMAGE"]               # TEXT alone by default
//! tools = true                                  # each a DECLARED claim
//! structured_output = true
//! reasoning = ["OFF", "LOW", "MEDIUM", "HIGH"]
//! quality = { AGENT_FOREGROUND = 90 }           # per workload class
//! image_long_edge = 1568                        # pixels; an image past it
//!                                               # is scaled to it
//!
//! [deployments.sonnet-direct]
//! model = "sonnet"
//! provider = "anthropic"
//! provider_model = "claude-sonnet-4-5"          # the name the API knows
//! credential = "anthropic"                      # a binding in credentials.toml
//! pricing = { input = 3.0, output = 15.0 }      # per million tokens
//! workloads = ["AGENT_FOREGROUND", "MEMORY_EXTRACTION"]
//!
//! [routing]
//! preset = "balanced"                           # or frontier, cheap, fast,
//!                                               # local-first
//! cost_weight = 20                              # percent; overrides the preset's
//! latency_weight = 0                            # percent
//! local_first_margin = 0                        # percent
//! minimum_quality = { AGENT_FOREGROUND = 80 }   # below it, only a permitted
//!                                               # degraded fallback reaches
//! ```
//!
//! The file names where material is, never the material, and a project can
//! never declare a deployment: this module reads text and does not say whose it
//! is, which the host does by reading only the system's and the person's
//! directories. A file that does not parse, holds a key this build does not read,
//! or names something it does not declare refuses the host, rather than routing
//! without what it meant to say.
//!
//! What a model can do is its operator's word, `DECLARED`: the flags a model or a
//! deployment declares become its claims, and a deployment's are read before its
//! model's.

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::time::Duration;

use oath_core::artifact::{ContentDigest, DigestAlgorithm};
use oath_core::config_error::{ConfigErrorKind, ConfigFault, KeyPath};
use oath_core::inference::{
    CapabilityClaim, CapabilityClaimSource, ClaimSubject, LongPricing, Modality, ModelLifecycle,
    PolicyTag, ProviderKind, ReasoningIntensity, Speed, WorkloadClass, WorkloadScore, capability,
    valid_catalog_name,
};
use oath_core::time::Timestamp;

use crate::routing::{Preset, RoutingPreferences};

/// The schema version this build reads.
pub const SCHEMA_VERSION: i64 = 1;

/// The largest `models.toml` read. **Provisional**: a deployment is a dozen
/// lines, and a host declaring a hundred is far beyond any this milestone
/// imagines.
pub const MAX_MODELS_BYTES: u64 = 256 * 1024;

/// The longest a configured timeout may be. **Provisional**: a day, since a
/// long answer from a small machine takes hours, and no call takes more.
pub const MAX_TIMEOUT_SECONDS: u64 = 86_400;

/// The most calls a deployment may declare it takes at once.
/// **Provisional**: the host has four model slots, and a deployment's own bound
/// only narrows them.
pub const MAX_SLOTS: u32 = 64;

/// The highest configured quality. **Provisional**: a bound so that a
/// number an operator wrote cannot overflow a weighted score.
pub const MAX_QUALITY: u32 = 10_000;

/// What a model or a deployment declares it can do, each `None` where the
/// declaration says nothing.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Capabilities {
    /// Whether it calls tools.
    pub tools: Option<bool>,
    /// Whether it constrains its output to a schema.
    pub structured_output: Option<bool>,
    /// The reasoning levels it takes.
    pub reasoning: Option<Vec<ReasoningIntensity>>,
    /// The longest side, in pixels, it reads an image at: a model's
    /// `image_long_edge`, a whole number from 1 to
    /// [`oath_core::image::MAX_VIEW_SIDE`]. A model's key alone: a deployment
    /// declaring it is refused as any unknown key is.
    pub image_long_edge: Option<u32>,
}

impl Capabilities {
    /// What it declares, as `DECLARED` claims of `subject`.
    #[must_use]
    pub fn claims(&self, subject: ClaimSubject, observed_at: Timestamp) -> Vec<CapabilityClaim> {
        let claim = |name: &str, value: serde_json::Value| CapabilityClaim {
            subject,
            capability: name.to_owned(),
            value,
            source: CapabilityClaimSource::Declared,
            observed_at,
            test_version: None,
        };
        let mut out = Vec::new();
        if let Some(tools) = self.tools {
            out.push(claim(capability::TOOLS, tools.into()));
        }
        if let Some(structured) = self.structured_output {
            out.push(claim(capability::STRUCTURED_OUTPUT, structured.into()));
        }
        if let Some(levels) = &self.reasoning {
            out.push(claim(
                capability::REASONING,
                serde_json::to_value(levels).expect("reasoning levels serialize"),
            ));
        }
        if let Some(edge) = self.image_long_edge {
            out.push(claim(capability::IMAGE_LONG_EDGE, edge.into()));
        }
        out
    }
}

/// A model as declared.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModelDeclaration {
    /// Its configured name, its identity.
    pub name: String,
    /// Its family, what a verifier's preference compares.
    pub family: String,
    /// Its version within the family.
    pub version: String,
    /// The name it is known by across providers, if it has one.
    pub provider_agnostic_name: Option<String>,
    /// What it takes.
    pub modalities: Vec<Modality>,
    /// Its context window, in tokens.
    pub context_limit: u64,
    /// The most it writes in one call, in tokens.
    pub output_limit: u64,
    /// Whether it may be routed to.
    pub lifecycle: ModelLifecycle,
    /// What it declares it can do.
    pub capabilities: Capabilities,
    /// Its configured quality per workload class.
    pub quality: Vec<WorkloadScore>,
    /// The model that answers in its place where it declines, by its
    /// configured name; nothing, and nothing does, unless its person said.
    pub after_refusal: Option<String>,
    /// The digest of its entry.
    pub digest: String,
}

impl ModelDeclaration {
    /// Whether it takes sound and nothing else: a model that writes down what is said, by
    /// its provider's own request for that, and is told nothing.
    #[must_use]
    pub fn only_hears(&self) -> bool {
        self.modalities == [Modality::Audio]
    }
}

/// A deployment's prices as declared, in micro-units of the accounting
/// currency per million tokens.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeclaredPricing {
    /// When they took effect, if the file says.
    pub effective_from: Option<Timestamp>,
    /// Per million input tokens.
    pub input_micros_per_mtok: u64,
    /// Per million output tokens.
    pub output_micros_per_mtok: u64,
    /// Per million cached input tokens, where priced apart.
    pub cached_input_micros_per_mtok: Option<u64>,
    /// Per million tokens written to cache, where priced apart.
    pub cache_write_micros_per_mtok: Option<u64>,
    /// Per million tokens written to be kept longer, where priced apart.
    pub lasting_cache_write_micros_per_mtok: Option<u64>,
    /// Per million reasoning tokens, where priced apart.
    pub reasoning_micros_per_mtok: Option<u64>,
    /// A minute of sound, where its provider asks for that.
    pub sound_minute_micros: Option<u64>,
    /// A thousand searches of the web, where its provider makes any.
    pub search_thousand_micros: Option<u64>,
    /// What a call costs instead once its prompt is long, where priced apart.
    pub long: Option<LongPricing>,
}

impl DeclaredPricing {
    /// The same, each price a tenth more: what a cloud asks to keep a call to a region.
    #[must_use]
    pub fn a_tenth_more(&self) -> Self {
        let more = |price: u64| price.saturating_mul(11) / 10;
        Self {
            effective_from: self.effective_from,
            input_micros_per_mtok: more(self.input_micros_per_mtok),
            output_micros_per_mtok: more(self.output_micros_per_mtok),
            cached_input_micros_per_mtok: self.cached_input_micros_per_mtok.map(more),
            cache_write_micros_per_mtok: self.cache_write_micros_per_mtok.map(more),
            lasting_cache_write_micros_per_mtok: self.lasting_cache_write_micros_per_mtok.map(more),
            reasoning_micros_per_mtok: self.reasoning_micros_per_mtok.map(more),
            sound_minute_micros: self.sound_minute_micros,
            search_thousand_micros: self.search_thousand_micros,
            long: self.long.as_ref().map(|long| LongPricing {
                over_input_tokens: long.over_input_tokens,
                input_micros_per_mtok: more(long.input_micros_per_mtok),
                output_micros_per_mtok: more(long.output_micros_per_mtok),
                cached_input_micros_per_mtok: long.cached_input_micros_per_mtok.map(more),
                cache_write_micros_per_mtok: long.cache_write_micros_per_mtok.map(more),
                lasting_cache_write_micros_per_mtok: long
                    .lasting_cache_write_micros_per_mtok
                    .map(more),
            }),
        }
    }

    /// Its keys and prices as a file gives them, in units per million tokens,
    /// its date apart.
    #[must_use]
    pub fn prices(&self) -> Vec<(&'static str, String)> {
        // `0.05` of 50,000 micro-units, `4` of 4,000,000.
        let units = |micros: u64| {
            let (whole, part) = (micros / 1_000_000, micros % 1_000_000);
            let part = format!("{part:06}");
            match part.trim_end_matches('0') {
                "" => whole.to_string(),
                part => format!("{whole}.{part}"),
            }
        };
        let long = self.long;
        // One asked for by the minute alone says nothing of tokens.
        let by_the_token = self.sound_minute_micros.is_none()
            || self.input_micros_per_mtok > 0
            || self.output_micros_per_mtok > 0;
        [
            ("minute", self.sound_minute_micros),
            ("search", self.search_thousand_micros),
            ("input", by_the_token.then_some(self.input_micros_per_mtok)),
            (
                "output",
                by_the_token.then_some(self.output_micros_per_mtok),
            ),
            ("cached_input", self.cached_input_micros_per_mtok),
            ("cache_write", self.cache_write_micros_per_mtok),
            (
                "lasting_cache_write",
                self.lasting_cache_write_micros_per_mtok,
            ),
            ("reasoning", self.reasoning_micros_per_mtok),
            ("long_input", long.map(|l| l.input_micros_per_mtok)),
            ("long_output", long.map(|l| l.output_micros_per_mtok)),
            (
                "long_cached_input",
                long.and_then(|l| l.cached_input_micros_per_mtok),
            ),
            (
                "long_cache_write",
                long.and_then(|l| l.cache_write_micros_per_mtok),
            ),
            (
                "long_lasting_cache_write",
                long.and_then(|l| l.lasting_cache_write_micros_per_mtok),
            ),
        ]
        .into_iter()
        .filter_map(|(key, price)| Some((key, units(price?))))
        .collect()
    }

    /// The most one input token can cost in any call, as
    /// [`oath_core::inference::Pricing::dearest_input_micros_per_mtok`]
    /// reckons it for one, a call with a long prompt among them.
    #[must_use]
    pub fn dearest_input_micros_per_mtok(&self) -> u64 {
        let long = self.long.map_or(0, |long| {
            oath_core::inference::dearest_input(
                long.input_micros_per_mtok,
                long.cached_input_micros_per_mtok,
                long.cache_write_micros_per_mtok,
                long.lasting_cache_write_micros_per_mtok,
            )
        });
        oath_core::inference::dearest_input(
            self.input_micros_per_mtok,
            self.cached_input_micros_per_mtok,
            self.cache_write_micros_per_mtok,
            self.lasting_cache_write_micros_per_mtok,
        )
        .max(long)
    }

    /// The most one output token can cost in any call: the dearest of the
    /// output and reasoning prices, a long prompt's among them.
    #[must_use]
    pub fn dearest_output_micros_per_mtok(&self) -> u64 {
        self.output_micros_per_mtok
            .max(self.reasoning_micros_per_mtok.unwrap_or(0))
            .max(self.long.map_or(0, |long| long.output_micros_per_mtok))
    }
}

/// How a deployment's prompts are kept in its provider's cache:
/// `prompt_cache`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum PromptCache {
    /// What stays the same from turn to turn for longer while a person watches,
    /// where that costs no more than twice the price of sending it, and the
    /// rest for as long as the provider keeps by default.
    #[default]
    Auto,
    /// What stays the same for the longest its provider offers, always.
    Long,
    /// Everything for as long as the provider keeps by default.
    Short,
    /// Nothing marked: only what a provider keeps unasked.
    Off,
}

impl PromptCache {
    /// Every value, as a file gives it.
    pub const NAMES: [(&'static str, Self); 4] = [
        ("auto", Self::Auto),
        ("long", Self::Long),
        ("short", Self::Short),
        ("off", Self::Off),
    ];

    /// Whether anything is marked to be kept.
    #[must_use]
    pub const fn marks(self) -> bool {
        !matches!(self, Self::Off)
    }

    /// Whether what stays the same is kept for longer in a turn `watched` by a
    /// person, `cheap` saying that doing so costs no more than twice the price
    /// of sending it.
    #[must_use]
    pub const fn lasts(self, watched: bool, cheap: bool) -> bool {
        match self {
            Self::Auto => watched && cheap,
            Self::Long => true,
            Self::Short | Self::Off => false,
        }
    }
}

/// What a deployment's provider is asked to show of a model as it works, beside
/// its answer: `thinking_shown`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum ThinkingShown {
    /// What the model writes for its person, where its provider tells it from
    /// its reasoning, and a summary of its reasoning where not.
    #[default]
    Auto,
    /// What the model writes for its person, and nothing of its reasoning, on its
    /// person's word that the server tells the two apart: Anthropic's, and a
    /// gateway's to it.
    Updates,
    /// A line as each part of its reasoning begins: Anthropic's.
    Titles,
    /// A summary of its reasoning.
    Summaries,
    /// Nothing asked for.
    Off,
}

impl ThinkingShown {
    /// Every value, as a file gives it.
    pub const NAMES: [(&'static str, Self); 5] = [
        ("auto", Self::Auto),
        ("updates", Self::Updates),
        ("titles", Self::Titles),
        ("summaries", Self::Summaries),
        ("off", Self::Off),
    ];
}

/// How a turn's calls to an OpenAI deployment are made: `connection`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Connection {
    /// Over one connection kept for the turn at OpenAI's own addresses, and as
    /// a request each anywhere else.
    #[default]
    Auto,
    /// Over one connection, wherever the deployment is.
    Websocket,
    /// As a request each.
    Http,
}

impl Connection {
    /// Every value, as a file gives it.
    pub const NAMES: [(&'static str, Self); 3] = [
        ("auto", Self::Auto),
        ("websocket", Self::Websocket),
        ("http", Self::Http),
    ];
}

/// A deployment as declared.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeploymentDeclaration {
    /// Its configured name, its identity.
    pub name: String,
    /// The model it serves, by its configured name.
    pub model: String,
    /// What its adapter speaks.
    pub provider: ProviderKind,
    /// The name its provider knows the model by; empty for the scripted
    /// model, which is asked for nothing by name.
    pub provider_model: String,
    /// Where its adapter sends; `in-process` for the scripted model.
    pub endpoint: String,
    /// The credential binding its calls use, by name.
    pub credential: Option<String>,
    /// A scripted deployment's script.
    pub script: Option<PathBuf>,
    /// Where it is served.
    pub region: Option<String>,
    /// Its provider's service tier.
    pub service_tier: Option<String>,
    /// Its window, where narrower than its model's.
    pub context_limit: Option<u64>,
    /// How many calls it takes at once.
    pub slots: Option<u32>,
    /// Whether plain HTTP to a private address is permitted.
    pub local_network: bool,
    /// Its prices.
    pub pricing: Option<DeclaredPricing>,
    /// The operator's policy labels; never `LOCAL`, `LAN` or `CLOUD`, which
    /// are derived.
    pub policy_tags: Vec<PolicyTag>,
    /// The workload classes it serves; none means every agent workload and
    /// no memory one.
    pub workloads: Vec<WorkloadClass>,
    /// What it declares it can do, read before its model's.
    pub capabilities: Capabilities,
    /// How long one call may take, if not the adapter's default.
    pub timeout: Option<Duration>,
    /// How long a streamed answer may wait for its first event, if not
    /// [`crate::sse::FIRST_EVENT`]: `first_event_seconds`.
    pub first_event: Option<Duration>,
    /// How long a streamed answer may wait between the events that carry
    /// it, if not [`crate::sse::STALL`]: `stall_seconds`.
    pub stall: Option<Duration>,
    /// How its prompts are kept in its provider's cache: `prompt_cache`.
    pub prompt_cache: PromptCache,
    /// How a turn's calls to it are made: `connection`.
    pub connection: Connection,
    /// What it shows of its model as it works: `thinking_shown`.
    pub thinking_shown: ThinkingShown,
    /// How it is asked to be served: `speed`, `inference_geo`, `verbosity` and
    /// `reasoning_mode`.
    pub serving: crate::serving::Serving,
    /// `request`: fields every request to a compatible server carries.
    pub request: serde_json::Map<String, serde_json::Value>,
    /// `headers`: what every request carries besides, by name.
    pub headers: std::collections::BTreeMap<String, String>,
    /// `identify`: whether its provider is told which person a call is for.
    pub identify: bool,
    /// `workspace`: which of an account's, where Anthropic is reached through Amazon.
    pub workspace: Option<String>,
    /// The digest of its entry.
    pub digest: String,
}

/// What `[routing]` declares: preferences, never policy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RoutingDeclaration {
    /// Its preset with what it names explicitly over it.
    pub preferences: RoutingPreferences,
    /// The least quality a workload's fallback reaches before fifth step, per
    /// workload class that names one.
    pub minimum_quality: Vec<WorkloadScore>,
    /// The digest of the section.
    pub digest: String,
}

/// What one or more files declare, in the order the router breaks a tie: the
/// system's file before the person's, each by name.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Declarations {
    /// The models.
    pub models: Vec<ModelDeclaration>,
    /// The deployments.
    pub deployments: Vec<DeploymentDeclaration>,
    /// Routing's preferences, if a file declares them.
    pub routing: Option<RoutingDeclaration>,
}

impl Declarations {
    /// Whether nothing is declared.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.models.is_empty() && self.deployments.is_empty() && self.routing.is_none()
    }

    /// The preferences routing chooses among candidates by: those a file
    /// declares, or the default preset's.
    #[must_use]
    pub fn preferences(&self) -> RoutingPreferences {
        self.routing
            .as_ref()
            .map_or_else(RoutingPreferences::default, |r| r.preferences)
    }

    /// Each workload's configured minimum quality, where one is named.
    #[must_use]
    pub fn minimum_quality(&self) -> Vec<WorkloadScore> {
        self.routing
            .as_ref()
            .map_or_else(Vec::new, |r| r.minimum_quality.clone())
    }

    /// Each model that names another to answer where it declines, with that
    /// other.
    #[must_use]
    pub fn after_refusal(&self) -> BTreeMap<String, String> {
        self.models
            .iter()
            .filter_map(|m| Some((m.name.clone(), m.after_refusal.clone()?)))
            .collect()
    }

    /// The model named `name`.
    #[must_use]
    pub fn model(&self, name: &str) -> Option<&ModelDeclaration> {
        self.models.iter().find(|m| m.name == name)
    }
}

/// Why a file, or what several declare together, is refused. It names
/// entries and keys, never a value, so that a key pasted into the wrong
/// place is not echoed: a [`ConfigFault`], which the host places in its
/// file.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{0}")]
pub struct ConfigurationError(ConfigFault);

impl ConfigurationError {
    const fn at(fault: ConfigFault) -> Self {
        Self(fault)
    }

    /// What is wrong, and where in its text.
    #[must_use]
    pub const fn fault(&self) -> &ConfigFault {
        &self.0
    }
}

/// The top-level keys a `models.toml` holds.
pub const FILE_KEYS: &[&str] = &["schema_version", "models", "deployments", "routing"];

/// The keys `[routing]` holds.
pub const ROUTING_KEYS: &[&str] = &[
    "preset",
    "cost_weight",
    "latency_weight",
    "local_first_margin",
    "minimum_quality",
];

type Result<T> = std::result::Result<T, ConfigurationError>;

/// Read one `models.toml`. A deployment of a model another file declares is
/// checked by [`merge`].
///
/// # Errors
///
/// Returns a [`ConfigurationError`] for a file that does not parse, names
/// the wrong schema version, or holds an entry that is wrong in itself.
pub fn read(text: &str) -> Result<Declarations> {
    let table: toml::Table = toml::from_str(text)
        .map_err(|e| ConfigurationError::at(ConfigFault::from_toml(text, &e)))?;
    if table
        .get("schema_version")
        .and_then(toml::Value::as_integer)
        != Some(SCHEMA_VERSION)
    {
        return Err(ConfigurationError::at(ConfigFault::new(
            ConfigErrorKind::Version,
            KeyPath::of(&["schema_version"]),
            "models.toml's `schema_version` is 1",
        )));
    }
    if let Some(fault) = oath_core::config_error::unknown_keys(&table, &KeyPath::top(), FILE_KEYS)
        .into_iter()
        .next()
    {
        return Err(ConfigurationError::at(fault));
    }
    let mut out = Declarations {
        routing: match table.get("routing") {
            None => None,
            Some(toml::Value::Table(section)) => Some(routing(section)?),
            Some(_) => {
                return Err(ConfigurationError::at(ConfigFault::wrong_type(
                    KeyPath::of(&["routing"]),
                    "`routing` is a table",
                )));
            }
        },
        ..Declarations::default()
    };
    for (name, entry) in section(&table, "models")? {
        out.models.push(model(name, entry)?);
    }
    for (name, entry) in section(&table, "deployments")? {
        out.deployments.push(deployment(name, entry)?);
    }
    Ok(out)
}

/// The system's declarations and the person's together. A name the person
/// declares replaces the system's entry of that name whole, and sorts with the
/// person's.
///
/// # Errors
///
/// Returns a [`ConfigurationError`] for a deployment of a model neither
/// declares, or one whose window is wider than its model's.
pub fn merge(system: Declarations, user: Declarations) -> Result<Declarations> {
    let user_models: BTreeSet<&str> = user.models.iter().map(|m| m.name.as_str()).collect();
    let user_deployments: BTreeSet<&str> =
        user.deployments.iter().map(|d| d.name.as_str()).collect();
    let mut models: Vec<ModelDeclaration> = system
        .models
        .iter()
        .filter(|m| !user_models.contains(m.name.as_str()))
        .cloned()
        .collect();
    models.extend(user.models.iter().cloned());
    let mut deployments: Vec<DeploymentDeclaration> = system
        .deployments
        .iter()
        .filter(|d| !user_deployments.contains(d.name.as_str()))
        .cloned()
        .collect();
    deployments.extend(user.deployments.iter().cloned());
    let merged = Declarations {
        models,
        deployments,
        // A person's `[routing]` replaces the system's whole, as an entry does.
        routing: user.routing.or(system.routing),
    };
    check(&merged)?;
    Ok(merged)
}

/// Whether every deployment names a model declared beside it, with a window
/// no wider than the model's.
///
/// # Errors
///
/// Returns a [`ConfigurationError`] naming the first that does not.
pub fn check(declarations: &Declarations) -> Result<()> {
    for model in &declarations.models {
        if let Some(other) = &model.after_refusal
            && declarations.model(other).is_none()
        {
            return Err(ConfigurationError::at(ConfigFault::new(
                ConfigErrorKind::Conflict,
                KeyPath::of(&["models", &model.name]).key("after_refusal"),
                format!(
                    "model `{}` names `{}` to answer after a refusal, which no models.toml \
                     declares",
                    model.name,
                    shown_name(other)
                ),
            )));
        }
    }
    for deployment in &declarations.deployments {
        let at = KeyPath::of(&["deployments", &deployment.name]);
        let Some(model) = declarations.model(&deployment.model) else {
            return Err(ConfigurationError::at(ConfigFault::new(
                ConfigErrorKind::Conflict,
                at.key("model"),
                format!(
                    "deployment `{}` serves model `{}`, which no models.toml declares",
                    deployment.name, deployment.model
                ),
            )));
        };
        // A model that takes sound and no text writes down what is said in it, and does
        // nothing else; and none that hears nothing does that.
        let transcribes = deployment.workloads.contains(&WorkloadClass::Transcription);
        let clash = if model.only_hears() && deployment.workloads != [WorkloadClass::Transcription]
        {
            Some(format!(
                "deployment `{}` serves `{}`, which takes sound alone and so only writes down \
                 what is said: its `workloads` are [\"TRANSCRIPTION\"]",
                deployment.name, model.name
            ))
        } else if transcribes && !model.modalities.contains(&Modality::Audio) {
            Some(format!(
                "deployment `{}` is named for TRANSCRIPTION, and the `modalities` of `{}` do not \
                 name AUDIO",
                deployment.name, model.name
            ))
        } else {
            None
        };
        if let Some(clash) = clash {
            return Err(ConfigurationError::at(ConfigFault::new(
                ConfigErrorKind::Conflict,
                at.key("workloads"),
                clash,
            )));
        }
        if deployment
            .context_limit
            .is_some_and(|limit| limit > model.context_limit)
        {
            return Err(ConfigurationError::at(ConfigFault::new(
                ConfigErrorKind::Conflict,
                at.key("context_limit"),
                format!(
                    "deployment `{}` declares a context_limit wider than model `{}`'s",
                    deployment.name, model.name
                ),
            )));
        }
    }
    Ok(())
}

fn section<'t>(table: &'t toml::Table, key: &str) -> Result<Vec<(&'t String, &'t toml::Table)>> {
    match table.get(key) {
        None => Ok(Vec::new()),
        Some(toml::Value::Table(entries)) => entries
            .iter()
            .map(|(name, entry)| match entry {
                toml::Value::Table(entry) => Ok((name, entry)),
                _ => Err(ConfigurationError::at(ConfigFault::wrong_type(
                    KeyPath::of(&[key, name]),
                    format!("`{key}.{}` is a table", shown_name(name)),
                ))),
            })
            .collect(),
        Some(_) => Err(ConfigurationError::at(ConfigFault::wrong_type(
            KeyPath::of(&[key]),
            format!("`{key}` is a table of entries"),
        ))),
    }
}

/// The keys a `[models.<name>]` entry holds.
pub const MODEL_KEYS: &[&str] = &[
    "family",
    "version",
    "provider_agnostic_name",
    "modalities",
    "context_limit",
    "output_limit",
    "lifecycle",
    "tools",
    "structured_output",
    "reasoning",
    "quality",
    "image_long_edge",
    "after_refusal",
];

/// The keys a `[deployments.<name>]` entry holds.
pub const DEPLOYMENT_KEYS: &[&str] = &[
    "model",
    "provider",
    "provider_model",
    "endpoint",
    "credential",
    "script",
    "region",
    "service_tier",
    "context_limit",
    "slots",
    "local_network",
    "pricing",
    "policy_tags",
    "workloads",
    "tools",
    "structured_output",
    "reasoning",
    "timeout_seconds",
    "first_event_seconds",
    "stall_seconds",
    "prompt_cache",
    "connection",
    "thinking_shown",
    "request",
    "headers",
    "identify",
    "workspace",
    "speed",
    "inference_geo",
    "verbosity",
    "reasoning_mode",
];

/// The fields of one entry, each read once, with what it is called in a
/// refusal.
struct Entry<'t> {
    what: String,
    at: KeyPath,
    table: &'t toml::Table,
}

impl<'t> Entry<'t> {
    fn new(kind: &str, name: &str, table: &'t toml::Table, known: &[&str]) -> Result<Self> {
        let section = if kind == "model" {
            "models"
        } else {
            "deployments"
        };
        let at = KeyPath::of(&[section, name]);
        if !valid_catalog_name(name) {
            return Err(ConfigurationError::at(ConfigFault::invalid(
                at,
                format!(
                    "a {kind}'s name is 1 to 64 lowercase letters, digits, `-`, `.` and `_`, \
                     beginning with a letter or a digit"
                ),
            )));
        }
        let what = format!("{kind} `{name}`");
        if let Some(fault) = oath_core::config_error::unknown_keys(table, &at, known)
            .into_iter()
            .next()
        {
            return Err(ConfigurationError::at(fault));
        }
        Ok(Self { what, at, table })
    }

    fn fail<T>(&self, reason: impl std::fmt::Display) -> Result<T> {
        Err(ConfigurationError::at(ConfigFault::invalid(
            self.at.clone(),
            format!("{}: {reason}", self.what),
        )))
    }

    /// `key`'s value is of another type than it takes, or one it does not
    /// take, as `kind` says: the refusal placed at the key.
    fn fail_at<T>(
        &self,
        key: &str,
        kind: ConfigErrorKind,
        reason: impl std::fmt::Display,
    ) -> Result<T> {
        Err(ConfigurationError::at(ConfigFault::new(
            kind,
            self.at.clone().key(key),
            format!("{}: {reason}", self.what),
        )))
    }

    fn text(&self, key: &str, max: usize) -> Result<Option<String>> {
        match self.table.get(key) {
            None => Ok(None),
            Some(toml::Value::String(s))
                if !s.is_empty() && s.len() <= max && !s.chars().any(char::is_control) =>
            {
                Ok(Some(s.clone()))
            }
            Some(value) => self.fail_at(
                key,
                kind_of(value.is_str()),
                format!("`{key}` is text of 1 to {max} characters"),
            ),
        }
    }

    fn required_text(&self, key: &str, max: usize) -> Result<String> {
        match self.text(key, max)? {
            Some(s) => Ok(s),
            None => self.fail(format!("`{key}` is required")),
        }
    }

    fn positive(&self, key: &str, max: u64) -> Result<Option<u64>> {
        match self.table.get(key) {
            None => Ok(None),
            Some(toml::Value::Integer(n)) if *n > 0 && n.unsigned_abs() <= max => {
                Ok(Some(n.unsigned_abs()))
            }
            Some(value) => self.fail_at(
                key,
                kind_of(value.is_integer()),
                format!("`{key}` is a whole number from 1 to {max}"),
            ),
        }
    }

    fn required_positive(&self, key: &str) -> Result<u64> {
        match self.positive(key, i64::MAX.unsigned_abs())? {
            Some(n) => Ok(n),
            None => self.fail(format!("`{key}` is required")),
        }
    }

    fn flag(&self, key: &str) -> Result<Option<bool>> {
        match self.table.get(key) {
            None => Ok(None),
            Some(toml::Value::Boolean(b)) => Ok(Some(*b)),
            Some(_) => self.fail_at(
                key,
                ConfigErrorKind::WrongType,
                format!("`{key}` is true or false"),
            ),
        }
    }

    /// A list of a closed vocabulary's names, in their durable spelling,
    /// without repeats.
    fn names<T>(&self, key: &str) -> Result<Option<Vec<T>>>
    where
        T: serde::de::DeserializeOwned + PartialEq,
    {
        let Some(value) = self.table.get(key) else {
            return Ok(None);
        };
        let Some(items) = value.as_array() else {
            return self.fail_at(
                key,
                ConfigErrorKind::WrongType,
                format!("`{key}` is a list of names"),
            );
        };
        let mut out = Vec::new();
        for item in items {
            let Some(parsed) = item.as_str().and_then(vocabulary::<T>) else {
                return self.fail_at(
                    key,
                    kind_of(item.is_str()),
                    format!("`{key}` holds a name this build does not know"),
                );
            };
            if !out.contains(&parsed) {
                out.push(parsed);
            }
        }
        Ok(Some(out))
    }

    fn capabilities(&self) -> Result<Capabilities> {
        Ok(Capabilities {
            tools: self.flag("tools")?,
            structured_output: self.flag("structured_output")?,
            reasoning: self.names("reasoning")?,
            // Refused at its line where it is 0 or past the largest side an
            // image shown to a model may have.
            image_long_edge: self
                .positive(
                    "image_long_edge",
                    u64::from(oath_core::image::MAX_VIEW_SIDE),
                )?
                .and_then(|edge| u32::try_from(edge).ok()),
        })
    }
}

/// `INVALID_VALUE` for a value of the type its key takes, `WRONG_TYPE`
/// for one of another.
const fn kind_of(right_type: bool) -> ConfigErrorKind {
    if right_type {
        ConfigErrorKind::InvalidValue
    } else {
        ConfigErrorKind::WrongType
    }
}

/// A table of workload classes, each given a quality: `Err` for a class
/// this build does not know or a number out of range.
fn workload_scores(table: &toml::Table) -> std::result::Result<Vec<WorkloadScore>, ()> {
    table
        .iter()
        .map(|(workload, score)| {
            let workload_class = vocabulary::<WorkloadClass>(workload).ok_or(())?;
            let score = score
                .as_integer()
                .and_then(|n| u32::try_from(n).ok())
                .filter(|n| *n <= MAX_QUALITY)
                .ok_or(())?;
            Ok(WorkloadScore {
                workload_class,
                score,
            })
        })
        .collect()
}

/// The most a percentage in `[routing]` may be.
pub const MAX_PERCENT: u64 = 100;

/// The keys a deployment's `pricing` holds.
pub const PRICING_KEYS: &[&str] = &[
    "input",
    "output",
    "cached_input",
    "cache_write",
    "lasting_cache_write",
    "reasoning",
    "long_over",
    "long_input",
    "long_output",
    "long_cached_input",
    "long_cache_write",
    "long_lasting_cache_write",
    "minute",
    "effective_from",
];

fn routing(table: &toml::Table) -> Result<RoutingDeclaration> {
    let what = |reason: &str| {
        ConfigurationError::at(ConfigFault::invalid(
            KeyPath::of(&["routing"]),
            format!("`routing`: {reason}"),
        ))
    };
    if let Some(fault) =
        oath_core::config_error::unknown_keys(table, &KeyPath::of(&["routing"]), ROUTING_KEYS)
            .into_iter()
            .next()
    {
        return Err(ConfigurationError::at(fault));
    }
    let mut preferences = match table.get("preset") {
        None => RoutingPreferences::default(),
        Some(toml::Value::String(name)) => match Preset::from_name(name) {
            Some(preset) => preset.preferences(),
            None if matches!(name.as_str(), "offline" | "private") => {
                return Err(what(
                    "keeping inference off the cloud is policy, the setting \
                     inference.routing.cloud denied, not a preset",
                ));
            }
            None => {
                return Err(what(
                    "`preset` is balanced, frontier, cheap, fast or local-first",
                ));
            }
        },
        Some(_) => return Err(what("`preset` is a preset's name")),
    };
    let percent = |key: &str| -> Result<Option<u32>> {
        match table.get(key) {
            None => Ok(None),
            Some(toml::Value::Integer(n))
                if (0..=i64::try_from(MAX_PERCENT).expect("small")).contains(n) =>
            {
                Ok(Some(u32::try_from(*n).expect("in range")))
            }
            Some(_) => Err(what(&format!(
                "`{key}` is a whole percentage, from 0 to 100"
            ))),
        }
    };
    if let Some(weight) = percent("cost_weight")? {
        preferences.cost_weight = weight;
    }
    if let Some(weight) = percent("latency_weight")? {
        preferences.latency_weight = weight;
    }
    if let Some(margin) = percent("local_first_margin")? {
        preferences.local_first_margin = margin;
    }
    let minimum_quality = match table.get("minimum_quality") {
        None => Vec::new(),
        Some(toml::Value::Table(minimums)) => workload_scores(minimums).map_err(|()| {
            what(&format!(
                "`minimum_quality` gives workload classes a whole number from 0 to {MAX_QUALITY}"
            ))
        })?,
        Some(_) => return Err(what("`minimum_quality` is a table of workload classes")),
    };
    Ok(RoutingDeclaration {
        preferences,
        minimum_quality,
        digest: digest(table),
    })
}

/// Where a deployment at `endpoint` is reached, as far as its address says
/// before any connection: `LOCAL` for a loopback address or `localhost`,
/// `LAN` for a private or link-local address, and `CLOUD` for anything
/// else, a name included, until a connection resolves it; a connection's
/// address then says, and the host records it. A deployment its operator
/// confined to this host's network with `local_network` is `LAN` wherever it is
/// not `LOCAL`, since the transport connects it nowhere else. The scripted
/// model is reached nowhere.
#[must_use]
pub fn location(provider: ProviderKind, endpoint: &str, local_network: bool) -> Option<PolicyTag> {
    if provider == ProviderKind::Scripted {
        return None;
    }
    let host = endpoint
        .parse::<http::Uri>()
        .ok()
        .and_then(|uri| uri.host().map(str::to_owned))?;
    let host = host.trim_start_matches('[').trim_end_matches(']');
    if host.eq_ignore_ascii_case("localhost") {
        return Some(PolicyTag::Local);
    }
    Some(match host.parse::<std::net::IpAddr>() {
        Ok(ip) => match crate::http::place_of(ip) {
            PolicyTag::Cloud if local_network => PolicyTag::Lan,
            place => place,
        },
        Err(_) if local_network => PolicyTag::Lan,
        Err(_) => PolicyTag::Cloud,
    })
}

/// The window and the output limit of a model that takes sound alone, where its entry gives
/// none: its sound is sent a part at a time, so its provider need not say either. They are
/// what Google says of its own.
pub(crate) const HEARING_LIMITS: (u64, u64) = (1_048_576, 262_144);

fn model(name: &str, table: &toml::Table) -> Result<ModelDeclaration> {
    let entry = Entry::new("model", name, table, MODEL_KEYS)?;
    let modalities = entry
        .names::<Modality>("modalities")?
        .unwrap_or_else(|| vec![Modality::Text]);
    if modalities.is_empty() {
        return entry.fail("`modalities` names at least one");
    }
    let (context_limit, output_limit) = if modalities == [Modality::Audio] {
        let (context, output) = HEARING_LIMITS;
        (
            entry
                .positive("context_limit", i64::MAX.unsigned_abs())?
                .unwrap_or(context),
            entry
                .positive("output_limit", i64::MAX.unsigned_abs())?
                .unwrap_or(output),
        )
    } else {
        (
            entry.required_positive("context_limit")?,
            entry.required_positive("output_limit")?,
        )
    };
    let lifecycle = match entry.text("lifecycle", 32)?.as_deref() {
        None | Some("ACTIVE") => ModelLifecycle::Active,
        Some("DEPRECATED") => ModelLifecycle::Deprecated,
        Some("DISABLED") => ModelLifecycle::Disabled,
        Some(_) => return entry.fail("`lifecycle` is ACTIVE, DEPRECATED or DISABLED"),
    };
    let quality = match table.get("quality") {
        None => Vec::new(),
        Some(toml::Value::Table(scores)) => match workload_scores(scores) {
            Ok(scores) => scores,
            Err(()) => {
                return entry.fail(format!(
                    "`quality` gives workload classes it knows a whole number from 0 to \
                     {MAX_QUALITY}"
                ));
            }
        },
        Some(_) => return entry.fail("`quality` is a table of workload classes"),
    };
    Ok(ModelDeclaration {
        name: name.to_owned(),
        family: entry.required_text("family", 64)?,
        version: entry.required_text("version", 64)?,
        provider_agnostic_name: entry.text("provider_agnostic_name", 128)?,
        modalities,
        context_limit,
        output_limit,
        lifecycle,
        capabilities: entry.capabilities()?,
        quality,
        after_refusal: match entry.text("after_refusal", 64)? {
            Some(other) if other == name => {
                return entry.fail("`after_refusal` names another model than itself");
            }
            other => other,
        },
        digest: digest(table),
    })
}

/// The headers a deployment's `headers` may not name: those that say who is calling, and those
/// the host sets.
const NOT_BESIDE: &[&str] = &[
    "authorization",
    "proxy-authorization",
    "cookie",
    "x-api-key",
    "api-key",
    "x-goog-api-key",
    "x-goog-user-project",
    "anthropic-version",
    "anthropic-beta",
    "anthropic-workspace-id",
    "host",
    "content-type",
    "content-length",
    "content-encoding",
    "accept-encoding",
    "transfer-encoding",
    "connection",
    "te",
    "upgrade",
    "expect",
];

/// The most headers a deployment names, and the longest of them.
///
/// **Provisional**: a provider's, a guardrail's and a gateway's own.
const MOST_HEADERS: (usize, usize) = (16, 2 * 1024);

/// What every request carries besides: whom it is billed to, a guardrail, a gateway's own.
fn headers(entry: &Entry<'_>) -> Result<std::collections::BTreeMap<String, String>> {
    let Some(value) = entry.table.get("headers") else {
        return Ok(std::collections::BTreeMap::new());
    };
    let Some(table) = value.as_table() else {
        return entry.fail("`headers` is a table of names and their values");
    };
    if table.len() > MOST_HEADERS.0 {
        return entry.fail(format!("`headers` names at most {}", MOST_HEADERS.0));
    }
    let mut out = std::collections::BTreeMap::new();
    for (name, value) in table {
        let lower = name.to_ascii_lowercase();
        if NOT_BESIDE.contains(&lower.as_str()) || lower.starts_with("x-amz-") {
            return entry.fail(format!(
                "`headers` may not name `{name}`: who calls is the deployment's credential, and \
                 the rest of a request is oath's"
            ));
        }
        let Some(value) = value.as_str() else {
            return entry.fail(format!("`headers.{name}` is text"));
        };
        if http::HeaderName::from_bytes(lower.as_bytes()).is_err()
            || http::HeaderValue::from_str(value).is_err()
            || value.len() > MOST_HEADERS.1
        {
            return entry.fail(format!("`headers.{name}` is no header a request can carry"));
        }
        // Judged by its name too: a token that looks like nothing is one by what it is called.
        if oath_core::secret::screen(value).is_err()
            || oath_core::secret::screen(&format!("{name}: {value}")).is_err()
        {
            return entry.fail(format!(
                "`headers.{name}` holds a credential, which no file of oath's does: a \
                 deployment's `credential` says who calls"
            ));
        }
        if out.insert(lower, value.to_owned()).is_some() {
            return entry.fail(format!("`headers` names `{name}` twice"));
        }
    }
    Ok(out)
}

/// Whether a call says which person it is for, where its provider has a place for it.
fn identify(entry: &Entry<'_>, provider: ProviderKind) -> Result<bool> {
    let told = entry.flag("identify")?.unwrap_or(false);
    if told && !matches!(provider, ProviderKind::Anthropic | ProviderKind::Openai) {
        return entry.fail("`identify` is Anthropic's and OpenAI's: another is told nobody's name");
    }
    Ok(told)
}

/// The workspace a call is made in, which one address of Anthropic's asks and no other takes.
fn workspace(entry: &Entry<'_>, provider: ProviderKind, endpoint: &str) -> Result<Option<String>> {
    use crate::places::ClaudeAt;
    let named = entry.text("workspace", 128)?;
    let asks = provider == ProviderKind::Anthropic
        && ClaudeAt::of(endpoint) == ClaudeAt::AmazonByAnthropic;
    match (asks, &named) {
        (true, None) => entry.fail(
            "Claude Platform on AWS is asked in a `workspace`, whose id begins `wrkspc_`: its \
             page in Amazon's console shows it",
        ),
        (false, Some(_)) => entry.fail(
            "`workspace` is for Claude Platform on AWS: elsewhere a key or a federation is one \
             workspace's",
        ),
        (true, Some(id))
            if !id.strip_prefix("wrkspc_").is_some_and(|rest| {
                !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_alphanumeric())
            }) =>
        {
            entry.fail("a `workspace`'s id begins `wrkspc_`")
        }
        _ => Ok(named),
    }
}

/// `serving`, judged by where `endpoint` is: a setting the place it runs at does not apply is
/// refused, and says what does there.
fn at_its_place(
    entry: &Entry<'_>,
    provider: ProviderKind,
    endpoint: &str,
    serving: crate::serving::Serving,
) -> Result<crate::serving::Serving> {
    use crate::places::{ClaudeAt, Cloud};
    if provider != ProviderKind::Anthropic {
        return Ok(serving);
    }
    let at = ClaudeAt::of(endpoint);
    if serving.geo.is_some() && !at.runs_where_told() {
        return entry.fail(match crate::places::cloud(endpoint) {
            Some(Cloud::Amazon(_)) => {
                "`inference_geo` says nothing to Amazon: the model's name says where it runs, \
                 `us.anthropic...` for the United States, `global.` for anywhere"
            }
            Some(Cloud::Azure) => {
                "`inference_geo` says nothing to Microsoft: a deployment there of the type `US \
                 Data Zone Standard` keeps its calls in the United States"
            }
            _ => {
                "`inference_geo` says nothing to Google: the endpoint's host and its \
                 `locations/` say where it runs, `us` for the United States"
            }
        });
    }
    if serving.speed.is_some_and(|speed| speed != Speed::Standard) && !at.hurries() {
        return entry.fail(match at {
            ClaudeAt::Foundry => {
                "Microsoft's page has `speed` left out: a deployment there of a model whose name \
                 ends in `-fast` is the faster one, and is named by `provider_model`"
            }
            _ => "Amazon serves Claude at one speed",
        });
    }
    Ok(serving)
}

/// What the host sets of a request itself, which `request` may not.
const THE_HOSTS: &[&str] = &[
    "model",
    "messages",
    "tools",
    "tool_choice",
    "parallel_tool_calls",
    "functions",
    "function_call",
    "stream",
    "stream_options",
    "max_tokens",
    "max_completion_tokens",
    "response_format",
    "reasoning_effort",
    "n",
    "input",
    "instructions",
    "max_output_tokens",
    "store",
    "background",
    "conversation",
    "previous_response_id",
];

/// What it sets besides of a request to a server's Responses API.
const THE_HOSTS_RESPONSES: &[&str] = &["reasoning", "text", "include"];

/// The most a deployment's `request` may hold, as JSON.
///
/// **Provisional**: a template's switches and a sampler's settings, and no prompt.
const MOST_REQUEST: usize = 8 * 1024;

/// The fields every request to a compatible server carries, as its person wrote them: a
/// sampler's settings, a template's switches.
fn request(
    entry: &Entry<'_>,
    provider: ProviderKind,
) -> Result<serde_json::Map<String, serde_json::Value>> {
    let Some(value) = entry.table.get("request") else {
        return Ok(serde_json::Map::new());
    };
    if provider != ProviderKind::OpenaiCompatible {
        return entry.fail(
            "`request` is a compatible server's: what Anthropic, OpenAI and Google take has \
             settings of its own",
        );
    }
    let fields = match serde_json::to_value(value) {
        Ok(serde_json::Value::Object(fields)) => fields,
        _ => return entry.fail("`request` is a table of fields and their values"),
    };
    let responses = entry
        .table
        .get("endpoint")
        .and_then(toml::Value::as_str)
        .is_some_and(|endpoint| endpoint.ends_with("/responses"));
    if let Some(set) = fields.keys().find(|key| {
        THE_HOSTS.contains(&key.as_str())
            || responses && THE_HOSTS_RESPONSES.contains(&key.as_str())
    }) {
        return entry.fail(format!(
            "`request` may not set `{set}`, which oath sets itself"
        ));
    }
    if serde_json::to_string(&fields).is_ok_and(|text| text.len() > MOST_REQUEST) {
        return entry.fail(format!("`request` is more than {MOST_REQUEST} bytes"));
    }
    Ok(fields)
}

/// Whether `provider` serves a call of `model` that can wait at half the price at `endpoint`: where that is its own, and the
/// catalog says so of the model.
fn waits_for_less(provider: ProviderKind, endpoint: &str, model: &str) -> bool {
    let own = match provider {
        ProviderKind::Openai => "https://api.openai.com/",
        ProviderKind::Google => "https://generativelanguage.googleapis.com/",
        _ => return false,
    };
    endpoint.starts_with(own)
        && crate::known_models::find(provider, model).is_some_and(|known| known.flex)
}

/// How a deployment asks to be served: each setting refused where its provider has none
/// such, so that none is written that does nothing.
fn serving(entry: &Entry<'_>, provider: ProviderKind) -> Result<crate::serving::Serving> {
    use crate::serving::{InferenceGeo, ReasoningMode, Serving, Verbosity};
    use ProviderKind as P;
    fn one_of<T: Copy>(
        entry: &Entry<'_>,
        key: &str,
        names: &[(&'static str, T)],
        whose: std::result::Result<(), &str>,
    ) -> Result<Option<T>> {
        let Some(named) = entry.text(key, 16)? else {
            return Ok(None);
        };
        if let Err(whose) = whose {
            return entry.fail(format!("`{key}` is {whose}"));
        }
        match names.iter().find(|(name, _)| *name == named) {
            Some((_, value)) => Ok(Some(*value)),
            None => {
                let names: Vec<String> = names
                    .iter()
                    .map(|(name, _)| format!("\"{name}\""))
                    .collect();
                entry.fail(format!("`{key}` is one of {}", names.join(", ")))
            }
        }
    }
    let faster = if provider == P::Openai { 3 } else { 2 };
    let speeds: Vec<_> = Speed::ALL[..faster]
        .iter()
        .map(|speed| (speed.word(), *speed))
        .collect();
    Ok(Serving {
        flex: false,
        speed: one_of(
            entry,
            "speed",
            &speeds,
            if matches!(provider, P::OpenaiCompatible | P::Scripted) {
                Err("Anthropic's, OpenAI's and Google's: another server has one speed")
            } else {
                Ok(())
            },
        )?,
        geo: one_of(
            entry,
            "inference_geo",
            &InferenceGeo::NAMES,
            match provider {
                P::Anthropic => Ok(()),
                P::Openai => Err("Anthropic's: OpenAI keeps work to a region by its `endpoint`"),
                _ => Err("Anthropic's: where another server runs is its `endpoint`"),
            },
        )?,
        verbosity: one_of(
            entry,
            "verbosity",
            &Verbosity::NAMES,
            if provider == P::Openai {
                Ok(())
            } else {
                Err("OpenAI's: ask another model for fewer words in words")
            },
        )?,
        mode: one_of(
            entry,
            "reasoning_mode",
            &ReasoningMode::NAMES,
            if provider == P::Openai {
                Ok(())
            } else {
                Err("OpenAI's: another model works harder at a higher `:reasoning`")
            },
        )?,
    })
}

fn deployment(name: &str, table: &toml::Table) -> Result<DeploymentDeclaration> {
    let entry = Entry::new("deployment", name, table, DEPLOYMENT_KEYS)?;
    let model = entry.required_text("model", 64)?;
    if !valid_catalog_name(&model) {
        return entry.fail("`model` names a model by its configured name");
    }
    let Some(provider) = ProviderKind::from_config_name(&entry.required_text("provider", 32)?)
    else {
        return entry
            .fail("`provider` is anthropic, openai, google, openai_compatible or scripted");
    };
    let local_network = entry.flag("local_network")?.unwrap_or(false);
    let credential = entry.text("credential", 64)?;
    if credential
        .as_deref()
        .is_some_and(|c| !oath_core::extension::valid_skill_name(c))
    {
        return entry.fail("`credential` names a binding in credentials.toml");
    }
    let (provider_model, endpoint, script) = if provider == ProviderKind::Scripted {
        for key in ["provider_model", "endpoint", "credential", "local_network"] {
            if table.contains_key(key) {
                return entry.fail(format!(
                    "a scripted deployment sends nothing anywhere and has no `{key}`"
                ));
            }
        }
        let Some(script) = entry.text("script", 4096)?.map(PathBuf::from) else {
            return entry.fail("a scripted deployment names its `script`");
        };
        if !script.is_absolute() {
            return entry.fail("`script` is an absolute path");
        }
        (String::new(), "in-process".to_owned(), Some(script))
    } else {
        if table.contains_key("script") {
            return entry.fail("only a scripted deployment has a `script`");
        }
        let endpoint = match (entry.text("endpoint", 2048)?, provider) {
            (Some(endpoint), _) => endpoint,
            (None, ProviderKind::Anthropic) => crate::anthropic::DEFAULT_ENDPOINT.to_owned(),
            (None, ProviderKind::Openai) => crate::openai::DEFAULT_ENDPOINT.to_owned(),
            (None, ProviderKind::Google) => crate::google::DEFAULT_ENDPOINT.to_owned(),
            (None, _) => return entry.fail("`endpoint` is required"),
        };
        check_endpoint(&entry, &endpoint, provider, local_network)?;
        if credential.is_none() && provider != ProviderKind::OpenaiCompatible {
            return entry.fail(format!(
                "a deployment of {} names its `credential`",
                provider.config_name()
            ));
        }
        (entry.required_text("provider_model", 256)?, endpoint, None)
    };
    let serving = at_its_place(&entry, provider, &endpoint, serving(&entry, provider)?)?;
    let serving = crate::serving::Serving {
        flex: serving.speed.is_none() && waits_for_less(provider, &endpoint, &provider_model),
        ..serving
    };
    let workspace = workspace(&entry, provider, &endpoint)?;
    let policy_tags = entry.names::<PolicyTag>("policy_tags")?.unwrap_or_default();
    if policy_tags.iter().any(|t| t.is_location()) {
        return entry.fail(
            "LOCAL, LAN and CLOUD come from the address a deployment is reached at, \
             and are never declared",
        );
    }
    let workloads = entry
        .names::<WorkloadClass>("workloads")?
        .unwrap_or_default();
    if workloads.contains(&WorkloadClass::Embedding) {
        return entry.fail("an embedding source is configured apart, and is not routed");
    }
    let slots = entry
        .positive("slots", u64::from(MAX_SLOTS))?
        .map(|n| u32::try_from(n).expect("bounded by MAX_SLOTS"));
    Ok(DeploymentDeclaration {
        name: name.to_owned(),
        model,
        provider,
        provider_model,
        endpoint,
        credential,
        script,
        region: entry.text("region", 64)?,
        service_tier: entry.text("service_tier", 64)?,
        context_limit: entry.positive("context_limit", i64::MAX.unsigned_abs())?,
        slots,
        local_network,
        pricing: pricing(&entry)?,
        policy_tags,
        workloads,
        capabilities: entry.capabilities()?,
        timeout: entry
            .positive("timeout_seconds", MAX_TIMEOUT_SECONDS)?
            .map(Duration::from_secs),
        // Bounded as the call's timeout is.
        first_event: entry
            .positive("first_event_seconds", MAX_TIMEOUT_SECONDS)?
            .map(Duration::from_secs),
        stall: entry
            .positive("stall_seconds", MAX_TIMEOUT_SECONDS)?
            .map(Duration::from_secs),
        prompt_cache: match entry.text("prompt_cache", 16)? {
            None => PromptCache::Auto,
            Some(_) if provider == ProviderKind::OpenaiCompatible => {
                return entry.fail(
                    "`prompt_cache` is Anthropic's and OpenAI's: a compatible server keeps what \
                     it keeps",
                );
            }
            Some(_) if provider == ProviderKind::Google => {
                return entry.fail(
                    "`prompt_cache` is Anthropic's and OpenAI's: Google keeps a prompt by itself, \
                     and nothing asks it to for longer",
                );
            }
            Some(named) => {
                let known = PromptCache::NAMES.iter().find(|(name, _)| *name == named);
                match known {
                    Some((_, cache)) => *cache,
                    None => {
                        return entry.fail(
                            "`prompt_cache` is one of \"auto\", \"long\", \"short\" and \"off\"",
                        );
                    }
                }
            }
        },
        serving,
        request: request(&entry, provider)?,
        headers: headers(&entry)?,
        identify: identify(&entry, provider)?,
        workspace,
        connection: match entry.text("connection", 16)?.as_deref() {
            None => Connection::Auto,
            Some(_) if provider != ProviderKind::Openai => {
                return entry.fail(
                    "`connection` is an OpenAI deployment's: no other provider takes a turn's \
                     calls over one connection",
                );
            }
            Some(named) => {
                let known = Connection::NAMES.iter().find(|(name, _)| *name == named);
                match known {
                    Some((_, connection)) => *connection,
                    None => {
                        return entry
                            .fail("`connection` is one of \"auto\", \"websocket\" and \"http\"");
                    }
                }
            }
        },
        thinking_shown: match entry.text("thinking_shown", 16)?.as_deref() {
            None => ThinkingShown::Auto,
            Some(_) if provider == ProviderKind::OpenaiCompatible => {
                return entry.fail(
                    "`thinking_shown` is Anthropic's and OpenAI's: a compatible server sends what \
                     it sends, which `:thinking` hides",
                );
            }
            Some("titles" | "updates") if provider == ProviderKind::Google => {
                return entry.fail(
                    "Google gives summaries of a model's thinking alone: `thinking_shown` is \
                     \"auto\", \"summaries\" or \"off\" for it",
                );
            }
            Some("titles" | "updates") if provider == ProviderKind::Openai => {
                return entry.fail(
                    "OpenAI gives summaries of a model's thinking alone, and what a model writes \
                     for you as it works unasked: `thinking_shown` is \"auto\", \"summaries\" or \
                     \"off\" for it",
                );
            }
            Some(named) => {
                let known = ThinkingShown::NAMES.iter().find(|(name, _)| *name == named);
                match known {
                    Some((_, shown)) => *shown,
                    None => {
                        return entry.fail(
                            "`thinking_shown` is one of \"auto\", \"updates\", \"titles\", \
                             \"summaries\" and \"off\"",
                        );
                    }
                }
            }
        },
        digest: digest(table),
    })
}

/// HTTPS anywhere, or plain HTTP to a loopback address, as the transport
/// has it; or, `local_network`, which only a compatible deployment takes, HTTPS
/// or plain HTTP to this host's network, an address named off it refused here
/// and a name confined to it at connection.
fn check_endpoint(
    entry: &Entry<'_>,
    endpoint: &str,
    provider: ProviderKind,
    local_network: bool,
) -> Result<()> {
    if local_network && provider != ProviderKind::OpenaiCompatible {
        return entry.fail(
            "only a deployment of openai_compatible, a server on this host's network, takes \
             `local_network`",
        );
    }
    let reach = if local_network {
        crate::http::Reach::ThisNetwork { plain_http: true }
    } else {
        crate::http::Reach::Anywhere
    };
    let claude = provider == ProviderKind::Anthropic;
    if matches!(provider, ProviderKind::Anthropic | ProviderKind::Google)
        && let Err(why) = crate::places::check(endpoint, claude)
    {
        return entry.fail(format!("`endpoint` {why}"));
    }
    match crate::http::check_reach(endpoint, reach) {
        Ok(uri) if uri.host().is_some() => Ok(()),
        Ok(_) => entry.fail("`endpoint` names a host"),
        Err(_) if local_network => entry
            .fail("`endpoint` with `local_network` is an HTTP or HTTPS URL on this host's network"),
        Err(_) => entry.fail(
            "`endpoint` is an HTTPS URL, or plain HTTP to a loopback address, or to this \
             host's network with `local_network`",
        ),
    }
}

fn pricing(entry: &Entry<'_>) -> Result<Option<DeclaredPricing>> {
    let Some(value) = entry.table.get("pricing") else {
        return Ok(None);
    };
    let Some(table) = value.as_table() else {
        return entry.fail("`pricing` is a table of prices per million tokens");
    };
    match read_pricing(table) {
        Ok(pricing) => Ok(Some(pricing)),
        Err(why) => entry.fail(why),
    }
}

/// What a price's date that is none is refused as.
const DATED: &str = "`pricing.effective_from` is a date";

/// A `pricing` table read, in a deployment's entry or in the catalog of
/// well-known models.
///
/// # Errors
///
/// Returns why it is none: a key that is not a price's, a price out of range,
/// one required and not given, or a date that is not one.
pub fn read_pricing(table: &toml::Table) -> std::result::Result<DeclaredPricing, String> {
    if table.keys().any(|k| !PRICING_KEYS.contains(&k.as_str())) {
        return Err(
            "`pricing` names `input`, `output`, `cached_input`, `cache_write`, \
             `lasting_cache_write`, `reasoning`, `effective_from`, and for a long prompt \
             `long_over`, `long_input`, `long_output`, `long_cached_input`, `long_cache_write` \
             and `long_lasting_cache_write`, or `minute`, of sound, only"
                .to_owned(),
        );
    }
    let price = |key: &str| -> std::result::Result<Option<u64>, String> {
        let Some(value) = table.get(key) else {
            return Ok(None);
        };
        let units = match value {
            toml::Value::Integer(n) => i64_to_f64(*n),
            toml::Value::Float(f) => *f,
            _ => f64::NAN,
        };
        // A million currency units per million tokens is a bound no price
        // reaches, and keeps the micro-units well inside a u64. Provisional:
        // the bound only refuses a mistyped price, so any as generous serves.
        if !(0.0..=1_000_000.0).contains(&units) {
            return Err(format!(
                "`pricing.{key}` is a price per million tokens, from 0 to 1000000"
            ));
        }
        Ok(Some(micros(units)))
    };
    let required = |key: &str| -> std::result::Result<u64, String> {
        price(key)?.ok_or_else(|| format!("`pricing.{key}` is required"))
    };
    // The length a long prompt begins past, in tokens, its own prices beside it.
    let long = match table.get("long_over") {
        None => {
            if let Some(key) = table.keys().find(|key| key.starts_with("long_")) {
                return Err(format!(
                    "`pricing.{key}` is the price of a prompt longer than `pricing.long_over` \
                     tokens, which is not given"
                ));
            }
            None
        }
        Some(over) => {
            let Some(over_input_tokens) = over
                .as_integer()
                .and_then(|over| u64::try_from(over).ok())
                .filter(|over| *over > 0)
            else {
                return Err("`pricing.long_over` is a whole number of tokens above 0".to_owned());
            };
            Some(LongPricing {
                over_input_tokens,
                input_micros_per_mtok: required("long_input")?,
                output_micros_per_mtok: required("long_output")?,
                cached_input_micros_per_mtok: price("long_cached_input")?,
                cache_write_micros_per_mtok: price("long_cache_write")?,
                lasting_cache_write_micros_per_mtok: price("long_lasting_cache_write")?,
            })
        }
    };
    let sound_minute_micros = price("minute")?;
    // What is asked for by the minute asks for no token unless it says so.
    let by_the_token = |key: &str| {
        if sound_minute_micros.is_some() {
            price(key).map(Option::unwrap_or_default)
        } else {
            required(key)
        }
    };
    let effective_from = match table.get("effective_from") {
        None => None,
        Some(toml::Value::Datetime(when)) => Some(timestamp(when).ok_or(DATED)?),
        Some(_) => return Err(DATED.to_owned()),
    };
    Ok(DeclaredPricing {
        effective_from,
        input_micros_per_mtok: by_the_token("input")?,
        output_micros_per_mtok: by_the_token("output")?,
        cached_input_micros_per_mtok: price("cached_input")?,
        cache_write_micros_per_mtok: price("cache_write")?,
        lasting_cache_write_micros_per_mtok: price("lasting_cache_write")?,
        reasoning_micros_per_mtok: price("reasoning")?,
        sound_minute_micros,
        search_thousand_micros: price("search")?,
        long,
    })
}

#[allow(clippy::cast_precision_loss)]
fn i64_to_f64(n: i64) -> f64 {
    // Exact for every price the range check admits.
    n as f64
}

#[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
fn micros(units: f64) -> u64 {
    // In range by the caller's check, so neither truncation nor sign is lost.
    (units * 1_000_000.0).round() as u64
}

/// A TOML date, or date and time, as a timestamp: a date alone is its
/// midnight in UTC, and a time without an offset is UTC.
fn timestamp(when: &toml::value::Datetime) -> Option<Timestamp> {
    let date = when.date?;
    let time = when.time.unwrap_or(toml::value::Time {
        hour: 0,
        minute: 0,
        second: 0,
        nanosecond: 0,
    });
    let offset = match when.offset {
        None | Some(toml::value::Offset::Z) => "Z".to_owned(),
        Some(toml::value::Offset::Custom { minutes }) => {
            let sign = if minutes < 0 { '-' } else { '+' };
            let minutes = minutes.unsigned_abs();
            format!("{sign}{:02}:{:02}", minutes / 60, minutes % 60)
        }
    };
    let text = format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}{offset}",
        date.year, date.month, date.day, time.hour, time.minute, time.second
    );
    Timestamp::parse_rfc3339(&text).ok()
}

/// A closed vocabulary's member by its durable name.
fn vocabulary<T: serde::de::DeserializeOwned>(name: &str) -> Option<T> {
    serde_json::from_value(serde_json::Value::String(name.to_owned())).ok()
}

/// An entry's digest, over its parsed form so that formatting and comments
/// do not change it. The TOML table's keys are ordered, so equal entries
/// digest equally.
fn digest(table: &toml::Table) -> String {
    let canonical = serde_json::to_vec(table).expect("a TOML table serializes");
    ContentDigest::new(
        DigestAlgorithm::Blake3,
        blake3::hash(&canonical).as_bytes().to_vec(),
    )
    .expect("a BLAKE3 hash is 32 bytes")
    .to_string()
}

fn shown_name(name: &str) -> &str {
    if valid_catalog_name(name) {
        name
    } else {
        "<entry>"
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const FILE: &str = r#"
schema_version = 1

[models.sonnet]
family = "claude"
version = "4.5"
context_limit = 200000
output_limit = 64000
modalities = ["TEXT", "IMAGE"]
tools = true
reasoning = ["OFF", "LOW"]
quality = { AGENT_FOREGROUND = 90, VERIFICATION = 70 }

[deployments.sonnet-direct]
model = "sonnet"
provider = "anthropic"
provider_model = "claude-sonnet-4-5"
credential = "anthropic"
policy_tags = ["NO_EXTERNAL_RETENTION"]
workloads = ["AGENT_FOREGROUND", "MEMORY_EXTRACTION"]
pricing = { input = 3.0, output = 15, cached_input = 0.3, effective_from = 2026-01-01 }
slots = 2
timeout_seconds = 120
"#;

    fn with(extra_model: &str, extra_deployment: &str) -> String {
        FILE.replace(
            "[deployments.sonnet-direct]",
            &format!("{extra_model}\n[deployments.sonnet-direct]\n{extra_deployment}"),
        )
    }

    // What goes beside every request is a person's to say, but for who is calling and what the
    // host sets; and no credential is ever written there.
    #[test]
    fn headers_say_nothing_of_who_calls() {
        let one = |headers: &str| read(&with("", &format!("headers = {headers}\n")));
        let declared =
            one("{ OpenAI-Project = \"proj_1\", X-Amzn-Bedrock-Service-Tier = \"flex\" }").unwrap();
        let sent = &declared.deployments[0].headers;
        assert_eq!(sent["openai-project"], "proj_1");
        assert_eq!(sent["x-amzn-bedrock-service-tier"], "flex");
        for (wrong, why) in [
            ("{ Authorization = \"Bearer x\" }", "who calls"),
            ("{ x-amz-date = \"1\" }", "who calls"),
            (
                "{ x = \"sk-ant-api03-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\" }",
                "credential",
            ),
            // Looking like nothing, it is one by what it is called.
            (
                "{ CF-Access-Client-Secret = \"9f86d081884c7d659a2feaa0c55ad015a3bf4f1b\" }",
                "credential",
            ),
            (
                "{ X-Gateway-Token = \"q7Rz2MxK4bWn8T3pLs9VyA\" }",
                "credential",
            ),
            ("{ \"a b\" = \"1\" }", "no header"),
            ("{ x = 1 }", "is text"),
        ] {
            let refused = one(wrong).unwrap_err().to_string();
            assert!(refused.contains(why), "{wrong}: {refused}");
        }
    }

    // Where a call may run is never quietly dropped: a place that does not apply the setting
    // refuses it and says what does; and an address is written as its cloud writes it.
    #[test]
    fn a_setting_a_place_does_not_apply_is_refused_there() {
        let at = |endpoint: &str, also: &str| {
            read(&with("", &format!("endpoint = \"{endpoint}\"\n{also}\n")))
        };
        let amazon = "https://bedrock-runtime.us-west-2.amazonaws.com/model";
        assert!(at(amazon, "").is_ok());
        let refused = at(amazon, "inference_geo = \"us\"")
            .unwrap_err()
            .to_string();
        assert!(refused.contains("us.anthropic"), "{refused}");
        let foundry = "https://mine.services.ai.azure.com/anthropic/v1/messages";
        for (endpoint, also, why) in [
            (foundry, "inference_geo = \"us\"", "Data Zone Standard"),
            (foundry, "speed = \"fast\"", "`-fast`"),
            (amazon, "speed = \"fast\"", "one speed"),
        ] {
            let refused = at(endpoint, also).unwrap_err().to_string();
            assert!(refused.contains(why), "{refused}");
        }
        let google = "https://aiplatform.googleapis.com/v1/projects/p/locations/global/\
                      publishers/anthropic/models";
        let refused = at(google, "inference_geo = \"us\"")
            .unwrap_err()
            .to_string();
        assert!(refused.contains("locations/"), "{refused}");
        let refused = at(&google.replace("global", "us"), "")
            .unwrap_err()
            .to_string();
        assert!(refused.contains("locations/global"), "{refused}");
        let platform = "https://aws-external-anthropic.us-west-2.api.aws/v1/messages";
        let refused = at(platform, "").unwrap_err().to_string();
        assert!(refused.contains("wrkspc_"), "{refused}");
        assert!(at(platform, "workspace = \"wrkspc_01\"").is_ok());
        assert!(at(amazon, "workspace = \"wrkspc_01\"").is_err());
    }

    // What a server of a person's own needs of a request is theirs to give, but for what the
    // host sets itself; a provider with settings of its own takes none.
    #[test]
    fn a_compatible_servers_requests_carry_what_its_person_gives() {
        let file = |request: &str| {
            format!(
                "schema_version = 1\n[models.m]\nfamily = \"m\"\nversion = \"1\"\n\
                 context_limit = 8192\noutput_limit = 1024\n[deployments.box]\nmodel = \"m\"\n\
                 provider = \"openai_compatible\"\nprovider_model = \"m\"\n\
                 endpoint = \"http://127.0.0.1:1/v1/chat/completions\"\n{request}\n"
            )
        };
        let read_it = |request: &str| read(&file(request));
        let declared = read_it(
            "[deployments.box.request]\ntemperature = 0.6\ntop_k = 20\n\
             chat_template_kwargs = { enable_thinking = false }",
        )
        .unwrap();
        assert_eq!(
            serde_json::Value::Object(declared.deployments[0].request.clone()),
            serde_json::json!({ "temperature": 0.6, "top_k": 20,
                                "chat_template_kwargs": { "enable_thinking": false } })
        );
        let refused = read_it("request = { messages = [] }")
            .unwrap_err()
            .to_string();
        assert!(refused.contains("may not set `messages`"), "{refused}");
        let theirs = read(&with("", "request = { top_k = 1 }\n"))
            .unwrap_err()
            .to_string();
        assert!(theirs.contains("compatible server's"), "{theirs}");
    }

    // How a deployment is served is said in its provider's words alone, and what its
    // provider has none of is refused rather than written to do nothing.
    #[test]
    fn how_a_deployment_is_served_is_its_providers_to_offer() {
        use crate::serving::{InferenceGeo, Serving};
        let read_with = |line: &str| read(&with("", line));
        let claude = read_with("speed = \"fast\"\ninference_geo = \"us\"\n").unwrap();
        assert_eq!(
            claude.deployments[0].serving,
            Serving {
                speed: Some(Speed::Fast),
                geo: Some(InferenceGeo::Us),
                ..Serving::default()
            }
        );
        for (line, why) in [
            ("speed = \"ultrafast\"\n", "\"standard\", \"fast\""),
            ("verbosity = \"low\"\n", "OpenAI's"),
            ("reasoning_mode = \"pro\"\n", "OpenAI's"),
            ("inference_geo = \"eu\"\n", "\"global\", \"us\""),
        ] {
            let refused = read_with(line).unwrap_err().to_string();
            assert!(refused.contains(why), "{refused}");
        }
    }

    // A call that can wait is asked for at half the price where the catalog says that the model has it, at its provider's own
    // address, and where the person named no speed.
    #[test]
    fn what_can_wait_is_served_for_less_where_its_provider_says_so_and_nobody_else() {
        let of = |provider: &str, model: &str, endpoint: &str, more: &str| {
            let file = format!(
                "schema_version = 1\n[models.m]\nfamily = \"m\"\nversion = \"1\"\ncontext_limit = 8192\n\
                 output_limit = 1024\n[deployments.d]\nmodel = \"m\"\nprovider = \"{provider}\"\n\
                 provider_model = \"{model}\"\nendpoint = \"{endpoint}\"\ncredential = \"k\"\n{more}"
            );
            read(&file).unwrap().deployments[0].serving.flex
        };
        let openai = "https://api.openai.com/v1/responses";
        let google = "https://generativelanguage.googleapis.com/v1beta/interactions";
        assert!(of("openai", "gpt-6.1-terra", openai, ""));
        assert!(of("google", "gemini-4-neon", google, ""));
        assert!(!of("openai", "gpt-6.2-sol", openai, ""), "it has none");
        assert!(
            !of("openai", "gpt-7-of-tomorrow", openai, ""),
            "nobody knows"
        );
        assert!(!of(
            "openai",
            "gpt-6.1-terra",
            openai,
            "speed = \"standard\"\n"
        ));
        let gateway = "https://gateway.example/v1/responses";
        assert!(!of("openai", "gpt-6.1-terra", gateway, ""));
    }

    // How long a provider is asked to keep a prompt is one of four words, for the
    // providers that take one.
    #[test]
    fn a_deployments_prompt_cache_is_one_of_its_four_words() {
        let read_with = |line: &str| read(&with("", line));
        assert_eq!(
            read(FILE).unwrap().deployments[0].prompt_cache,
            PromptCache::Auto
        );
        for (name, cache) in PromptCache::NAMES {
            let declared = read_with(&format!("prompt_cache = \"{name}\"\n")).unwrap();
            assert_eq!(declared.deployments[0].prompt_cache, cache);
        }
        let refused = read_with("prompt_cache = \"hour\"\n").unwrap_err();
        assert!(refused.to_string().contains("\"off\""), "{refused}");
        assert!(PromptCache::Auto.lasts(true, true) && !PromptCache::Auto.lasts(true, false));
        assert!(!PromptCache::Auto.lasts(false, true));
        assert!(!PromptCache::Off.marks());
    }

    // How a turn's calls are made is one of three words, and an OpenAI
    // deployment's alone.
    #[test]
    fn how_a_turns_calls_are_made_is_an_openai_deployments_to_say() {
        let refused = read(&with("", "connection = \"http\"\n")).unwrap_err();
        assert!(
            refused.to_string().contains("OpenAI deployment's"),
            "{refused}"
        );
        let read_with = |line: &str| {
            read(&with("", line).replace("provider = \"anthropic\"", "provider = \"openai\""))
        };
        assert_eq!(
            read_with("").unwrap().deployments[0].connection,
            Connection::Auto
        );
        for (name, connection) in Connection::NAMES {
            let declared = read_with(&format!("connection = \"{name}\"\n")).unwrap();
            assert_eq!(declared.deployments[0].connection, connection);
        }
        let refused = read_with("connection = \"carrier pigeon\"\n").unwrap_err();
        assert!(refused.to_string().contains("\"websocket\""), "{refused}");
    }

    // What a provider is asked to show of a model as it works is one of five
    // words, and only what that provider gives.
    #[test]
    fn a_deployment_shows_of_its_models_thinking_what_its_provider_gives() {
        let read_with = |line: &str| read(&with("", line));
        assert_eq!(
            read(FILE).unwrap().deployments[0].thinking_shown,
            ThinkingShown::Auto
        );
        for (name, shown) in ThinkingShown::NAMES {
            let declared = read_with(&format!("thinking_shown = \"{name}\"\n")).unwrap();
            assert_eq!(declared.deployments[0].thinking_shown, shown);
        }
        let refused = read_with("thinking_shown = \"raw\"\n").unwrap_err();
        assert!(refused.to_string().contains("\"summaries\""), "{refused}");
    }

    // A long prompt's prices are read beside the others and need the length they
    // begin past; and what a file gives is written back as it gave it.
    #[test]
    fn a_long_prompts_prices_need_the_length_they_begin_past() {
        let read = |text: &str| {
            let table: toml::Table = toml::from_str(text).unwrap();
            super::read_pricing(&table)
        };
        let text = "input = 0.1\noutput = 0.5\nlong_over = 100000\nlong_input = 0.5\n\
                    long_output = 2.5\nlong_cached_input = 0.05";
        let priced = read(text).unwrap();
        assert_eq!(
            priced.long,
            Some(LongPricing {
                over_input_tokens: 100_000,
                input_micros_per_mtok: 500_000,
                output_micros_per_mtok: 2_500_000,
                cached_input_micros_per_mtok: Some(50_000),
                cache_write_micros_per_mtok: None,
                lasting_cache_write_micros_per_mtok: None,
            })
        );
        assert_eq!(priced.dearest_input_micros_per_mtok(), 500_000);
        assert_eq!(priced.dearest_output_micros_per_mtok(), 2_500_000);
        let written = crate::discovery::pricing_toml(&priced);
        assert_eq!(
            written,
            "{ input = 0.1, output = 0.5, long_input = 0.5, long_output = 2.5, \
             long_cached_input = 0.05, long_over = 100000 }"
        );
        let again: toml::Table = toml::from_str(&format!("pricing = {written}")).unwrap();
        assert_eq!(
            super::read_pricing(again["pricing"].as_table().unwrap()).unwrap(),
            priced
        );
        for (wrong, says) in [
            ("input = 1\noutput = 2\nlong_input = 2", "long_over"),
            (
                "input = 1\noutput = 2\nlong_over = 5",
                "`pricing.long_input` is required",
            ),
            (
                "input = 1\noutput = 2\nlong_over = 0\nlong_input = 2\nlong_output = 3",
                "whole number of tokens",
            ),
        ] {
            let refused = read(wrong).unwrap_err();
            assert!(refused.contains(says), "{wrong}: {refused}");
        }
    }

    // A stream's two bounds are a deployment's to set, each bounded as its
    // timeout is, and absent where it sets none.
    #[test]
    fn a_deployments_stream_bounds_are_read_and_bounded_like_its_timeout() {
        let declared = read(&with("", "first_event_seconds = 30\nstall_seconds = 900\n")).unwrap();
        let deployment = &declared.deployments[0];
        assert_eq!(deployment.first_event, Some(Duration::from_secs(30)));
        assert_eq!(deployment.stall, Some(Duration::from_secs(900)));
        let plain = read(FILE).unwrap();
        assert_eq!(plain.deployments[0].first_event, None);
        assert_eq!(plain.deployments[0].stall, None);
        for (key, value) in [
            ("first_event_seconds", "0"),
            ("stall_seconds", "0"),
            ("first_event_seconds", "86401"),
            ("stall_seconds", "86401"),
            ("stall_seconds", "\"60\""),
        ] {
            let refused = read(&with("", &format!("{key} = {value}\n"))).unwrap_err();
            assert!(
                refused
                    .to_string()
                    .contains(&format!("`{key}` is a whole number from 1 to 86400")),
                "{key} = {value}: {refused}"
            );
        }
    }

    // A model and a deployment, every field read.
    #[test]
    fn a_model_and_its_deployment_are_read_whole() {
        let declared = read(FILE).unwrap();
        let model = &declared.models[0];
        assert_eq!(model.name, "sonnet");
        assert_eq!(model.modalities, [Modality::Text, Modality::Image]);
        assert_eq!(model.lifecycle, ModelLifecycle::Active);
        assert_eq!(model.capabilities.tools, Some(true));
        assert_eq!(model.capabilities.structured_output, None);
        assert_eq!(
            model.capabilities.reasoning,
            Some(vec![ReasoningIntensity::Off, ReasoningIntensity::Low])
        );
        assert_eq!(model.quality.len(), 2);
        assert!(model.digest.starts_with("blake3:"));

        let deployment = &declared.deployments[0];
        assert_eq!(deployment.provider, ProviderKind::Anthropic);
        assert_eq!(deployment.provider_model, "claude-sonnet-4-5");
        assert_eq!(deployment.endpoint, crate::anthropic::DEFAULT_ENDPOINT);
        assert_eq!(deployment.credential.as_deref(), Some("anthropic"));
        assert_eq!(deployment.slots, Some(2));
        assert_eq!(deployment.timeout, Some(Duration::from_secs(120)));
        assert_eq!(
            deployment.workloads,
            [
                WorkloadClass::AgentForeground,
                WorkloadClass::MemoryExtraction
            ]
        );
        let pricing = deployment.pricing.as_ref().unwrap();
        assert_eq!(pricing.input_micros_per_mtok, 3_000_000);
        assert_eq!(pricing.output_micros_per_mtok, 15_000_000);
        assert_eq!(pricing.cached_input_micros_per_mtok, Some(300_000));
        assert_eq!(
            pricing.effective_from,
            Some(Timestamp::parse_rfc3339("2026-01-01T00:00:00Z").unwrap())
        );
        check(&declared).unwrap();
    }

    // A model that takes sound alone writes down what is said: its deployment is named for
    // that and nothing else, its provider need say no window, and its price may be asked by
    // the minute; and one named for it hears.
    #[test]
    fn a_model_that_takes_sound_alone_is_named_for_transcription_alone() {
        let file = |modalities: &str, limits: &str, workloads: &str| {
            format!(
                "schema_version = 1\n[models.m]\nfamily = \"f\"\nversion = \"1\"\n\
                 modalities = [{modalities}]\n{limits}[deployments.d]\nmodel = \"m\"\n\
                 provider = \"openai\"\nprovider_model = \"gpt-transcribe\"\n\
                 credential = \"d\"\npricing = {{ minute = 0.0045 }}\n{workloads}"
            )
        };
        let limits = "context_limit = 1000\noutput_limit = 100\n";
        let named = "workloads = [\"TRANSCRIPTION\"]\n";
        let declared = read(&file("\"AUDIO\"", "", named)).unwrap();
        check(&declared).unwrap();
        assert!(declared.models[0].only_hears());
        assert_eq!(declared.models[0].context_limit, HEARING_LIMITS.0);
        let pricing = declared.deployments[0].pricing.clone().unwrap();
        assert_eq!(pricing.sound_minute_micros, Some(4_500));
        assert_eq!(pricing.prices(), [("minute", "0.0045".to_owned())]);
        // One that does more than hear may be named for it too.
        let both = read(&file("\"TEXT\", \"AUDIO\"", limits, named)).unwrap();
        check(&both).unwrap();

        for (modalities, limits, workloads, why) in [
            ("\"AUDIO\"", "", "", "takes sound alone"),
            (
                "\"AUDIO\"",
                "",
                "workloads = [\"TRANSCRIPTION\", \"AGENT_FOREGROUND\"]\n",
                "takes sound alone",
            ),
            ("\"TEXT\"", limits, named, "do not name AUDIO"),
        ] {
            let declared = read(&file(modalities, limits, workloads)).unwrap();
            let refused = check(&declared).unwrap_err().to_string();
            assert!(refused.contains(why), "{refused}");
        }
        assert!(
            read(&file("\"TEXT\"", "", "")).is_err(),
            "its window is not said"
        );
    }

    // What a declaration says it can do becomes its DECLARED claims, and what
    // it does not say is not claimed.
    #[test]
    fn declared_capabilities_become_declared_claims_and_silence_claims_nothing() {
        let model = read(FILE).unwrap().models.remove(0);
        let subject = ClaimSubject::Model {
            model_id: oath_core::ids::ModelId::generate(),
        };
        let claims = model.capabilities.claims(subject, Timestamp::UNIX_EPOCH);
        assert_eq!(
            claims
                .iter()
                .map(|c| (c.capability.as_str(), c.value.clone()))
                .collect::<Vec<_>>(),
            [
                (capability::TOOLS, serde_json::json!(true)),
                (capability::REASONING, serde_json::json!(["OFF", "LOW"])),
            ]
        );
        assert!(
            claims
                .iter()
                .all(|c| c.source == CapabilityClaimSource::Declared && c.test_version.is_none())
        );
    }

    // A model's `image_long_edge` is a whole number from 1 to `MAX_VIEW_SIDE`,
    // its DECLARED claim; 0 and 9,000 are refused at its own line, and a
    // deployment declaring it is refused as any unknown key is.
    #[test]
    fn a_models_image_long_edge_is_claimed_and_refused_at_its_line_past_its_bounds() {
        let text = FILE.replace("tools = true\n", "tools = true\nimage_long_edge = 2576\n");
        let model = read(&text).unwrap().models.remove(0);
        assert_eq!(model.capabilities.image_long_edge, Some(2_576));
        let claims = model.capabilities.claims(
            ClaimSubject::Model {
                model_id: oath_core::ids::ModelId::generate(),
            },
            Timestamp::UNIX_EPOCH,
        );
        assert!(
            claims
                .iter()
                .any(|c| c.capability == capability::IMAGE_LONG_EDGE
                    && c.value == serde_json::json!(2_576))
        );
        let at_most = FILE.replace("tools = true\n", "tools = true\nimage_long_edge = 8000\n");
        assert!(read(&at_most).is_ok());
        for wrong in ["0", "9000", "-1", "\"2576\""] {
            let text = FILE.replace(
                "tools = true\n",
                &format!("tools = true\nimage_long_edge = {wrong}\n"),
            );
            let error = read(&text).unwrap_err();
            let fault = error.fault();
            assert_eq!(
                fault.key.to_string(),
                "models.sonnet.image_long_edge",
                "{wrong}"
            );
            let span = oath_core::config_error::locate(&text, &fault.key).unwrap();
            assert!(
                text[span].starts_with("image_long_edge"),
                "{wrong}: refused at its own line"
            );
        }
        let on_a_deployment = with("", "image_long_edge = 2576\n");
        assert!(
            read(&on_a_deployment)
                .unwrap_err()
                .to_string()
                .contains("unknown key \"image_long_edge\"")
        );
    }

    // A key this build does not read refuses the file rather than being
    // ignored, and a refusal never echoes what may be a value.
    #[test]
    fn an_unknown_key_refuses_the_file_without_echoing_a_value() {
        let unknown = with("", "max_tokens = 3\n");
        assert!(
            read(&unknown)
                .unwrap_err()
                .to_string()
                .contains("unknown key \"max_tokens\"")
        );
        let secret = format!("{}{}", "sk-ant-", "x".repeat(24));
        let pasted = with("", &format!("\"{secret}\" = 1\n"));
        let error = read(&pasted).unwrap_err().to_string();
        assert!(!error.contains(&secret), "{error}");
        let routing = format!("{FILE}\n[routing]\npreset = \"x\"\n");
        assert!(read(&routing).is_err());
        let unknown = format!("{FILE}\n[routing]\nquota_weight = 3\n");
        assert!(read(&unknown).is_err());
    }

    // A live deployment names its credential, which the file only names; the
    // scripted model names none and sends nothing.
    #[test]
    fn a_live_deployment_names_its_credential_and_a_scripted_one_its_script() {
        let without = FILE.replace("credential = \"anthropic\"\n", "");
        assert!(read(&without).is_err());
        let scripted = r#"
schema_version = 1
[models.fake]
family = "scripted"
version = "1"
context_limit = 1000
output_limit = 100
[deployments.fake]
model = "fake"
provider = "scripted"
script = "/tmp/turns.json"
"#;
        let declared = read(scripted).unwrap();
        assert_eq!(declared.deployments[0].endpoint, "in-process");
        assert_eq!(declared.deployments[0].provider_model, "");
        let relative = scripted.replace("/tmp/turns.json", "turns.json");
        assert!(read(&relative).is_err());
        let with_endpoint = format!("{scripted}endpoint = \"https://x.example\"\n");
        assert!(read(&with_endpoint).is_err());
    }

    // HTTPS, or plain HTTP to loopback only; the LAN flag arrives with the
    // compatible adapter.
    #[test]
    fn an_endpoint_is_https_or_plain_http_to_loopback() {
        for (endpoint, ok) in [
            ("https://api.example/v1/messages", true),
            ("http://127.0.0.1:8080/v1/messages", true),
            ("http://[::1]:8080/v1/messages", true),
            ("http://localhost:8080/v1/messages", true),
            ("http://192.168.1.20:8000/v1", false),
            ("ftp://api.example", false),
            ("not a url", false),
        ] {
            let text = with("", &format!("endpoint = \"{endpoint}\"\n"));
            assert_eq!(read(&text).is_ok(), ok, "{endpoint}");
        }
        // The flag is a compatible deployment's, on this host's network.
        let lan = with(
            "",
            "endpoint = \"http://192.168.1.20:8000/v1\"\nlocal_network = true\n",
        );
        assert!(read(&lan).is_err(), "not on a deployment of anthropic");
        let compatible = |endpoint: &str| {
            format!(
                "schema_version = 1\n[models.qwen]\nfamily = \"qwen\"\nversion = \"3\"\n\
                 context_limit = 32000\noutput_limit = 4096\n[deployments.box]\nmodel = \"qwen\"\n\
                 provider = \"openai_compatible\"\nprovider_model = \"qwen3\"\n\
                 endpoint = \"{endpoint}\"\nlocal_network = true\n"
            )
        };
        assert!(read(&compatible("http://192.168.1.20:8000/v1")).is_ok());
        assert!(read(&compatible("http://gpu.home.arpa:8000/v1")).is_ok());
        assert!(read(&compatible("http://8.8.8.8:8000/v1")).is_err());
    }

    // Where a deployment is reached is derived, never declared.
    #[test]
    fn a_location_tag_is_never_declared() {
        let text = FILE.replace("[\"NO_EXTERNAL_RETENTION\"]", "[\"LOCAL\"]");
        assert!(read(&text).is_err());
    }

    // Embedding sources are not routed.
    #[test]
    fn an_embedding_workload_is_refused() {
        let text = FILE.replace("\"MEMORY_EXTRACTION\"]", "\"EMBEDDING\"]");
        assert!(read(&text).is_err());
    }

    // A person's entry replaces the system's of that name whole and sorts with
    // the person's; the system's file comes first.
    #[test]
    fn a_persons_entry_replaces_the_systems_whole_and_sorts_with_theirs() {
        let system = read(FILE).unwrap();
        let other = r#"
schema_version = 1
[deployments.aaa-local]
model = "sonnet"
provider = "anthropic"
provider_model = "claude-sonnet-4-5"
credential = "anthropic"
[deployments.sonnet-direct]
model = "sonnet"
provider = "anthropic"
provider_model = "claude-sonnet-4-5-20250929"
credential = "work"
"#;
        let user = read(other).unwrap();
        let merged = merge(system, user).unwrap();
        assert_eq!(
            merged
                .deployments
                .iter()
                .map(|d| d.name.as_str())
                .collect::<Vec<_>>(),
            ["aaa-local", "sonnet-direct"]
        );
        let replaced = &merged.deployments[1];
        assert_eq!(replaced.credential.as_deref(), Some("work"));
        assert_eq!(
            replaced.pricing, None,
            "replaced whole, not merged by field"
        );
        assert_eq!(merged.models.len(), 1);
    }

    // The model that answers after another's refusal is one a file declares, and
    // another than the one that declined.
    #[test]
    fn a_model_named_to_answer_after_a_refusal_is_a_declared_other() {
        let with = |named: &str| {
            let other = "\n[models.other]\nfamily = \"o\"\nversion = \"1\"\n\
                         context_limit = 1000\noutput_limit = 100\n";
            FILE.replace(
                "output_limit = 64000\n",
                &format!("output_limit = 64000\nafter_refusal = \"{named}\"\n"),
            ) + other
        };
        let declared = read(&with("other")).unwrap();
        check(&declared).unwrap();
        assert_eq!(
            declared.after_refusal().get("sonnet").map(String::as_str),
            Some("other")
        );
        let itself = read(&with("sonnet")).unwrap_err().to_string();
        assert!(itself.contains("another model than itself"), "{itself}");
        let nobody = check(&read(&with("opus")).unwrap()).unwrap_err();
        assert!(
            nobody.to_string().contains("no models.toml declares"),
            "{nobody}"
        );
    }

    // A deployment of a model no file declares refuses the host.
    #[test]
    fn a_deployment_of_an_undeclared_model_or_a_wider_window_is_refused() {
        let text = FILE.replace("model = \"sonnet\"", "model = \"opus\"");
        let error = merge(Declarations::default(), read(&text).unwrap()).unwrap_err();
        assert!(error.to_string().contains("`opus`"));
        let wider = with("", "context_limit = 400000\n");
        assert!(merge(Declarations::default(), read(&wider).unwrap()).is_err());
        let narrower = with("", "context_limit = 32000\n");
        assert!(merge(Declarations::default(), read(&narrower).unwrap()).is_ok());
    }

    // The digest is of what an entry says, not how it is written, so a
    // comment or a reordering records nothing again.
    #[test]
    fn an_entrys_digest_is_of_what_it_says() {
        let first = read(FILE).unwrap();
        let reordered = FILE.replace(
            "family = \"claude\"\nversion = \"4.5\"",
            "version = \"4.5\" # a comment\nfamily = \"claude\"",
        );
        let second = read(&reordered).unwrap();
        assert_eq!(first.models[0].digest, second.models[0].digest);
        let changed = read(&FILE.replace("output_limit = 64000", "output_limit = 32000")).unwrap();
        assert_ne!(first.models[0].digest, changed.models[0].digest);
        assert_eq!(first.deployments[0].digest, changed.deployments[0].digest);
    }

    // A workload's minimum quality is configured in `[routing]`, by workload
    // class, and a class the build does not know or a number out of range
    // refuses the file.
    #[test]
    fn routing_names_each_workloads_minimum_quality() {
        let text = format!("{FILE}\n[routing]\nminimum_quality = {{ AGENT_FOREGROUND = 80 }}\n");
        assert_eq!(
            read(&text).unwrap().minimum_quality(),
            vec![WorkloadScore {
                workload_class: WorkloadClass::AgentForeground,
                score: 80,
            }]
        );
        assert!(read(FILE).unwrap().minimum_quality().is_empty());
        for refused in [
            "{ NOT_A_WORKLOAD = 1 }",
            "{ AGENT_FOREGROUND = 10001 }",
            "80",
        ] {
            let text = format!("{FILE}\n[routing]\nminimum_quality = {refused}\n");
            assert!(read(&text).is_err(), "{refused}");
        }
    }

    // A preset compiles into weights, and what the section names explicitly
    // stands over the preset's; a person's section replaces the system's whole.
    #[test]
    fn routing_compiles_its_preset_and_takes_what_it_names_over_it() {
        let text = format!(
            "{FILE}\n[routing]\npreset = \"local-first\"\ncost_weight = 5\nlatency_weight = 30\n"
        );
        let declared = read(&text).unwrap();
        assert_eq!(
            declared.preferences(),
            RoutingPreferences {
                cost_weight: 5,
                latency_weight: 30,
                local_first_margin: Preset::LocalFirst.preferences().local_first_margin,
            }
        );
        let fast = read("schema_version = 1\n[routing]\npreset = \"fast\"\n").unwrap();
        assert_eq!(fast.preferences(), Preset::Fast.preferences());
        assert_eq!(
            read(FILE).unwrap().preferences(),
            RoutingPreferences::default()
        );
        let person = read("schema_version = 1\n[routing]\npreset = \"frontier\"\n").unwrap();
        let merged = merge(declared, person).unwrap();
        assert_eq!(merged.preferences(), Preset::Frontier.preferences());
        for refused in ["offline", "private", "quickest"] {
            let text = format!("schema_version = 1\n[routing]\npreset = \"{refused}\"\n");
            assert!(read(&text).is_err(), "{refused}");
        }
        for over in ["local_first_margin = 101", "latency_weight = -1"] {
            let text = format!("schema_version = 1\n[routing]\n{over}\n");
            assert!(read(&text).is_err(), "{over}");
        }
    }

    // Before a connection, an address says where a deployment is; a name is
    // taken as the cloud until one resolves it.
    #[test]
    fn a_deployments_place_is_read_from_its_address() {
        let at = |endpoint: &str| location(ProviderKind::OpenaiCompatible, endpoint, false);
        assert_eq!(at("http://127.0.0.1:8080/v1"), Some(PolicyTag::Local));
        assert_eq!(at("http://localhost:8080/v1"), Some(PolicyTag::Local));
        assert_eq!(at("http://[::1]:8080/v1"), Some(PolicyTag::Local));
        assert_eq!(at("https://192.168.1.20/v1"), Some(PolicyTag::Lan));
        assert_eq!(at("https://10.0.0.5/v1"), Some(PolicyTag::Lan));
        assert_eq!(at("https://[fd00::5]/v1"), Some(PolicyTag::Lan));
        assert_eq!(at("https://gpu.home.arpa/v1"), Some(PolicyTag::Cloud));
        assert_eq!(at("https://8.8.8.8/v1"), Some(PolicyTag::Cloud));
        assert_eq!(location(ProviderKind::Scripted, "in-process", false), None);
        // Confined to this host's network, a name is `LAN`.
        let flagged = |endpoint: &str| location(ProviderKind::OpenaiCompatible, endpoint, true);
        assert_eq!(
            flagged("http://gpu.home.arpa:8000/v1"),
            Some(PolicyTag::Lan)
        );
        assert_eq!(flagged("http://192.168.1.20:8000/v1"), Some(PolicyTag::Lan));
        assert_eq!(flagged("http://127.0.0.1:8000/v1"), Some(PolicyTag::Local));
    }

    #[test]
    fn a_file_of_another_schema_version_or_shape_is_refused() {
        assert!(read("schema_version = 2\n").is_err());
        assert!(read("models = 1\nschema_version = 1\n").is_err());
        assert!(read("not toml [").is_err());
        assert!(read("schema_version = 1\n").unwrap().is_empty());
    }
}

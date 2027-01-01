//! What a deployment asks of its provider beside an answer: how fast it is served, where it
//! is run, how many words it takes and how thoroughly its model works.
//!
//! Each is sent only where a person set it, and in its provider's own words. A setting the
//! server refuses by name is left out from then on, and its person told, but for where a call
//! runs: that is a promise about their work, so a refusal of it is the call's. A faster speed
//! has a limit of its own: at it the call is made again at the ordinary one, and those after
//! it for a while, since the two share no cache and going back and forth would pay for the
//! prompt each time.

use std::collections::HashMap;
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};

use oath_core::ids::InvocationId;
use oath_core::inference::{ServedSetting, ServingNote, Speed};
use serde_json::{Value, json};

use crate::contract::InferenceRequest;
use crate::error::{ErrorClass, ProviderError};

/// How long calls go at the ordinary speed after a faster one was at its limit, where its
/// provider names no longer wait: the least a prompt written to the ordinary speed's cache
/// is kept, so that what was paid for it is used.
const AT_ORDINARY: Duration = Duration::from_secs(5 * 60);

/// How long a call that can wait is given once there is room for it, and until its first word:
/// its provider serves it as it can.
///
/// **Provisional**: Google aims at a quarter of an hour at the most, and OpenAI's examples allow
/// that.
pub const AT_LESS: Duration = Duration::from_secs(15 * 60);

/// How soon a call for which there was no room is made again, where its provider does not say:
/// twice as late each time, to a minute; and the soonest where it does, since a provider that
/// says "at once" and has no room is not to be asked without end. **Provisional**.
const NO_ROOM: Duration = Duration::from_secs(10);
const NO_ROOM_AT_LEAST: Duration = Duration::from_secs(1);
const NO_ROOM_AT_MOST: Duration = Duration::from_secs(60);

/// The beta a turn's budget is told under, and the least it may be.
const BUDGET_BETA: &str = "task-budgets-2026-03-13";
const LEAST_BUDGET: u64 = 20_000;

/// The beta Claude Opus 5's faster speed is served under; every other model's needs none.
const FAST_BETA: &str = "fast-mode-2026-02-01";

/// Where a deployment's calls run: Anthropic's `inference_geo`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InferenceGeo {
    /// Wherever its provider has room.
    Global,
    /// In the United States alone, at a tenth more.
    Us,
}

impl InferenceGeo {
    /// Every value, as a file gives it.
    pub const NAMES: [(&'static str, Self); 2] = [("global", Self::Global), ("us", Self::Us)];

    /// It as its provider's word.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Global => "global",
            Self::Us => "us",
        }
    }
}

/// How many words an answer takes: OpenAI's `text.verbosity`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verbosity {
    /// Few.
    Low,
    /// As its model does by itself.
    Medium,
    /// Many.
    High,
}

impl Verbosity {
    /// Every value, as a file gives it.
    pub const NAMES: [(&'static str, Self); 3] = [
        ("low", Self::Low),
        ("medium", Self::Medium),
        ("high", Self::High),
    ];

    const fn name(self) -> &'static str {
        match self {
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
        }
    }
}

/// How thoroughly a model works: OpenAI's `reasoning.mode`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReasoningMode {
    /// As its level says.
    Standard,
    /// More work for the same level, at the price of the tokens it takes.
    Pro,
}

impl ReasoningMode {
    /// Every value, as a file gives it.
    pub const NAMES: [(&'static str, Self); 2] = [("standard", Self::Standard), ("pro", Self::Pro)];

    const fn name(self) -> &'static str {
        match self {
            Self::Standard => "standard",
            Self::Pro => "pro",
        }
    }
}

/// What a person set of a deployment's serving; nothing sends nothing.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Serving {
    /// `speed`.
    pub speed: Option<Speed>,
    /// `inference_geo`.
    pub geo: Option<InferenceGeo>,
    /// `verbosity`.
    pub verbosity: Option<Verbosity>,
    /// `reasoning_mode`.
    pub mode: Option<ReasoningMode>,
    /// Whether its provider serves a call that can wait at half the price: what its model's entry
    /// in the catalog says, where the person set no speed.
    pub flex: bool,
}

/// What of its server took, as far as it has refused any.
#[derive(Debug, Default)]
struct Refused {
    speed: bool,
    flex: bool,
    budget: bool,
    verbosity: bool,
    mode: bool,
    person: bool,
    /// Until when a faster speed is not asked for, having been at its limit.
    ordinary_until: Option<Instant>,
    /// What each call not answered yet learned, for its result to tell.
    learned: HashMap<InvocationId, ServingNote>,
}

/// What an adapter asks of how it is served, and what became of it.
#[derive(Debug, Default)]
pub(crate) struct Asks {
    serving: Serving,
    /// Which person its calls are for, as nobody but this machine knows them.
    person: Option<String>,
    /// Whether its server has the one speed, so that none is ever asked for.
    has_one_speed: bool,
    refused: Mutex<Refused>,
}

/// Whose words a request is put in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Wire {
    Anthropic,
    Openai,
    Google,
}

impl Asks {
    pub(crate) fn of(serving: Serving) -> Self {
        Self {
            serving,
            ..Self::default()
        }
    }

    /// The same, its server having the one speed where `so`.
    pub(crate) const fn at_one_speed(mut self, so: bool) -> Self {
        self.has_one_speed = so;
        self
    }

    /// The speeds a call may be asked for at, in `wire`'s words, slowest first: none where there
    /// is the one, its server having said so among them.
    pub(crate) fn speeds(&self, wire: Wire) -> &'static [Speed] {
        const TWO: [Speed; 2] = [Speed::Standard, Speed::Fast];
        if self.has_one_speed || self.refused().speed {
            return &[];
        }
        match wire {
            Wire::Openai => &Speed::ALL,
            Wire::Anthropic | Wire::Google => &TWO,
        }
    }

    /// The same, each call said to be for `person`.
    pub(crate) fn known_as(&mut self, person: Option<String>) {
        self.person = person;
    }

    fn refused(&self) -> std::sync::MutexGuard<'_, Refused> {
        self.refused.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The speed a call goes at: `own`, its session's, or else the deployment's; nothing
    /// where neither says or where it is not to be asked for now.
    fn speed(&self, own: Option<Speed>) -> Option<Speed> {
        let asked = own.or(self.serving.speed)?;
        let refused = self.refused();
        if refused.speed || self.has_one_speed {
            return None;
        }
        let waits = refused
            .ordinary_until
            .is_some_and(|until| Instant::now() < until);
        Some(if waits { Speed::Standard } else { asked })
    }

    /// Whether a call that can wait is served at less here.
    pub(crate) fn serves_for_less(&self) -> bool {
        self.serving.flex && self.serving.speed.is_none() && !self.refused().flex
    }

    /// Whether `request` is asked for at less.
    pub(crate) fn is_at_less(&self, request: &InferenceRequest) -> bool {
        request.can_wait.is_some() && request.speed.is_none() && self.serves_for_less()
    }

    /// What ends the stream of `request`'s answer, in place of `bounds`.
    pub(crate) fn bounds(
        &self,
        request: &InferenceRequest,
        bounds: crate::sse::StreamBounds,
    ) -> crate::sse::StreamBounds {
        crate::sse::StreamBounds {
            first_event: self.given(request, bounds.first_event),
            stall: self.given(request, bounds.stall),
            ..bounds
        }
    }

    /// How long `request` is given, in place of `otherwise`.
    pub(crate) fn given(&self, request: &InferenceRequest, otherwise: Duration) -> Duration {
        if self.is_at_less(request) {
            otherwise.max(AT_LESS)
        } else {
            otherwise
        }
    }

    /// What `request` comes to, by `ask`, served at less: asked again while its provider has no
    /// room, for as long as it can wait. Nothing where it is not to be served so, or no longer:
    /// it is then made as any call is, by what [`Self::at_the_ordinary_price`] makes of it.
    pub(crate) async fn at_less<T, F>(
        &self,
        request: &InferenceRequest,
        ask: impl Fn() -> F,
    ) -> Option<Result<T, ProviderError>>
    where
        F: Future<Output = Result<T, ProviderError>>,
    {
        let until = tokio::time::Instant::now() + request.can_wait?;
        let (mut rest, mut least) = (NO_ROOM, NO_ROOM_AT_LEAST);
        while self.is_at_less(request) {
            let error = match ask().await {
                Err(error) => error,
                answered => return Some(answered),
            };
            let word = ["service_tier", "flex"]
                .iter()
                .any(|word| error.message.contains(word));
            if crate::wire::refused_as_asked(&error) && word {
                self.refused().flex = true;
            } else if error.class == ErrorClass::Overloaded {
                let said = error.retry_after_ms.map(Duration::from_millis);
                let rests = said.map_or(rest, |said| said.max(least));
                if tokio::time::Instant::now() + rests > until {
                    return None;
                }
                tokio::time::sleep(rests).await;
                rest = (rest * 2).min(NO_ROOM_AT_MOST);
                least = (least * 2).min(NO_ROOM_AT_MOST);
            } else if !self.again(request, &error) {
                return Some(Err(error));
            }
        }
        None
    }

    /// `request` once it is not served at less: the ordinary speed said outright, but to a server
    /// that knows no such word.
    pub(crate) fn at_the_ordinary_price<'r>(
        &self,
        request: &'r InferenceRequest,
    ) -> std::borrow::Cow<'r, InferenceRequest> {
        if self.is_at_less(request) {
            let ordinary = request
                .clone()
                .waiting(None)
                .at_speed(Some(Speed::Standard));
            std::borrow::Cow::Owned(ordinary)
        } else {
            std::borrow::Cow::Borrowed(request)
        }
    }

    /// Put what is asked for into `body`, in `wire`'s words.
    pub(crate) fn put(&self, request: &InferenceRequest, body: &mut Value, wire: Wire) {
        let speed = self.speed(request.speed);
        let at_less = self.is_at_less(request);
        if let Some(person) = &self.person
            && !self.refused().person
        {
            match wire {
                Wire::Anthropic => body["metadata"] = json!({ "user_id": person }),
                Wire::Openai => body["safety_identifier"] = json!(person),
                Wire::Google => {}
            }
        }
        match wire {
            Wire::Anthropic => {
                // It has one faster speed, and says the ordinary one by saying nothing.
                if speed.is_some_and(|speed| speed != Speed::Standard) {
                    body["speed"] = json!("fast");
                }
                if let Some(geo) = self.serving.geo {
                    body["inference_geo"] = json!(geo.name());
                }
                if let Some(tokens) = request.turn_budget.filter(|most| *most >= LEAST_BUDGET)
                    && !self.refused().budget
                {
                    body["output_config"]["task_budget"] =
                        json!({ "type": "tokens", "total": tokens });
                }
            }
            Wire::Openai => {
                if at_less {
                    body["service_tier"] = json!("flex");
                }
                // The ordinary one is said, since an account may be set to another.
                if let Some(speed) = speed {
                    body["service_tier"] = json!(match speed {
                        Speed::Standard => "default",
                        Speed::Fast => "fast",
                        Speed::Ultrafast => "ultrafast",
                    });
                }
                let refused = self.refused();
                if let Some(verbosity) = self.serving.verbosity
                    && !refused.verbosity
                {
                    body["text"]["verbosity"] = json!(verbosity.name());
                }
                if let Some(mode) = self.serving.mode
                    && !refused.mode
                {
                    body["reasoning"]["mode"] = json!(mode.name());
                }
            }
            Wire::Google => {
                if at_less {
                    body["service_tier"] = json!("flex");
                }
                if let Some(speed) = speed {
                    body["service_tier"] = json!(if speed == Speed::Standard {
                        "standard"
                    } else {
                        "priority"
                    });
                }
            }
        }
    }

    /// The most a call whose session asks for `own` may cost of the deployment's price, in
    /// hundredths, on `wire`.
    pub(crate) fn costs_at_most(&self, own: Option<Speed>, wire: Wire) -> u32 {
        let speed = self.speed(own).unwrap_or(Speed::Standard);
        let speed = match wire {
            Wire::Openai => speed,
            Wire::Anthropic | Wire::Google => speed.min(Speed::Fast),
        };
        let geo = match self.serving.geo {
            Some(InferenceGeo::Us) => 110,
            _ => 100,
        };
        speed.at_most_percent() * geo / 100
    }

    /// The betas `body` goes under for what [`Self::put`] put in it.
    pub(crate) fn betas(body: &Value) -> impl Iterator<Item = &'static str> {
        let fast = body["speed"] == "fast" && body["model"] == "claude-opus-5";
        let budget = body["output_config"]["task_budget"].is_object();
        fast.then_some(FAST_BETA)
            .into_iter()
            .chain(budget.then_some(BUDGET_BETA))
    }

    /// Whether `request`, which came to `error`, may be made again without a setting its
    /// server would not serve it with: it is left out from now on, or for now.
    pub(crate) fn again(&self, request: &InferenceRequest, error: &ProviderError) -> bool {
        let speed = self
            .speed(request.speed)
            .filter(|speed| *speed != Speed::Standard);
        let mut refused = self.refused();
        let note = match error.class {
            ErrorClass::RateLimit | ErrorClass::Overloaded if speed.is_some() => {
                let wait = error
                    .retry_after_ms
                    .map_or(AT_ORDINARY, |ms| Duration::from_millis(ms).max(AT_ORDINARY));
                refused.ordinary_until = Some(Instant::now() + wait);
                ServingNote::OrdinarySpeed { for_now: true }
            }
            _ if !crate::wire::refused_as_asked(error) => return false,
            _ if speed.is_some()
                && (error.message.contains("speed") || error.message.contains("service_tier")) =>
            {
                refused.speed = true;
                ServingNote::OrdinarySpeed { for_now: false }
            }
            // Told to no one: the host holds the turn to it, whether or not its model knows.
            _ if request.turn_budget.is_some()
                && !refused.budget
                && (error.message.contains("task_budget")
                    || error.message.contains("task-budgets")) =>
            {
                refused.budget = true;
                return true;
            }
            _ if self.serving.verbosity.is_some()
                && !refused.verbosity
                && error.message.contains("verbosity") =>
            {
                refused.verbosity = true;
                ServingNote::SettingRefused {
                    setting: ServedSetting::Verbosity,
                }
            }
            _ if self.person.is_some()
                && !refused.person
                && (error.message.contains("safety_identifier")
                    || error.message.contains("metadata")) =>
            {
                refused.person = true;
                ServingNote::SettingRefused {
                    setting: ServedSetting::Identify,
                }
            }
            _ if self.serving.mode.is_some()
                && !refused.mode
                && error.message.contains("reasoning.mode") =>
            {
                refused.mode = true;
                ServingNote::SettingRefused {
                    setting: ServedSetting::ReasoningMode,
                }
            }
            _ => return false,
        };
        refused.learned.insert(request.invocation_id, note);
        true
    }

    /// What was learned of the deployment as `request` was made, for its answer to tell.
    pub(crate) fn learned(&self, request: &InferenceRequest) -> Option<ServingNote> {
        self.refused().learned.get(&request.invocation_id).copied()
    }

    /// `request` came to what it came to: what was learned as it was made was told, or was
    /// of no answer.
    pub(crate) fn over(&self, request: &InferenceRequest) {
        self.refused().learned.remove(&request.invocation_id);
    }
}

/// What is said where an answer's `usage` says its call, whose body was `sent`, ran elsewhere
/// than it asked.
pub(crate) fn elsewhere(sent: &Value, usage: &Value) -> Option<ServingNote> {
    let (asked, ran) = (sent.as_str()?, usage["inference_geo"].as_str()?);
    (asked != InferenceGeo::Global.name() && ran != asked).then_some(ServingNote::RanElsewhere)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request(speed: Option<Speed>) -> InferenceRequest {
        InferenceRequest::new(
            InvocationId::generate(),
            oath_core::context::SemanticContext::new(
                oath_core::ids::ContextManifestId::generate(),
                Vec::new(),
            ),
            oath_core::inference::ReasoningIntensity::Off,
        )
        .at_speed(speed)
    }

    fn body(asks: &Asks, request: &InferenceRequest, wire: Wire) -> Value {
        let mut body = json!({});
        asks.put(request, &mut body, wire);
        body
    }

    // Each setting is said in its provider's words, and only where a person set it; a
    // session's speed stands over its deployment's.
    #[test]
    fn a_setting_is_said_in_its_providers_words_and_only_where_it_is_set() {
        let none = Asks::default();
        for wire in [Wire::Anthropic, Wire::Openai, Wire::Google] {
            assert_eq!(body(&none, &request(None), wire), json!({}));
        }
        let asks = Asks::of(Serving {
            speed: Some(Speed::Standard),
            geo: Some(InferenceGeo::Us),
            verbosity: Some(Verbosity::Low),
            mode: Some(ReasoningMode::Pro),
            flex: false,
        });
        let ordinary = request(None);
        assert_eq!(
            body(&asks, &ordinary, Wire::Anthropic),
            json!({ "inference_geo": "us" })
        );
        assert_eq!(
            body(&asks, &ordinary, Wire::Openai),
            json!({ "service_tier": "default", "text": { "verbosity": "low" },
                    "reasoning": { "mode": "pro" } })
        );
        let fast = request(Some(Speed::Ultrafast));
        assert_eq!(body(&asks, &fast, Wire::Anthropic)["speed"], "fast");
        assert_eq!(
            body(&asks, &fast, Wire::Openai)["service_tier"],
            "ultrafast"
        );
        assert_eq!(body(&asks, &fast, Wire::Google)["service_tier"], "priority");
        let mut sent = body(&asks, &fast, Wire::Anthropic);
        for (model, beta) in [
            ("claude-opus-5", vec![FAST_BETA]),
            ("claude-opus-5-5", vec![]),
        ] {
            sent["model"] = json!(model);
            assert_eq!(Asks::betas(&sent).collect::<Vec<_>>(), beta);
        }
    }

    // Which person a call is for is said in each provider's own place and only where a person
    // turned it on, and a server that knows no such word is asked without it.
    #[test]
    fn a_person_is_known_only_where_they_said_so() {
        let mut asks = Asks::default();
        asks.known_as(Some("abc".to_owned()));
        let call = request(None);
        assert_eq!(
            body(&asks, &call, Wire::Anthropic),
            json!({ "metadata": { "user_id": "abc" } })
        );
        assert_eq!(
            body(&asks, &call, Wire::Openai),
            json!({ "safety_identifier": "abc" })
        );
        assert_eq!(body(&asks, &call, Wire::Google), json!({}));
        let unknown = ProviderError::new(
            ErrorClass::InvalidRequest,
            "Unknown parameter: 'safety_identifier'",
        );
        assert!(asks.again(&call, &unknown));
        assert_eq!(body(&asks, &call, Wire::Openai), json!({}));
    }

    // A faster speed at its limit is left for a while, one its server does not know for good,
    // and a call that was not refused for a setting is not made again for one.
    #[test]
    fn a_speed_at_its_limit_is_left_for_a_while_and_one_not_known_for_good() {
        let limit = ProviderError::new(ErrorClass::RateLimit, "fast mode rate limit");
        let unknown = ProviderError::new(
            ErrorClass::InvalidRequest,
            "claude-haiku-5-5 does not support the `speed` parameter",
        );
        let asks = Asks::default();
        let (ordinary, fast) = (request(None), request(Some(Speed::Fast)));
        assert!(
            !asks.again(&ordinary, &limit),
            "it is the deployment's own limit"
        );
        assert!(asks.again(&fast, &limit));
        assert_eq!(body(&asks, &fast, Wire::Anthropic), json!({}));
        assert_eq!(body(&asks, &fast, Wire::Openai)["service_tier"], "default");
        assert!(
            !asks.again(&fast, &limit),
            "at the ordinary speed, that is the call's"
        );
        assert_eq!(
            asks.learned(&fast),
            Some(ServingNote::OrdinarySpeed { for_now: true })
        );
        asks.over(&fast);
        assert_eq!(asks.learned(&fast), None, "told once");

        let asks = Asks::default();
        assert!(asks.again(&fast, &unknown));
        assert_eq!(
            asks.learned(&fast),
            Some(ServingNote::OrdinarySpeed { for_now: false })
        );
        assert_eq!(body(&asks, &fast, Wire::Openai), json!({}));
        assert!(!asks.again(&fast, &unknown));
    }

    // A model is told what its turn may write, where that is enough to be told, until its
    // server knows of no such thing.
    #[test]
    fn a_model_is_told_its_turns_budget_until_its_server_refuses_it() {
        let asks = Asks::default();
        let one = request(None).telling_budget(Some(60_000));
        let sent = body(&asks, &one, Wire::Anthropic);
        assert_eq!(sent["output_config"]["task_budget"]["total"], 60_000);
        assert_eq!(Asks::betas(&sent).collect::<Vec<_>>(), [BUDGET_BETA]);
        assert_eq!(body(&asks, &one, Wire::Openai), json!({}));
        let little = request(None).telling_budget(Some(LEAST_BUDGET - 1));
        assert_eq!(body(&asks, &little, Wire::Anthropic), json!({}));
        let unknown = ProviderError::new(
            ErrorClass::InvalidRequest,
            "output_config.task_budget: Extra inputs are not permitted",
        );
        assert!(asks.again(&one, &unknown));
        assert_eq!(asks.learned(&one), None);
        assert_eq!(body(&asks, &one, Wire::Anthropic), json!({}));
    }

    // What a person may choose among is what their server has: its speeds in order, none where it
    // has the one or has said that it has, and then none is asked of it whatever a session asks.
    #[test]
    fn the_speeds_offered_are_the_speeds_a_server_has() {
        let asks = Asks::default();
        assert_eq!(asks.speeds(Wire::Openai), Speed::ALL);
        for wire in [Wire::Anthropic, Wire::Google] {
            assert_eq!(asks.speeds(wire), [Speed::Standard, Speed::Fast]);
        }
        let one = Asks::of(Serving::default()).at_one_speed(true);
        assert!(one.speeds(Wire::Anthropic).is_empty());
        let fast = request(Some(Speed::Fast));
        assert_eq!(body(&one, &fast, Wire::Anthropic), json!({}));
        assert_eq!(one.costs_at_most(Some(Speed::Fast), Wire::Anthropic), 100);
        assert_eq!(
            body(&asks, &fast, Wire::Anthropic),
            json!({ "speed": "fast" })
        );
    }

    // Where a call runs is never given up for an answer, and an answer that says it ran
    // elsewhere is told of.
    #[test]
    fn where_a_call_runs_is_never_given_up() {
        let asks = Asks::of(Serving {
            geo: Some(InferenceGeo::Us),
            verbosity: Some(Verbosity::High),
            ..Serving::default()
        });
        let one = request(None);
        let not_allowed = ProviderError::new(
            ErrorClass::InvalidRequest,
            "inference_geo: \"us\" is not allowed in this workspace",
        );
        assert!(!asks.again(&one, &not_allowed));
        assert_eq!(body(&asks, &one, Wire::Anthropic)["inference_geo"], "us");
        assert_eq!(asks.costs_at_most(None, Wire::Anthropic), 110);
        let fastest = Some(Speed::Ultrafast);
        assert_eq!(asks.costs_at_most(fastest, Wire::Anthropic), 220);
        assert_eq!(Asks::default().costs_at_most(fastest, Wire::Openai), 600);
        let ran = |geo: &str| json!({ "inference_geo": geo });
        assert_eq!(elsewhere(&json!("us"), &ran("us")), None);
        assert_eq!(elsewhere(&json!("us"), &json!({})), None);
        assert_eq!(elsewhere(&json!("global"), &ran("us")), None);
        assert_eq!(elsewhere(&Value::Null, &ran("us")), None);
        assert_eq!(
            elsewhere(&json!("us"), &ran("global")),
            Some(ServingNote::RanElsewhere)
        );
        let words = ProviderError::new(
            ErrorClass::UnsupportedParameter,
            "Unsupported parameter: 'text.verbosity'",
        );
        assert!(asks.again(&one, &words));
        assert_eq!(body(&asks, &one, Wire::Openai), json!({}));
    }
}

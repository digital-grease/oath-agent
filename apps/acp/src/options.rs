//! What a person may set of a session in their editor: its model, how hard it thinks and how fast it is
//! served, each a list of what may be chosen, and the request that sets one.
//!
//! A list holds what the model the session is held to takes, or, where it is held to none, what any model it may
//! be routed to takes, since the one that answers is asked for the nearest it has. A value that is set is always
//! among them, whatever the models take, so that an editor never shows another than the one in force.

use oath_core::ids::SessionId;
use oath_protocol::command::{
    ModelEntry, ModelListResult, Request, SessionPinRouteParams, SessionSetReasoningParams,
    SessionSetSpeedParams, SessionUnpinRouteParams,
};
use oath_protocol::dto::{
    CallSpeed, ReasoningEffort, ReasoningSource, RouteProvider, RouteTarget, SessionSnapshot,
};
use serde_json::Value;

use crate::rpc::RpcError;
use crate::wire::{ConfigOption, ConfigValue};

/// The options' ids.
const MODEL: &str = "model";
const REASONING: &str = "reasoning";
const SPEED: &str = "speed";
/// The value that leaves the model to the host's routing.
const AUTOMATIC: &str = "auto";
/// The value that leaves a level or a speed to the host's configuration.
const DEFAULT: &str = "default";
/// What a value begins with that holds a session to a provider, or to a model whose name would read as
/// another value.
const PROVIDER: &str = "provider:";
const NAMED: &str = "model:";

/// What the person set of a session; nothing of one that is new.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct Chosen {
    /// What it is held to.
    pub(crate) pin: Option<RouteTarget>,
    /// Its own reasoning level.
    pub(crate) level: Option<ReasoningEffort>,
    /// Its own speed.
    pub(crate) speed: Option<CallSpeed>,
}

impl Chosen {
    /// As `snapshot` has it.
    pub(crate) fn of(snapshot: &SessionSnapshot) -> Self {
        Self {
            pin: snapshot.route_pin.as_ref().map(|pin| pin.target.clone()),
            level: (snapshot.reasoning.as_ref())
                .filter(|reasoning| reasoning.source == ReasoningSource::Session)
                .map(|reasoning| reasoning.level),
            speed: snapshot.speed,
        }
    }

    /// Whether `model` may answer it.
    fn may_be_answered_by(&self, model: &ModelEntry) -> bool {
        match &self.pin {
            Some(RouteTarget::Model { name }) => model.name == *name,
            Some(RouteTarget::Provider { provider }) => model.providers.contains(provider),
            None => true,
        }
    }
}

/// Every option of a session of which `chosen` was set, on a host that lists `listed`: none on one that
/// has no model.
pub(crate) fn of(listed: &ModelListResult, chosen: &Chosen) -> Vec<ConfigOption> {
    if listed.models.is_empty() {
        return Vec::new();
    }
    let mut options = vec![model(listed, chosen)];
    options.extend(reasoning(listed, chosen));
    options.extend(speed(listed, chosen));
    options
}

/// The request that gives `session`'s option `id` the `value` chosen of those `options` offers, `kind` being
/// the type the editor names, where it names one.
///
/// # Errors
///
/// Why it is none: there is no such option, or it takes no such value.
pub(crate) fn request(
    options: &[ConfigOption],
    session_id: SessionId,
    id: &str,
    kind: Option<&str>,
    value: &Value,
) -> Result<Request, RpcError> {
    let Some(option) = options.iter().find(|option| option.id == id) else {
        return Err(RpcError::invalid_params(format!(
            "there is no option `{}`",
            oath_core::text::reveal(id)
        )));
    };
    let value = (value.as_str())
        .filter(|_| kind != Some("boolean"))
        .ok_or_else(|| RpcError::invalid_params(format!("`{id}` takes one of its values by id")))?;
    if !option.options.iter().any(|one| one.value == value) {
        return Err(RpcError::invalid_params(format!(
            "`{id}` has no value `{}`",
            oath_core::text::reveal(value)
        )));
    }
    Ok(match id {
        REASONING => Request::SessionSetReasoning(SessionSetReasoningParams {
            session_id,
            level: oath_core::inference::ReasoningIntensity::named(value).map(Into::into),
        }),
        SPEED => Request::SessionSetSpeed(SessionSetSpeedParams {
            session_id,
            speed: oath_core::inference::Speed::named(value).map(Into::into),
        }),
        _ if value == AUTOMATIC => {
            Request::SessionUnpinRoute(SessionUnpinRouteParams { session_id })
        }
        _ => Request::SessionPinRoute(SessionPinRouteParams {
            session_id,
            target: target(value),
        }),
    })
}

/// What the model option's `value` holds a session to.
fn target(value: &str) -> RouteTarget {
    let provider = value.strip_prefix(PROVIDER).and_then(|name| {
        let word = Value::String(name.to_owned());
        serde_json::from_value::<RouteProvider>(word).ok()
    });
    match provider {
        Some(provider) => RouteTarget::Provider { provider },
        None => RouteTarget::Model {
            name: value.strip_prefix(NAMED).unwrap_or(value).to_owned(),
        },
    }
}

/// The value that holds a session to `target`.
fn value_of(target: &RouteTarget) -> String {
    match target {
        RouteTarget::Model { name } => {
            let reads_as_another = name == AUTOMATIC
                || [PROVIDER, NAMED]
                    .into_iter()
                    .any(|one| name.starts_with(one));
            if reads_as_another {
                format!("{NAMED}{name}")
            } else {
                name.clone()
            }
        }
        RouteTarget::Provider { provider } => {
            let word = serde_json::to_value(provider).unwrap_or_default();
            format!("{PROVIDER}{}", word.as_str().unwrap_or_default())
        }
    }
}

/// Whose models a provider's are, as a person knows it.
const fn whose(provider: RouteProvider) -> &'static str {
    match provider {
        RouteProvider::Anthropic => "Any of Anthropic's",
        RouteProvider::Openai => "Any of OpenAI's",
        RouteProvider::Google => "Any of Google's",
        RouteProvider::OpenaiCompatible => "Any of your other servers'",
        RouteProvider::Scripted => "Any scripted one",
    }
}

fn model(listed: &ModelListResult, chosen: &Chosen) -> ConfigOption {
    let mut options = vec![ConfigValue {
        value: AUTOMATIC.to_owned(),
        name: "Automatic".to_owned(),
        description: Some("The host routes each call as its configuration says.".to_owned()),
    }];
    options.extend(listed.models.iter().map(|model| ConfigValue {
        value: value_of(&RouteTarget::Model {
            name: model.name.clone(),
        }),
        name: model.name.clone(),
        description: Some(format!("{} {}", model.family, model.version)),
    }));
    let mut providers: Vec<RouteProvider> = Vec::new();
    for provider in listed.models.iter().flat_map(|model| &model.providers) {
        if !providers.contains(provider) {
            providers.push(*provider);
        }
    }
    // With one provider, holding a session to it holds it to nothing: offered only where one is held so.
    let held_to = |provider: &RouteProvider| {
        chosen.pin
            == Some(RouteTarget::Provider {
                provider: *provider,
            })
    };
    if providers.len() > 1 || providers.iter().any(held_to) {
        options.extend(providers.into_iter().map(|provider| ConfigValue {
            value: value_of(&RouteTarget::Provider { provider }),
            name: whose(provider).to_owned(),
            description: Some("The host routes each call among these alone.".to_owned()),
        }));
    }
    let current = chosen.pin.as_ref().map(value_of);
    if let (Some(pin), Some(current)) = (&chosen.pin, &current)
        && !options.iter().any(|option| option.value == *current)
    {
        options.push(ConfigValue {
            value: current.clone(),
            name: match pin {
                RouteTarget::Model { name } => name.clone(),
                RouteTarget::Provider { provider } => whose(*provider).to_owned(),
            },
            description: Some(
                "This session is held to it, and it is not routed to now.".to_owned(),
            ),
        });
    }
    ConfigOption {
        id: MODEL.to_owned(),
        name: "Model".to_owned(),
        description: "The model this session's agents are held to.".to_owned(),
        category: "model".to_owned(),
        kind: "select".to_owned(),
        current_value: current.unwrap_or_else(|| AUTOMATIC.to_owned()),
        options,
    }
}

/// A level's name and what it is worth knowing of it.
const fn level_name(level: ReasoningEffort) -> &'static str {
    match level {
        ReasoningEffort::Off => "Off",
        ReasoningEffort::Minimal => "Minimal",
        ReasoningEffort::Low => "Low",
        ReasoningEffort::Medium => "Medium",
        ReasoningEffort::High => "High",
        ReasoningEffort::Xhigh => "Extra high",
        ReasoningEffort::Max => "Max",
    }
}

fn reasoning(listed: &ModelListResult, chosen: &Chosen) -> Option<ConfigOption> {
    let offered: Vec<ReasoningEffort> = oath_core::inference::ReasoningIntensity::ALL
        .into_iter()
        .map(ReasoningEffort::from)
        .filter(|level| {
            (listed.models.iter())
                .any(|model| chosen.may_be_answered_by(model) && model.reasoning.contains(level))
        })
        .collect();
    if offered.is_empty() && chosen.level.is_none() {
        return None;
    }
    let mut options = vec![ConfigValue {
        value: DEFAULT.to_owned(),
        name: match listed.default_reasoning {
            Some(level) => format!("Default ({})", level_name(level)),
            None => "Default".to_owned(),
        },
        description: Some("As your configuration says.".to_owned()),
    }];
    let value = |level: ReasoningEffort| level.word().to_owned();
    let all = oath_core::inference::ReasoningIntensity::ALL.into_iter();
    for level in all.map(ReasoningEffort::from) {
        let is_offered = offered.contains(&level);
        if is_offered || chosen.level == Some(level) {
            options.push(ConfigValue {
                value: value(level),
                name: level_name(level).to_owned(),
                description: (!is_offered)
                    .then(|| "Not offered here: the nearest there is is used.".to_owned()),
            });
        }
    }
    Some(ConfigOption {
        id: REASONING.to_owned(),
        name: "Reasoning".to_owned(),
        description: "How hard this session's turns think, from the next model call.".to_owned(),
        category: "thought_level".to_owned(),
        kind: "select".to_owned(),
        current_value: chosen.level.map_or_else(|| DEFAULT.to_owned(), value),
        options,
    })
}

fn speed(listed: &ModelListResult, chosen: &Chosen) -> Option<ConfigOption> {
    let offered = |speed: CallSpeed| {
        (listed.models.iter())
            .any(|model| chosen.may_be_answered_by(model) && model.speeds.contains(&speed))
    };
    let all = || {
        oath_core::inference::Speed::ALL
            .into_iter()
            .map(CallSpeed::from)
    };
    if !all().any(offered) && chosen.speed.is_none() {
        return None;
    }
    let mut options = vec![ConfigValue {
        value: DEFAULT.to_owned(),
        name: "Default".to_owned(),
        description: Some("Each model's own, as your configuration says.".to_owned()),
    }];
    // Slowest first.
    for speed in all() {
        let is_offered = offered(speed);
        if is_offered || chosen.speed == Some(speed) {
            let (name, what) = match speed {
                CallSpeed::Standard => ("Standard", "The ordinary speed, at the ordinary price."),
                CallSpeed::Fast => ("Fast", "Sooner, at about twice the price."),
                CallSpeed::Ultrafast => ("Ultrafast", "Soonest, at up to six times the price."),
            };
            options.push(ConfigValue {
                value: speed.word().to_owned(),
                name: name.to_owned(),
                description: Some(if is_offered {
                    what.to_owned()
                } else {
                    "Not offered here: calls go at the speed there is.".to_owned()
                }),
            });
        }
    }
    Some(ConfigOption {
        id: SPEED.to_owned(),
        name: "Speed".to_owned(),
        description: "How fast this session's calls are served, from the next.".to_owned(),
        category: "speed".to_owned(),
        kind: "select".to_owned(),
        current_value: chosen
            .speed
            .map_or_else(|| DEFAULT.to_owned(), |speed| speed.word().to_owned()),
        options,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(
        name: &str,
        provider: RouteProvider,
        reasoning: &[ReasoningEffort],
        speeds: &[CallSpeed],
    ) -> ModelEntry {
        ModelEntry {
            name: name.to_owned(),
            family: "fam".to_owned(),
            version: "1".to_owned(),
            reasoning: reasoning.to_vec(),
            speeds: speeds.to_vec(),
            providers: vec![provider],
        }
    }

    fn listed() -> ModelListResult {
        use ReasoningEffort::{High, Low, Medium};
        ModelListResult {
            models: vec![
                entry(
                    "deep",
                    RouteProvider::Anthropic,
                    &[Low, High],
                    &[CallSpeed::Standard, CallSpeed::Fast],
                ),
                entry("box", RouteProvider::OpenaiCompatible, &[Medium], &[]),
            ],
            default_reasoning: Some(Medium),
        }
    }

    fn values(options: &[ConfigOption], id: &str) -> Option<(String, Vec<String>)> {
        options.iter().find(|option| option.id == id).map(|option| {
            let all = option.options.iter().map(|one| one.value.clone()).collect();
            (option.current_value.clone(), all)
        })
    }

    fn all(words: &[&str]) -> Vec<String> {
        words.iter().map(|word| (*word).to_owned()).collect()
    }

    // With nothing chosen a session is offered what any of its models takes, lowest and slowest first, its
    // host's default level named; held to one, what that one takes, and an option it takes nothing of is not
    // offered at all.
    #[test]
    fn a_session_is_offered_what_the_models_it_may_reach_take() {
        let free = of(&listed(), &Chosen::default());
        assert_eq!(
            values(&free, MODEL).unwrap(),
            (
                "auto".to_owned(),
                all(&[
                    "auto",
                    "deep",
                    "box",
                    "provider:ANTHROPIC",
                    "provider:OPENAI_COMPATIBLE"
                ])
            )
        );
        assert_eq!(
            values(&free, REASONING).unwrap(),
            (
                "default".to_owned(),
                all(&["default", "low", "medium", "high"])
            )
        );
        assert_eq!(free[1].options[0].name, "Default (Medium)");
        assert_eq!(
            values(&free, SPEED).unwrap(),
            ("default".to_owned(), all(&["default", "standard", "fast"]))
        );
        let kinds: Vec<&str> = free.iter().map(|one| one.category.as_str()).collect();
        assert_eq!(kinds, ["model", "thought_level", "speed"]);

        for pin in [
            RouteTarget::Model { name: "box".into() },
            RouteTarget::Provider {
                provider: RouteProvider::OpenaiCompatible,
            },
        ] {
            let held = of(
                &listed(),
                &Chosen {
                    pin: Some(pin.clone()),
                    ..Chosen::default()
                },
            );
            assert_eq!(values(&held, MODEL).unwrap().0, value_of(&pin));
            assert_eq!(
                values(&held, REASONING).unwrap().1,
                all(&["default", "medium"])
            );
            assert_eq!(values(&held, SPEED), None);
        }
        // Held to the one provider there is, which is routed to.
        let mut one = listed();
        one.models.truncate(1);
        let pin = RouteTarget::Provider {
            provider: RouteProvider::Anthropic,
        };
        assert_eq!(
            values(&of(&one, &Chosen::default()), MODEL).unwrap().1,
            all(&["auto", "deep"])
        );
        let held = of(
            &one,
            &Chosen {
                pin: Some(pin),
                ..Chosen::default()
            },
        );
        let said = held[0].options.last().unwrap();
        assert_eq!(said.value, held[0].current_value);
        assert_eq!(
            said.description.as_deref(),
            Some("The host routes each call among these alone.")
        );
        assert!(
            of(
                &ModelListResult {
                    models: Vec::new(),
                    default_reasoning: None
                },
                &Chosen::default()
            )
            .is_empty()
        );
    }

    // What is in force is always what is shown as chosen: a model that is listed no more, a level and a speed
    // its model has not, each beside what may be chosen in its place.
    #[test]
    fn what_is_set_is_always_among_what_is_shown() {
        let options = of(
            &listed(),
            &Chosen {
                pin: Some(RouteTarget::Model {
                    name: "gone".into(),
                }),
                level: Some(ReasoningEffort::Max),
                speed: Some(CallSpeed::Ultrafast),
            },
        );
        for option in &options {
            let chosen = (option.options.iter()).find(|one| one.value == option.current_value);
            let chosen = chosen.unwrap_or_else(|| panic!("{option:?}"));
            assert!(
                chosen.description.as_deref().is_some_and(
                    |said| said.contains("not routed to") || said.contains("Not offered here")
                ),
                "{chosen:?}"
            );
        }
        let current: Vec<&str> = options
            .iter()
            .map(|one| one.current_value.as_str())
            .collect();
        assert_eq!(current, ["gone", "max", "ultrafast"]);
    }

    // Each value an option offers is one the host is asked for as it is meant, a model whose name reads as another
    // value among them; and nothing else is asked for.
    #[test]
    fn each_value_offered_asks_the_host_for_what_it_says() {
        let mut listed = listed();
        listed
            .models
            .push(entry("auto", RouteProvider::Openai, &[], &[]));
        let options = of(&listed, &Chosen::default());
        let session_id = SessionId::generate();
        let asks = |id: &str, value: &str| {
            request(
                &options,
                session_id,
                id,
                None,
                &Value::String(value.to_owned()),
            )
        };
        assert!(matches!(
            asks(MODEL, "auto"),
            Ok(Request::SessionUnpinRoute(_))
        ));
        for (value, meant) in [
            (
                "deep",
                RouteTarget::Model {
                    name: "deep".into(),
                },
            ),
            (
                "model:auto",
                RouteTarget::Model {
                    name: "auto".into(),
                },
            ),
            (
                "provider:ANTHROPIC",
                RouteTarget::Provider {
                    provider: RouteProvider::Anthropic,
                },
            ),
        ] {
            let Ok(Request::SessionPinRoute(asked)) = asks(MODEL, value) else {
                panic!("{value}");
            };
            assert_eq!(asked.target, meant);
        }
        for (value, level) in [("default", None), ("high", Some(ReasoningEffort::High))] {
            let Ok(Request::SessionSetReasoning(asked)) = asks(REASONING, value) else {
                panic!("{value}");
            };
            assert_eq!(asked.level, level);
        }
        let Ok(Request::SessionSetSpeed(asked)) = asks(SPEED, "fast") else {
            panic!("fast");
        };
        assert_eq!(asked.speed, Some(CallSpeed::Fast));
        for (id, value) in [
            (MODEL, "another"),
            (REASONING, "max"),
            (SPEED, "ultrafast"),
            ("mode", "ask"),
        ] {
            assert!(asks(id, value).is_err(), "{id} {value}");
        }
        let yes = Value::Bool(true);
        assert!(request(&options, session_id, SPEED, Some("boolean"), &yes).is_err());
        let fast = Value::String("fast".to_owned());
        assert!(request(&options, session_id, SPEED, Some("boolean"), &fast).is_err());
    }
}

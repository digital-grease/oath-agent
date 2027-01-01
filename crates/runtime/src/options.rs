//! Every setting a person's own files hold that `oath setup` offers: what
//! each does in one line, what it takes, and what holds where nothing sets it.
//!
//! A person should not have to know that something can be configured before
//! they can configure it, so setup shows this table and the readers' key lists
//! are held to it: a key a reader reads that is neither here nor in
//! [`ASKED`] or [`NOT_OFFERED`], with why, fails a test. Three files are
//! covered, those setup writes: `models.toml`'s entry for the deployment being
//! set up and for its model, and `[routing]`; the variable its binding in
//! `credentials.toml` reads last; and `config.toml`. What has a file or a
//! command of its own is named in [`ELSEWHERE`].
//!
//! The table says what to type and never judges it: a value is judged by the
//! reader of the file it goes in, once it is in it.

use oath_core::inference::{
    Modality, ModelLifecycle, PolicyTag, ReasoningIntensity, WorkloadClass,
};
use oath_execution::sandbox::toolchain;
pub use oath_inference::configuration::MODEL_KEYS;
use oath_inference::configuration::{
    MAX_PERCENT, MAX_SLOTS, MAX_TIMEOUT_SECONDS, PRICING_KEYS, PromptCache, ThinkingShown,
};

use crate::settings;
use crate::whose::{Change, Seen, Unset, Whose};

/// The largest whole number a file holds.
const ANY: u64 = i64::MAX.unsigned_abs();

/// What a setting takes, and so what a person is told to type.
#[derive(Debug, Clone, Copy)]
pub enum Takes {
    /// Yes or no.
    YesNo,
    /// A whole number, both ends included.
    Whole {
        /// The least.
        from: u64,
        /// The most; the largest a file holds for no bound of its own.
        to: u64,
    },
    /// A size in bytes or binary units.
    Size,
    /// One word or line.
    Text,
    /// A theme there is, by its name.
    Theme,
    /// One of these words.
    OneOf(fn() -> Vec<String>),
    /// Any of these words, or none.
    SomeOf(fn() -> Vec<String>),
    /// Words, each a path, a file's name or a glob.
    List,
    /// A program and its arguments.
    Program,
    /// `name=value`, each a word.
    Pairs,
    /// `name=number`, the names these.
    Numbers(fn() -> Vec<String>),
    /// Dollars, `2.50`.
    Dollars,
    /// A table, as the file holds one.
    Table,
    /// Where memory's vectors come from: nowhere, the local model or a server.
    Embedding,
    /// A folder and the commands a pass in it must have run.
    Checks,
}

impl Takes {
    /// What to type, in words.
    #[must_use]
    pub fn in_words(self) -> String {
        let listed = |names: fn() -> Vec<String>| names().join(", ");
        match self {
            Self::YesNo => "yes or no".to_owned(),
            Self::Whole { from, to: ANY } => format!("a whole number from {from}"),
            Self::Whole { from, to } => {
                format!("a whole number from {from} to {}", grouped(to))
            }
            Self::Size => "a size, in KiB, MiB, GiB or TiB".to_owned(),
            Self::Text => "a word or a line".to_owned(),
            Self::Theme => "a theme's name".to_owned(),
            Self::Dollars => "dollars, such as 2.50".to_owned(),
            Self::Table => "a table, as the file would hold it".to_owned(),
            Self::OneOf(names) => format!("one of {}", listed(names)),
            Self::SomeOf(names) => format!("none, or any of {}", listed(names)),
            Self::List => {
                "none, or each with a space before the next, quoted where one holds a space"
                    .to_owned()
            }
            Self::Program => {
                "a program and its arguments, as you would type them; no shell reads them"
                    .to_owned()
            }
            Self::Pairs => "name=value, with a space between two".to_owned(),
            Self::Numbers(names) => format!(
                "name=number, with a space between two, the names {}",
                listed(names)
            ),
            Self::Embedding => {
                "local, for the model oath runs itself, or an embedding server's URL".to_owned()
            }
            Self::Checks => "a folder's full path, then its commands".to_owned(),
        }
    }
}

/// One setting offered.
#[derive(Debug, Clone, Copy)]
pub struct Offered {
    /// Its key: in `config.toml`, its dotted path; else `deployment.`,
    /// `model.`, `routing.` or `credential.` and the key in that entry.
    pub key: &'static str,
    /// What it does.
    pub about: &'static str,
    /// What it takes.
    pub takes: Takes,
    /// What holds where nothing sets it and it has no default to show.
    pub unset: &'static str,
    /// An answer it takes.
    pub example: &'static str,
    /// What of its value an agent is shown.
    pub seen: Seen,
    /// Whose each way of changing it is to apply, where an agent proposes it.
    pub change: Change,
}

/// Settings about one thing.
#[derive(Debug, Clone, Copy)]
pub struct Group {
    /// What they are about.
    pub title: &'static str,
    /// The settings.
    pub settings: &'static [Offered],
}

/// Which file and entry a setting is in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Place {
    /// `models.toml`, the deployment being set up.
    Deployment,
    /// `models.toml`, the model it serves.
    Model,
    /// `models.toml`, `[routing]`.
    Routing,
    /// `credentials.toml`, the deployment's binding.
    Credential,
    /// `config.toml`.
    Config,
}

impl Offered {
    /// Where it is, and its key there.
    #[must_use]
    pub fn place(&self) -> (Place, &'static str) {
        for (prefix, place) in [
            ("deployment.", Place::Deployment),
            ("model.", Place::Model),
            ("routing.", Place::Routing),
            ("credential.", Place::Credential),
        ] {
            if let Some(key) = self.key.strip_prefix(prefix) {
                return (place, key);
            }
        }
        (Place::Config, self.key)
    }
}

impl Group {
    /// Whether its settings are the machine's, in `config.toml`, rather than
    /// a deployment's, a model's or routing's.
    #[must_use]
    pub fn is_config(&self) -> bool {
        self.settings
            .iter()
            .all(|setting| setting.place().0 == Place::Config)
    }
}

/// The setting `key` names.
#[must_use]
pub fn named(key: &str) -> Option<&'static Offered> {
    GROUPS
        .iter()
        .flat_map(|group| group.settings)
        .find(|setting| setting.key == key)
}

/// `n` with its thousands grouped by commas: `400,000`.
#[must_use]
pub fn grouped(n: u64) -> String {
    let digits = n.to_string();
    let mut out = String::with_capacity(digits.len() + digits.len() / 3);
    for (i, c) in digits.chars().enumerate() {
        if i > 0 && (digits.len() - i).is_multiple_of(3) {
            out.push(',');
        }
        out.push(c);
    }
    out
}

/// A closed vocabulary's names as the files spell them.
fn spelled<T: serde::Serialize>(all: impl IntoIterator<Item = T>) -> Vec<String> {
    all.into_iter()
        .filter_map(|one| match serde_json::to_value(one) {
            Ok(serde_json::Value::String(name)) => Some(name),
            _ => None,
        })
        .collect()
}

/// The workload classes a deployment may name: an embedding source is
/// configured apart.
fn workloads() -> Vec<String> {
    spelled(
        WorkloadClass::ALL
            .into_iter()
            .filter(|class| *class != WorkloadClass::Embedding),
    )
}

/// The policy labels a person declares: where a deployment is reached is
/// derived.
fn policy_tags() -> Vec<String> {
    spelled(PolicyTag::ALL.into_iter().filter(|tag| !tag.is_location()))
}

fn who_searches() -> Vec<String> {
    settings::SearchBy::NAMES.map(str::to_owned).to_vec()
}

fn modalities() -> Vec<String> {
    spelled(Modality::ALL)
}

fn lifecycles() -> Vec<String> {
    spelled([
        ModelLifecycle::Active,
        ModelLifecycle::Deprecated,
        ModelLifecycle::Disabled,
    ])
}

fn levels() -> Vec<String> {
    spelled(ReasoningIntensity::ALL)
}

fn level_words() -> Vec<String> {
    ReasoningIntensity::ALL
        .into_iter()
        .map(|level| level.word().to_owned())
        .collect()
}

/// Every capability a person may grant: those the host can enforce but what is its own to give, the
/// built-in tools' first.
fn capabilities() -> Vec<String> {
    let mut all: Vec<String> = crate::config::tool_capabilities()
        .into_iter()
        .map(str::to_owned)
        .collect();
    let every = oath_execution::SupportedCapabilities::this_build();
    let mut others: Vec<String> = (every.capabilities().map(ToString::to_string))
        .filter(|one| {
            // What is a process's or the host's own is given to no agent.
            let own = [
                crate::config::HOST_ONLY_CAPABILITIES,
                oath_core::capability::PROCESS_ONLY_CAPABILITIES,
            ];
            !all.contains(one) && !own.iter().any(|own| own.contains(&one.as_str()))
        })
        .collect();
    others.sort();
    all.extend(others);
    all
}

fn prices() -> Vec<String> {
    PRICING_KEYS.iter().map(|key| (*key).to_owned()).collect()
}

fn prompt_caches() -> Vec<String> {
    PromptCache::NAMES.map(|(name, _)| name.to_owned()).to_vec()
}

fn words_of<T, const N: usize>(names: [(&'static str, T); N]) -> Vec<String> {
    names.iter().map(|(name, _)| (*name).to_owned()).collect()
}

fn speeds() -> Vec<String> {
    oath_core::inference::Speed::ALL
        .map(|speed| speed.word().to_owned())
        .to_vec()
}

fn geos() -> Vec<String> {
    words_of(oath_inference::serving::InferenceGeo::NAMES)
}

fn verbosities() -> Vec<String> {
    words_of(oath_inference::serving::Verbosity::NAMES)
}

fn reasoning_modes() -> Vec<String> {
    words_of(oath_inference::serving::ReasoningMode::NAMES)
}

fn connections() -> Vec<String> {
    words_of(oath_inference::configuration::Connection::NAMES)
}

fn thinking_shown() -> Vec<String> {
    ThinkingShown::NAMES
        .map(|(name, _)| name.to_owned())
        .to_vec()
}

fn presets() -> Vec<String> {
    ["balanced", "frontier", "cheap", "fast", "local-first"]
        .map(str::to_owned)
        .to_vec()
}

fn color_depths() -> Vec<String> {
    [
        settings::ColorDepth::Auto,
        settings::ColorDepth::Sixteen,
        settings::ColorDepth::TwoFiftySix,
        settings::ColorDepth::TrueColor,
    ]
    .map(|depth| depth.as_str().to_owned())
    .to_vec()
}

const SECONDS: Takes = Takes::Whole {
    from: 1,
    to: MAX_TIMEOUT_SECONDS,
};
const PERCENT: Takes = Takes::Whole {
    from: 0,
    to: MAX_PERCENT,
};
const CALLS: Takes = Takes::Whole {
    from: 1,
    to: settings::MAX_TURN_CALLS,
};
const NO_PROGRESS: Takes = Takes::Whole {
    from: 1,
    to: settings::MAX_TURN_NO_PROGRESS as u64,
};
const TOKENS_WRITTEN: Takes = Takes::Whole {
    from: 1,
    to: crate::settings::MAX_TURN_OUTPUT_TOKENS,
};
const RUNNING: Takes = Takes::Whole {
    from: 1,
    to: settings::MAX_TURN_RUNNING_MINUTES,
};
const WAITING: Takes = Takes::Whole {
    from: 0,
    to: settings::MAX_TURN_WAITING_MINUTES,
};
const TOKENS: Takes = Takes::Whole { from: 1, to: ANY };

/// A change nobody need think about.
const YES: Whose = Whose::Yes;
const PROGRAM_RUNS: Whose = Whose::Hand("it names a program, which would run as you");
const WHERE_WORDS_GO: Whose = Whose::Hand("it decides where your words go");
const GIVES_MORE: Whose = Whose::Hand("it lets agents do more, or for longer");
const SPENDS_MORE: Whose = Whose::Hand("it lets more be spent");
const SAID_OF_A_MODEL: Whose =
    Whose::Hand("it says what a model can do, which oath then relies on");
const CALLS_MOVE: Whose = Whose::Hand("calls could go to another deployment");
const WHO_IS_FOLLOWED: Whose = Whose::Hand("it decides whose instructions are followed");
const WHAT_COMMANDS_GET: Whose = Whose::Hand("it changes what every command is given");
const LESS_TO_UNDO: Whose = Whose::Hand("less of what an agent does could be undone");
const LESS_CHECKED: Whose = Whose::Hand("less is checked before a change reaches your folder");
const AT_ONCE_MORE: Whose = Whose::Hand("more of them work, and spend, at once");
/// Why a change that is made by hand has the setting's name typed for it, and not a letter.
pub(crate) const TYPED: [&str; 4] = [
    why(PROGRAM_RUNS),
    why(WHERE_WORDS_GO),
    why(GIVES_MORE),
    why(WHO_IS_FOLLOWED),
];

const fn why(whose: Whose) -> &'static str {
    match whose {
        Whose::Hand(why) | Whose::Said(why) => why,
        Whose::Yes => "",
    }
}

/// A limit on what a turn or a task may do or spend: one nobody set is as much as there is.
const LIMIT: Change = Change::Amount {
    less: YES,
    more: Whose::Hand("it lets more be done, or spent, before it stops"),
    unset: Unset::Most,
};

/// Every setting offered, by what it is about.
pub const GROUPS: &[Group] = &[
    Group {
        title: "This deployment: its price, timeouts and what it is used for",
        settings: &[
            Offered {
                key: "deployment.pricing",
                about: "what its provider charges for a million tokens, so turns can be priced",
                takes: Takes::Numbers(prices),
                unset: "none: its turns are shown as not priced",
                example: "input=2 output=10 cached_input=0.1",
                seen: Seen::Value,
                change: Change::Always(SPENDS_MORE),
            },
            Offered {
                key: "deployment.workloads",
                about: "the work it is given. Naming a memory one is your yes to sending it memory",
                takes: Takes::SomeOf(workloads),
                unset: "all agents' work, and none of memory's",
                example: "AGENT_FOREGROUND AGENT_SUBTASK MEMORY_EXTRACTION",
                seen: Seen::Value,
                change: Change::Always(WHERE_WORDS_GO),
            },
            Offered {
                key: "deployment.policy_tags",
                about: "what you know of how it treats what it is sent",
                takes: Takes::SomeOf(policy_tags),
                unset: "none",
                example: "NO_EXTERNAL_RETENTION",
                seen: Seen::Value,
                change: Change::Always(WHERE_WORDS_GO),
            },
            Offered {
                key: "deployment.timeout_seconds",
                about: "the longest one call may take, however much it is answering",
                takes: SECONDS,
                unset: "600 for an answer sent whole; a streamed one, once it has begun, an \
                        hour from a provider and no limit from a server of yours",
                example: "900",
                seen: Seen::Value,
                change: Change::Amount {
                    less: CALLS_MOVE,
                    more: Whose::Said("you may wait longer for one that does not answer"),
                    unset: Unset::Unknown,
                },
            },
            Offered {
                key: "deployment.first_event_seconds",
                about: "the longest an answer may take to begin",
                takes: SECONDS,
                unset: "60, or as long as stall_seconds for a server of yours",
                example: "120",
                seen: Seen::Value,
                change: Change::Amount {
                    less: CALLS_MOVE,
                    more: Whose::Said("you may wait longer for one that does not answer"),
                    unset: Unset::Unknown,
                },
            },
            Offered {
                key: "deployment.stall_seconds",
                about: "the longest an answer may go quiet once it has begun",
                takes: SECONDS,
                unset: "300, and longer where a model thinks without a sign of it",
                example: "600",
                seen: Seen::Value,
                change: Change::Amount {
                    less: CALLS_MOVE,
                    more: Whose::Said("you may wait longer for one that does not answer"),
                    unset: Unset::Unknown,
                },
            },
            Offered {
                key: "deployment.prompt_cache",
                about: "how long Anthropic or OpenAI is asked to keep what your turns begin \
                        with, so that it is read at a fraction of its price",
                takes: Takes::OneOf(prompt_caches),
                unset: "auto: an hour at Anthropic in a turn you watch, and as long as the \
                        provider does by default otherwise",
                example: "long",
                seen: Seen::Value,
                change: Change::Always(Whose::Said(
                    "it changes how long its provider keeps your words, and what writing them there costs",
                )),
            },
            Offered {
                key: "deployment.thinking_shown",
                about: "what its provider is asked to show of a model as it works, beside its \
                        answer",
                takes: Takes::OneOf(thinking_shown),
                unset: "auto: what a Claude model writes for you between its steps, or else a \
                        summary of its thinking; `:thinking` hides either",
                example: "summaries",
                seen: Seen::Value,
                change: Change::Always(Whose::Said(
                    "you see more or less of what a model does as it works",
                )),
            },
            Offered {
                key: "deployment.connection",
                about: "how a turn's calls to OpenAI are made: over one connection kept for the \
                        turn, each saying only what is new, or as a request each",
                takes: Takes::OneOf(connections),
                unset: "auto: one connection at OpenAI's own addresses, and requests where that \
                        cannot be had",
                example: "http",
                seen: Seen::Value,
                change: Change::Always(YES),
            },
            Offered {
                key: "deployment.speed",
                about: "how fast its calls are served, sooner at more: `fast` at about twice the \
                        price, and OpenAI's `ultrafast` at up to six times it; `:speed` sets it \
                        for a session",
                takes: Takes::OneOf(speeds),
                unset: "the ordinary speed, or what your OpenAI project is set to",
                example: "fast",
                seen: Seen::Value,
                change: Change::Ranked {
                    order: speeds,
                    less: YES,
                    more: SPENDS_MORE,
                },
            },
            Offered {
                key: "deployment.inference_geo",
                about: "where Anthropic runs its calls: `us` for the United States alone, at a \
                        tenth more; a call it may not run there is refused, not run elsewhere",
                takes: Takes::OneOf(geos),
                unset: "wherever Anthropic has room, or what your workspace is set to",
                example: "us",
                seen: Seen::Value,
                change: Change::Always(WHERE_WORDS_GO),
            },
            Offered {
                key: "deployment.verbosity",
                about: "how many words an OpenAI model takes to answer",
                takes: Takes::OneOf(verbosities),
                unset: "as many as the model does by itself",
                example: "low",
                seen: Seen::Value,
                change: Change::Ranked {
                    order: verbosities,
                    less: YES,
                    more: Whose::Said("more is written, and paid for"),
                },
            },
            Offered {
                key: "deployment.reasoning_mode",
                about: "how thoroughly an OpenAI model works at a level: `pro` does more work for \
                        a hard task, and takes the tokens for it",
                takes: Takes::OneOf(reasoning_modes),
                unset: "as its level says",
                example: "pro",
                seen: Seen::Value,
                change: Change::Always(Whose::Said("it costs more, or less")),
            },
            Offered {
                key: "deployment.headers",
                about: "headers every request carries, as your provider or gateway takes them: \
                        `{ OpenAI-Organization = \"org_...\", OpenAI-Project = \"proj_...\" }` \
                        says who pays, for a key good for several; never a credential",
                takes: Takes::Table,
                unset: "none",
                example: "{ OpenAI-Project = \"proj_1\" }",
                seen: Seen::ThatItIsSet,
                change: Change::Always(WHERE_WORDS_GO),
            },
            Offered {
                key: "deployment.identify",
                about: "whether each call says which person it is for, by a name this machine \
                        made up: for a key several people share, so what one does is not \
                        answered by stopping all",
                takes: Takes::YesNo,
                unset: "no",
                example: "yes",
                seen: Seen::Value,
                change: Change::Always(WHERE_WORDS_GO),
            },
            Offered {
                key: "deployment.request",
                about: "fields every request to a server of yours carries, as it takes them: \
                        `{ temperature = 0.6, chat_template_kwargs = { enable_thinking = true } }`",
                takes: Takes::Table,
                unset: "none: the server's own",
                example: "{ temperature = 0.6 }",
                seen: Seen::ThatItIsSet,
                change: Change::Always(WHERE_WORDS_GO),
            },
            Offered {
                key: "deployment.local_network",
                about: "whether the server is on this host's network, so that it is reached \
                        nowhere else",
                takes: Takes::YesNo,
                unset: "no",
                example: "yes",
                seen: Seen::Value,
                change: Change::Always(WHERE_WORDS_GO),
            },
            Offered {
                key: "deployment.slots",
                about: "the most calls it is sent at once",
                takes: Takes::Whole {
                    from: 1,
                    to: MAX_SLOTS as u64,
                },
                unset: "1 for a server on this machine or its network, else no limit of its own",
                example: "2",
                seen: Seen::Value,
                change: Change::Always(YES),
            },
            Offered {
                key: "deployment.context_limit",
                about: "a window narrower than its model's, in tokens",
                takes: TOKENS,
                unset: "its model's",
                example: "128000",
                seen: Seen::Value,
                change: Change::Amount {
                    less: YES,
                    more: SAID_OF_A_MODEL,
                    unset: Unset::Unknown,
                },
            },
            Offered {
                key: "deployment.tools",
                about: "whether it can call tools, where that differs from its model",
                takes: Takes::YesNo,
                unset: "as its model",
                example: "yes",
                seen: Seen::Value,
                change: Change::Always(SAID_OF_A_MODEL),
            },
            Offered {
                key: "deployment.structured_output",
                about: "whether it can hold its answer to a schema, where that differs from its \
                        model",
                takes: Takes::YesNo,
                unset: "as its model",
                example: "yes",
                seen: Seen::Value,
                change: Change::Always(SAID_OF_A_MODEL),
            },
            Offered {
                key: "deployment.reasoning",
                about: "the levels it can reason at, where they differ from its model's",
                takes: Takes::SomeOf(levels),
                unset: "as its model",
                example: "OFF LOW MEDIUM HIGH",
                seen: Seen::Value,
                change: Change::Always(SAID_OF_A_MODEL),
            },
            Offered {
                key: "deployment.region",
                about: "where it is served, for your records: it changes no request",
                takes: Takes::Text,
                unset: "none",
                example: "us-east-1",
                seen: Seen::Value,
                change: Change::Always(Whose::Said("it changes no request that is sent")),
            },
            Offered {
                key: "deployment.service_tier",
                about: "your provider's service tier, for your records: it changes no request",
                takes: Takes::Text,
                unset: "none",
                example: "standard",
                seen: Seen::Value,
                change: Change::Always(Whose::Said("it changes no request that is sent")),
            },
            Offered {
                key: "credential.environment",
                about: "a variable to read its API key from where the key kept is not found",
                takes: Takes::Text,
                unset: "none",
                example: "WORK_API_KEY",
                seen: Seen::Value,
                change: Change::Always(WHERE_WORDS_GO),
            },
        ],
    },
    Group {
        title: "Its model: limits, and what it can do",
        settings: &[
            Offered {
                key: "model.context_limit",
                about: "its context window, in tokens",
                takes: TOKENS,
                unset: "required",
                example: "200000",
                seen: Seen::Value,
                change: Change::Amount {
                    less: YES,
                    more: SAID_OF_A_MODEL,
                    unset: Unset::Unknown,
                },
            },
            Offered {
                key: "model.output_limit",
                about: "the most it writes in one call, in tokens",
                takes: TOKENS,
                unset: "required",
                example: "64000",
                seen: Seen::Value,
                change: Change::Amount {
                    less: YES,
                    more: SAID_OF_A_MODEL,
                    unset: Unset::Unknown,
                },
            },
            Offered {
                key: "model.modalities",
                about: "what it reads",
                takes: Takes::SomeOf(modalities),
                unset: "TEXT",
                example: "TEXT IMAGE",
                seen: Seen::Value,
                change: Change::Always(SAID_OF_A_MODEL),
            },
            Offered {
                key: "model.tools",
                about: "whether it can call tools",
                takes: Takes::YesNo,
                unset: "not said: a probe finds out",
                example: "yes",
                seen: Seen::Value,
                change: Change::Always(SAID_OF_A_MODEL),
            },
            Offered {
                key: "model.structured_output",
                about: "whether it can hold its answer to a schema",
                takes: Takes::YesNo,
                unset: "not said: a probe finds out",
                example: "yes",
                seen: Seen::Value,
                change: Change::Always(SAID_OF_A_MODEL),
            },
            Offered {
                key: "model.reasoning",
                about: "the levels it can reason at",
                takes: Takes::SomeOf(levels),
                unset: "not said: a probe finds out",
                example: "OFF LOW MEDIUM HIGH",
                seen: Seen::Value,
                change: Change::Always(SAID_OF_A_MODEL),
            },
            Offered {
                key: "model.image_long_edge",
                about: "the longest side it reads an image at, in pixels: a larger one is scaled \
                        down before it is sent",
                takes: Takes::Whole {
                    from: 1,
                    to: oath_core::image::MAX_VIEW_SIDE as u64,
                },
                unset: "scaled only where its provider would refuse the image",
                example: "1568",
                seen: Seen::Value,
                change: Change::Always(YES),
            },
            Offered {
                key: "model.quality",
                about: "how good you find it at each kind of work, from 0 to 10,000, to choose \
                        between models by",
                takes: Takes::Numbers(workloads),
                unset: "100 for all of it",
                example: "AGENT_FOREGROUND=90 VERIFICATION=80",
                seen: Seen::Value,
                change: Change::Always(YES),
            },
            Offered {
                key: "model.lifecycle",
                about: "whether it is chosen: a deprecated model only where you pin it, a \
                        disabled one never",
                takes: Takes::OneOf(lifecycles),
                unset: "ACTIVE",
                example: "DEPRECATED",
                seen: Seen::Value,
                change: Change::Always(YES),
            },
            Offered {
                key: "model.family",
                about: "its family: a verifier is sooner given a model of another one",
                takes: Takes::Text,
                unset: "required",
                example: "claude",
                seen: Seen::Value,
                change: Change::Always(YES),
            },
            Offered {
                key: "model.version",
                about: "its version within the family",
                takes: Takes::Text,
                unset: "required",
                example: "sonnet-5.5",
                seen: Seen::Value,
                change: Change::Always(YES),
            },
            Offered {
                key: "model.after_refusal",
                about: "the model that answers instead where this one declines, once and told to \
                        you; never what its provider's policy blocked",
                takes: Takes::Text,
                unset: "none: the turn ends, saying why",
                example: "sonnet",
                seen: Seen::Value,
                change: Change::Set {
                    away: Whose::Said("a turn whose model declines ends there"),
                    to: WHERE_WORDS_GO,
                },
            },
            Offered {
                key: "model.provider_agnostic_name",
                about: "the name it goes by whoever serves it, for your records",
                takes: Takes::Text,
                unset: "none",
                example: "qwen3-coder-30b",
                seen: Seen::Value,
                change: Change::Always(YES),
            },
        ],
    },
    Group {
        title: "Choosing between deployments, once you have more than one",
        settings: &[
            Offered {
                key: "routing.preset",
                about: "what counts most: quality with an eye on cost, quality alone, cost, \
                        speed, or staying on this machine",
                takes: Takes::OneOf(presets),
                unset: "balanced",
                example: "cheap",
                seen: Seen::Value,
                change: Change::Always(YES),
            },
            Offered {
                key: "routing.cost_weight",
                about: "the share of its quality the dearest candidate loses, in percent",
                takes: PERCENT,
                unset: "the preset's: 20 for balanced",
                example: "40",
                seen: Seen::Value,
                change: Change::Always(YES),
            },
            Offered {
                key: "routing.latency_weight",
                about: "the share of what is left the slowest candidate loses, in percent",
                takes: PERCENT,
                unset: "the preset's: 0 for balanced",
                example: "30",
                seen: Seen::Value,
                change: Change::Always(YES),
            },
            Offered {
                key: "routing.local_first_margin",
                about: "how close to the best a local model must come to be chosen instead, in \
                        percent",
                takes: PERCENT,
                unset: "the preset's: 0 for balanced",
                example: "25",
                seen: Seen::Value,
                change: Change::Always(YES),
            },
            Offered {
                key: "routing.minimum_quality",
                about: "the least quality a fallback may have for each kind of work, from 0 to \
                        10,000",
                takes: Takes::Numbers(workloads),
                unset: "none",
                example: "AGENT_FOREGROUND=80",
                seen: Seen::Value,
                change: Change::Always(YES),
            },
        ],
    },
    Group {
        title: "What an agent may do without a flag saying so",
        settings: &[
            Offered {
                key: "grants.default",
                about: "the capabilities a turn has when no --allow names any. Fewer is safer; \
                        none leaves it no tool",
                takes: Takes::SomeOf(capabilities),
                unset: "every one the built-in tools use",
                example: "filesystem.read process.exec",
                seen: Seen::Value,
                change: Change::Items {
                    fewer: YES,
                    more: GIVES_MORE,
                },
            },
            Offered {
                key: "grants.also",
                about: "the capabilities a turn has beside those, so that one more leaves the rest \
                        as each build has them",
                takes: Takes::SomeOf(capabilities),
                unset: "none beside them",
                example: "web.search",
                seen: Seen::Value,
                change: Change::Items {
                    fewer: YES,
                    more: GIVES_MORE,
                },
            },
            Offered {
                key: "grants.without",
                about: "the capabilities a turn does not have, whichever of the two names them",
                takes: Takes::SomeOf(capabilities),
                unset: "it has every one they name",
                example: "process.spawn_background",
                seen: Seen::Value,
                change: Change::Items {
                    fewer: GIVES_MORE,
                    more: YES,
                },
            },
        ],
    },
    Group {
        title: "Turns: how hard a model thinks, and when a turn is stopped",
        settings: &[
            Offered {
                key: "turn.reasoning",
                about: "how hard a turn asks its model to think",
                takes: Takes::OneOf(level_words),
                unset: "medium",
                example: "high",
                seen: Seen::Value,
                change: Change::Always(Whose::Said(
                    "it costs more or less, and takes longer or less long, by which models answer",
                )),
            },
            Offered {
                key: "turn.max_model_calls",
                about: "the most model calls one turn makes",
                takes: CALLS,
                unset: "no limit",
                example: "200",
                seen: Seen::Value,
                change: LIMIT,
            },
            Offered {
                key: "turn.max_tool_calls",
                about: "the most tool calls one turn makes",
                takes: CALLS,
                unset: "no limit",
                example: "800",
                seen: Seen::Value,
                change: LIMIT,
            },
            Offered {
                key: "turn.max_running_minutes",
                about: "the most minutes one turn works, not counting its waits on you",
                takes: RUNNING,
                unset: "no limit",
                example: "120",
                seen: Seen::Value,
                change: LIMIT,
            },
            Offered {
                key: "turn.max_waiting_minutes",
                about: "the most minutes a turn waits for a provider's limit to pass, where no \
                        other deployment may answer; 0 never waits",
                takes: WAITING,
                unset: "as long as the provider says, and 15 minutes where it does not",
                example: "60",
                seen: Seen::Value,
                change: LIMIT,
            },
            Offered {
                key: "turn.max_cost",
                about: "the most dollars one turn and its workers may cost, by each \
                        deployment's `pricing`; one with none, and a plan's, is not counted",
                takes: Takes::Dollars,
                unset: "no limit",
                example: "2.5",
                seen: Seen::Value,
                change: LIMIT,
            },
            Offered {
                key: "turn.max_output_tokens",
                about: "the most tokens the models of one turn and its workers may write; a \
                        Claude model is told, and ends its work in time",
                takes: TOKENS_WRITTEN,
                unset: "no limit",
                example: "200000",
                seen: Seen::Value,
                change: LIMIT,
            },
            Offered {
                key: "turn.max_iterations_without_progress",
                about: "how many steps in a row may change nothing",
                takes: NO_PROGRESS,
                unset: "8",
                example: "12",
                seen: Seen::Value,
                change: LIMIT,
            },
        ],
    },
    Group {
        title: "Turns nobody watches, such as a script's: their own limits",
        settings: &[
            Offered {
                key: "turn.unattended.max_model_calls",
                about: "the most model calls one makes",
                takes: CALLS,
                unset: "16",
                example: "40",
                seen: Seen::Value,
                change: LIMIT,
            },
            Offered {
                key: "turn.unattended.max_tool_calls",
                about: "the most tool calls one makes",
                takes: CALLS,
                unset: "64",
                example: "200",
                seen: Seen::Value,
                change: LIMIT,
            },
            Offered {
                key: "turn.unattended.max_running_minutes",
                about: "the most minutes one works",
                takes: RUNNING,
                unset: "60",
                example: "90",
                seen: Seen::Value,
                change: LIMIT,
            },
            Offered {
                key: "turn.unattended.max_cost",
                about: "the most dollars one and its workers may cost",
                takes: Takes::Dollars,
                unset: "no limit",
                example: "1.5",
                seen: Seen::Value,
                change: LIMIT,
            },
            Offered {
                key: "turn.unattended.max_output_tokens",
                about: "the most tokens the models of one and its workers may write",
                takes: TOKENS_WRITTEN,
                unset: "no limit",
                example: "100000",
                seen: Seen::Value,
                change: LIMIT,
            },
            Offered {
                key: "turn.unattended.max_iterations_without_progress",
                about: "how many steps in a row may change nothing",
                takes: NO_PROGRESS,
                unset: "8",
                example: "12",
                seen: Seen::Value,
                change: LIMIT,
            },
        ],
    },
    Group {
        title: "The sandbox: your toolchains and a build cache",
        settings: &[
            Offered {
                key: "sandbox.toolchains",
                about: "folders of tools every sandbox may read, each a full path or under ~/",
                takes: Takes::List,
                unset: "none",
                example: "~/.rustup ~/.cargo",
                seen: Seen::Value,
                change: Change::Items {
                    fewer: YES,
                    more: GIVES_MORE,
                },
            },
            Offered {
                key: "sandbox.path",
                about: "folders within sandbox.toolchains whose programs are found by name",
                takes: Takes::List,
                unset: "none",
                example: "~/.cargo/bin",
                seen: Seen::Value,
                change: Change::Items {
                    fewer: YES,
                    more: GIVES_MORE,
                },
            },
            Offered {
                key: "sandbox.cache",
                about: "one build cache every sandbox shares and may write, so builds do not \
                        start from nothing",
                takes: Takes::YesNo,
                unset: "no",
                example: "yes",
                seen: Seen::Value,
                change: Change::Switch {
                    on: GIVES_MORE,
                    off: YES,
                },
            },
            Offered {
                key: "sandbox.cache_environment",
                about: "the variables that point build tools into that shared cache, each at a \
                        folder in it",
                takes: Takes::Pairs,
                unset: "six build tools'",
                example: "CARGO_HOME=cargo UV_CACHE_DIR=uv",
                seen: Seen::Value,
                change: Change::Always(WHAT_COMMANDS_GET),
            },
        ],
    },
    Group {
        title: "Checks that must have run before a child's work is published unasked",
        settings: &[Offered {
            key: "verify.required",
            about: "for a folder and all within it, the commands a verifier must have run",
            takes: Takes::Checks,
            unset: "none",
            example: "[{ folder = \"/home/me/src/project\", checks = [\"cargo test\"] }]",
            seen: Seen::ThatItIsSet,
            change: Change::Items {
                fewer: LESS_CHECKED,
                more: YES,
            },
        }],
    },
    Group {
        title: "Memory: how it is searched, and who curates it",
        settings: &[
            Offered {
                key: "memory.embedding",
                about: "what finds memories by meaning",
                takes: Takes::Embedding,
                unset: "nothing: memory is searched by its words",
                example: "local",
                seen: Seen::ThatItIsSet,
                change: Change::Always(WHERE_WORDS_GO),
            },
            Offered {
                key: "memory.curator",
                about: "the deployment that curates memory: one whose workloads name memory's",
                takes: Takes::Text,
                unset: "none: rules curate alone",
                example: "compatible",
                seen: Seen::Value,
                change: Change::Always(WHERE_WORDS_GO),
            },
            Offered {
                key: "memory.idle_consolidation_minutes",
                about: "how long the daemon is idle before it consolidates memory; 0 never does",
                takes: Takes::Whole {
                    from: 0,
                    to: settings::MAX_IDLE_CONSOLIDATION_MINUTES,
                },
                unset: "30",
                example: "60",
                seen: Seen::Value,
                change: Change::Always(Whose::Said("a model that does it costs what its calls do")),
            },
        ],
    },
    Group {
        title: "The shell: its theme, colours, mouse and editor",
        settings: &[
            Offered {
                key: "shell.theme",
                about: "how the full-screen client looks",
                takes: Takes::Theme,
                unset: "default",
                example: "nord",
                seen: Seen::Value,
                change: Change::Always(YES),
            },
            Offered {
                key: "shell.folder_themes",
                about: "a theme of its own for a folder and all within it",
                takes: Takes::Pairs,
                unset: "none",
                example: "~/work/site=light",
                seen: Seen::ThatItIsSet,
                change: Change::Always(YES),
            },
            Offered {
                key: "shell.color_depth",
                about: "the colours your terminal takes; auto asks it",
                takes: Takes::OneOf(color_depths),
                unset: "auto",
                example: "truecolor",
                seen: Seen::Value,
                change: Change::Always(YES),
            },
            Offered {
                key: "shell.color",
                about: "whether it draws in colour",
                takes: Takes::YesNo,
                unset: "yes",
                example: "no",
                seen: Seen::Value,
                change: Change::Always(YES),
            },
            Offered {
                key: "shell.mouse",
                about: "whether it takes the mouse",
                takes: Takes::YesNo,
                unset: "yes",
                example: "no",
                seen: Seen::Value,
                change: Change::Always(YES),
            },
            Offered {
                key: "shell.title",
                about: "whether it sets the terminal's title",
                takes: Takes::YesNo,
                unset: "yes",
                example: "no",
                seen: Seen::Value,
                change: Change::Always(YES),
            },
            Offered {
                key: "shell.banner",
                about: "whether it greets you with its theme's banner",
                takes: Takes::YesNo,
                unset: "yes",
                example: "no",
                seen: Seen::Value,
                change: Change::Always(YES),
            },
            Offered {
                key: "shell.animate",
                about: "whether anything in it moves",
                takes: Takes::YesNo,
                unset: "yes",
                example: "no",
                seen: Seen::Value,
                change: Change::Always(YES),
            },
            Offered {
                key: "shell.thinking",
                about: "whether it shows what a model says as it works, and its thinking",
                takes: Takes::YesNo,
                unset: "yes",
                example: "no",
                seen: Seen::Value,
                change: Change::Always(Whose::Said(
                    "you see more or less of what a model does as it works",
                )),
            },
            Offered {
                key: "shell.open",
                about: "the editor a file opens in, {path} and {line} filled in",
                takes: Takes::Program,
                unset: "$VISUAL, or $EDITOR",
                example: "nvim +{line} {path}",
                seen: Seen::ThatItIsSet,
                change: Change::Always(PROGRAM_RUNS),
            },
            Offered {
                key: "shell.open_wait",
                about: "whether the client waits until you close the editor it opened",
                takes: Takes::YesNo,
                unset: "yes",
                example: "no",
                seen: Seen::Value,
                change: Change::Always(YES),
            },
            Offered {
                key: "shell.history",
                about: "how many prompts are remembered; 0 keeps none",
                takes: Takes::Whole {
                    from: 0,
                    to: settings::MAX_SHELL_HISTORY as u64,
                },
                unset: "1000",
                example: "5000",
                seen: Seen::Value,
                change: Change::Amount {
                    less: Whose::Said("older prompts are gone"),
                    more: YES,
                    unset: Unset::Unknown,
                },
            },
            Offered {
                key: "shell.print_on_exit",
                about: "whether the conversation is left in your terminal when the client closes",
                takes: Takes::YesNo,
                unset: "no",
                example: "yes",
                seen: Seen::Value,
                change: Change::Always(Whose::Said(
                    "what you and your agent said stays in your terminal",
                )),
            },
        ],
    },
    Group {
        title: "Getting your attention: the bell, and a program of yours",
        settings: &[
            Offered {
                key: "notify.bell",
                about: "whether the terminal's bell rings for a question and at a turn's end",
                takes: Takes::YesNo,
                unset: "no",
                example: "yes",
                seen: Seen::Value,
                change: Change::Switch {
                    on: YES,
                    off: Whose::Said("you do not hear that something waits for you"),
                },
            },
            Offered {
                key: "notify.command",
                about: "a program run for each question and at each turn's end, as you and outside \
                        the sandbox: keep it out of folders agents work in",
                takes: Takes::Program,
                unset: "none",
                example: "notify-send --app-name=oath",
                seen: Seen::ThatItIsSet,
                change: Change::Set {
                    away: Whose::Said("you are not told that something waits for you"),
                    to: PROGRAM_RUNS,
                },
            },
        ],
    },
    Group {
        title: "Searching the web: who answers, and how much",
        settings: &[
            Offered {
                key: "search.by",
                about: "who searches: model, the conversation's own or the one named for \
                        WEB_SEARCH, where its provider can; a service, with a key of yours; \
                        searxng, a server of yours; or off, nobody",
                takes: Takes::OneOf(who_searches),
                unset: "model",
                example: "tavily",
                seen: Seen::Value,
                change: Change::Word {
                    word: "off",
                    to: Whose::Said("your agents look nothing up on the web"),
                    other: WHERE_WORDS_GO,
                },
            },
            Offered {
                key: "search.credential",
                about: "the credential a service is called with, by its name in credentials.toml",
                takes: Takes::Text,
                unset: "the one named for the service",
                example: "tavily",
                seen: Seen::Value,
                change: Change::Always(WHERE_WORDS_GO),
            },
            Offered {
                key: "search.address",
                about: "where your SearXNG is; its settings must allow the json format",
                takes: Takes::Text,
                unset: "none",
                example: "http://127.0.0.1:8080",
                seen: Seen::ThatItIsSet,
                change: Change::Always(WHERE_WORDS_GO),
            },
            Offered {
                key: "search.local_network",
                about: "whether that server may be another machine of your network",
                takes: Takes::YesNo,
                unset: "no",
                example: "yes",
                seen: Seen::Value,
                change: Change::Always(WHERE_WORDS_GO),
            },
            Offered {
                key: "search.searches",
                about: "how many searches a model may make for one question, each paid for",
                takes: Takes::Whole {
                    from: 1,
                    to: settings::MAX_SEARCHES as u64,
                },
                unset: "3",
                example: "10",
                seen: Seen::Value,
                change: LIMIT,
            },
            Offered {
                key: "search.country",
                about: "the country you are in, by its two letters, for what is found near you: \
                        said to whoever searches",
                takes: Takes::Text,
                unset: "not said",
                example: "DE",
                seen: Seen::Value,
                change: Change::Always(Whose::Said("it is told to whoever searches")),
            },
            Offered {
                key: "search.region",
                about: "your region or state, said to whoever searches",
                takes: Takes::Text,
                unset: "not said",
                example: "Bavaria",
                seen: Seen::Value,
                change: Change::Always(Whose::Said("it is told to whoever searches")),
            },
            Offered {
                key: "search.city",
                about: "your city, said to whoever searches",
                takes: Takes::Text,
                unset: "not said",
                example: "Munich",
                seen: Seen::Value,
                change: Change::Always(Whose::Said("it is told to whoever searches")),
            },
            Offered {
                key: "search.timezone",
                about: "your time zone, said to whoever searches",
                takes: Takes::Text,
                unset: "not said",
                example: "Europe/Berlin",
                seen: Seen::Value,
                change: Change::Always(Whose::Said("it is told to whoever searches")),
            },
        ],
    },
    Group {
        title: "Undo: what is kept to put a folder back",
        settings: &[
            Offered {
                key: "undo.enabled",
                about: "whether each turn's work can be undone",
                takes: Takes::YesNo,
                unset: "yes",
                example: "no",
                seen: Seen::Value,
                change: Change::Switch {
                    on: Whose::Said("it takes some of your disk"),
                    off: LESS_TO_UNDO,
                },
            },
            Offered {
                key: "undo.keep_turns",
                about: "how many of a session's latest turns can be undone",
                takes: Takes::Whole {
                    from: 1,
                    to: u32::MAX as u64,
                },
                unset: "50",
                example: "100",
                seen: Seen::Value,
                change: Change::Amount {
                    less: LESS_TO_UNDO,
                    more: Whose::Said("it takes more of your disk"),
                    unset: Unset::Unknown,
                },
            },
            Offered {
                key: "undo.keep_days",
                about: "for how many days a turn can be undone",
                takes: Takes::Whole {
                    from: 1,
                    to: u32::MAX as u64,
                },
                unset: "30",
                example: "14",
                seen: Seen::Value,
                change: Change::Amount {
                    less: LESS_TO_UNDO,
                    more: Whose::Said("it takes more of your disk"),
                    unset: Unset::Unknown,
                },
            },
            Offered {
                key: "undo.keep_bytes",
                about: "how much of a folder's past is kept",
                takes: Takes::Size,
                unset: "2GiB",
                example: "5GiB",
                seen: Seen::Value,
                change: Change::Room {
                    less: LESS_TO_UNDO,
                    more: Whose::Said("it takes more of your disk"),
                },
            },
            Offered {
                key: "undo.keep_present_bytes",
                about: "how much of what a folder holds now is kept",
                takes: Takes::Size,
                unset: "4GiB",
                example: "8GiB",
                seen: Seen::Value,
                change: Change::Room {
                    less: LESS_TO_UNDO,
                    more: Whose::Said("it takes more of your disk"),
                },
            },
            Offered {
                key: "undo.include",
                about: "globs of what Git ignores to keep anyway",
                takes: Takes::List,
                unset: "none",
                example: "data/**",
                seen: Seen::Value,
                change: Change::Items {
                    fewer: LESS_TO_UNDO,
                    more: Whose::Said("it takes more of your disk"),
                },
            },
            Offered {
                key: "undo.exclude",
                about: "globs of what to leave out",
                takes: Takes::List,
                unset: "none",
                example: "**/*.iso",
                seen: Seen::Value,
                change: Change::Items {
                    fewer: Whose::Said("it takes more of your disk"),
                    more: LESS_TO_UNDO,
                },
            },
        ],
    },
    Group {
        title: "A browser for your agents: which, how many, and what its pages load",
        settings: &[
            Offered {
                key: "browser.executable",
                about: "the browser run for them, Chromium or one made from it, by where it is; \
                        never your own window or anything you are signed in to",
                takes: Takes::Text,
                unset: "the first found of Chromium, Chrome, Brave, Edge and Vivaldi",
                example: "/usr/bin/chromium",
                seen: Seen::Value,
                change: Change::Always(PROGRAM_RUNS),
            },
            Offered {
                key: "browser.max",
                about: "the most run at once, all your agents' together; 0 gives them none",
                takes: Takes::Whole {
                    from: 0,
                    to: settings::MAX_BROWSERS as u64,
                },
                unset: "6",
                example: "2",
                seen: Seen::Value,
                change: Change::FromNone {
                    begins: GIVES_MORE,
                    ends: Whose::Said("your agents have no browser"),
                    between: YES,
                },
            },
            Offered {
                key: "browser.idle_minutes",
                about: "how long one goes unused before it is ended, its pages with it",
                takes: Takes::Whole {
                    from: 1,
                    to: settings::MAX_BROWSER_IDLE_MINUTES,
                },
                unset: "30",
                example: "120",
                seen: Seen::Value,
                change: Change::Amount {
                    less: YES,
                    more: GIVES_MORE,
                    unset: Unset::Unknown,
                },
            },
            Offered {
                key: "browser.loads",
                about: "whether a page of a site you said yes to loads what it needs from others, \
                        without which most pages do not work",
                takes: Takes::YesNo,
                unset: "yes",
                example: "no",
                seen: Seen::Value,
                change: Change::Switch {
                    on: GIVES_MORE,
                    off: Whose::Said("most sites do not work without what they load from others"),
                },
            },
        ],
    },
    Group {
        title: "Python: how many kernels run, and for how long",
        settings: &[
            Offered {
                key: "python.idle_minutes",
                about: "how long a kernel goes unused before it is saved and ended",
                takes: Takes::Whole {
                    from: 1,
                    to: settings::MAX_KERNEL_IDLE_MINUTES,
                },
                unset: "30",
                example: "60",
                seen: Seen::Value,
                change: Change::Always(YES),
            },
            Offered {
                key: "python.max_kernels",
                about: "the most kernels run at once",
                takes: Takes::Whole {
                    from: 1,
                    to: settings::MAX_KERNELS_BOUND as u64,
                },
                unset: "4",
                example: "8",
                seen: Seen::Value,
                change: Change::Always(YES),
            },
        ],
    },
    Group {
        title: "Instruction files read besides AGENTS.md",
        settings: &[Offered {
            key: "instructions.compatible",
            about: "other files read as a trusted folder's instructions, by name",
            takes: Takes::List,
            unset: "none",
            example: "CLAUDE.md",
            seen: Seen::Value,
            change: Change::Always(WHO_IS_FOLLOWED),
        }],
    },
];

/// Everything else an agent program's file says, each by its place in that file.
/// What setup asks of every program it asks by a question of its own.
pub const PROGRAM: &[Offered] = &[
    Offered {
        key: "description",
        about: "what it is good for, told to the agent that gives it tasks",
        takes: Takes::Text,
        unset: "nothing",
        example: "large changes across a project",
        seen: Seen::Value,
        change: Change::Always(WHERE_WORDS_GO),
    },
    Offered {
        key: "model",
        about: "the one model it uses; without one your main agent chooses among its own",
        takes: Takes::Text,
        unset: "your main agent chooses",
        example: "gemini-4-neon-high",
        seen: Seen::Value,
        change: Change::Always(WHERE_WORDS_GO),
    },
    Offered {
        key: "max_running",
        about: "how many of its tasks may run at once",
        takes: Takes::Whole { from: 1, to: 8 },
        unset: "2",
        example: "4",
        seen: Seen::Value,
        change: Change::Amount {
            less: YES,
            more: AT_ONCE_MORE,
            unset: Unset::Unknown,
        },
    },
    Offered {
        key: "wall_time_minutes",
        about: "the most minutes one task may work, less what it waits for answers",
        takes: Takes::Whole {
            from: 1,
            to: 24 * 60,
        },
        unset: "30",
        example: "90",
        seen: Seen::Value,
        change: Change::Amount {
            less: YES,
            more: GIVES_MORE,
            unset: Unset::Unknown,
        },
    },
    Offered {
        key: "keep_days",
        about: "how many days an ended task can be gone on with",
        takes: Takes::Whole { from: 1, to: 365 },
        unset: "30",
        example: "7",
        seen: Seen::Value,
        change: Change::Amount {
            less: YES,
            more: GIVES_MORE,
            unset: Unset::Unknown,
        },
    },
    Offered {
        key: "plan_share",
        about: "the most of a quota window of your plan's one task may use, in percent",
        takes: Takes::Whole { from: 1, to: 100 },
        unset: "no limit",
        example: "25",
        seen: Seen::Value,
        change: LIMIT,
    },
    Offered {
        key: "past_plan_tokens",
        about: "let a task go on past your plan's quota, which costs you more, for up to this \
                many tokens",
        takes: Takes::Whole {
            from: 1,
            to: 1_000_000_000,
        },
        unset: "it never pays past your plan",
        example: "500,000",
        seen: Seen::Value,
        change: Change::Amount {
            less: YES,
            more: SPENDS_MORE,
            unset: Unset::Least,
        },
    },
    Offered {
        key: "task_tokens",
        about: "the most tokens one task may use",
        takes: Takes::Whole {
            from: 1,
            to: 1_000_000_000,
        },
        unset: "no limit",
        example: "2,000,000",
        seen: Seen::Value,
        change: LIMIT,
    },
    Offered {
        key: "task_cost",
        about: "the most one task may cost, for a program that says what it costs as it works",
        takes: Takes::Text,
        unset: "no limit",
        example: "2.50 USD",
        seen: Seen::Value,
        change: LIMIT,
    },
    Offered {
        key: "data",
        about: "`private` where its vendor keeps what it reads, or it holds your own data",
        takes: Takes::OneOf(private_alone),
        unset: "not private",
        example: "private",
        seen: Seen::Value,
        change: Change::Always(WHERE_WORDS_GO),
    },
    Offered {
        key: "executable",
        about: "where its file is, when not where its own installer puts it",
        takes: Takes::Text,
        unset: "where its installer puts it",
        example: "/opt/antigravity/agy",
        seen: Seen::Value,
        change: Change::Always(PROGRAM_RUNS),
    },
    Offered {
        key: "network",
        about: "the hosts it needs to work, each with its port: its vendor's, for one",
        takes: Takes::List,
        unset: "none, so it reaches only where a key of `env` is good",
        example: "api.example.com:443",
        seen: Seen::Value,
        change: Change::Always(GIVES_MORE),
    },
    Offered {
        key: "local_network",
        about: "the machines of your own network it needs, by name or address, each with its \
                port: a model you serve there, for one",
        takes: Takes::List,
        unset: "none",
        example: "gpu.local:11434",
        seen: Seen::ThatItIsSet,
        change: Change::Always(GIVES_MORE),
    },
    Offered {
        key: "conversations",
        about: "the folder it keeps its conversations in, below your home, so that a task can be \
                taken up again",
        takes: Takes::Text,
        unset: "none, so a stopped task starts over",
        example: ".example/sessions",
        seen: Seen::ThatItIsSet,
        change: Change::Always(GIVES_MORE),
    },
    Offered {
        key: "own_files",
        about: "files and folders of yours it is shown, below your home, such as its settings",
        takes: Takes::List,
        unset: "none",
        example: ".example/config.toml",
        seen: Seen::Value,
        change: Change::Always(WHERE_WORDS_GO),
    },
    Offered {
        key: "project_files",
        about: "the files and folders a project has for it, such as its settings, which it is not \
                shown in a project you do not trust",
        takes: Takes::List,
        unset: "none, so it is shown them all but AGENTS.md",
        example: ".example, EXAMPLE.md",
        seen: Seen::Value,
        change: Change::Always(WHERE_WORDS_GO),
    },
    Offered {
        key: "env",
        about: "each variable it takes a key in, and the name `credentials.toml` gives that key; \
                it is given a stand-in",
        takes: Takes::Pairs,
        unset: "none",
        example: "EXAMPLE_API_KEY=example",
        seen: Seen::ThatItIsSet,
        change: Change::Always(WHERE_WORDS_GO),
    },
    Offered {
        key: "sign_in.command",
        about: "what it is given to sign you in at a terminal, where it does not say itself",
        takes: Takes::Program,
        unset: "it says itself",
        example: "login",
        seen: Seen::ThatItIsSet,
        change: Change::Always(PROGRAM_RUNS),
    },
    Offered {
        key: "sign_in.method",
        about: "which of the ways to sign in it offers, by its name for it",
        takes: Takes::Text,
        unset: "you are asked as you sign in",
        example: "api-key",
        seen: Seen::ThatItIsSet,
        change: Change::Always(WHERE_WORDS_GO),
    },
    Offered {
        key: "sign_in.check",
        about: "what it is given to say whether it is signed in",
        takes: Takes::Program,
        unset: "it is asked to open a conversation",
        example: "login status",
        seen: Seen::ThatItIsSet,
        change: Change::Always(PROGRAM_RUNS),
    },
    Offered {
        key: "sign_in.sign_out",
        about: "what it is given to end its sign-in with its vendor",
        takes: Takes::Program,
        unset: "nothing: its sign-in is only forgotten here",
        example: "logout",
        seen: Seen::ThatItIsSet,
        change: Change::Always(PROGRAM_RUNS),
    },
    Offered {
        key: "sign_in.files",
        about: "the files it keeps its sign-in in, below your home",
        takes: Takes::List,
        unset: "whatever it leaves as it signs in",
        example: ".example/auth.json",
        seen: Seen::ThatItIsSet,
        change: Change::Always(WHERE_WORDS_GO),
    },
    Offered {
        key: "sign_in.keyring",
        about: "whether it keeps its sign-in in the desktop's keyring, and so needs one of its own",
        takes: Takes::YesNo,
        unset: "no",
        example: "yes",
        seen: Seen::ThatItIsSet,
        change: Change::Always(WHERE_WORDS_GO),
    },
    Offered {
        key: "sign_in.network",
        about: "the hosts only signing in needs, each with its port",
        takes: Takes::List,
        unset: "none",
        example: "login.example.com:443",
        seen: Seen::ThatItIsSet,
        change: Change::Always(WHERE_WORDS_GO),
    },
];

/// The keys of an agent program's file setup asks for by a question of its own,
/// or writes from the answers to one.
pub const PROGRAM_ASKED: &[&str] = &[
    "schema_version",
    "protocol",
    "program",
    "command",
    "directory",
    "commands",
    "own_rules",
    "task_input",
    // Given with `past_plan_tokens`, and only with it.
    "pay_past_plan",
];

fn private_alone() -> Vec<String> {
    vec!["private".to_owned()]
}

impl Offered {
    /// Whether a program of `kind` has this setting of [`PROGRAM`].
    #[must_use]
    pub fn is_of(&self, kind: oath_core::program_agent::ProgramKind) -> bool {
        use oath_core::program_agent::ProgramKind;
        let of_the_known = ["plan_share", "past_plan_tokens", "executable"].contains(&self.key);
        let of_any = [
            "description",
            "model",
            "max_running",
            "wall_time_minutes",
            "keep_days",
            "task_tokens",
            "data",
        ]
        .contains(&self.key);
        match kind {
            ProgramKind::Antigravity => of_the_known || of_any,
            ProgramKind::Acp => !of_the_known,
            // Started for one answer: nothing goes on from it, and it speaks no
            // protocol to say how it signs in by.
            ProgramKind::Command => {
                !of_the_known
                    && !["conversations", "keep_days", "sign_in.method", "task_cost"]
                        .contains(&self.key)
            }
        }
    }
}

/// The keys setup asks for by a question of its own, or writes from the
/// answers to one, by the file or entry they are in.
pub const ASKED: &[(&str, &[&str])] = &[
    (
        "a deployment",
        &[
            "model",
            "provider",
            "provider_model",
            "endpoint",
            "credential",
            "workspace",
        ],
    ),
    (
        "a binding",
        &[
            "deployment",
            "type",
            "keyring",
            "account",
            "organization",
            "rule",
            "service_account",
            "workspace",
            "identity_token_file",
            "identity_token_command",
            "access_token_command",
            "identity_provider",
            "google_credentials",
            "impersonate",
            "aws_credentials_command",
            "environment_kept",
        ],
    ),
];

/// The keys setup does not offer, by the file or entry they are in, and why.
pub const NOT_OFFERED: &[(&str, &str, &str)] = &[
    ("a deployment", "script", "a scripted model is a test's"),
    ("config.toml", "schema_version", "the file's own version"),
    (
        "config.toml",
        "theme",
        "changes over a theme are a theme file's whole vocabulary; `ELSEWHERE` names it",
    ),
    ("a binding", "integration", "an MCP server's binding"),
    ("a binding", "issuer", "an MCP server's binding"),
    ("a binding", "client_id", "an MCP server's binding"),
    ("a binding", "redirect_port", "an MCP server's binding"),
    ("a binding", "scopes", "an MCP server's binding"),
    ("a binding", "plugin", "a plugin's binding"),
    ("a binding", "process", "a process's binding"),
    ("a binding", "destinations", "a process's binding"),
    ("a binding", "reveal", "a process's binding"),
    ("a binding", "inject", "a process's binding"),
    ("a binding", "username", "a process's binding"),
    (
        "a binding",
        "search",
        "a search service's binding, made with its key by `oath setup --search`",
    ),
    ("a binding", "header", "a process's binding"),
];

/// What else a person can set up, each with a file or a command of its own:
/// what it is, and where. A file is named beneath the person's configuration
/// directory.
pub const ELSEWHERE: &[(&str, &str)] = &[
    ("another deployment", "`oath model add`"),
    (
        "an agent program on this machine as a worker, such as Antigravity",
        "`oath agents add`",
    ),
    (
        "an MCP server, or an agent somewhere else",
        "a file in integrations/, then `oath extension list`",
    ),
    (
        "rules on what an agent may do, and paths it may never touch",
        "files in policies/, then `oath policy rules`",
    ),
    (
        "agent profiles, a role with its limits and instructions",
        "files in profiles/, then `oath profile list`",
    ),
    (
        "a theme of your own, or changes over one",
        "a file in themes/ or [theme] in config.toml, then `oath theme list`",
    ),
    (
        "a runtime plugin",
        "plugins/ and plugins.toml, then `oath extension list`",
    ),
    (
        "a password or token for an MCP server or for a program an agent runs",
        "credentials.toml, then `oath model key set`",
    ),
    (
        "following a folder's own instructions and rules",
        "`oath workspace trust`",
    ),
    (
        "the model that searches memory on this machine",
        "`oath memory install-embedder`",
    ),
    (
        "oath started when you log in",
        "`oath daemon install-service`",
    ),
    (
        "how an agent's context is put together",
        "harness.toml, then `oath eval policy`",
    ),
    (
        "what evaluation may spend, and cases of your own",
        "eval.toml, then `oath eval`",
    ),
];

/// Whether `folder`, as `sandbox.toolchains` names one, is there: a folder
/// that is not is left out of every sandbox, which setup says as it is
/// typed.
#[must_use]
pub fn toolchain_is_there(folder: &str, home: Option<&std::path::Path>) -> bool {
    if toolchain::check_folder(folder).is_err() {
        return false;
    }
    match (folder.strip_prefix("~/"), home) {
        (Some(rest), Some(home)) => home.join(rest).is_dir(),
        (Some(_), None) => false,
        (None, _) => std::path::Path::new(folder).is_dir(),
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::*;

    /// Every key the readers of the three files read, by the file or entry it
    /// is in and the key setup offers it by.
    fn read() -> Vec<(&'static str, &'static str, String)> {
        use oath_inference::configuration::{DEPLOYMENT_KEYS, ROUTING_KEYS};
        let mut out = Vec::new();
        let mut take = |place: &'static str, prefix: &str, keys: &[&'static str]| {
            for key in keys {
                out.push((place, *key, format!("{prefix}{key}")));
            }
        };
        take("a deployment", "deployment.", DEPLOYMENT_KEYS);
        take("a model", "model.", MODEL_KEYS);
        take("[routing]", "routing.", ROUTING_KEYS);
        let binding: Vec<&'static str> = oath_extensions::credentials::BINDING_KEYS
            .iter()
            .map(|(key, _)| *key)
            .collect();
        take("a binding", "credential.", &binding);
        // Each table of `config.toml`, by the keys within it.
        let tables: &[(&str, &[&str])] = &[
            ("instructions", &["compatible"]),
            ("undo", crate::instructions::UNDO_KEYS),
            ("memory", settings::MEMORY_KEYS),
            ("grants", settings::GRANTS_KEYS),
            ("shell", settings::SHELL_KEYS),
            ("sandbox", settings::SANDBOX_KEYS),
            ("python", settings::PYTHON_KEYS),
            ("notify", settings::NOTIFY_KEYS),
            ("search", settings::SEARCH_KEYS),
            ("browser", settings::BROWSER_KEYS),
            ("turn", settings::TURN_KEYS),
            ("verify", crate::required_checks::VERIFY_KEYS),
        ];
        for top in crate::instructions::CONFIG_KEYS {
            match tables.iter().find(|(table, _)| table == top) {
                None => take("config.toml", "", &[top]),
                Some((table, keys)) => {
                    for key in *keys {
                        if (*table, *key) == ("turn", "unattended") {
                            take(
                                "[turn.unattended]",
                                "turn.unattended.",
                                settings::TURN_UNATTENDED_KEYS,
                            );
                        } else {
                            take("a table of config.toml", &format!("{table}."), &[key]);
                        }
                    }
                }
            }
        }
        out
    }

    // A key a person's files hold is offered by setup, asked by a question of
    // its own, or named with why it is not: one a reader gains and setup does
    // not show would be one a person has to know of already. And nothing is
    // offered that no reader reads.
    #[test]
    fn every_key_the_files_hold_is_offered_asked_or_said_not_to_be() {
        let read = read();
        for (place, key, offered) in &read {
            let ways = [
                named(offered).is_some(),
                ASKED
                    .iter()
                    .any(|(at, keys)| at == place && keys.contains(key)),
                NOT_OFFERED.iter().any(|(at, k, _)| at == place && k == key),
            ];
            assert_eq!(
                ways.iter().filter(|way| **way).count(),
                1,
                "{place}'s `{key}` is offered, asked or not offered, one of the three: {ways:?}"
            );
        }
        let keys: BTreeSet<&str> = read
            .iter()
            .map(|(_, _, offered)| offered.as_str())
            .collect();
        for setting in GROUPS.iter().flat_map(|group| group.settings) {
            assert!(
                keys.contains(setting.key),
                "no reader reads {}",
                setting.key
            );
        }
        for (place, key) in ASKED
            .iter()
            .flat_map(|(place, keys)| keys.iter().map(move |key| (*place, *key)))
            .chain(NOT_OFFERED.iter().map(|(place, key, _)| (*place, *key)))
        {
            assert!(
                read.iter().any(|(at, k, _)| *at == place && *k == key),
                "{place} holds no `{key}`"
            );
        }
    }

    // The same of an agent program's file: every key its reader takes is
    // offered or asked, `sign_in`'s each by its own, and nothing else is.
    #[test]
    fn every_key_of_an_agent_programs_file_is_offered_or_asked() {
        let whole = oath_core::program_agent::ProgramSignInWay {
            command: vec!["a".into()],
            method: Some("b".into()),
            check: vec!["c".into()],
            sign_out: vec!["d".into()],
            files: vec!["e".into()],
            keyring: true,
            network: vec!["f:1".into()],
        };
        let of_signing_in: Vec<String> = serde_json::to_value(whole)
            .unwrap()
            .as_object()
            .unwrap()
            .keys()
            .map(|key| format!("sign_in.{key}"))
            .collect();
        let read: BTreeSet<&str> = oath_extensions::integration::PROGRAM_KEYS
            .iter()
            .copied()
            .filter(|key| *key != "sign_in")
            .chain(of_signing_in.iter().map(String::as_str))
            .collect();
        let shown: Vec<&str> = PROGRAM
            .iter()
            .map(|setting| setting.key)
            .chain(PROGRAM_ASKED.iter().copied())
            .collect();
        // And what is said to hold without a number is its compiled default.
        use oath_core::program_agent::ProgramAgentConfig as Config;
        for (key, default) in [
            ("max_running", Config::DEFAULT_RUNNING),
            ("wall_time_minutes", Config::DEFAULT_WALL_TIME_MINUTES),
            ("keep_days", Config::DEFAULT_KEEP_DAYS),
        ] {
            let setting = PROGRAM.iter().find(|s| s.key == key).unwrap();
            assert_eq!(setting.unset, default.to_string(), "{key}");
        }
        assert_eq!(shown.len(), read.len(), "each once: {shown:?}");
        assert_eq!(shown.into_iter().collect::<BTreeSet<_>>(), read);
    }

    // Each setting is offered once, and says what it does, what holds without
    // it and an answer it takes, on lines a terminal shows whole.
    #[test]
    fn each_setting_is_offered_once_and_says_what_it_does() {
        let mut seen = BTreeSet::new();
        for setting in GROUPS
            .iter()
            .flat_map(|group| group.settings)
            .chain(PROGRAM)
        {
            assert!(seen.insert(setting.key), "{} twice", setting.key);
            for text in [setting.about, setting.unset, setting.example] {
                assert!(!text.is_empty() && !text.contains('\n'), "{}", setting.key);
            }
            assert!(!setting.about.ends_with('.'), "{}", setting.key);
        }
    }

    // What setup says holds where nothing sets a key is what the host does: a
    // number or a word here that the compiled default has moved away from would
    // mislead a person choosing whether to change it.
    #[test]
    fn what_is_said_to_hold_without_a_setting_is_the_compiled_default() {
        use oath_inference::routing::Preset;
        let defaults = crate::instructions::default_entries();
        for setting in GROUPS
            .iter()
            .filter(|group| group.is_config())
            .flat_map(|group| group.settings)
        {
            let Some((_, value)) = defaults.iter().find(|(key, _)| *key == setting.key) else {
                continue;
            };
            let said = match (setting.takes, value) {
                (Takes::YesNo, serde_json::Value::Bool(on)) => {
                    if *on { "yes" } else { "no" }.to_owned()
                }
                (Takes::Size, serde_json::Value::Number(bytes)) => {
                    format!("{}GiB", bytes.as_u64().unwrap() >> 30)
                }
                (Takes::List, serde_json::Value::Array(items)) if items.is_empty() => {
                    "none".to_owned()
                }
                (_, serde_json::Value::String(word)) => word.clone(),
                (_, serde_json::Value::Number(n)) => n.to_string(),
                // The tool set and the cache's variables, said in words.
                (Takes::SomeOf(_) | Takes::Pairs, _) => continue,
                (takes, value) => panic!("{}: {takes:?} {value}", setting.key),
            };
            assert_eq!(setting.unset, said, "{}", setting.key);
        }
        let seconds = |d: std::time::Duration| d.as_secs().to_string();
        for (key, said) in [
            (
                "deployment.timeout_seconds",
                seconds(oath_inference::anthropic::DEFAULT_TIMEOUT),
            ),
            (
                "deployment.first_event_seconds",
                seconds(oath_inference::sse::FIRST_EVENT),
            ),
            (
                "deployment.stall_seconds",
                seconds(oath_inference::sse::STALL),
            ),
        ] {
            let unset = named(key).unwrap().unset;
            assert_eq!(unset.split([' ', ',']).next(), Some(said.as_str()), "{key}");
        }
        assert_eq!(
            oath_inference::openai::DEFAULT_TIMEOUT,
            oath_inference::anthropic::DEFAULT_TIMEOUT
        );
        assert_eq!(
            oath_inference::compatible::DEFAULT_TIMEOUT,
            oath_inference::anthropic::DEFAULT_TIMEOUT
        );
        let balanced = Preset::Balanced.preferences();
        for (key, weight) in [
            ("routing.cost_weight", balanced.cost_weight),
            ("routing.latency_weight", balanced.latency_weight),
            ("routing.local_first_margin", balanced.local_first_margin),
        ] {
            assert_eq!(
                named(key).unwrap().unset,
                format!("the preset's: {weight} for balanced")
            );
        }
        for preset in presets() {
            assert!(Preset::from_name(&preset).is_some(), "{preset}");
        }
        assert_eq!(toolchain::DEFAULT_CACHE_ENVIRONMENT.len(), 6);
    }

    // Each setting at each way it is changed: to more, to less, to none and to off. An agent's
    // proposal is applied on a yes by nothing but what is said here.
    #[test]
    fn whose_each_change_is_at_every_way_it_is_made() {
        /// What is expected of one, by a letter: a yes, a yes that says something, or by hand.
        fn whose(key: &str, was: &str, would: &str) -> char {
            let setting = named(key)
                .or_else(|| PROGRAM.iter().find(|setting| setting.key == key))
                .unwrap_or_else(|| panic!("no setting {key}"));
            let value = |text: &str| {
                (!text.is_empty()).then(|| {
                    let table: toml::Table = toml::from_str(&format!("v = {text}")).unwrap();
                    table["v"].clone()
                })
            };
            // Four hundred gibibytes free.
            match setting
                .change
                .of(value(was).as_ref(), value(would).as_ref(), Some(400 << 30))
            {
                Whose::Yes => 'y',
                Whose::Said(_) => 's',
                Whose::Hand(_) => 'h',
            }
        }
        // The same whichever way it goes.
        let mut tried = BTreeSet::new();
        for (whichever, keys) in [
            (
                'y',
                "shell.theme shell.folder_themes shell.color_depth shell.color shell.mouse \
                 shell.title shell.banner shell.animate shell.open_wait python.idle_minutes \
                 python.max_kernels deployment.connection deployment.slots \
                 model.provider_agnostic_name model.image_long_edge model.quality \
                 model.lifecycle model.family model.version routing.preset routing.cost_weight \
                 routing.latency_weight routing.local_first_margin routing.minimum_quality",
            ),
            (
                's',
                "shell.thinking shell.print_on_exit turn.reasoning deployment.region \
                 deployment.service_tier deployment.thinking_shown deployment.reasoning_mode \
                 deployment.prompt_cache memory.idle_consolidation_minutes search.country \
                 search.region search.city search.timezone",
            ),
            (
                'h',
                "shell.open browser.executable sandbox.cache_environment search.credential \
                 search.address search.local_network memory.embedding memory.curator \
                 instructions.compatible credential.environment deployment.pricing \
                 deployment.workloads deployment.policy_tags deployment.inference_geo \
                 deployment.identify deployment.local_network deployment.headers \
                 deployment.request deployment.tools deployment.structured_output \
                 deployment.reasoning model.modalities model.tools model.structured_output \
                 model.reasoning description model data own_files project_files executable \
                 network conversations local_network env sign_in.command sign_in.check \
                 sign_in.sign_out sign_in.method sign_in.files sign_in.keyring sign_in.network",
            ),
        ] {
            for key in keys.split_whitespace() {
                for (was, would) in [
                    ("", "\"a\""),
                    ("\"a\"", ""),
                    ("1", "2"),
                    ("2", "0"),
                    ("true", "false"),
                    ("[\"a\"]", "[]"),
                    ("{ a = 1 }", "{ b = 1 }"),
                ] {
                    assert_eq!(whose(key, was, would), whichever, "{key} {was} to {would}");
                }
                tried.insert(key);
            }
        }
        // And each that depends on which way.
        for (key, ways) in [
            ("shell.history", "1000>2000 y, 1000>10 s, 1000>0 s, 0>5 y"),
            ("notify.bell", "false>true y, true>false s"),
            (
                "notify.command",
                "[\"a\"]> s, [\"a\"]>[] s, >[\"a\"] h, [\"a\"]>[\"b\"] h",
            ),
            ("browser.max", "0>1 h, 0>6 h, 6>0 s, 6>2 y, 2>6 y"),
            ("browser.idle_minutes", "30>5 y, 30>60 h"),
            ("browser.loads", "true>false s, false>true h"),
            (
                "grants.default",
                "[\"a\",\"b\"]>[\"a\"] y, [\"a\"]>[] y, []>[\"a\"] h",
            ),
            ("grants.also", "[\"a\"]>[] y, []>[\"a\"] h, >[\"a\"] h"),
            ("grants.without", "[\"a\"]>[] h, []>[\"a\"] y, >[\"a\"] y"),
            (
                "sandbox.toolchains",
                "[\"/a\"]> y, >[\"/a\"] h, [\"/a\"]>[\"/b\"] h",
            ),
            ("sandbox.path", "[\"/a\"]>[] y, []>[\"/a\"] h"),
            ("sandbox.cache", "true>false y, false>true h"),
            (
                "verify.required",
                ">[{f=1}] y, [{f=1}]>[{f=1},{f=2}] y, [{f=1}]> h, [{f=1}]>[{f=2}] h",
            ),
            ("undo.enabled", "false>true s, true>false h"),
            ("undo.keep_turns", "50>60 s, 50>10 h"),
            ("undo.keep_days", "30>60 s, 30>1 h"),
            (
                "undo.keep_bytes",
                "\"2GiB\">\"3GiB\" s, \"2GiB\">\"99GiB\" h, \"2GiB\">\"1GiB\" h",
            ),
            (
                "undo.keep_present_bytes",
                "\"4GiB\">\"5GiB\" s, \"4GiB\">\"99GiB\" h, \"4GiB\">\"1GiB\" h",
            ),
            ("undo.include", "[]>[\"a\"] s, [\"a\"]>[] h"),
            ("undo.exclude", "[\"a\"]>[] s, []>[\"a\"] h"),
            (
                "search.by",
                "\"model\">\"off\" s, \"off\">\"model\" h, \"model\">\"exa\" h, \"exa\"> h",
            ),
            ("search.searches", "3>1 y, 3>5 h"),
            (
                "deployment.verbosity",
                "\"high\">\"low\" y, \"low\">\"high\" s, \"high\">\"loud\" s, \"low\"> s",
            ),
            (
                "deployment.speed",
                "\"fast\">\"standard\" y, >\"standard\" y, \"fast\"> h, >\"fast\" h, \
                 \"fast\">\"ultrafast\" h",
            ),
            ("deployment.timeout_seconds", "600>900 s, 600>60 h, >60 h"),
            ("deployment.first_event_seconds", "60>90 s, 60>10 h"),
            ("deployment.stall_seconds", "300>600 s, 300>10 h"),
            ("deployment.context_limit", "9>8 y, 8>9 h, >9 h"),
            ("model.context_limit", "9>8 y, 8>9 h"),
            ("model.output_limit", "9>8 y, 8>9 h"),
            ("model.after_refusal", "\"a\"> s, >\"a\" h, \"a\">\"b\" h"),
            ("max_running", "2>1 y, 2>4 h"),
            ("wall_time_minutes", "30>10 y, 30>60 h"),
            ("keep_days", "30>1 y, 30>60 h"),
            ("plan_share", ">10 y, 10>5 y, 5>10 h, 5> h"),
            ("past_plan_tokens", ">10 h, 10>5 y, 5>10 h, 5> y"),
            ("task_tokens", ">10 y, 10>5 y, 5>10 h, 5> h"),
            (
                "task_cost",
                ">\"5.00 USD\" y, \"5.00 USD\">\"2.00 USD\" y, \"2 USD\">\"5 USD\" h",
            ),
        ] {
            assert!(tried.insert(key), "{key} twice");
            for way in ways.split(", ") {
                let (way, expected) = way.rsplit_once(' ').unwrap();
                let (was, would) = way.split_once('>').unwrap();
                assert_eq!(whose(key, was, would).to_string(), expected, "{key} {way}");
            }
        }
        // A limit is set or lowered on a yes, and raised or lifted by hand.
        for of in ["turn.", "turn.unattended."] {
            for limit in [
                "max_model_calls",
                "max_tool_calls",
                "max_running_minutes",
                "max_cost",
                "max_output_tokens",
                "max_iterations_without_progress",
                "max_waiting_minutes",
            ] {
                let Some(setting) = named(&format!("{of}{limit}")) else {
                    assert_eq!((of, limit), ("turn.unattended.", "max_waiting_minutes"));
                    continue;
                };
                for (was, would, expected) in [
                    ("", "2", 'y'),
                    ("5", "2", 'y'),
                    ("2", "5", 'h'),
                    ("2", "", 'h'),
                ] {
                    assert_eq!(whose(setting.key, was, would), expected, "{}", setting.key);
                }
                assert!(tried.insert(setting.key));
            }
        }
        for setting in GROUPS
            .iter()
            .flat_map(|group| group.settings)
            .chain(PROGRAM)
        {
            assert!(tried.contains(setting.key), "{} is not tried", setting.key);
        }
    }

    // A setting whose value is a program is never one a yes sets, whatever its row says; and what
    // its arguments are is shown to no model.
    #[test]
    fn no_setting_that_names_a_program_is_set_on_a_yes_or_shown_with_its_arguments() {
        let program = toml::Value::Array(vec!["/bin/a".into(), "--key=x".into()]);
        let mut found = 0;
        for setting in GROUPS
            .iter()
            .flat_map(|group| group.settings)
            .chain(PROGRAM)
        {
            if !matches!(setting.takes, Takes::Program) {
                continue;
            }
            found += 1;
            assert_eq!(setting.seen, Seen::ThatItIsSet, "{}", setting.key);
            for was in [None, Some(toml::Value::Array(vec!["/bin/b".into()]))] {
                assert!(
                    matches!(
                        setting.change.of(was.as_ref(), Some(&program), None),
                        Whose::Hand(_)
                    ),
                    "{}",
                    setting.key
                );
            }
        }
        assert!(found >= 5, "{found}");
    }
}

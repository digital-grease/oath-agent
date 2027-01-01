//! A person's daily settings in `config.toml`: `[memory]`, `[grants]`,
//! `[shell]`, `[sandbox]`, `[python]`, `[notify]` and `[turn]` (for `[turn]`).
//!
//! ```toml
//! schema_version = 1
//!
//! [memory]
//! embedding = { endpoint = "http://127.0.0.1:8081/v1/embeddings", model = "nomic-embed-text", dimensions = 768, credential = "embedder" }
//! # or: embedding = { local = true }
//! curator = "local-qwen"              # a deployment in models.toml naming a memory workload
//! idle_consolidation_minutes = 30
//!
//! [grants]
//! default = ["filesystem.read", "filesystem.write", "process.exec"]
//!
//! [shell]
//! history = 1000
//! mouse = true
//! color = true
//! title = true
//! print_on_exit = false
//! open = ["nvim", "+{line}", "{path}"]
//! open_wait = true
//!
//! [sandbox]
//! toolchains = ["~/.rustup", "~/.cargo"]
//! path = ["~/.cargo/bin"]
//! cache = true
//! cache_environment = { CARGO_HOME = "cargo", UV_CACHE_DIR = "uv" }
//!
//! [python]
//! idle_minutes = 30
//! max_kernels = 4
//!
//! [notify]
//! bell = true
//! command = ["notify-send", "--app-name=oath"]
//!
//! [turn]
//! max_model_calls = 200
//! max_tool_calls = 800
//! max_iterations_without_progress = 8
//! reasoning = "medium"
//! ```
//!
//! Each key is a flag's default: the command line's flag overrides it, and
//! the inspection shows both ([`crate::effective`]). Each is read by the
//! reader that reads `[undo]` ([`crate::instructions::parse_config_values`])
//! from the system's and the person's file, never a project's, the person's
//! over the system's key by key. A key this build does not read is set aside with a notice; a value of the wrong type, or one the key does
//! not take, sets its file aside whole, as `[undo]`'s does.
//!
//! **`[grants]` fails closed.** `grants.default` is the set `--allow`
//! gives: absent, the whole tool set as before; `default = []`, no tool at
//! all, since an empty list a person wrote is a narrowing and never a grant
//! of everything. `grants.also` is what is given beside that and
//! `grants.without` what is not whichever of the two names it, so that one
//! more or one fewer leaves the rest as each build has it. A file set aside whole would drop a narrowing it held and widen what a session is granted, so a file set aside that
//! names `grants` refuses the host's start instead ([`crate::instructions::Loaded::refusal`]): a choice that fails
//! closed rather than setting the file aside, as a file with a bad `[undo]` is.
//!
//! **`[sandbox]` narrows nothing and widens what a sandbox shows**: the person's toolchain folders, read-only, and their build cache. Read
//! from the system's and the person's file alone, never a project's, each value's form checked as it is read
//! ([`oath_execution::sandbox::toolchain`]): a folder `~/…` or absolute, a `PATH` entry inside a folder the same file declares, and each
//! cache variable none the sandbox sets and no `LD_` one. A file set aside gives no toolchain, which shows less; what each folder is on
//! the host is judged at the host's start.
//!
//! **`[python]` bounds the host's kernels**: how long one may go unused before it is saved and ended, and how many run at once. A host's
//! setting, read from the system's and the person's file alone, never a project's: a repository could otherwise keep every kernel alive or
//! let none run. A file set aside gives the defaults, [`crate::kernels::IDLE_KERNEL_MINUTES`] and [`crate::kernels::MAX_LIVE_KERNELS`].
//!
//! **`[notify]` is the person's own**: whether the clients ring the terminal's bell, and a program the daemon runs once per question and
//! once per root turn's end ([`crate::notify`]). Read from the system's and the person's file alone, never a project's: a repository
//! naming a program the daemon runs would be a repository running code outside every sandbox. A file set aside gives none.
//!
//! **`[turn]` bounds what one of the person's turns spends** ([`crate::budget::TurnLimits`]): its model calls and its tool calls, which
//! nothing bounds where no key does, and how many iterations in a row may change nothing before it is stopped. A child's budget is carved
//! from it. Read from the system's and the person's file alone, never a project's: a repository could otherwise let a turn spend without
//! end, or stop every turn at its first call. Like `[grants]`, it fails closed: a file naming `[turn]` that is set aside would drop a
//! bound the person set, so it refuses the host's start instead ([`crate::instructions::Loaded::refusal`]). A turn no person is known to
//! watch, a headless command's or one a request declared nothing for, runs within `[turn.unattended]` and `[turn]` both, sixteen model
//! calls, sixty-four tool calls and an hour of running time unless the table says otherwise. Evaluation's turns are bounded by their own
//! ([`crate::budget::TurnLimits::unattended`]), never by this.

use oath_core::config_error::{ConfigFault, KeyPath, unknown_keys};
use serde::Serialize;

/// The idle-consolidation interval a host keeps when nothing sets one, in
/// minutes.
pub const DEFAULT_IDLE_CONSOLIDATION_MINUTES: u64 = 30;

/// The longest idle-consolidation interval a file may set, in minutes.
///
/// **Provisional**: a week, past which a session's consolidation would
/// wait longer than any person's session runs; the bound keeps the minutes'
/// seconds within a whole number.
pub const MAX_IDLE_CONSOLIDATION_MINUTES: u64 = 7 * 24 * 60;

/// The prompts the full-screen client's history keeps when nothing sets a
/// number (**Provisional** there).
pub const DEFAULT_SHELL_HISTORY: u32 = 1000;

/// The most prompts `[shell] history` may keep.
///
/// **Provisional**: a hundred times the default, a bound so a mistyped
/// number cannot make the history file grow without end.
pub const MAX_SHELL_HISTORY: u32 = 100_000;

/// The most arguments `[shell] open` may list.
///
/// **Provisional**: an editor's command line with its flags is a handful;
/// thirty-two refuses only what is not one.
pub const MAX_OPEN_ARGUMENTS: usize = 32;

/// The most folders `[shell.folder_themes]` maps.
///
/// **Provisional**: far more folders than a person gives looks of their own,
/// and a bound on what a file can make the client compare against.
pub const MAX_FOLDER_THEMES: usize = 256;

/// The depth the full-screen client draws at, as `[shell] color_depth`
/// names it.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
pub enum ColorDepth {
    /// Whatever `COLORTERM` and `TERM` say.
    #[default]
    #[serde(rename = "auto")]
    Auto,
    /// The sixteen names alone.
    #[serde(rename = "16")]
    Sixteen,
    /// The sixteen and the 240 fixed colours.
    #[serde(rename = "256")]
    TwoFiftySix,
    /// Any `#rrggbb`.
    #[serde(rename = "truecolor")]
    TrueColor,
}

impl ColorDepth {
    /// Its word.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Sixteen => "16",
            Self::TwoFiftySix => "256",
            Self::TrueColor => "truecolor",
        }
    }
}

/// Whether `name` is a theme's name: lower-case letters, digits and
/// hyphens, starting with a letter or digit, at most 32. The same rule as
/// the client's (`oath_tui::theme::reader::theme_name`), which a test of
/// the command line holds this to.
#[must_use]
pub fn theme_name(name: &str) -> bool {
    let mut chars = name.chars();
    chars
        .next()
        .is_some_and(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
        && chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
        && name.chars().count() <= 32
}

/// The keys `[memory]` reads.
pub const MEMORY_KEYS: &[&str] = &["embedding", "curator", "idle_consolidation_minutes"];

/// The keys an endpoint's `memory.embedding` reads.
pub const EMBEDDING_KEYS: &[&str] = &[
    "endpoint",
    "model",
    "dimensions",
    "credential",
    "local_network",
    "local",
];

/// The keys `[grants]` reads.
pub const GRANTS_KEYS: &[&str] = &["default", "also", "without"];

/// The keys `[sandbox]` reads.
pub const SANDBOX_KEYS: &[&str] = &["toolchains", "path", "cache", "cache_environment"];

/// The keys `[python]` reads.
pub const PYTHON_KEYS: &[&str] = &["idle_minutes", "max_kernels"];

/// The longest `[python] idle_minutes` a file may set.
///
/// **Provisional**: a week, as `[memory]`'s interval's bound, past which a
/// kernel would outlive any person's working session; a kernel's minutes'
/// seconds stay a whole number.
pub const MAX_KERNEL_IDLE_MINUTES: u64 = 7 * 24 * 60;

/// The most kernels `[python] max_kernels` may let a host run at once.
///
/// **Provisional**: sixteen times four, a bound so a mistyped number cannot let
/// a host start kernels until the machine's memory runs out; one is the least,
/// since none would let no execution run.
pub const MAX_KERNELS_BOUND: u32 = 64;

/// The keys `[notify]` reads.
pub const NOTIFY_KEYS: &[&str] = &["bell", "command"];

/// The keys `[browser]` reads.
pub const BROWSER_KEYS: &[&str] = &["executable", "max", "idle_minutes", "loads"];

/// The most browsers `[browser] max` may let a host run at once.
///
/// **Provisional**: more than any machine a person works at would hold, each a browser with its
/// pages, so it refuses only a mistyped number.
pub const MAX_BROWSERS: u32 = 64;

/// The most minutes `[browser] idle_minutes` may keep one nobody uses: a week, as a kernel's.
pub const MAX_BROWSER_IDLE_MINUTES: u64 = 10_080;

/// The keys `[search]` reads.
pub const SEARCH_KEYS: &[&str] = &[
    "by",
    "credential",
    "address",
    "local_network",
    "searches",
    "country",
    "region",
    "city",
    "timezone",
];

/// The keys `[turn]` reads.
pub const TURN_KEYS: &[&str] = &[
    "max_model_calls",
    "max_tool_calls",
    "max_iterations_without_progress",
    "max_running_minutes",
    "max_waiting_minutes",
    "max_output_tokens",
    "max_cost",
    "reasoning",
    "unattended",
];

/// The keys `[turn.unattended]` reads: the bounds of a turn no person is
/// known to watch.
pub const TURN_UNATTENDED_KEYS: &[&str] = &[
    "max_model_calls",
    "max_tool_calls",
    "max_iterations_without_progress",
    "max_running_minutes",
    "max_output_tokens",
    "max_cost",
];

/// The most tokens `max_output_tokens` may let one turn's models write.
///
/// **Provisional**: a billion, past what any turn could write in the week it may run.
pub const MAX_TURN_OUTPUT_TOKENS: u64 = 1_000_000_000;

/// The most dollars `max_cost` may let one turn cost.
///
/// **Provisional**: a million, so it refuses only a number no person could mean.
pub const MAX_TURN_COST: f64 = 1_000_000.0;

/// The most minutes of running time `[turn]` or `[turn.unattended]` may let
/// one turn have.
///
/// **Provisional**: a week, far past any turn, so it refuses only a number
/// no turn could mean.
pub const MAX_TURN_RUNNING_MINUTES: u64 = 10_080;

/// The most minutes `[turn] max_waiting_minutes` may be. **Provisional**: a
/// month, past any limit that passes by itself.
pub const MAX_TURN_WAITING_MINUTES: u64 = 43_200;

/// The minutes of running time an unattended turn has unless
/// `[turn.unattended] max_running_minutes` says otherwise: time it runs, not
/// time it waits on a person, a sign-in, a process or a pause.
///
/// **Provisional**: sixteen model calls of a slow model with tool calls between
/// fit well inside an hour, while the sixty-four tool calls the call bounds
/// alone allow, at a process's ten minutes each, would run for more than ten.
pub const UNATTENDED_RUNNING_MINUTES: u64 = 60;

/// The level a turn prefers to reason at where neither `[turn] reasoning`
/// nor its session sets one: so that a host's turns think before they act
/// unless a person says otherwise. Met by the nearest level a deployment offers
/// where it lacks it.
pub const DEFAULT_REASONING: oath_core::inference::ReasoningIntensity =
    oath_core::inference::ReasoningIntensity::Medium;

/// The most model calls, or tool calls, `[turn]` may let one turn make.
///
/// **Provisional**: far past any turn a person sits through, so it refuses
/// only a number no turn could reach, never one a person means.
pub const MAX_TURN_CALLS: u64 = 1_000_000;

/// The most iterations without progress `[turn]` may let one turn make.
///
/// **Provisional**: a thousand repetitions of a step that changes nothing is
/// as good as none bounding it, which is what a person setting it that high
/// means; the bound refuses only a number past that.
pub const MAX_TURN_NO_PROGRESS: u32 = 1_000;

/// `[turn]`'s keys, each absent where a file gives none.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TurnKeys {
    /// `max_model_calls`.
    pub max_model_calls: Option<u64>,
    /// `max_tool_calls`.
    pub max_tool_calls: Option<u64>,
    /// `max_iterations_without_progress`.
    pub max_iterations_without_progress: Option<u32>,
    /// `reasoning`.
    pub reasoning: Option<oath_core::inference::ReasoningIntensity>,
    /// `max_running_minutes`.
    pub max_running_minutes: Option<u64>,
    /// `max_waiting_minutes`.
    pub max_waiting_minutes: Option<u64>,
    /// `max_output_tokens`.
    pub max_output_tokens: Option<u64>,
    /// `max_cost`, in millionths of a dollar.
    pub max_cost_micros: Option<u64>,
    /// `[turn.unattended]`'s.
    pub unattended: UnattendedTurnKeys,
}

/// `[turn.unattended]`'s keys, each absent where a file gives none.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct UnattendedTurnKeys {
    /// `max_model_calls`.
    pub max_model_calls: Option<u64>,
    /// `max_tool_calls`.
    pub max_tool_calls: Option<u64>,
    /// `max_iterations_without_progress`.
    pub max_iterations_without_progress: Option<u32>,
    /// `max_running_minutes`.
    pub max_running_minutes: Option<u64>,
    /// `max_output_tokens`.
    pub max_output_tokens: Option<u64>,
    /// `max_cost`, in millionths of a dollar.
    pub max_cost_micros: Option<u64>,
}

/// `[turn.unattended]` in effect: the bounds of a turn no person is known
/// to watch, each set but what it may write and cost.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UnattendedTurnSettings {
    /// The most model calls one such turn makes.
    pub max_model_calls: u64,
    /// The most tool calls one such turn makes.
    pub max_tool_calls: u64,
    /// How many iterations in a row may change nothing before it is
    /// stopped.
    pub max_iterations_without_progress: u32,
    /// The minutes of running time it has.
    pub max_running_minutes: u64,
    /// The most tokens its models may write; `None`, by default, for no limit.
    pub max_output_tokens: Option<u64>,
    /// The most it may cost, in millionths of a dollar; `None`, by default, for no
    /// limit.
    pub max_cost_micros: Option<u64>,
}

impl Default for UnattendedTurnSettings {
    /// [`crate::budget::TurnLimits::unattended`]'s numbers, evaluation's,
    /// and [`UNATTENDED_RUNNING_MINUTES`].
    fn default() -> Self {
        let limits = crate::budget::TurnLimits::unattended();
        Self {
            max_model_calls: limits.resources.max_calls.unwrap_or(16),
            max_tool_calls: limits.max_tool_calls.unwrap_or(64),
            max_iterations_without_progress: limits
                .max_no_progress_iterations
                .unwrap_or(crate::budget::NO_PROGRESS_ITERATIONS),
            max_running_minutes: UNATTENDED_RUNNING_MINUTES,
            max_output_tokens: None,
            max_cost_micros: None,
        }
    }
}

/// `[turn]` in effect: the bounds a turn of the person's runs within, and
/// the level it prefers to reason at.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TurnSettings {
    /// The most model calls one turn makes; `None`, by default, for no
    /// limit.
    pub max_model_calls: Option<u64>,
    /// The most tool calls one turn makes; `None`, by default, for no
    /// limit.
    pub max_tool_calls: Option<u64>,
    /// How many iterations in a row may change nothing before the turn is
    /// stopped.
    pub max_iterations_without_progress: u32,
    /// Whether a file named `max_iterations_without_progress`, so that it
    /// bounds an unattended turn too; its default does not, or
    /// `[turn.unattended]` could never raise its own above it.
    pub max_iterations_without_progress_named: bool,
    /// The level a turn prefers to reason at where its session sets none;
    /// [`DEFAULT_REASONING`] unless a file sets another.
    pub reasoning: oath_core::inference::ReasoningIntensity,
    /// The minutes of running time one turn has; `None`, by default, for no
    /// limit.
    pub max_running_minutes: Option<u64>,
    /// The most minutes a turn waits for a provider's limit where nothing else
    /// may answer; `None`, by default, for as long as the provider says.
    pub max_waiting_minutes: Option<u64>,
    /// The most tokens the models of one turn and of its workers may write; `None`, by
    /// default, for no limit.
    pub max_output_tokens: Option<u64>,
    /// The most one turn and its workers may cost, in millionths of a dollar, as each
    /// deployment's `pricing` counts it; `None`, by default, for no limit.
    pub max_cost_micros: Option<u64>,
    /// `[turn.unattended]`: the bounds of a turn no person is known to
    /// watch, within these as well.
    pub unattended: UnattendedTurnSettings,
}

impl Default for TurnSettings {
    fn default() -> Self {
        let limits = crate::budget::TurnLimits::default();
        Self {
            max_model_calls: limits.resources.max_calls,
            max_tool_calls: limits.max_tool_calls,
            max_iterations_without_progress: limits
                .max_no_progress_iterations
                .unwrap_or(crate::budget::NO_PROGRESS_ITERATIONS),
            max_iterations_without_progress_named: false,
            reasoning: DEFAULT_REASONING,
            max_running_minutes: None,
            max_waiting_minutes: None,
            max_output_tokens: None,
            max_cost_micros: None,
            unattended: UnattendedTurnSettings::default(),
        }
    }
}

/// A turn's running time in minutes, as a budget's milliseconds.
const fn running_ms(minutes: u64) -> u64 {
    minutes.saturating_mul(60 * 1000)
}

impl TurnSettings {
    /// The most a turn waits for a provider's limit, where it is set.
    #[must_use]
    pub fn longest_wait(&self) -> Option<std::time::Duration> {
        self.max_waiting_minutes
            .map(|minutes| std::time::Duration::from_secs(minutes.saturating_mul(60)))
    }

    /// The limits a host holds each interactive turn to
    /// ([`crate::budget::TurnLimits`]).
    #[must_use]
    pub fn limits(&self) -> crate::budget::TurnLimits {
        let defaults = crate::budget::TurnLimits::default();
        crate::budget::TurnLimits {
            resources: oath_core::budget::ResourceLimits {
                max_calls: self.max_model_calls,
                max_wall_time_ms: self.max_running_minutes.map(running_ms),
                max_output_tokens: self.max_output_tokens,
                max_cost_micros: self.max_cost_micros,
                ..defaults.resources
            },
            max_tool_calls: self.max_tool_calls,
            max_no_progress_iterations: Some(self.max_iterations_without_progress),
        }
    }

    /// The limits a host holds each unattended turn to: `[turn.unattended]`
    /// and `[turn]` both, the tighter of each limit `[turn]` sets winning, so
    /// the person's `[turn]` bounds every turn of theirs. Its no-progress
    /// bound, which `[turn]` always has, eight by default, bounds an unattended
    /// turn only where a file names it.
    #[must_use]
    pub fn unattended_limits(&self) -> crate::budget::TurnLimits {
        let u = &self.unattended;
        let watched = self.limits();
        let tighter = |a: Option<u64>, b: Option<u64>| match (a, b) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        };
        crate::budget::TurnLimits {
            resources: oath_core::budget::ResourceLimits {
                max_calls: Some(u.max_model_calls),
                max_wall_time_ms: Some(running_ms(u.max_running_minutes)),
                max_output_tokens: u.max_output_tokens,
                max_cost_micros: u.max_cost_micros,
                ..oath_core::budget::ResourceLimits::default()
            }
            .intersect(watched.resources),
            max_tool_calls: tighter(Some(u.max_tool_calls), watched.max_tool_calls),
            max_no_progress_iterations: tighter(
                Some(u64::from(u.max_iterations_without_progress)),
                watched
                    .max_no_progress_iterations
                    .filter(|_| self.max_iterations_without_progress_named)
                    .map(u64::from),
            )
            .map(|n| u32::try_from(n).unwrap_or(u32::MAX)),
        }
    }
}

/// The most arguments `[notify] command` may list.
///
/// **Provisional**, as `[shell] open`'s: a notifier's command line with its
/// flags is a handful.
pub const MAX_NOTIFY_ARGUMENTS: usize = 32;

/// `[notify]`'s keys, each absent where a file gives none.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct NotifyKeys {
    /// `bell`.
    pub bell: Option<bool>,
    /// `command`.
    pub command: Option<Vec<String>>,
}

/// `[notify]` in effect.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct NotifySettings {
    /// Whether the clients ring the terminal's bell when a question
    /// arrives and when a turn ends; `false` by default.
    pub bell: bool,
    /// The program, and its arguments, the daemon runs once per question
    /// and once per root turn's end; none by default.
    pub command: Option<Vec<String>>,
}

/// The most searches `[search] searches` may let a model make for one question.
///
/// **Provisional**: what a provider's own page says its models use for research.
pub const MAX_SEARCHES: u32 = 10;

/// How many a model may make for one question unless `[search] searches` says.
pub const DEFAULT_SEARCHES: u32 = 3;

/// A service that searches the web, which its person named.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SearchService {
    /// Tavily, by its API.
    Tavily,
    /// Exa, by its API.
    Exa,
    /// SearXNG, a server of the person's own, or one they name.
    Searxng,
}

impl SearchService {
    /// Each, as `[search] by` and a binding's `search` name it.
    pub const ALL: [Self; 3] = [Self::Tavily, Self::Exa, Self::Searxng];

    /// Its name in a file, and in what a person is asked and told.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Tavily => "tavily",
            Self::Exa => "exa",
            Self::Searxng => "searxng",
        }
    }

    /// The one `name` names.
    #[must_use]
    pub fn named(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|one| one.name() == name)
    }
}

/// Who `[search] by` says answers a search.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum SearchBy {
    /// Nobody named: a model whose provider searches.
    #[default]
    Model,
    /// This service.
    Service(SearchService),
    /// Nobody at all.
    Off,
}

impl SearchBy {
    /// Every word `by` takes.
    pub const NAMES: [&'static str; 5] = ["model", "tavily", "exa", "searxng", "off"];

    /// It as a file writes it.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Model => "model",
            Self::Service(service) => service.name(),
            Self::Off => "off",
        }
    }

    fn named(name: &str) -> Option<Self> {
        match name {
            "model" => Some(Self::Model),
            "off" => Some(Self::Off),
            name => SearchService::named(name).map(Self::Service),
        }
    }
}

/// `[browser]`'s keys, each absent where a file gives none.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BrowserKeys {
    /// `executable`.
    pub executable: Option<std::path::PathBuf>,
    /// `max`.
    pub max: Option<u32>,
    /// `idle_minutes`.
    pub idle_minutes: Option<u64>,
    /// `loads`.
    pub loads: Option<bool>,
}

/// `[search]`'s keys, each absent where a file gives none.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SearchKeys {
    /// `by`.
    pub by: Option<SearchBy>,
    /// `credential`.
    pub credential: Option<String>,
    /// `address`.
    pub address: Option<String>,
    /// `local_network`.
    pub local_network: Option<bool>,
    /// `searches`.
    pub searches: Option<u32>,
    /// `country`, `region`, `city` and `timezone`.
    pub near: oath_inference::search::Near,
}

/// `[search]` in effect.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SearchSettings {
    /// Who answers.
    pub by: SearchBy,
    /// The binding in `credentials.toml` a service is called with.
    pub credential: Option<String>,
    /// Where the person's SearXNG is.
    pub address: Option<String>,
    /// Whether that address may be another machine of this network's, and plain HTTP to it.
    pub local_network: bool,
    /// The most searches a model may make for one question.
    pub searches: u32,
    /// Where the person is, for what is found near them.
    pub near: oath_inference::search::Near,
}

impl SearchSettings {
    /// Whether its person said where they are, any of it.
    pub(crate) fn is_somewhere(&self) -> bool {
        self.near != oath_inference::search::Near::default()
    }
}

impl Default for SearchSettings {
    fn default() -> Self {
        Self {
            by: SearchBy::Model,
            credential: None,
            address: None,
            local_network: false,
            searches: DEFAULT_SEARCHES,
            near: oath_inference::search::Near::default(),
        }
    }
}

/// The keys `[shell]` reads.
pub const SHELL_KEYS: &[&str] = &[
    "history",
    "mouse",
    "color",
    "title",
    "print_on_exit",
    "open",
    "open_wait",
    "theme",
    "color_depth",
    "banner",
    "animate",
    "folder_themes",
    "thinking",
];

/// Where memory's vectors come from, as `memory.embedding` names it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(untagged)]
pub enum EmbeddingKey {
    /// An OpenAI-compatible embeddings endpoint.
    Endpoint {
        /// Its full URL.
        endpoint: String,
        /// Its model, by the name it knows it by.
        model: String,
        /// Its vectors' length, as the person declares it.
        dimensions: u32,
        /// The keyring entry `oath`/`<credential>` holding its key, if it
        /// needs one.
        #[serde(skip_serializing_if = "Option::is_none")]
        credential: Option<String>,
        /// Whether it is on this host's network, where it may be plain HTTP.
        #[serde(skip_serializing_if = "std::ops::Not::not")]
        local_network: bool,
    },
    /// The local model `oath memory install-embedder` installs.
    Local {
        /// Always true.
        local: bool,
    },
}

/// `[memory]`'s keys, each absent where a file gives none.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MemoryKeys {
    /// `embedding`.
    pub embedding: Option<EmbeddingKey>,
    /// `curator`: a deployment `models.toml` declares with a memory
    /// workload.
    pub curator: Option<String>,
    /// `idle_consolidation_minutes`, 0 for never.
    pub idle_consolidation_minutes: Option<u64>,
}

/// `[grants]`'s keys.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GrantKeys {
    /// `default`: the capabilities a host-side command grants when no
    /// `--allow` names any.
    pub default: Option<Vec<String>>,
    /// `also`: those granted beside them.
    pub also: Option<Vec<String>>,
    /// `without`: those not granted, whichever of the two names them.
    pub without: Option<Vec<String>>,
}

/// `[shell]`'s keys, each absent where a file gives none.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ShellKeys {
    /// `history`.
    pub history: Option<u32>,
    /// `mouse`.
    pub mouse: Option<bool>,
    /// `color`.
    pub color: Option<bool>,
    /// `title`.
    pub title: Option<bool>,
    /// `print_on_exit`.
    pub print_on_exit: Option<bool>,
    /// `open`.
    pub open: Option<Vec<String>>,
    /// `open_wait`.
    pub open_wait: Option<bool>,
    /// `theme`.
    pub theme: Option<String>,
    /// `color_depth`.
    pub color_depth: Option<ColorDepth>,
    /// `banner`.
    pub banner: Option<bool>,
    /// `animate`.
    pub animate: Option<bool>,
    /// `folder_themes`, each folder as written and its theme.
    pub folder_themes: Option<std::collections::BTreeMap<String, String>>,
    /// `thinking`.
    pub thinking: Option<bool>,
}

/// `[sandbox]`'s keys, each absent where a file gives none.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SandboxKeys {
    /// `toolchains`.
    pub toolchains: Option<Vec<String>>,
    /// `path`.
    pub path: Option<Vec<String>>,
    /// `cache`.
    pub cache: Option<bool>,
    /// `cache_environment`, by name.
    pub cache_environment: Option<std::collections::BTreeMap<String, String>>,
}

/// `[python]`'s keys, each absent where a file gives none.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PythonKeys {
    /// `idle_minutes`.
    pub idle_minutes: Option<u64>,
    /// `max_kernels`.
    pub max_kernels: Option<u32>,
}

/// `[python]` in effect.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PythonSettings {
    /// How many minutes a kernel may go unused before it is saved and
    /// ended `IDLE`.
    pub idle_minutes: u64,
    /// The most kernels the host runs at once.
    pub max_kernels: u32,
}

impl Default for PythonSettings {
    fn default() -> Self {
        Self {
            idle_minutes: crate::kernels::IDLE_KERNEL_MINUTES,
            max_kernels: crate::kernels::MAX_LIVE_KERNELS,
        }
    }
}

impl PythonSettings {
    /// The bounds a host keeps its kernels within
    /// ([`crate::kernels::KernelBounds`]).
    #[must_use]
    pub fn bounds(&self) -> crate::kernels::KernelBounds {
        crate::kernels::KernelBounds::new(self.idle_minutes, self.max_kernels)
    }
}

/// `[sandbox]` in effect.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SandboxSettings {
    /// The toolchain folders, as declared.
    pub toolchains: Vec<String>,
    /// The `PATH` entries, as declared.
    pub path: Vec<String>,
    /// Whether the build cache is bound.
    pub cache: bool,
    /// The cache's variables, as declared; `None` for the default,
    /// [`oath_execution::sandbox::toolchain::DEFAULT_CACHE_ENVIRONMENT`].
    pub cache_environment: Option<std::collections::BTreeMap<String, String>>,
}

impl SandboxSettings {
    /// What the host judges and places (`oath_execution::sandbox::toolchain`).
    #[must_use]
    pub fn declaration(&self) -> oath_execution::sandbox::toolchain::ToolchainDeclaration {
        let cache_environment = match &self.cache_environment {
            Some(declared) => declared
                .iter()
                .map(|(name, value)| (name.clone(), value.clone()))
                .collect(),
            None => oath_execution::sandbox::toolchain::DEFAULT_CACHE_ENVIRONMENT
                .iter()
                .map(|(name, value)| ((*name).to_owned(), (*value).to_owned()))
                .collect(),
        };
        oath_execution::sandbox::toolchain::ToolchainDeclaration {
            toolchains: self.toolchains.clone(),
            path: self.path.clone(),
            cache: self.cache,
            cache_environment,
        }
    }
}

/// Where the person's build cache is, `$XDG_CACHE_HOME/oath/build-cache`,
/// or under `~/.cache` where that names none; `None` with neither.
#[must_use]
pub fn build_cache_dir() -> Option<std::path::PathBuf> {
    std::env::var_os("XDG_CACHE_HOME")
        .map(std::path::PathBuf::from)
        .filter(|p| p.is_absolute())
        .or_else(|| {
            std::env::var_os("HOME")
                .filter(|h| !h.is_empty())
                .map(|h| std::path::PathBuf::from(h).join(".cache"))
        })
        .map(|dir| {
            dir.join("oath")
                .join(oath_execution::sandbox::toolchain::CACHE_DIR)
        })
}

/// The daily settings in effect: the compiled defaults, the system's keys
/// over them and the person's over those.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DailySettings {
    /// Memory's sources.
    pub memory: MemorySettings,
    /// The capabilities granted when no `--allow` names any; `None` for
    /// the whole tool set, as before (`crate::tool_capabilities`).
    pub grants: Option<Vec<String>>,
    /// Those granted beside them.
    pub grants_also: Vec<String>,
    /// Those not granted, whichever of the two names them.
    pub grants_without: Vec<String>,
    /// The full-screen client's settings, handed to it by the command line
    /// (the client reads no configuration file).
    pub shell: ShellSettings,
    /// The person's toolchain in the sandbox.
    pub sandbox: SandboxSettings,
    /// The host's kernels' bounds.
    pub python: PythonSettings,
    /// The bell and the notifier.
    pub notify: NotifySettings,
    /// Who searches the web, and how.
    pub search: SearchSettings,
    /// `[browser]`: the browsers agents have.
    pub browser: crate::browsers::BrowserSettings,
    /// The bounds a turn of the person's runs within.
    pub turn: TurnSettings,
    /// The checks a pass must have run, by folder, before a standing answer
    /// publishes it.
    pub verify: crate::required_checks::VerifySettings,
}

impl Default for DailySettings {
    fn default() -> Self {
        Self {
            memory: MemorySettings {
                embedding: None,
                curator: None,
                idle_consolidation_minutes: DEFAULT_IDLE_CONSOLIDATION_MINUTES,
            },
            grants: None,
            grants_also: Vec::new(),
            grants_without: Vec::new(),
            shell: ShellSettings::default(),
            sandbox: SandboxSettings::default(),
            python: PythonSettings::default(),
            notify: NotifySettings::default(),
            search: SearchSettings::default(),
            browser: crate::browsers::BrowserSettings::default(),
            turn: TurnSettings::default(),
            verify: crate::required_checks::VerifySettings::none(),
        }
    }
}

/// `[memory]` in effect.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MemorySettings {
    /// The embedding source, if any.
    pub embedding: Option<EmbeddingKey>,
    /// The curator's deployment, if one is named.
    pub curator: Option<String>,
    /// The idle-consolidation interval, 0 for never.
    pub idle_consolidation_minutes: u64,
}

/// `[shell]` in effect.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ShellSettings {
    /// How many prompts the history keeps; 0 keeps none.
    pub history: u32,
    /// Whether the client takes the mouse.
    pub mouse: bool,
    /// Whether it draws in colour.
    pub color: bool,
    /// Whether it sets the terminal's title.
    pub title: bool,
    /// Whether it prints its transcript when it exits. False by default: the
    /// conversation stays out of the terminal's scrollback unless a person asks
    /// for it there; the closing line, and why the client ended where the host
    /// ended it, are printed either way.
    pub print_on_exit: bool,
    /// The command a changed file is opened with, `{path}` and `{line}`
    /// its placeholders; `None` for `$VISUAL` or `$EDITOR`.
    pub open: Option<Vec<String>>,
    /// Whether the client waits for the editor it opened.
    pub open_wait: bool,
    /// The theme the full-screen client draws in; `None` for the default.
    pub theme: Option<String>,
    /// The depth it draws at.
    pub color_depth: ColorDepth,
    /// Whether it draws its theme's banner when it opens.
    pub banner: bool,
    /// Whether anything of its theme moves.
    pub animate: bool,
    /// The theme of each folder, as written, `~` for the home.
    pub folder_themes: std::collections::BTreeMap<String, String>,
    /// Whether what a model says beside its answer is shown as it works.
    pub thinking: bool,
}

impl Default for ShellSettings {
    fn default() -> Self {
        Self {
            history: DEFAULT_SHELL_HISTORY,
            mouse: true,
            color: true,
            title: true,
            print_on_exit: false,
            open: None,
            open_wait: true,
            theme: None,
            color_depth: ColorDepth::Auto,
            banner: true,
            animate: true,
            folder_themes: std::collections::BTreeMap::new(),
            thinking: true,
        }
    }
}

impl DailySettings {
    /// What a session is granted by default: what `[grants] default` lists, or every
    /// capability the built-in tools use; and what `also` does; and nothing `without` does.
    #[must_use]
    pub fn granted(&self) -> Vec<String> {
        granted(
            self.grants.as_deref(),
            &self.grants_also,
            &self.grants_without,
        )
    }

    /// These settings with `memory`, `grants` and `shell`'s keys over them,
    /// key by key.
    #[must_use]
    pub fn with(mut self, memory: &MemoryKeys, grants: &GrantKeys, shell: &ShellKeys) -> Self {
        if let Some(embedding) = &memory.embedding {
            self.memory.embedding = Some(embedding.clone());
        }
        if let Some(curator) = &memory.curator {
            self.memory.curator = Some(curator.clone());
        }
        if let Some(minutes) = memory.idle_consolidation_minutes {
            self.memory.idle_consolidation_minutes = minutes;
        }
        if let Some(default) = &grants.default {
            self.grants = Some(default.clone());
        }
        if let Some(also) = &grants.also {
            self.grants_also.clone_from(also);
        }
        if let Some(without) = &grants.without {
            self.grants_without.clone_from(without);
        }
        let s = &mut self.shell;
        if let Some(history) = shell.history {
            s.history = history;
        }
        if let Some(mouse) = shell.mouse {
            s.mouse = mouse;
        }
        if let Some(color) = shell.color {
            s.color = color;
        }
        if let Some(title) = shell.title {
            s.title = title;
        }
        if let Some(print) = shell.print_on_exit {
            s.print_on_exit = print;
        }
        if let Some(open) = &shell.open {
            s.open = Some(open.clone());
        }
        if let Some(wait) = shell.open_wait {
            s.open_wait = wait;
        }
        if let Some(theme) = &shell.theme {
            s.theme = Some(theme.clone());
        }
        if let Some(depth) = shell.color_depth {
            s.color_depth = depth;
        }
        if let Some(banner) = shell.banner {
            s.banner = banner;
        }
        if let Some(animate) = shell.animate {
            s.animate = animate;
        }
        if let Some(thinking) = shell.thinking {
            s.thinking = thinking;
        }
        // Folder by folder, the person's over the system's.
        if let Some(folders) = &shell.folder_themes {
            s.folder_themes
                .extend(folders.iter().map(|(k, v)| (k.clone(), v.clone())));
        }
        self
    }

    /// These settings with `sandbox`'s keys over them, key by key: a list a
    /// file gives replaces the one beneath it whole.
    #[must_use]
    pub fn with_sandbox(mut self, sandbox: &SandboxKeys) -> Self {
        let s = &mut self.sandbox;
        if let Some(toolchains) = &sandbox.toolchains {
            s.toolchains.clone_from(toolchains);
        }
        if let Some(path) = &sandbox.path {
            s.path.clone_from(path);
        }
        if let Some(cache) = sandbox.cache {
            s.cache = cache;
        }
        if let Some(environment) = &sandbox.cache_environment {
            s.cache_environment = Some(environment.clone());
        }
        self
    }
}

impl DailySettings {
    /// These settings with `notify`'s keys over them, key by key: a command a
    /// file gives replaces the one beneath it whole.
    #[must_use]
    pub fn with_notify(mut self, notify: &NotifyKeys) -> Self {
        if let Some(bell) = notify.bell {
            self.notify.bell = bell;
        }
        if let Some(command) = &notify.command {
            self.notify.command = Some(command.clone());
        }
        self
    }

    /// These settings with `search`'s keys over them, key by key: a file that names who
    /// answers says how they are reached too, so nothing beneath it of another's stays.
    #[must_use]
    pub fn with_search(mut self, search: &SearchKeys) -> Self {
        if let Some(by) = search.by {
            if by != self.search.by {
                self.search.credential = None;
                self.search.address = None;
                self.search.local_network = false;
            }
            self.search.by = by;
        }
        if let Some(credential) = &search.credential {
            self.search.credential = Some(credential.clone());
        }
        if let Some(address) = &search.address {
            self.search.address = Some(address.clone());
        }
        if let Some(local) = search.local_network {
            self.search.local_network = local;
        }
        if let Some(searches) = search.searches {
            self.search.searches = searches;
        }
        let near = &mut self.search.near;
        for (over, own) in [
            (&search.near.country, &mut near.country),
            (&search.near.region, &mut near.region),
            (&search.near.city, &mut near.city),
            (&search.near.timezone, &mut near.timezone),
        ] {
            if over.is_some() {
                own.clone_from(over);
            }
        }
        self
    }

    /// These settings with `browser`'s keys over them, key by key.
    #[must_use]
    pub fn with_browser(mut self, browser: &BrowserKeys) -> Self {
        let own = &mut self.browser;
        if browser.executable.is_some() {
            own.executable.clone_from(&browser.executable);
        }
        if let Some(max) = browser.max {
            own.max = max as usize;
        }
        if let Some(minutes) = browser.idle_minutes {
            own.idle = std::time::Duration::from_secs(minutes * 60);
        }
        if let Some(loads) = browser.loads {
            own.loads = loads;
        }
        self
    }

    /// These settings with `python`'s keys over them, key by key.
    #[must_use]
    pub fn with_python(mut self, python: &PythonKeys) -> Self {
        if let Some(minutes) = python.idle_minutes {
            self.python.idle_minutes = minutes;
        }
        if let Some(kernels) = python.max_kernels {
            self.python.max_kernels = kernels;
        }
        self
    }

    /// These settings with `verify`'s entries joined to them: the system's
    /// and the person's both apply, so neither takes away the other's.
    #[must_use]
    pub fn with_verify(mut self, verify: &crate::required_checks::VerifyKeys) -> Self {
        self.verify = self.verify.with(verify);
        self
    }

    /// These settings with `turn`'s keys over them, key by key.
    #[must_use]
    pub fn with_turn(mut self, turn: &TurnKeys) -> Self {
        if let Some(calls) = turn.max_model_calls {
            self.turn.max_model_calls = Some(calls);
        }
        if let Some(calls) = turn.max_tool_calls {
            self.turn.max_tool_calls = Some(calls);
        }
        if let Some(level) = turn.reasoning {
            self.turn.reasoning = level;
        }
        if let Some(iterations) = turn.max_iterations_without_progress {
            self.turn.max_iterations_without_progress = iterations;
            self.turn.max_iterations_without_progress_named = true;
        }
        if let Some(minutes) = turn.max_running_minutes {
            self.turn.max_running_minutes = Some(minutes);
        }
        if let Some(minutes) = turn.max_waiting_minutes {
            self.turn.max_waiting_minutes = Some(minutes);
        }
        self.turn.max_output_tokens = turn.max_output_tokens.or(self.turn.max_output_tokens);
        self.turn.max_cost_micros = turn.max_cost_micros.or(self.turn.max_cost_micros);
        let (keys, unattended) = (&turn.unattended, &mut self.turn.unattended);
        unattended.max_output_tokens = keys.max_output_tokens.or(unattended.max_output_tokens);
        unattended.max_cost_micros = keys.max_cost_micros.or(unattended.max_cost_micros);
        if let Some(calls) = keys.max_model_calls {
            unattended.max_model_calls = calls;
        }
        if let Some(calls) = keys.max_tool_calls {
            unattended.max_tool_calls = calls;
        }
        if let Some(iterations) = keys.max_iterations_without_progress {
            unattended.max_iterations_without_progress = iterations;
        }
        if let Some(minutes) = keys.max_running_minutes {
            unattended.max_running_minutes = minutes;
        }
        self
    }
}

/// Dollars, `2` or `2.50`, in millionths of one: more than none, up to
/// [`MAX_TURN_COST`].
fn dollars(value: &toml::Value, at: KeyPath) -> Result<u64, ConfigFault> {
    #[allow(clippy::cast_precision_loss)]
    let Some(n) = value
        .as_float()
        .or_else(|| value.as_integer().map(|n| n as f64))
    else {
        return Err(ConfigFault::wrong_type(
            at,
            "is a number of dollars, such as 2.50",
        ));
    };
    if !n.is_finite() || n <= 0.0 || n > MAX_TURN_COST {
        return Err(ConfigFault::invalid(
            at,
            "is dollars, more than 0 and up to 1,000,000; leave it out for no limit",
        ));
    }
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    Ok(((n * 1e6).round() as u64).max(1))
}

fn table<'t>(value: &'t toml::Value, at: &KeyPath) -> Result<&'t toml::Table, ConfigFault> {
    value
        .as_table()
        .ok_or_else(|| ConfigFault::wrong_type(at.clone(), "is a table"))
}

fn flag(value: &toml::Value, at: KeyPath) -> Result<bool, ConfigFault> {
    value
        .as_bool()
        .ok_or_else(|| ConfigFault::wrong_type(at, "is true or false"))
}

fn text(value: &toml::Value, at: KeyPath, max: usize) -> Result<String, ConfigFault> {
    let Some(text) = value.as_str() else {
        return Err(ConfigFault::wrong_type(at, "is text"));
    };
    if text.is_empty() || text.chars().count() > max || text.chars().any(char::is_control) {
        return Err(ConfigFault::invalid(
            at,
            format!("is text of 1 to {max} characters on one line"),
        ));
    }
    Ok(text.to_owned())
}

fn whole(value: &toml::Value, at: KeyPath, max: u64) -> Result<u64, ConfigFault> {
    let Some(n) = value.as_integer() else {
        return Err(ConfigFault::wrong_type(at, "is a whole number"));
    };
    u64::try_from(n)
        .ok()
        .filter(|n| *n <= max)
        .ok_or_else(|| ConfigFault::invalid(at, format!("is a whole number from 0 to {max}")))
}

/// `[memory]`, its unknown keys added to `notices`.
///
/// # Errors
///
/// The fault that sets the file aside: a value of the wrong type, or one
/// its key does not take.
pub fn parse_memory(
    value: &toml::Value,
    notices: &mut Vec<ConfigFault>,
) -> Result<MemoryKeys, ConfigFault> {
    let at = KeyPath::of(&["memory"]);
    let section = table(value, &at)?;
    notices.extend(unknown_keys(section, &at, MEMORY_KEYS));
    let mut keys = MemoryKeys::default();
    if let Some(embedding) = section.get("embedding") {
        keys.embedding = Some(parse_embedding(embedding, notices)?);
    }
    if let Some(curator) = section.get("curator") {
        let at = at.clone().key("curator");
        let name = text(curator, at.clone(), 64)?;
        if !oath_core::inference::valid_catalog_name(&name) {
            return Err(ConfigFault::invalid(
                at,
                "names a deployment of models.toml by its configured name",
            ));
        }
        keys.curator = Some(name);
    }
    if let Some(minutes) = section.get("idle_consolidation_minutes") {
        keys.idle_consolidation_minutes = Some(whole(
            minutes,
            at.key("idle_consolidation_minutes"),
            MAX_IDLE_CONSOLIDATION_MINUTES,
        )?);
    }
    Ok(keys)
}

fn parse_embedding(
    value: &toml::Value,
    notices: &mut Vec<ConfigFault>,
) -> Result<EmbeddingKey, ConfigFault> {
    let at = KeyPath::of(&["memory", "embedding"]);
    let source = table(value, &at)?;
    notices.extend(unknown_keys(source, &at, EMBEDDING_KEYS));
    if let Some(local) = source.get("local") {
        if !flag(local, at.clone().key("local"))? {
            return Err(ConfigFault::invalid(
                at.key("local"),
                "is true, or the key is left out",
            ));
        }
        if let Some(key) = EMBEDDING_KEYS
            .iter()
            .copied()
            .filter(|key| *key != "local")
            .find(|k| source.contains_key(*k))
        {
            return Err(ConfigFault::new(
                oath_core::config_error::ConfigErrorKind::Conflict,
                at.key(key),
                "the local model takes no endpoint's keys: an embedding source is one or the \
                 other",
            ));
        }
        return Ok(EmbeddingKey::Local { local: true });
    }
    let required = |key: &str| {
        source.get(key).ok_or_else(|| {
            ConfigFault::invalid(
                at.clone(),
                format!("an endpoint's `{key}` is required, or `local = true`"),
            )
        })
    };
    let endpoint = text(required("endpoint")?, at.clone().key("endpoint"), 2048)?;
    if !(endpoint.starts_with("https://") || endpoint.starts_with("http://")) {
        return Err(ConfigFault::invalid(
            at.key("endpoint"),
            "is an HTTPS URL, or plain HTTP to a loopback address or, with `local_network`, to \
             this host's network",
        ));
    }
    let local_network = match source.get("local_network") {
        Some(value) => flag(value, at.clone().key("local_network"))?,
        None => false,
    };
    let model = text(required("model")?, at.clone().key("model"), 256)?;
    let dimensions = whole(
        required("dimensions")?,
        at.clone().key("dimensions"),
        u64::from(u16::MAX),
    )?;
    let dimensions = u32::try_from(dimensions)
        .ok()
        .filter(|n| *n > 0)
        .ok_or_else(|| {
            ConfigFault::invalid(
                at.clone().key("dimensions"),
                format!("is a whole number from 1 to {}", u16::MAX),
            )
        })?;
    let credential = match source.get("credential") {
        None => None,
        Some(name) => {
            let at = at.key("credential");
            let name = text(name, at.clone(), 64)?;
            if !oath_core::extension::valid_skill_name(&name) {
                return Err(ConfigFault::invalid(
                    at,
                    "names a keyring entry: lowercase letters, digits and single hyphens",
                ));
            }
            Some(name)
        }
    };
    Ok(EmbeddingKey::Endpoint {
        endpoint,
        model,
        dimensions,
        credential,
        local_network,
    })
}

/// `[grants]`, its unknown keys added to `notices`.
///
/// # Errors
///
/// The fault that sets the file aside, and so refuses the host
/// ([`crate::instructions::Loaded::refusal`]): any of its three not a list of
/// capabilities, or naming one only the host grants.
pub fn parse_grants(
    value: &toml::Value,
    notices: &mut Vec<ConfigFault>,
) -> Result<GrantKeys, ConfigFault> {
    let at = KeyPath::of(&["grants"]);
    let section = table(value, &at)?;
    notices.extend(unknown_keys(section, &at, GRANTS_KEYS));
    let list = |key: &str| {
        (section.get(key))
            .map(|value| capabilities(value, &at.clone().key(key)))
            .transpose()
    };
    Ok(GrantKeys {
        default: list("default")?,
        also: list("also")?,
        without: list("without")?,
    })
}

/// The capabilities `value` lists, each once.
fn capabilities(value: &toml::Value, at: &KeyPath) -> Result<Vec<String>, ConfigFault> {
    let items = value
        .as_array()
        .ok_or_else(|| ConfigFault::wrong_type(at.clone(), "is a list of capabilities"))?;
    let mut names = Vec::with_capacity(items.len());
    for (index, item) in items.iter().enumerate() {
        let at = at.clone().index(index);
        let Some(name) = item.as_str() else {
            return Err(ConfigFault::wrong_type(at, "is a capability's name"));
        };
        if name.parse::<oath_core::capability::Capability>().is_err() {
            return Err(ConfigFault::invalid(
                at,
                "is not a capability: `namespace.action`, its namespace one of the locked ones",
            ));
        }
        if crate::config::HOST_ONLY_CAPABILITIES.contains(&name) {
            return Err(ConfigFault::invalid(
                at,
                "is granted only by the host, to its own agents",
            ));
        }
        if !names.iter().any(|n| n == name) {
            names.push(name.to_owned());
        }
    }
    Ok(names)
}

/// What a session is granted by `default`, or with none every capability the built-in tools use,
/// with those of `also` and none of `without`.
#[must_use]
pub fn granted(default: Option<&[String]>, also: &[String], without: &[String]) -> Vec<String> {
    let mut all = default.map_or_else(
        || {
            crate::config::tool_capabilities()
                .into_iter()
                .map(str::to_owned)
                .collect()
        },
        <[String]>::to_vec,
    );
    for one in also {
        if !all.contains(one) {
            all.push(one.clone());
        }
    }
    all.retain(|one| !without.contains(one));
    all
}

/// `[shell]`, its unknown keys added to `notices`.
///
/// # Errors
///
/// The fault that sets the file aside.
pub fn parse_shell(
    value: &toml::Value,
    notices: &mut Vec<ConfigFault>,
) -> Result<ShellKeys, ConfigFault> {
    let at = KeyPath::of(&["shell"]);
    let section = table(value, &at)?;
    notices.extend(unknown_keys(section, &at, SHELL_KEYS));
    let mut keys = ShellKeys::default();
    for (key, value) in section {
        let here = at.clone().key(key);
        match key.as_str() {
            "history" => {
                let n = whole(value, here, u64::from(MAX_SHELL_HISTORY))?;
                keys.history = Some(u32::try_from(n).expect("bounded by MAX_SHELL_HISTORY"));
            }
            "mouse" => keys.mouse = Some(flag(value, here)?),
            "color" => keys.color = Some(flag(value, here)?),
            "title" => keys.title = Some(flag(value, here)?),
            "print_on_exit" => keys.print_on_exit = Some(flag(value, here)?),
            "open_wait" => keys.open_wait = Some(flag(value, here)?),
            "banner" => keys.banner = Some(flag(value, here)?),
            "animate" => keys.animate = Some(flag(value, here)?),
            "thinking" => keys.thinking = Some(flag(value, here)?),
            "theme" => {
                let name = text(value, here.clone(), 64)?;
                if !theme_name(&name) {
                    return Err(ConfigFault::invalid(
                        here,
                        "is a theme's name: lower-case letters, digits and hyphens",
                    ));
                }
                keys.theme = Some(name);
            }
            "color_depth" => {
                let word = text(value, here.clone(), 16)?;
                keys.color_depth = Some(match word.as_str() {
                    "auto" => ColorDepth::Auto,
                    "16" => ColorDepth::Sixteen,
                    "256" => ColorDepth::TwoFiftySix,
                    "truecolor" => ColorDepth::TrueColor,
                    _ => {
                        return Err(ConfigFault::invalid(
                            here,
                            "is one of auto, 16, 256 or truecolor",
                        ));
                    }
                });
            }
            "folder_themes" => keys.folder_themes = Some(parse_folder_themes(value, here)?),
            "open" => {
                let items = value.as_array().ok_or_else(|| {
                    ConfigFault::wrong_type(here.clone(), "is a list: a program and its arguments")
                })?;
                if items.is_empty() || items.len() > MAX_OPEN_ARGUMENTS {
                    return Err(ConfigFault::invalid(
                        here,
                        format!("lists a program and up to {MAX_OPEN_ARGUMENTS} arguments"),
                    ));
                }
                let mut open = Vec::with_capacity(items.len());
                for (index, item) in items.iter().enumerate() {
                    open.push(text(item, here.clone().index(index), 4096)?);
                }
                keys.open = Some(open);
            }
            _ => {}
        }
    }
    Ok(keys)
}

/// `[shell.folder_themes]`: each folder, absolute or under `~`, and the
/// theme it is drawn.
fn parse_folder_themes(
    value: &toml::Value,
    at: KeyPath,
) -> Result<std::collections::BTreeMap<String, String>, ConfigFault> {
    let section = table(value, &at)?;
    if section.len() > MAX_FOLDER_THEMES {
        return Err(ConfigFault::invalid(
            at,
            format!("maps at most {MAX_FOLDER_THEMES} folders"),
        ));
    }
    let mut folders = std::collections::BTreeMap::new();
    let mut seen = std::collections::BTreeSet::new();
    for (folder, theme) in section {
        let here = at.clone().key(folder);
        if !(folder.starts_with('/') || folder == "~" || folder.starts_with("~/")) {
            return Err(ConfigFault::invalid(
                here,
                "names a folder by its absolute path, or under `~`",
            ));
        }
        let name = text(theme, here.clone(), 64)?;
        if !theme_name(&name) {
            return Err(ConfigFault::invalid(
                here,
                "is a theme's name: lower-case letters, digits and hyphens",
            ));
        }
        let same = folder.trim_end_matches('/').to_owned();
        if !seen.insert(if same.is_empty() {
            "/".to_owned()
        } else {
            same
        }) {
            return Err(ConfigFault::new(
                oath_core::config_error::ConfigErrorKind::Conflict,
                here,
                "names a folder named before it",
            ));
        }
        folders.insert(folder.clone(), name);
    }
    Ok(folders)
}

/// `[sandbox]`, its unknown keys added to `notices`.
///
/// # Errors
///
/// The fault that sets the file aside: a value of the wrong type, a folder
/// or `PATH` entry not in a folder's form, a `PATH` entry outside every
/// folder the file declares, more than
/// [`oath_execution::sandbox::toolchain::MAX_DECLARED`] of either, or a
/// cache variable the sandbox sets, an `LD_` one, or a directory not
/// within the cache.
pub fn parse_sandbox(
    value: &toml::Value,
    notices: &mut Vec<ConfigFault>,
) -> Result<SandboxKeys, ConfigFault> {
    use oath_execution::sandbox::toolchain;
    let at = KeyPath::of(&["sandbox"]);
    let section = table(value, &at)?;
    notices.extend(unknown_keys(section, &at, SANDBOX_KEYS));
    let mut keys = SandboxKeys::default();
    let list = |key: &str| -> Result<Option<Vec<String>>, ConfigFault> {
        let Some(value) = section.get(key) else {
            return Ok(None);
        };
        let here = at.clone().key(key);
        let items = value
            .as_array()
            .ok_or_else(|| ConfigFault::wrong_type(here.clone(), "is a list of folders"))?;
        if items.len() > toolchain::MAX_DECLARED {
            return Err(ConfigFault::invalid(
                here,
                format!("lists at most {} folders", toolchain::MAX_DECLARED),
            ));
        }
        let mut out = Vec::with_capacity(items.len());
        for (index, item) in items.iter().enumerate() {
            let Some(text) = item.as_str() else {
                return Err(ConfigFault::wrong_type(
                    here.index(index),
                    "is a folder's path",
                ));
            };
            out.push(text.to_owned());
        }
        Ok(Some(out))
    };
    keys.toolchains = list("toolchains")?;
    if let Some(folders) = &keys.toolchains {
        for (index, folder) in folders.iter().enumerate() {
            toolchain::check_folder(folder).map_err(|why| {
                ConfigFault::invalid(at.clone().key("toolchains").index(index), why)
            })?;
        }
    }
    keys.path = list("path")?;
    if let Some(entries) = &keys.path {
        for (index, entry) in entries.iter().enumerate() {
            let here = at.clone().key("path").index(index);
            // Inside a folder this file declares, where it declares any;
            // one declaring none leaves the entry to the folders the other
            // file declares, judged at the host's start.
            let checked = match &keys.toolchains {
                Some(folders) => toolchain::check_path_entry(entry, folders),
                None => toolchain::check_folder(entry).and_then(|()| {
                    if entry.contains(':') {
                        Err("holds a `:`, which separates `PATH`'s entries".to_owned())
                    } else {
                        Ok(())
                    }
                }),
            };
            checked.map_err(|why| ConfigFault::invalid(here, why))?;
        }
    }
    if let Some(cache) = section.get("cache") {
        keys.cache = Some(flag(cache, at.clone().key("cache"))?);
    }
    if let Some(environment) = section.get("cache_environment") {
        let here = at.clone().key("cache_environment");
        let named = environment.as_table().ok_or_else(|| {
            ConfigFault::wrong_type(
                here.clone(),
                "is a table of variables, each a directory within the cache",
            )
        })?;
        if named.len() > toolchain::MAX_CACHE_VARIABLES {
            return Err(ConfigFault::invalid(
                here,
                format!("names at most {} variables", toolchain::MAX_CACHE_VARIABLES),
            ));
        }
        let mut out = std::collections::BTreeMap::new();
        for (name, value) in named {
            // A variable's name is never echoed where it is not one.
            toolchain::check_cache_variable(name)
                .map_err(|why| ConfigFault::invalid(here.clone(), why))?;
            let at_name = here.clone().key(name);
            let Some(directory) = value.as_str() else {
                return Err(ConfigFault::wrong_type(
                    at_name,
                    "is a directory within the cache",
                ));
            };
            toolchain::check_cache_value(directory)
                .map_err(|why| ConfigFault::invalid(at_name, why))?;
            out.insert(name.clone(), directory.to_owned());
        }
        keys.cache_environment = Some(out);
    }
    Ok(keys)
}

/// `[python]`, its unknown keys added to `notices`.
///
/// # Errors
///
/// The fault that sets the file aside: a value that is not a whole number,
/// `idle_minutes` outside 1 to [`MAX_KERNEL_IDLE_MINUTES`], or
/// `max_kernels` outside 1 to [`MAX_KERNELS_BOUND`].
pub fn parse_python(
    value: &toml::Value,
    notices: &mut Vec<ConfigFault>,
) -> Result<PythonKeys, ConfigFault> {
    let at = KeyPath::of(&["python"]);
    let section = table(value, &at)?;
    notices.extend(unknown_keys(section, &at, PYTHON_KEYS));
    let mut keys = PythonKeys::default();
    // From one, never zero: no idle time would end each kernel as its
    // execution ends, and no kernel would let no execution run.
    let from_one = |key: &str, max: u64| -> Result<Option<u64>, ConfigFault> {
        let Some(value) = section.get(key) else {
            return Ok(None);
        };
        let here = at.clone().key(key);
        let n = whole(value, here.clone(), max)?;
        if n == 0 {
            return Err(ConfigFault::invalid(
                here,
                format!("is a whole number from 1 to {max}"),
            ));
        }
        Ok(Some(n))
    };
    keys.idle_minutes = from_one("idle_minutes", MAX_KERNEL_IDLE_MINUTES)?;
    keys.max_kernels = from_one("max_kernels", u64::from(MAX_KERNELS_BOUND))?
        .map(|n| u32::try_from(n).expect("bounded by MAX_KERNELS_BOUND"));
    Ok(keys)
}

/// `[turn]`, its unknown keys added to `notices`.
///
/// # Errors
///
/// The fault that sets the file aside: a value that is not a whole number,
/// `max_model_calls` or `max_tool_calls` outside 1 to [`MAX_TURN_CALLS`],
/// `max_iterations_without_progress` outside 1 to [`MAX_TURN_NO_PROGRESS`],
/// or a `reasoning` that is not one levels by its word, in either case.
pub fn parse_turn(
    value: &toml::Value,
    notices: &mut Vec<ConfigFault>,
) -> Result<TurnKeys, ConfigFault> {
    let at = KeyPath::of(&["turn"]);
    let section = table(value, &at)?;
    notices.extend(unknown_keys(section, &at, TURN_KEYS));
    // From one, never zero: a turn allowed no call could do nothing, and a
    // person who means no limit leaves the key out.
    let from_one = |key: &str, max: u64| -> Result<Option<u64>, ConfigFault> {
        let Some(value) = section.get(key) else {
            return Ok(None);
        };
        let here = at.clone().key(key);
        let n = whole(value, here.clone(), max)?;
        if n == 0 {
            return Err(ConfigFault::invalid(
                here,
                format!("is a whole number from 1 to {max}; leave it out for no limit"),
            ));
        }
        Ok(Some(n))
    };
    let unattended = match section.get("unattended") {
        Some(value) => parse_turn_unattended(value, notices)?,
        None => UnattendedTurnKeys::default(),
    };
    Ok(TurnKeys {
        max_model_calls: from_one("max_model_calls", MAX_TURN_CALLS)?,
        max_tool_calls: from_one("max_tool_calls", MAX_TURN_CALLS)?,
        max_iterations_without_progress: from_one(
            "max_iterations_without_progress",
            u64::from(MAX_TURN_NO_PROGRESS),
        )?
        .map(|n| u32::try_from(n).expect("bounded by MAX_TURN_NO_PROGRESS")),
        max_running_minutes: from_one("max_running_minutes", MAX_TURN_RUNNING_MINUTES)?,
        // From none: a turn that never waits ends at the limit.
        max_waiting_minutes: section
            .get("max_waiting_minutes")
            .map(|value| {
                let here = at.clone().key("max_waiting_minutes");
                whole(value, here, MAX_TURN_WAITING_MINUTES)
            })
            .transpose()?,
        max_output_tokens: from_one("max_output_tokens", MAX_TURN_OUTPUT_TOKENS)?,
        max_cost_micros: section
            .get("max_cost")
            .map(|value| dollars(value, at.clone().key("max_cost")))
            .transpose()?,
        unattended,
        reasoning: section
            .get("reasoning")
            .map(|value| {
                let here = at.clone().key("reasoning");
                let named = |word: &str| oath_core::inference::ReasoningIntensity::named(word);
                value.as_str().and_then(named).ok_or_else(|| {
                    ConfigFault::invalid(
                        here,
                        "is one of \"off\", \"minimal\", \"low\", \"medium\", \"high\", \
                         \"xhigh\" and \"max\"",
                    )
                })
            })
            .transpose()?,
    })
}

/// `[turn.unattended]`, its unknown keys added to `notices`.
///
/// # Errors
///
/// As [`parse_turn`]'s, for its keys, `max_running_minutes` from 1 to
/// [`MAX_TURN_RUNNING_MINUTES`]; and a value that is not a table.
fn parse_turn_unattended(
    value: &toml::Value,
    notices: &mut Vec<ConfigFault>,
) -> Result<UnattendedTurnKeys, ConfigFault> {
    let at = KeyPath::of(&["turn", "unattended"]);
    let section = table(value, &at)?;
    notices.extend(unknown_keys(section, &at, TURN_UNATTENDED_KEYS));
    // From one, as `[turn]`'s: a person who means a larger bound raises it,
    // and an unattended turn always has one.
    let from_one = |key: &str, max: u64| -> Result<Option<u64>, ConfigFault> {
        let Some(value) = section.get(key) else {
            return Ok(None);
        };
        let here = at.clone().key(key);
        let n = whole(value, here.clone(), max)?;
        if n == 0 {
            return Err(ConfigFault::invalid(
                here,
                format!("is a whole number from 1 to {max}"),
            ));
        }
        Ok(Some(n))
    };
    Ok(UnattendedTurnKeys {
        max_model_calls: from_one("max_model_calls", MAX_TURN_CALLS)?,
        max_tool_calls: from_one("max_tool_calls", MAX_TURN_CALLS)?,
        max_iterations_without_progress: from_one(
            "max_iterations_without_progress",
            u64::from(MAX_TURN_NO_PROGRESS),
        )?
        .map(|n| u32::try_from(n).expect("bounded by MAX_TURN_NO_PROGRESS")),
        max_running_minutes: from_one("max_running_minutes", MAX_TURN_RUNNING_MINUTES)?,
        max_output_tokens: from_one("max_output_tokens", MAX_TURN_OUTPUT_TOKENS)?,
        max_cost_micros: section
            .get("max_cost")
            .map(|value| dollars(value, at.clone().key("max_cost")))
            .transpose()?,
    })
}

/// `[notify]`, its unknown keys added to `notices`.
///
/// # Errors
///
/// The fault that sets the file aside: `bell` not true or false, or
/// `command` not a program and up to [`MAX_NOTIFY_ARGUMENTS`] arguments,
/// each text on one line.
pub fn parse_notify(
    value: &toml::Value,
    notices: &mut Vec<ConfigFault>,
) -> Result<NotifyKeys, ConfigFault> {
    let at = KeyPath::of(&["notify"]);
    let section = table(value, &at)?;
    notices.extend(unknown_keys(section, &at, NOTIFY_KEYS));
    let mut keys = NotifyKeys::default();
    if let Some(bell) = section.get("bell") {
        keys.bell = Some(flag(bell, at.clone().key("bell"))?);
    }
    if let Some(command) = section.get("command") {
        let here = at.key("command");
        let items = command.as_array().ok_or_else(|| {
            ConfigFault::wrong_type(here.clone(), "is a list: a program and its arguments")
        })?;
        if items.is_empty() || items.len() > MAX_NOTIFY_ARGUMENTS {
            return Err(ConfigFault::invalid(
                here,
                format!("lists a program and up to {MAX_NOTIFY_ARGUMENTS} arguments"),
            ));
        }
        let mut out = Vec::with_capacity(items.len());
        for (index, item) in items.iter().enumerate() {
            out.push(text(item, here.clone().index(index), 4096)?);
        }
        keys.command = Some(out);
    }
    Ok(keys)
}

/// Each key `notify` gives, by its dotted path, as the inspection shows it.
#[must_use]
pub fn notify_entries(notify: &NotifyKeys) -> Vec<(&'static str, serde_json::Value)> {
    let mut out = Vec::new();
    if let Some(bell) = notify.bell {
        out.push(("notify.bell", bell.into()));
    }
    if let Some(command) = &notify.command {
        out.push(("notify.command", command.clone().into()));
    }
    out
}

/// `[browser]`, its unknown keys added to `notices`.
///
/// # Errors
///
/// The fault that sets the file aside: an `executable` that is no absolute path, `max` past
/// [`MAX_BROWSERS`], `idle_minutes` outside 1 to [`MAX_BROWSER_IDLE_MINUTES`], or a `loads` that
/// is neither `true` nor `false`.
pub fn parse_browser(
    value: &toml::Value,
    notices: &mut Vec<ConfigFault>,
) -> Result<BrowserKeys, ConfigFault> {
    let at = KeyPath::of(&["browser"]);
    let section = table(value, &at)?;
    notices.extend(unknown_keys(section, &at, BROWSER_KEYS));
    let mut keys = BrowserKeys::default();
    if let Some(executable) = section.get("executable") {
        let here = at.clone().key("executable");
        let path = std::path::PathBuf::from(text(executable, here.clone(), 4_096)?);
        if !path.is_absolute() {
            return Err(ConfigFault::invalid(
                here,
                "is where a browser is, from `/`, such as /usr/bin/chromium",
            ));
        }
        keys.executable = Some(path);
    }
    if let Some(max) = section.get("max") {
        let max = whole(max, at.clone().key("max"), u64::from(MAX_BROWSERS))?;
        keys.max = u32::try_from(max).ok();
    }
    if let Some(minutes) = section.get("idle_minutes") {
        let here = at.clone().key("idle_minutes");
        let minutes = whole(minutes, here.clone(), MAX_BROWSER_IDLE_MINUTES)?;
        if minutes == 0 {
            return Err(ConfigFault::invalid(
                here,
                format!("is a whole number from 1 to {MAX_BROWSER_IDLE_MINUTES}"),
            ));
        }
        keys.idle_minutes = Some(minutes);
    }
    if let Some(loads) = section.get("loads") {
        keys.loads = Some(flag(loads, at.key("loads"))?);
    }
    Ok(keys)
}

/// Each key `browser` gives, by its dotted path, as the inspection shows it.
#[must_use]
pub fn browser_entries(browser: &BrowserKeys) -> Vec<(&'static str, serde_json::Value)> {
    [
        (
            "browser.executable",
            browser
                .executable
                .as_ref()
                .map(|path| path.display().to_string().into()),
        ),
        ("browser.max", browser.max.map(Into::into)),
        ("browser.idle_minutes", browser.idle_minutes.map(Into::into)),
        ("browser.loads", browser.loads.map(Into::into)),
    ]
    .into_iter()
    .filter_map(|(key, value): (_, Option<serde_json::Value>)| Some((key, value?)))
    .collect()
}

/// `[search]`, its unknown keys added to `notices`.
///
/// # Errors
///
/// The fault that sets the file aside: a value of the wrong type, or one its key does not
/// take.
pub fn parse_search(
    value: &toml::Value,
    notices: &mut Vec<ConfigFault>,
) -> Result<SearchKeys, ConfigFault> {
    let at = KeyPath::of(&["search"]);
    let section = table(value, &at)?;
    notices.extend(unknown_keys(section, &at, SEARCH_KEYS));
    let line = |key: &str, max: usize| {
        section
            .get(key)
            .map(|value| text(value, at.clone().key(key), max))
            .transpose()
    };
    let mut keys = SearchKeys {
        credential: line("credential", 64)?,
        near: oath_inference::search::Near {
            country: line("country", 2)?,
            region: line("region", 64)?,
            city: line("city", 64)?,
            timezone: line("timezone", 64)?,
        },
        ..SearchKeys::default()
    };
    if let Some(name) = line("by", 16)? {
        let by = SearchBy::named(&name).ok_or_else(|| {
            ConfigFault::invalid(
                at.clone().key("by"),
                format!("is one of {}", SearchBy::NAMES.join(", ")),
            )
        })?;
        keys.by = Some(by);
    }
    if let Some(country) = &keys.near.country
        && (country.len() != 2 || !country.chars().all(|c| c.is_ascii_uppercase()))
    {
        return Err(ConfigFault::invalid(
            at.key("country"),
            "is a country by its two letters, such as DE",
        ));
    }
    if let Some(zone) = &keys.near.timezone
        && !zone
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '/' | '_' | '-' | '+'))
    {
        return Err(ConfigFault::invalid(
            at.key("timezone"),
            "is a time zone's name, such as Europe/Berlin",
        ));
    }
    if let Some(address) = line("address", 2_048)? {
        let host = address
            .strip_prefix("https://")
            .or_else(|| address.strip_prefix("http://"))
            .map(|rest| rest.split(['/', '?', '#']).next().unwrap_or_default());
        if host.is_none_or(|host| host.is_empty() || host.contains('@'))
            || address.contains(['?', '#', ' '])
        {
            return Err(ConfigFault::invalid(
                at.key("address"),
                "is a server's address, such as http://127.0.0.1:8080, with no name or key in it",
            ));
        }
        keys.address = Some(address.trim_end_matches('/').to_owned());
    }
    if let Some(local) = section.get("local_network") {
        keys.local_network = Some(flag(local, at.clone().key("local_network"))?);
    }
    if let Some(searches) = section.get("searches") {
        let here = at.key("searches");
        let most = whole(searches, here.clone(), u64::from(MAX_SEARCHES))?;
        if most == 0 {
            return Err(ConfigFault::invalid(
                here,
                format!("is a whole number from 1 to {MAX_SEARCHES}"),
            ));
        }
        keys.searches = u32::try_from(most).ok();
    }
    Ok(keys)
}

/// Each key `search` gives, by its dotted path, as the inspection shows it.
#[must_use]
pub fn search_entries(search: &SearchKeys) -> Vec<(&'static str, serde_json::Value)> {
    let near = &search.near;
    [
        ("search.by", search.by.map(|by| by.name().into())),
        (
            "search.credential",
            search.credential.clone().map(Into::into),
        ),
        ("search.address", search.address.clone().map(Into::into)),
        ("search.local_network", search.local_network.map(Into::into)),
        ("search.searches", search.searches.map(Into::into)),
        ("search.country", near.country.clone().map(Into::into)),
        ("search.region", near.region.clone().map(Into::into)),
        ("search.city", near.city.clone().map(Into::into)),
        ("search.timezone", near.timezone.clone().map(Into::into)),
    ]
    .into_iter()
    .filter_map(|(key, value): (_, Option<serde_json::Value>)| Some((key, value?)))
    .collect()
}

/// Each key `turn` gives, by its dotted path, as the inspection shows it.
#[must_use]
pub fn turn_entries(turn: &TurnKeys) -> Vec<(&'static str, serde_json::Value)> {
    let mut out = Vec::new();
    if let Some(calls) = turn.max_model_calls {
        out.push(("turn.max_model_calls", calls.into()));
    }
    if let Some(calls) = turn.max_tool_calls {
        out.push(("turn.max_tool_calls", calls.into()));
    }
    if let Some(iterations) = turn.max_iterations_without_progress {
        out.push(("turn.max_iterations_without_progress", iterations.into()));
    }
    if let Some(minutes) = turn.max_running_minutes {
        out.push(("turn.max_running_minutes", minutes.into()));
    }
    if let Some(minutes) = turn.max_waiting_minutes {
        out.push(("turn.max_waiting_minutes", minutes.into()));
    }
    if let Some(tokens) = turn.max_output_tokens {
        out.push(("turn.max_output_tokens", tokens.into()));
    }
    if let Some(micros) = turn.max_cost_micros {
        out.push(("turn.max_cost", in_dollars(micros)));
    }
    if let Some(level) = turn.reasoning {
        out.push(("turn.reasoning", level.word().into()));
    }
    let unattended = &turn.unattended;
    if let Some(calls) = unattended.max_model_calls {
        out.push(("turn.unattended.max_model_calls", calls.into()));
    }
    if let Some(calls) = unattended.max_tool_calls {
        out.push(("turn.unattended.max_tool_calls", calls.into()));
    }
    if let Some(iterations) = unattended.max_iterations_without_progress {
        out.push((
            "turn.unattended.max_iterations_without_progress",
            iterations.into(),
        ));
    }
    if let Some(minutes) = unattended.max_running_minutes {
        out.push(("turn.unattended.max_running_minutes", minutes.into()));
    }
    if let Some(tokens) = unattended.max_output_tokens {
        out.push(("turn.unattended.max_output_tokens", tokens.into()));
    }
    if let Some(micros) = unattended.max_cost_micros {
        out.push(("turn.unattended.max_cost", in_dollars(micros)));
    }
    out
}

/// Millionths of a dollar as the dollars a file gives.
#[allow(clippy::cast_precision_loss)]
fn in_dollars(micros: u64) -> serde_json::Value {
    (micros as f64 / 1e6).into()
}

/// Each key `python` gives, by its dotted path, as the inspection shows it.
#[must_use]
pub fn python_entries(python: &PythonKeys) -> Vec<(&'static str, serde_json::Value)> {
    let mut out = Vec::new();
    if let Some(minutes) = python.idle_minutes {
        out.push(("python.idle_minutes", minutes.into()));
    }
    if let Some(kernels) = python.max_kernels {
        out.push(("python.max_kernels", kernels.into()));
    }
    out
}

/// Each key `sandbox` gives, by its dotted path, as the inspection shows
/// it.
#[must_use]
pub fn sandbox_entries(sandbox: &SandboxKeys) -> Vec<(&'static str, serde_json::Value)> {
    let mut out = Vec::new();
    let mut put = |key: &'static str, value: Option<serde_json::Value>| {
        if let Some(value) = value {
            out.push((key, value));
        }
    };
    put(
        "sandbox.toolchains",
        sandbox.toolchains.clone().map(Into::into),
    );
    put("sandbox.path", sandbox.path.clone().map(Into::into));
    put("sandbox.cache", sandbox.cache.map(Into::into));
    put(
        "sandbox.cache_environment",
        sandbox
            .cache_environment
            .as_ref()
            .map(|e| serde_json::to_value(e).expect("a map of text serializes")),
    );
    out
}

/// Each key `memory`, `grants` and `shell` give, by its dotted path, as the
/// inspection shows it: what one file says, before any layer is laid over
/// another.
#[must_use]
pub fn entries(
    memory: &MemoryKeys,
    grants: &GrantKeys,
    shell: &ShellKeys,
) -> Vec<(&'static str, serde_json::Value)> {
    let mut out = Vec::new();
    let mut put = |key: &'static str, value: Option<serde_json::Value>| {
        if let Some(value) = value {
            out.push((key, value));
        }
    };
    put(
        "memory.embedding",
        memory
            .embedding
            .as_ref()
            .map(|e| serde_json::to_value(e).expect("an embedding source serializes")),
    );
    put("memory.curator", memory.curator.clone().map(Into::into));
    put(
        "memory.idle_consolidation_minutes",
        memory.idle_consolidation_minutes.map(Into::into),
    );
    put("grants.default", grants.default.clone().map(Into::into));
    put("grants.also", grants.also.clone().map(Into::into));
    put("grants.without", grants.without.clone().map(Into::into));
    put("shell.history", shell.history.map(Into::into));
    put("shell.mouse", shell.mouse.map(Into::into));
    put("shell.color", shell.color.map(Into::into));
    put("shell.title", shell.title.map(Into::into));
    put("shell.print_on_exit", shell.print_on_exit.map(Into::into));
    put("shell.open", shell.open.clone().map(Into::into));
    put("shell.open_wait", shell.open_wait.map(Into::into));
    put("shell.theme", shell.theme.clone().map(Into::into));
    put(
        "shell.color_depth",
        shell.color_depth.map(|depth| depth.as_str().into()),
    );
    put("shell.banner", shell.banner.map(Into::into));
    put("shell.animate", shell.animate.map(Into::into));
    put("shell.thinking", shell.thinking.map(Into::into));
    put(
        "shell.folder_themes",
        shell.folder_themes.as_ref().map(|folders| {
            folders
                .iter()
                .map(|(k, v)| (k.clone(), serde_json::Value::from(v.clone())))
                .collect::<serde_json::Map<_, _>>()
                .into()
        }),
    );
    out
}

/// The compiled default of each daily setting, by its dotted path; a key
/// whose default is "none" is absent.
#[must_use]
pub fn defaults() -> Vec<(&'static str, serde_json::Value)> {
    let shell = ShellSettings::default();
    let unattended = UnattendedTurnSettings::default();
    vec![
        (
            "memory.idle_consolidation_minutes",
            DEFAULT_IDLE_CONSOLIDATION_MINUTES.into(),
        ),
        (
            "grants.default",
            crate::config::tool_capabilities()
                .into_iter()
                .map(serde_json::Value::from)
                .collect::<Vec<_>>()
                .into(),
        ),
        ("shell.history", shell.history.into()),
        ("shell.mouse", shell.mouse.into()),
        ("shell.color", shell.color.into()),
        ("shell.title", shell.title.into()),
        ("shell.print_on_exit", shell.print_on_exit.into()),
        ("shell.open_wait", shell.open_wait.into()),
        ("shell.theme", "default".into()),
        (
            "browser.max",
            crate::browsers::BrowserSettings::default().max.into(),
        ),
        ("shell.color_depth", shell.color_depth.as_str().into()),
        ("shell.banner", shell.banner.into()),
        ("shell.animate", shell.animate.into()),
        ("shell.thinking", shell.thinking.into()),
        ("sandbox.toolchains", serde_json::Value::Array(Vec::new())),
        ("sandbox.path", serde_json::Value::Array(Vec::new())),
        ("sandbox.cache", false.into()),
        (
            "sandbox.cache_environment",
            oath_execution::sandbox::toolchain::DEFAULT_CACHE_ENVIRONMENT
                .iter()
                .map(|(name, value)| ((*name).to_owned(), serde_json::Value::from(*value)))
                .collect::<serde_json::Map<_, _>>()
                .into(),
        ),
        (
            "python.idle_minutes",
            crate::kernels::IDLE_KERNEL_MINUTES.into(),
        ),
        (
            "python.max_kernels",
            crate::kernels::MAX_LIVE_KERNELS.into(),
        ),
        ("notify.bell", false.into()),
        ("search.by", SearchBy::Model.name().into()),
        ("search.local_network", false.into()),
        ("search.searches", DEFAULT_SEARCHES.into()),
        (
            "turn.max_iterations_without_progress",
            crate::budget::NO_PROGRESS_ITERATIONS.into(),
        ),
        ("turn.reasoning", DEFAULT_REASONING.word().into()),
        (
            "turn.unattended.max_model_calls",
            unattended.max_model_calls.into(),
        ),
        (
            "turn.unattended.max_tool_calls",
            unattended.max_tool_calls.into(),
        ),
        (
            "turn.unattended.max_iterations_without_progress",
            unattended.max_iterations_without_progress.into(),
        ),
        (
            "turn.unattended.max_running_minutes",
            unattended.max_running_minutes.into(),
        ),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    // What a turn may cost is dollars, whole or not, and more than none; it and the tokens a
    // turn may write bound the turn, and an unattended one the tighter of both.
    #[test]
    fn a_turn_is_held_to_dollars_and_to_tokens_written() {
        let read = |text: &str| {
            let value: toml::Value = toml::from_str(text).unwrap();
            parse_turn(&value["turn"], &mut Vec::new())
        };
        let keys = read(
            "[turn]\nmax_cost = 5\nmax_output_tokens = 90000\n\
             [turn.unattended]\nmax_cost = 0.75\n",
        )
        .unwrap();
        let turn = DailySettings::default().with_turn(&keys).turn;
        let limits = turn.limits().resources;
        assert_eq!(limits.max_cost_micros, Some(5_000_000));
        assert_eq!(limits.max_output_tokens, Some(90_000));
        let alone = turn.unattended_limits().resources;
        assert_eq!(alone.max_cost_micros, Some(750_000));
        assert_eq!(alone.max_output_tokens, Some(90_000));
        for wrong in ["0", "-1", "\"5\"", "2000000", "nan"] {
            assert!(
                read(&format!("[turn]\nmax_cost = {wrong}\n")).is_err(),
                "{wrong}"
            );
        }
    }
}

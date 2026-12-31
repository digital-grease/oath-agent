//! Program agents: another vendor's agent program, installed on this
//! computer, which this host runs in a sandbox and gives a whole task.
//!
//! A program agent is an external integration, recorded as one whose protocol
//! is `PROGRAM`. It is never an [`crate::agent::AgentInstance`]: the program
//! runs its own loop on its own model, signed in as itself, and holds no grant
//! of this host's. It is never a provider or a route either, since what it is
//! given is a task and not a model call. What it says is an assertion, and what
//! it changed is read by the host from the view it worked in, never from its
//! account of it.
//!
//! A person configures one, in the system's or the person's configuration and
//! never a project's, and it takes part only once a person enables it as it is
//! configured: its own sign-in is inside its sandbox with it, and it sends what
//! it reads to its vendor. A configuration that changes must be enabled again.
//!
//! This host holds a conversation with a program that can hold one: it may
//! ask, be told more while it works, and be corrected after it answers. A host
//! that stops takes the program with it, and never what it had done: its view
//! and its conversation are kept, its task is paused, and it is taken up again
//! where it was. One that cannot be taken up again is lost with its host.

use serde::{Deserialize, Serialize};

use crate::agent::EpistemicRole;
use crate::error::DomainError;
use crate::extension::{DataClass, Extension, ExtensionStatus};
use crate::ids::{
    AgentId, ExtensionId, OperationId, ProcessId, ProgramTaskId, SessionId, TaskId, WorkspaceId,
};
use crate::time::Timestamp;

/// Which program it is: one this host knows how to run, any other that speaks
/// the Agent Client Protocol, or one that speaks nothing. Closed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ProgramKind {
    /// Google's Antigravity command-line program.
    Antigravity,
    /// Any other program that speaks the Agent Client Protocol on its standard
    /// streams, by the command its person's configuration gives. What it can do
    /// beyond a prompt and an answer is what it says it can.
    Acp,
    /// A program its person's configuration gives the command of, whose
    /// answer is what it prints: one task, one answer.
    Command,
}

impl ProgramKind {
    /// Whether this host holds a conversation with it, so that it may ask, be
    /// told more, be corrected and be taken up again.
    #[must_use]
    pub const fn converses(self) -> bool {
        !matches!(self, Self::Command)
    }
}

/// How a program given by its command is told its task. Closed.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum TaskInput {
    /// On its standard input.
    #[default]
    Stdin,
    /// As one more argument, its last.
    Argument,
}

/// A program agent's configuration, as read.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct ProgramAgentConfig {
    /// Which program it is.
    pub program: ProgramKind,
    /// The command, its program an absolute path; empty for a program this
    /// host knows, whose command the host builds.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub command: Vec<String>,
    /// The folder the files of a program given by its command are in, shown to
    /// its sandbox read-only at its own path; none for a program of the
    /// system's.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub directory: Option<String>,
    /// Where a program this host knows is installed, when not where its own
    /// installer puts it: an absolute path.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub executable: Option<String>,
    /// How a [`ProgramKind::Command`] is told its task.
    #[serde(default)]
    pub task_input: TaskInput,
    /// The one model it is to use, by the program's own name for it. When
    /// absent the delegating agent may choose among those the program lists,
    /// and the program chooses where it does not.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
    /// The hosts a program given by its command may reach, each `host:port`.
    /// Empty for a program this host knows, whose hosts are the host's to
    /// know: each one more would be a way out for its sign-in, and a command
    /// that needs a site asks for it.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub network: Vec<String>,
    /// The machines of its person's own network such a program may reach, each
    /// `name:port` or `address:port`: a model served in the next room, for one.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub local_network: Vec<String>,
    /// Whether it may have commands run. One answer for the program and never
    /// a list: the sandbox is what bounds a command. The host runs them, in a
    /// sandbox apart from the program's sign-in.
    pub commands: bool,
    /// How many of its tasks may run at once.
    pub max_running: u32,
    /// How long one task may run, in minutes.
    pub wall_time_minutes: u32,
    /// Whether it may go on past its plan's quota at a further price, where
    /// the program offers that.
    #[serde(default)]
    pub pay_past_plan: bool,
    /// The most tokens one task may use past the plan: given exactly when it may.
    /// In tokens and not in money or in the program's credits, neither of which
    /// it says it spent, so no limit in them could be held.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub past_plan_tokens: Option<u64>,
    /// The most of a quota window one task may use, in percent. No limit when
    /// absent: a stop nobody asked for would be a surprise.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub plan_share: Option<u32>,
    /// The most tokens one task may use, whoever gives it: no limit when absent,
    /// as of a share of the plan. Its delegator may set a tighter one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub task_tokens: Option<u64>,
    /// The most money one task may cost, for a program given by its command that
    /// says what it costs as it works.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub task_cost: Option<ProgramCost>,
    /// Whether it is shown its person's own rules and skills for it, as when
    /// they run it themselves. Never their hooks or servers, which are
    /// programs.
    #[serde(default)]
    pub own_rules: bool,
    /// How many days an ended task's files and conversation are kept to be gone
    /// on from. What it changed is recorded apart from both, and stays.
    #[serde(default = "ProgramAgentConfig::default_keep_days")]
    pub keep_days: u32,
    /// How a program given by its command signs its person in, where it signs
    /// in by itself.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sign_in: Option<ProgramSignInWay>,
    /// Its environment variables that hold a credential, each naming the
    /// binding for processes put in it: a stand-in, which the host changes for
    /// the credential on its way to the hosts the binding names. For a program
    /// given by its command that takes a key rather than a sign-in.
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub env: std::collections::BTreeMap<String, String>,
    /// The folder of its home that a program given by its command keeps its
    /// conversations in, below it: kept for each task, so that a task can be
    /// taken up again after a stop or gone on with after its end. It cannot be
    /// when absent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub conversations: Option<String>,
    /// Files of its person's home shown to a program given by its command, each
    /// at its place in its own: its settings, or its person's words to it.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub own_files: Vec<String>,
    /// The files and folders of a project a program given by its command is
    /// configured in or takes instructions from, each by its path below the
    /// project: hidden from it in one its person does not trust, as `AGENTS.md`
    /// always is there. What they start, the program starts beside its sign-in.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub project_files: Vec<String>,
    /// What its person says it is good for, shown to the delegating agent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// What its person says of the data it holds, as a remote agent's
    /// configuration does.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data: Option<DataClass>,
}

/// How a program given by its command signs its person in. Everything here but
/// that it does is what the host cannot find out by itself, so an empty one is a
/// whole answer for a program that says, by its protocol, how it is signed in.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct ProgramSignInWay {
    /// What the program is given in place of its own arguments to sign a person
    /// in at a terminal. When empty it is asked, by its protocol.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub command: Vec<String>,
    /// The way it signs in, by its own name for it, where it says it has several.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub method: Option<String>,
    /// What it is given to say whether it is signed in, by its exit.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub check: Vec<String>,
    /// What it is given to end its sign-in with its vendor.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sign_out: Vec<String>,
    /// The files of its home its sign-in is kept in. When empty, every file it
    /// left there as it signed in.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub files: Vec<String>,
    /// Whether it keeps it in the desktop's keyring, and so needs one of its
    /// own.
    #[serde(default)]
    pub keyring: bool,
    /// The hosts only signing in needs, each `host:port`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub network: Vec<String>,
}

/// A path that names one file or folder below a home: relative, every part a
/// plain name, on one line.
#[must_use]
pub fn below_home(path: &str) -> bool {
    !path.is_empty()
        && !path.contains(['\0', '\n'])
        && path.split('/').all(|part| !matches!(part, "" | "." | ".."))
}

/// Whether one of two paths below a home is the other or holds it.
fn overlap(one: &str, other: &str) -> bool {
    let holds = |folder: &str, path: &str| {
        path.strip_prefix(folder)
            .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
    };
    holds(one, other) || holds(other, one)
}

impl ProgramAgentConfig {
    /// The most files of its person's a program given by its command may be
    /// shown. **Provisional**: its settings and a few of words.
    pub const MAX_OWN_FILES: usize = 32;

    /// The most variables of one may hold a credential, as a process's.
    pub const MAX_CREDENTIALS: usize = 8;

    /// The most of its tasks one program may be configured to run at once.
    /// **Provisional**: each is a sandbox with memory and tasks of its own.
    pub const MAX_RUNNING: u32 = 8;

    /// How many run at once where its configuration does not say.
    /// **Provisional**.
    pub const DEFAULT_RUNNING: u32 = 2;

    /// How long an ended task may be gone on from where its configuration does
    /// not say, in days. **Provisional**: a month, past which work someone
    /// means to go on with has moved elsewhere.
    pub const DEFAULT_KEEP_DAYS: u32 = 30;

    /// The most days one may be configured to be kept. **Provisional**: a year;
    /// each holds a copy of the project.
    pub const MAX_KEEP_DAYS: u32 = 365;

    const fn default_keep_days() -> u32 {
        Self::DEFAULT_KEEP_DAYS
    }

    /// The longest one task may be given, in minutes. **Provisional**: a
    /// day, past which a program waiting on its plan's quota is not working.
    pub const MAX_WALL_TIME_MINUTES: u32 = 24 * 60;

    /// How long a task is given where its configuration does not say, in
    /// minutes. **Provisional**.
    pub const DEFAULT_WALL_TIME_MINUTES: u32 = 30;

    /// Refuse a configuration no program agent may have.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError::Malformed`].
    pub fn validate(&self) -> Result<(), DomainError> {
        let malformed = |field, reason| Err(DomainError::Malformed { field, reason });
        match (self.program, self.command.first()) {
            (ProgramKind::Command | ProgramKind::Acp, None) => {
                return malformed(
                    "program_agent.command",
                    "a program this host does not know is given by its command",
                );
            }
            (ProgramKind::Command | ProgramKind::Acp, Some(program))
                if !program.starts_with('/') =>
            {
                return malformed(
                    "program_agent.command",
                    "the command's program is an absolute path",
                );
            }
            (ProgramKind::Antigravity, Some(_)) => {
                return malformed(
                    "program_agent.command",
                    "a program this host knows is run by the command the host builds",
                );
            }
            _ => {}
        }
        if self.command.iter().any(|word| word.contains('\0')) {
            return malformed("program_agent.command", "an argument holds no NUL");
        }
        let absolute = |path: &str| path.starts_with('/') && !path.contains('\0');
        match (self.program, &self.directory, &self.executable) {
            (ProgramKind::Antigravity, Some(_), _) => {
                return malformed(
                    "program_agent.directory",
                    "a program this host knows needs no folder but its own file",
                );
            }
            (ProgramKind::Command | ProgramKind::Acp, _, Some(_)) => {
                return malformed(
                    "program_agent.executable",
                    "a program given by its command is named there",
                );
            }
            (_, Some(directory), _) if !absolute(directory) => {
                return malformed("program_agent.directory", "an absolute path");
            }
            (_, _, Some(executable)) if !absolute(executable) => {
                return malformed("program_agent.executable", "an absolute path");
            }
            _ => {}
        }
        if self
            .model
            .as_deref()
            .is_some_and(|model| model.is_empty() || model.starts_with('-') || model.contains('\0'))
        {
            return malformed(
                "program_agent.model",
                "a model is named, and never by a word that reads as an option",
            );
        }
        if !(1..=Self::MAX_RUNNING).contains(&self.max_running) {
            return malformed("program_agent.max_running", "1 to 8 tasks run at once");
        }
        if !(1..=Self::MAX_KEEP_DAYS).contains(&self.keep_days) {
            return malformed("program_agent.keep_days", "1 to 365 days");
        }
        if !(1..=Self::MAX_WALL_TIME_MINUTES).contains(&self.wall_time_minutes) {
            return malformed(
                "program_agent.wall_time_minutes",
                "a task is given 1 minute to 24 hours",
            );
        }
        let known = self.program == ProgramKind::Antigravity;
        if !known && (self.pay_past_plan || self.plan_share.is_some() || self.own_rules) {
            return malformed(
                "program_agent",
                "a plan's limits and a person's own rules are of a program this host knows",
            );
        }
        if known
            && (self.sign_in.is_some()
                || !self.env.is_empty()
                || self.conversations.is_some()
                || !self.own_files.is_empty()
                || !self.project_files.is_empty())
        {
            return malformed(
                "program_agent",
                "how a program this host knows signs in, and what it keeps, is the host's to know",
            );
        }
        self.validate_own_ways()?;
        if known && !(self.network.is_empty() && self.local_network.is_empty()) {
            return malformed(
                "program_agent.network",
                "a program this host knows is given its hosts by it, and a command asks for a \
                 site when it needs one",
            );
        }
        if self.pay_past_plan != self.past_plan_tokens.is_some() || self.past_plan_tokens == Some(0)
        {
            return malformed(
                "program_agent.past_plan_tokens",
                "a program that may pay past its plan is given the most one task may spend, and \
                 only such a program",
            );
        }
        if self
            .plan_share
            .is_some_and(|share| !(1..=100).contains(&share))
        {
            return malformed("program_agent.plan_share", "1 to 100 percent of a window");
        }
        if self.task_tokens == Some(0) || self.task_cost.is_some_and(|cost| cost.micros == 0) {
            return malformed("program_agent", "a limit of nothing is no task at all");
        }
        if self.task_cost.is_some() && self.program != ProgramKind::Acp {
            return malformed(
                "program_agent.task_cost",
                "only a program that speaks the protocol can say what it costs, and none that \
                 works on a plan does",
            );
        }
        Ok(())
    }

    /// The same, of what a program given by its command says of itself.
    fn validate_own_ways(&self) -> Result<(), DomainError> {
        let malformed = |field, reason| Err(DomainError::Malformed { field, reason });
        let way = self.sign_in.as_ref();
        if way.is_some_and(|way| {
            [&way.command, &way.check, &way.sign_out]
                .iter()
                .any(|words| words.iter().any(|word| word.contains('\0')))
        }) {
            return malformed("program_agent.sign_in", "an argument holds no NUL");
        }
        if self.program == ProgramKind::Command && self.conversations.is_some() {
            return malformed(
                "program_agent.conversations",
                "a program started for one answer holds no conversation",
            );
        }
        if self.program == ProgramKind::Command && way.is_some_and(|way| way.command.is_empty()) {
            return malformed(
                "program_agent.sign_in",
                "a program with no protocol cannot say how it is signed in: name its `command`",
            );
        }
        let kept: &[String] = way.map_or(&[], |way| &way.files);
        let below = |path: &String| below_home(path);
        if !(kept.iter().all(below)
            && self.own_files.iter().all(below)
            && self.project_files.iter().all(below)
            && self.conversations.iter().all(below))
        {
            return malformed(
                "program_agent",
                "a file or folder of a program's home, or of a project, is named by its path \
                 below it, with no `..` in it",
            );
        }
        if self.own_files.len() > Self::MAX_OWN_FILES
            || self.project_files.len() > Self::MAX_OWN_FILES
            || self.env.len() > Self::MAX_CREDENTIALS
        {
            return malformed(
                "program_agent",
                "at most 32 files of its person's, 32 of a project's and 8 credentials",
            );
        }
        // What holds the sign-in is copied for each run and never written back,
        // and what holds a conversation is: neither may be in the other, or a
        // person's own file laid over either.
        if self.conversations.iter().any(|talk| {
            kept.iter()
                .chain(&self.own_files)
                .any(|file| overlap(talk, file))
        }) || self
            .own_files
            .iter()
            .any(|own| kept.iter().any(|file| overlap(own, file)))
        {
            return malformed(
                "program_agent",
                "its sign-in's files, its conversations and its person's own files are apart from \
                 one another",
            );
        }
        Ok(())
    }
}

/// A stored program agent: an integration whose protocol is `PROGRAM`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct ProgramAgent {
    /// The extension it is.
    pub extension_id: ExtensionId,
    /// Its configured name.
    pub name: String,
    /// Its configuration, as read.
    pub config: ProgramAgentConfig,
}

impl ProgramAgent {
    /// Whether it takes part now: only while `extension`, its record, is
    /// `ENABLED` at the digest of the configuration it now has, from any
    /// source. A system or user integration's rule, that it takes part while
    /// `AVAILABLE`, does not apply: enabling one is where a person is told
    /// that its sign-in is in its sandbox and where what it reads is sent.
    #[must_use]
    pub fn takes_part(&self, extension: &Extension) -> bool {
        extension.id == self.extension_id
            && extension.status == ExtensionStatus::Enabled
            && extension.enabled_digest.as_ref() == Some(&extension.identity.digest)
    }
}

/// What one task may use: how long it may work, and, in the program's own
/// numbers, how much of anything else. Only its time always has a limit, since
/// any other nobody asked for would be a surprise. At any of them the program is
/// told to finish, and its task is then paused with its work kept.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct ProgramLimits {
    /// How long it may work in all, in milliseconds, less what it waited for
    /// answers.
    pub wall_time_ms: u64,
    /// Tokens, what its model read uncached and wrote together.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tokens: Option<u64>,
    /// The share of a quota window of its plan's, in percent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub plan_percent: Option<u32>,
    /// Tokens it may use past its plan, once that has nothing left.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub past_plan_tokens: Option<u64>,
    /// What it may cost, by its own count of money.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cost: Option<ProgramCost>,
}

/// An amount of money, as a program says what it cost.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct ProgramCost {
    /// How much, in millionths of the currency's unit.
    pub micros: u64,
    /// In which currency.
    pub currency: Currency,
}

/// A currency by its three-letter code (ISO 4217), such as `USD`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(try_from = "String", into = "String")]
#[cfg_attr(feature = "schemars", schemars(with = "String"))]
pub struct Currency([u8; 3]);

impl TryFrom<String> for Currency {
    type Error = DomainError;

    fn try_from(code: String) -> Result<Self, DomainError> {
        <[u8; 3]>::try_from(code.as_bytes())
            .ok()
            .filter(|code| code.iter().all(u8::is_ascii_uppercase))
            .map(Self)
            .ok_or(DomainError::Malformed {
                field: "currency",
                reason: "three capital letters, such as USD",
            })
    }
}

impl From<Currency> for String {
    fn from(currency: Currency) -> Self {
        currency.to_string()
    }
}

impl std::fmt::Display for Currency {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.0.iter().try_for_each(|c| write!(f, "{}", *c as char))
    }
}

impl std::fmt::Display for ProgramCost {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // To the cent, or as far as there is anything to say.
        let (whole, rest) = (self.micros / 1_000_000, self.micros % 1_000_000);
        let rest = format!("{rest:06}");
        let digits = rest.trim_end_matches('0').len().max(2);
        write!(f, "{whole}.{} {}", &rest[..digits], self.currency)
    }
}

impl std::str::FromStr for ProgramCost {
    type Err = DomainError;

    /// An amount and its currency, such as `2.50 USD`.
    fn from_str(said: &str) -> Result<Self, DomainError> {
        let malformed = || DomainError::Malformed {
            field: "cost",
            reason: "an amount and its currency, such as \"2.50 USD\"",
        };
        let (amount, currency) = said.trim().split_once(' ').ok_or_else(malformed)?;
        let (whole, rest) = amount.split_once('.').unwrap_or((amount, "0"));
        let digits = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit());
        if !digits(whole) || !digits(rest) || rest.len() > 6 {
            return Err(malformed());
        }
        let rest: u64 = format!("{rest:0<6}").parse().map_err(|_| malformed())?;
        Ok(Self {
            micros: whole
                .parse::<u64>()
                .ok()
                .and_then(|whole| whole.checked_mul(1_000_000)?.checked_add(rest))
                .ok_or_else(malformed)?,
            currency: Currency::try_from(currency.trim().to_owned())?,
        })
    }
}

impl Default for ProgramLimits {
    /// The time a task is given where nobody says, and no other limit.
    fn default() -> Self {
        Self {
            wall_time_ms: ProgramAgentConfig::DEFAULT_WALL_TIME_MINUTES as u64 * 60_000,
            tokens: None,
            plan_percent: None,
            past_plan_tokens: None,
            cost: None,
        }
    }
}

impl ProgramLimits {
    /// The tighter of each of `self`'s and `other`'s limits.
    #[must_use]
    pub fn intersect(self, other: Self) -> Self {
        fn least<T: Ord>(a: Option<T>, b: Option<T>) -> Option<T> {
            match (a, b) {
                (Some(a), Some(b)) => Some(a.min(b)),
                (a, b) => a.or(b),
            }
        }
        Self {
            wall_time_ms: self.wall_time_ms.min(other.wall_time_ms),
            tokens: least(self.tokens, other.tokens),
            plan_percent: least(self.plan_percent, other.plan_percent),
            past_plan_tokens: least(self.past_plan_tokens, other.past_plan_tokens),
            // Of two in different currencies neither is known to be the less.
            cost: match (self.cost, other.cost) {
                (Some(a), Some(b)) if a.currency == b.currency && b.micros < a.micros => Some(b),
                (a, b) => a.or(b),
            },
        }
    }

    /// Refuse a limit that would stop everything or nothing.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError::Malformed`].
    pub fn validate(&self) -> Result<(), DomainError> {
        let malformed = |field, reason| Err(DomainError::Malformed { field, reason });
        if self.wall_time_ms == 0
            || self.tokens == Some(0)
            || self.past_plan_tokens == Some(0)
            || self.cost.is_some_and(|cost| cost.micros == 0)
        {
            return malformed("program_limits", "a limit of nothing is no task at all");
        }
        if self
            .plan_percent
            .is_some_and(|percent| !(1..=100).contains(&percent))
        {
            return malformed(
                "program_limits.plan_percent",
                "1 to 100 percent of a window",
            );
        }
        Ok(())
    }

    /// Which of these, its time apart, `used` has reached, said to a person or
    /// an agent.
    #[must_use]
    pub fn reached(&self, used: &ProgramReport) -> Option<&'static str> {
        let tokens = used.tokens();
        if self.tokens.is_some_and(|limit| tokens >= limit) {
            return Some("the tokens it was given");
        }
        if self
            .plan_percent
            .is_some_and(|limit| used.plan_permille.unwrap_or(0) >= limit.saturating_mul(10))
        {
            return Some("the share of its plan it was given");
        }
        if self
            .past_plan_tokens
            .is_some_and(|limit| used.past_plan_tokens.unwrap_or(0) >= limit)
        {
            return Some("the tokens it was given past its plan");
        }
        // One counted in another currency cannot be held to, so nothing more
        // is spent under it.
        if let (Some(limit), Some(cost)) = (self.cost, used.cost)
            && (cost.currency != limit.currency || cost.micros >= limit.micros)
        {
            return Some("the money it was given");
        }
        None
    }
}

/// How a program's task ended, as this host recorded it. Closed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ProgramTaskEnding {
    /// The program gave an answer that could be read. Not that the work is
    /// done: what it was refused is in its result.
    Finished,
    /// The program said it failed, or its answer was missing, malformed or
    /// too large.
    Failed,
    /// Its wall time ran out and the host ended it: of a program that cannot
    /// be taken up again, since any other is paused.
    OutOfTime,
    /// The delegating agent, its task, its session or a person cancelled it,
    /// and the host ended it.
    Cancelled,
    /// The host that ran it stopped, and the program with it, and there is no
    /// conversation to take up again.
    Lost,
    /// The program never started: nothing was sent anywhere.
    NotStarted,
}

impl ProgramTaskEnding {
    /// Every ending, for exhaustive vocabulary checks.
    #[must_use]
    pub const fn all() -> &'static [Self] {
        &[
            Self::Finished,
            Self::Failed,
            Self::OutOfTime,
            Self::Cancelled,
            Self::Lost,
            Self::NotStarted,
        ]
    }
}

/// Why a program's task is paused: not running, with its view and its
/// conversation kept, to be taken up where it was. Closed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ProgramPauseReason {
    /// It asked a question that was not answered soon, and is not kept
    /// running for it.
    Question,
    /// The host that ran it stopped.
    HostStopped,
    /// Its plan's quota ran out.
    PlanSpent,
    /// Its wall time ran out.
    OutOfTime,
    /// It used the tokens, within its plan or past it, or the share of the plan
    /// it was given.
    BudgetSpent,
    /// Its session was paused.
    SessionPaused,
}

impl ProgramPauseReason {
    /// Every reason, for exhaustive vocabulary checks.
    #[must_use]
    pub const fn all() -> &'static [Self] {
        &[
            Self::Question,
            Self::HostStopped,
            Self::PlanSpent,
            Self::OutOfTime,
            Self::BudgetSpent,
            Self::SessionPaused,
        ]
    }

    /// Whether someone has to decide before it goes on, so that whoever waits
    /// for the task is told of the pause rather than left waiting: more time
    /// or budget, another model, or an end. A question is told by itself, and
    /// the others end with what paused them.
    #[must_use]
    pub const fn wants_a_decision(self) -> bool {
        matches!(self, Self::PlanSpent | Self::OutOfTime | Self::BudgetSpent)
    }
}

/// A pause, while it lasts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct ProgramPause {
    /// Why.
    pub reason: ProgramPauseReason,
    /// Since when.
    pub at: Timestamp,
    /// When what it waits for returns, where that is known: a plan's window.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub until: Option<Timestamp>,
    /// How it goes on, once someone said that it does.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub goes_on: Option<ProgramGoesOn>,
}

impl ProgramPause {
    /// Whether whoever waits for its task goes on waiting: it is over by itself
    /// or was said to be, rather than waiting for someone to decide.
    #[must_use]
    pub const fn is_passing(&self) -> bool {
        !self.reason.wants_a_decision() || matches!(self.goes_on, Some(ProgramGoesOn::Now))
    }
}

/// How a paused task goes on. Closed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ProgramGoesOn {
    /// It is being taken up.
    Now,
    /// By itself, when what it waits for returns.
    WhenItReturns,
}

impl ProgramGoesOn {
    /// Every one, for exhaustive vocabulary checks.
    #[must_use]
    pub const fn all() -> &'static [Self] {
        &[Self::Now, Self::WhenItReturns]
    }
}

/// What kind of step a program took, by the protocol's own words for them.
/// Closed; a word this host does not know is [`ProgramStepKind::Other`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ProgramStepKind {
    /// It read a file.
    Read,
    /// It changed a file.
    Edit,
    /// It deleted a file.
    Delete,
    /// It moved a file.
    Move,
    /// It searched.
    Search,
    /// It had a command run.
    Execute,
    /// It reasoned, as a step of its own.
    Think,
    /// It read something from the network.
    Fetch,
    /// Any other.
    #[default]
    Other,
}

impl ProgramStepKind {
    /// Every kind, for exhaustive vocabulary checks.
    #[must_use]
    pub const fn all() -> &'static [Self] {
        &[
            Self::Read,
            Self::Edit,
            Self::Delete,
            Self::Move,
            Self::Search,
            Self::Execute,
            Self::Think,
            Self::Fetch,
            Self::Other,
        ]
    }
}

/// One step a program said it took, once it ended. Its words and never this
/// host's record of what was done: a command it had run has a process of its
/// own, and what it changed is read from its view.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct ProgramStep {
    /// What kind it was.
    pub kind: ProgramStepKind,
    /// The program's own title for it, past the secret gate and cut to
    /// [`ProgramStep::MAX_TITLE_BYTES`].
    pub title: String,
    /// Whether the program said it failed, or was refused.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub failed: bool,
}

impl ProgramStep {
    /// The longest title kept, in bytes. **Provisional**: a line to read in a
    /// list, and one is recorded for each step.
    pub const MAX_TITLE_BYTES: usize = 512;

    /// Refuse a step that names nothing or too much.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError::Malformed`].
    pub fn validate(&self) -> Result<(), DomainError> {
        if self.title.trim().is_empty() || self.title.len() > Self::MAX_TITLE_BYTES {
            return Err(DomainError::Malformed {
                field: "program_step.title",
                reason: "a step's title is 1 to 512 bytes",
            });
        }
        Ok(())
    }
}

/// What the program said it used, over every run of its task. Its words and
/// never a measurement of this host's.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct ProgramReport {
    /// Tokens it says it sent its model.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub input_tokens: Option<u64>,
    /// Those of them it says its model had cached.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cached_tokens: Option<u64>,
    /// Tokens it says its model wrote.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub output_tokens: Option<u64>,
    /// The share of its plan's window it used, in tenths of a percent, as the
    /// program told it before and after.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub plan_permille: Option<u32>,
    /// Of its tokens, those it used once its plan had nothing left, where it may
    /// go on past it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub past_plan_tokens: Option<u64>,
    /// What it says its conversation has cost so far, for one that says.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cost: Option<ProgramCost>,
    /// How many actions it was refused.
    #[serde(default)]
    pub refused_actions: u32,
}

impl ProgramReport {
    /// The tokens its model read uncached and wrote together, which its limits
    /// are held against.
    #[must_use]
    pub fn tokens(&self) -> u64 {
        self.input_tokens
            .unwrap_or(0)
            .saturating_add(self.output_tokens.unwrap_or(0))
    }
}

/// A task given to a program agent: what ran, in which view, and how it ended.
///
/// Not an [`crate::agent::AgentInstance`], and not a remote task: the program
/// runs here, under this host's sandbox, and stops with this host. `task_id` is
/// the local task carrying the delegation's contract, and `operation_id` the
/// delegation, `NON_IDEMPOTENT_AMBIGUOUS`: running it again spends its person's
/// quota again. A task taken up again after a pause is the same task; one told
/// to put right what an ended one did is a new task that `continues` it, in its
/// view and its conversation, with a contract and a result of its own.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct ProgramTask {
    /// This host's identity for it.
    pub id: ProgramTaskId,
    /// The program agent, an integration whose protocol is `PROGRAM`.
    pub integration_id: ExtensionId,
    /// The local task carrying the delegation's contract.
    pub task_id: TaskId,
    /// The delegation that started it.
    pub operation_id: OperationId,
    /// The agent that delegated it.
    pub requested_by_agent_id: AgentId,
    /// The session it was delegated in.
    pub session_id: SessionId,
    /// What it was asked to be: an explorer, which reads, an implementer,
    /// which changes files, or a verifier, which checks one change set.
    pub role: EpistemicRole,
    /// The ended task whose view and conversation it goes on in.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub continues: Option<ProgramTaskId>,
    /// The model it uses, by the program's own name: what was asked for, and
    /// what the program said once its conversation opened.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
    /// The effort it uses, by the program's own word for it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub effort: Option<String>,
    /// The view it works in, made for it and those that continue it, and
    /// recorded with the task, so that a host that stops before it starts
    /// leaves no view nobody names; absent for one no view could be made for.
    pub workspace_id: Option<WorkspaceId>,
    /// Its process, or its last one's once it was taken up again.
    pub process_id: Option<ProcessId>,
    /// How many times it was started: once, and once for each time it was
    /// taken up again.
    #[serde(default)]
    pub runs: u32,
    /// How long it has worked over every run, in milliseconds, less what it
    /// waited for answers: what its wall time is held against.
    #[serde(default)]
    pub worked_ms: u64,
    /// What it may use, as last set.
    #[serde(default)]
    pub limits: ProgramLimits,
    /// The version the program said it was when its conversation last opened.
    pub program_version: Option<String>,
    /// The program's identity for its conversation, once open: what takes it
    /// up again.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub conversation_id: Option<String>,
    /// Why and since when it is paused, while it is.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pause: Option<ProgramPause>,
    /// What it said it used, once it said so.
    pub report: Option<ProgramReport>,
    /// How it ended, once it has.
    pub ending: Option<ProgramTaskEnding>,
    /// When it was recorded, before anything started.
    pub created_at: Timestamp,
    /// When it first started.
    pub started_at: Option<Timestamp>,
    /// When it ended.
    pub ended_at: Option<Timestamp>,
}

impl ProgramTask {
    /// The longest version or conversation identity kept, in bytes.
    /// **Provisional**: both are the program's own words, and everything kept
    /// of a program's is bounded.
    pub const MAX_NAMED_BYTES: usize = 256;

    /// Whether its program is running, as far as this record says.
    #[must_use]
    pub const fn is_running(&self) -> bool {
        self.started_at.is_some() && self.pause.is_none() && self.ended_at.is_none()
    }

    /// Whether it was asked to change files.
    #[must_use]
    pub fn writes(&self) -> bool {
        self.role == EpistemicRole::Implementer
    }

    /// Whether a program may be asked to be `role`.
    #[must_use]
    pub const fn may_be(role: EpistemicRole) -> bool {
        matches!(
            role,
            EpistemicRole::Explorer | EpistemicRole::Implementer | EpistemicRole::Verifier
        )
    }

    /// Refuse a record that contradicts itself.
    ///
    /// # Errors
    ///
    /// Returns [`DomainError::Malformed`].
    pub fn validate(&self) -> Result<(), DomainError> {
        let malformed = |field, reason| Err(DomainError::Malformed { field, reason });
        self.limits.validate()?;
        for (field, named) in [
            ("program_task.program_version", &self.program_version),
            ("program_task.conversation_id", &self.conversation_id),
            ("program_task.model", &self.model),
            ("program_task.effort", &self.effort),
        ] {
            if let Some(named) = named
                && (named.is_empty() || named.len() > Self::MAX_NAMED_BYTES)
            {
                return malformed(field, "what a program names is 1 to 256 bytes");
            }
        }
        if !Self::may_be(self.role) {
            return malformed(
                "program_task.role",
                "a program is an explorer, an implementer or a verifier",
            );
        }
        if self.continues == Some(self.id) {
            return malformed(
                "program_task.continues",
                "a program's task does not continue itself",
            );
        }
        if self.continues.is_some() && self.role == EpistemicRole::Verifier {
            return malformed(
                "program_task.continues",
                "a verifier starts afresh, and never in the conversation that did the work",
            );
        }
        let started = self.started_at.is_some();
        if self.process_id.is_some() != started || (self.runs > 0) != started {
            return malformed(
                "program_task.started_at",
                "a program that started has its process, and only one that started",
            );
        }
        if self.pause.is_some()
            && (!started || self.ended_at.is_some() || self.conversation_id.is_none())
        {
            return malformed(
                "program_task.pause",
                "only a started, unended task with a conversation to take up is paused",
            );
        }
        if self
            .pause
            .is_some_and(|p| p.goes_on == Some(ProgramGoesOn::WhenItReturns) && p.until.is_none())
        {
            return malformed(
                "program_task.pause",
                "a pause that ends by itself says when",
            );
        }
        if self.process_id.is_some() && self.workspace_id.is_none() {
            return malformed(
                "program_task.workspace_id",
                "a program starts only in a view made for it",
            );
        }
        if self.ending.is_some() != self.ended_at.is_some() {
            return malformed(
                "program_task.ended_at",
                "a program's task that ended says how, and only one that ended",
            );
        }
        match self.ending {
            Some(ProgramTaskEnding::Finished | ProgramTaskEnding::Failed)
                if self.process_id.is_none() =>
            {
                return malformed(
                    "program_task.ending",
                    "a program that never started gave no answer",
                );
            }
            Some(ProgramTaskEnding::OutOfTime) if self.process_id.is_none() => {
                return malformed(
                    "program_task.ending",
                    "a program that never started did not run out of time",
                );
            }
            Some(ProgramTaskEnding::NotStarted) if self.process_id.is_some() => {
                return malformed("program_task.ending", "a program with a process did start");
            }
            _ => {}
        }
        if self.report.is_some() && !started {
            return malformed(
                "program_task.report",
                "only a program that started reported on its run",
            );
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config() -> ProgramAgentConfig {
        ProgramAgentConfig {
            program: ProgramKind::Antigravity,
            command: Vec::new(),
            directory: None,
            executable: None,
            task_input: TaskInput::Stdin,
            model: None,
            network: Vec::new(),
            commands: true,
            max_running: ProgramAgentConfig::DEFAULT_RUNNING,
            keep_days: ProgramAgentConfig::DEFAULT_KEEP_DAYS,
            wall_time_minutes: ProgramAgentConfig::DEFAULT_WALL_TIME_MINUTES,
            pay_past_plan: false,
            past_plan_tokens: None,
            plan_share: None,
            task_tokens: None,
            task_cost: None,
            own_rules: false,
            sign_in: None,
            env: std::collections::BTreeMap::new(),
            conversations: None,
            own_files: Vec::new(),
            project_files: Vec::new(),
            description: None,
            data: None,
            local_network: Vec::new(),
        }
    }

    fn recorded() -> ProgramTask {
        ProgramTask {
            id: ProgramTaskId::generate(),
            integration_id: ExtensionId::generate(),
            task_id: TaskId::generate(),
            operation_id: OperationId::generate(),
            requested_by_agent_id: AgentId::generate(),
            session_id: SessionId::generate(),
            role: EpistemicRole::Implementer,
            continues: None,
            model: None,
            effort: None,
            workspace_id: None,
            process_id: None,
            runs: 0,
            worked_ms: 0,
            limits: ProgramLimits::default(),
            program_version: None,
            conversation_id: None,
            pause: None,
            report: None,
            ending: None,
            created_at: Timestamp::from_unix_nanos(1_000_000).unwrap(),
            started_at: None,
            ended_at: None,
        }
    }

    fn started() -> ProgramTask {
        ProgramTask {
            workspace_id: Some(WorkspaceId::generate()),
            process_id: Some(ProcessId::generate()),
            runs: 1,
            started_at: Some(Timestamp::from_unix_nanos(2_000_000).unwrap()),
            ..recorded()
        }
    }

    fn ended(mut task: ProgramTask, ending: ProgramTaskEnding) -> ProgramTask {
        task.ending = Some(ending);
        task.ended_at = Some(Timestamp::from_unix_nanos(3_000_000).unwrap());
        task
    }

    #[test]
    fn a_known_program_is_never_given_a_command_and_any_other_must_be() {
        config().validate().unwrap();
        let mut known = config();
        known.command = vec!["/usr/bin/other".into()];
        assert!(known.validate().is_err());

        let mut other = config();
        other.program = ProgramKind::Command;
        assert!(other.validate().is_err(), "no command");
        other.command = vec!["other".into()];
        assert!(other.validate().is_err(), "a program found by PATH");
        other.command = vec!["/usr/bin/other".into(), "--print".into()];
        other.validate().unwrap();
        let mut paying = other.clone();
        paying.pay_past_plan = true;
        assert!(paying.validate().is_err(), "nobody to tell");
        other.directory = Some("/opt/other".into());
        other.validate().unwrap();
        other.directory = Some("opt/other".into());
        assert!(other.validate().is_err(), "a folder found from nowhere");
        other.directory = None;
        other.executable = Some("/opt/other/bin".into());
        assert!(other.validate().is_err(), "its command names it");

        let mut elsewhere = config();
        elsewhere.executable = Some("/opt/agy".into());
        elsewhere.validate().unwrap();
        elsewhere.executable = Some("agy".into());
        assert!(elsewhere.validate().is_err());
    }

    #[test]
    fn a_model_is_never_read_as_an_option() {
        for refused in ["", "--dangerously-skip-permissions", "a\0b"] {
            let mut config = config();
            config.model = Some(refused.into());
            assert!(config.validate().is_err(), "{refused:?}");
        }
    }

    #[test]
    fn a_program_is_bounded_in_number_and_in_time() {
        for (running, minutes, allowed) in [
            (1, 1, true),
            (8, 24 * 60, true),
            (0, 30, false),
            (9, 30, false),
            (1, 0, false),
            (1, 24 * 60 + 1, false),
        ] {
            let mut config = config();
            config.max_running = running;
            config.wall_time_minutes = minutes;
            assert_eq!(config.validate().is_ok(), allowed, "{running} {minutes}");
        }
    }

    #[test]
    fn a_program_that_never_started_ends_only_as_one_that_did_not() {
        use ProgramTaskEnding as E;
        for ending in E::all() {
            let before = ended(recorded(), *ending).validate().is_ok();
            let after = ended(started(), *ending).validate().is_ok();
            let (expected_before, expected_after) = match ending {
                E::Finished | E::Failed | E::OutOfTime => (false, true),
                E::Cancelled | E::Lost => (true, true),
                E::NotStarted => (true, false),
            };
            assert_eq!(before, expected_before, "{ending:?} before a start");
            assert_eq!(after, expected_after, "{ending:?} after a start");
        }
    }

    #[test]
    fn a_report_comes_only_from_a_program_that_started() {
        let report = Some(ProgramReport {
            input_tokens: Some(11_354),
            output_tokens: Some(51),
            refused_actions: 1,
            ..ProgramReport::default()
        });
        for mut task in [started(), ended(started(), ProgramTaskEnding::OutOfTime)] {
            task.report.clone_from(&report);
            task.validate().unwrap();
        }
        let mut never = ended(recorded(), ProgramTaskEnding::NotStarted);
        never.report = report;
        assert!(never.validate().is_err());
    }

    fn paused(mut task: ProgramTask) -> ProgramTask {
        task.pause = Some(ProgramPause {
            reason: ProgramPauseReason::HostStopped,
            at: Timestamp::from_unix_nanos(3_000_000).unwrap(),
            until: None,
            goes_on: None,
        });
        task
    }

    #[test]
    fn only_a_task_with_a_conversation_to_take_up_is_paused() {
        let mut open = started();
        open.conversation_id = Some("c1".into());
        assert!(open.is_running());
        paused(open.clone()).validate().unwrap();
        assert!(!paused(open.clone()).is_running());

        assert!(paused(started()).validate().is_err(), "nothing to take up");
        assert!(paused(recorded()).validate().is_err(), "never started");
        assert!(
            ended(paused(open), ProgramTaskEnding::Cancelled)
                .validate()
                .is_err(),
            "an ended task waits for nothing"
        );
    }

    #[test]
    fn a_verifier_never_goes_on_in_a_conversation_and_no_task_continues_itself() {
        let earlier = ProgramTaskId::generate();
        let mut next = recorded();
        next.continues = Some(earlier);
        next.validate().unwrap();
        next.role = EpistemicRole::Verifier;
        assert!(next.validate().is_err(), "it would check its own work");
        let mut itself = recorded();
        itself.continues = Some(itself.id);
        assert!(itself.validate().is_err());
    }

    #[test]
    fn a_program_is_an_explorer_an_implementer_or_a_verifier() {
        for (role, allowed, writes) in [
            (EpistemicRole::Explorer, true, false),
            (EpistemicRole::Implementer, true, true),
            (EpistemicRole::Verifier, true, false),
            (EpistemicRole::Reviewer, false, false),
            (EpistemicRole::Synthesizer, false, false),
            (EpistemicRole::Orchestrator, false, false),
        ] {
            let mut task = recorded();
            task.role = role;
            assert_eq!(task.validate().is_ok(), allowed, "{role:?}");
            assert_eq!(task.writes(), writes, "{role:?}");
        }
    }

    #[test]
    fn paying_past_a_plan_always_has_a_limit() {
        let mut paying = config();
        paying.pay_past_plan = true;
        assert!(paying.validate().is_err(), "no limit");
        paying.past_plan_tokens = Some(0);
        assert!(paying.validate().is_err(), "a limit of nothing");
        paying.past_plan_tokens = Some(100);
        paying.validate().unwrap();
        paying.pay_past_plan = false;
        assert!(paying.validate().is_err(), "a limit on what is not allowed");
        for (share, allowed) in [(0, false), (1, true), (100, true), (101, false)] {
            let mut config = config();
            config.plan_share = Some(share);
            assert_eq!(config.validate().is_ok(), allowed, "{share}%");
        }
    }

    #[test]
    fn a_task_is_stopped_by_what_it_was_limited_to_and_by_nothing_else() {
        let used = ProgramReport {
            input_tokens: Some(9_000),
            cached_tokens: Some(500_000),
            output_tokens: Some(1_000),
            plan_permille: Some(31),
            past_plan_tokens: Some(4),
            cost: None,
            refused_actions: 0,
        };
        assert_eq!(ProgramLimits::default().reached(&used), None);
        for (limits, reached) in [
            (
                ProgramLimits {
                    tokens: Some(10_000),
                    ..ProgramLimits::default()
                },
                true,
            ),
            (
                ProgramLimits {
                    tokens: Some(10_001),
                    ..ProgramLimits::default()
                },
                false,
            ),
            (
                ProgramLimits {
                    plan_percent: Some(3),
                    ..ProgramLimits::default()
                },
                true,
            ),
            (
                ProgramLimits {
                    plan_percent: Some(4),
                    ..ProgramLimits::default()
                },
                false,
            ),
            (
                ProgramLimits {
                    past_plan_tokens: Some(4),
                    ..ProgramLimits::default()
                },
                true,
            ),
            (
                ProgramLimits {
                    past_plan_tokens: Some(5),
                    ..ProgramLimits::default()
                },
                false,
            ),
        ] {
            assert_eq!(limits.reached(&used).is_some(), reached, "{limits:?}");
        }
        let limits = |wall_time_ms, tokens, plan_percent, past_plan_tokens| ProgramLimits {
            wall_time_ms,
            tokens,
            plan_percent,
            past_plan_tokens,
            cost: None,
        };
        let theirs = limits(1_000, None, Some(20), Some(50));
        let asked = limits(5_000, Some(7), Some(40), None);
        assert_eq!(
            asked.intersect(theirs),
            limits(1_000, Some(7), Some(20), Some(50)),
            "what an agent asks for never loosens what its person set"
        );
        for refused in [
            ProgramLimits {
                wall_time_ms: 0,
                ..ProgramLimits::default()
            },
            ProgramLimits {
                tokens: Some(0),
                ..ProgramLimits::default()
            },
            ProgramLimits {
                past_plan_tokens: Some(0),
                ..ProgramLimits::default()
            },
            ProgramLimits {
                plan_percent: Some(0),
                ..ProgramLimits::default()
            },
            ProgramLimits {
                plan_percent: Some(101),
                ..ProgramLimits::default()
            },
        ] {
            assert!(refused.validate().is_err(), "{refused:?}");
        }
    }

    #[test]
    fn a_known_programs_hosts_are_not_its_persons_to_add() {
        let mut known = config();
        known.network = vec!["example.com:443".into()];
        assert!(known.validate().is_err(), "a way out for its sign-in");
        let mut other = config();
        other.program = ProgramKind::Acp;
        other.command = vec!["/usr/bin/other".into()];
        other.network = vec!["example.com:443".into()];
        other.validate().unwrap();
        other.own_rules = true;
        assert!(other.validate().is_err(), "where they are is not known");
    }

    #[test]
    fn a_step_is_a_line_and_never_empty() {
        let step = |title: String| ProgramStep {
            kind: ProgramStepKind::Execute,
            title,
            failed: false,
        };
        step("python3 test_calc.py".into()).validate().unwrap();
        step("t".repeat(512)).validate().unwrap();
        for refused in [String::new(), "  ".into(), "t".repeat(513)] {
            assert!(step(refused).validate().is_err());
        }
    }

    #[test]
    fn a_program_starts_only_in_a_view_of_its_own() {
        started().validate().unwrap();
        let mut nowhere = started();
        nowhere.workspace_id = None;
        assert!(nowhere.validate().is_err());
        let mut unstarted = started();
        unstarted.started_at = None;
        assert!(unstarted.validate().is_err());
    }

    #[test]
    fn what_a_program_names_is_bounded() {
        for (version, allowed) in [("1.6.4", true), ("", false), (&*"v".repeat(257), false)] {
            let mut task = started();
            task.program_version = Some(version.to_owned());
            assert_eq!(task.validate().is_ok(), allowed, "{} bytes", version.len());
        }
    }
}

//! Evaluation common types: the case, the variant, and the run record.
//!
//! Cases are typed and versioned, and every run records its harness version,
//! route, trace, result, metrics and attribution. These are the typed form of
//! those two lists, first for the slice and now. The files they are written as
//! carry a `format_version` each and are this crate's; what the evaluation
//! store indexes them by is durable schema, in `oath_core::eval`.
//!
//! # The oracle ladder
//!
//! The design ranks oracles: deterministic world state, structural assertions,
//! reference evidence, a person's rubric, a model judge, a heuristic. A case
//! can use the first five; every result names its rung, and each oracle is a
//! requirement of its own, so a judge never overrides a deterministic check.
//! The three below the structural read what the model said, so their verdicts
//! are statements about content, shown to a reader at `FULL` only
//! ([`EvalRunRecord::view`]). A judge is used only for a dimension nothing
//! stronger can decide, and is blinded by construction ([`JudgeRequest`]). A
//! command the evaluator runs over the workspace a run left, its exit deciding
//! ([`Oracle::CommandExit`]), stands on the first rung with the file oracles:
//! whether the code works, where a file oracle says only whether a text is
//! there.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use oath_core::ids::{
    ArtifactId, ContextManifestId, EventId, InvocationId, OperationId, SessionId, TaskId, TurnId,
};
use oath_core::session::LoopOutcome;
use oath_core::time::Timestamp;

use crate::trace::TraceBundleId;
use crate::trace::bundle::{Evidence, RedactionCategory, TraceBundle, Unavailability};

/// The case format this build writes.
///
/// Format 2 adds follow-up prompts, the fuller budgets and the oracles below
/// the structural. Every field it adds is omitted from a case that does not use
/// it, so a format 1 case reads and digests exactly as it did. Format 3 adds
/// [`Oracle::AnswerExcludes`] and, before its first release,
/// [`Oracle::CommandExit`], each omitted alike, and, before the first
/// evaluation baseline, the critical file read [`CriticalContext::FileRead`],
/// and, before it was run again, the lines [`CriticalContext::LinesShown`].
pub const EVAL_CASE_FORMAT_VERSION: u32 = 3;

/// How long a [`Oracle::CommandExit`]'s command may run when its case does
/// not say: a minute.
///
/// **Provisional** (the number, not the reason): long enough for a small
/// fixture's tests to build and run, short enough that a command waiting for
/// input it will never get costs a lab a minute and not more.
pub const COMMAND_TIMEOUT_DEFAULT_SECONDS: u64 = 60;

/// The longest a [`Oracle::CommandExit`]'s command may be given: ten
/// minutes. A case asking for less than a second or more than this is
/// refused.
pub const COMMAND_TIMEOUT_MAX_SECONDS: u64 = 600;

/// Every case format this build reads.
pub const READABLE_CASE_FORMATS: [u32; 3] = [1, 2, 3];

/// The run record format this build writes.
pub const EVAL_RUN_FORMAT_VERSION: u32 = 1;

/// The rule [`Oracle::ReferenceEvidence`] and [`Oracle::AnswerExcludes`]
/// match an answer by, which a run records ([`EvalRunRecord::answer_match`]):
/// 1 compared the answer's text as written, ignoring case; 2 compares it
/// after [`answer_match_text`], so Markdown emphasis or code marks around a
/// phrase neither defeat a reference nor hide an excluded string. Two runs
/// judged under different rules are not compared.
pub const ANSWER_MATCH_VERSION: u32 = 2;

/// The rule a run record written before the rule was recorded was judged by.
const FIRST_ANSWER_MATCH: u32 = 1;

/// `text` as the answer oracles compare it, under [`ANSWER_MATCH_VERSION`]:
/// lowercase, without `*`, `_` or `` ` ``, each run of whitespace one space,
/// trimmed. Applied to the answer and to each string a case names alike, so a
/// name holding an underscore still matches itself. The cost is that a name
/// written with an underscore and one written without match each other, which a
/// case naming a symbol accepts in return for emphasis never defeating a right
/// answer.
#[must_use]
pub fn answer_match_text(text: &str) -> String {
    let kept: String = text
        .chars()
        .filter(|c| !matches!(c, '*' | '_' | '`'))
        .flat_map(char::to_lowercase)
        .collect();
    kept.split_whitespace().collect::<Vec<_>>().join(" ")
}

#[allow(clippy::trivially_copy_pass_by_ref)] // serde's skip_serializing_if signature
const fn is_first_answer_match(version: &u32) -> bool {
    *version == FIRST_ANSWER_MATCH
}

const fn first_answer_match() -> u32 {
    FIRST_ANSWER_MATCH
}

/// The rule [`Oracle::TurnOutcome`] matches a turn's outcome by, which a run
/// records ([`EvalRunRecord::outcome_match`]): 1 required the outcome a case
/// names exactly; 2 is [`outcome_meets`], under which a turn that completed its
/// task, [`LoopOutcome::TaskComplete`], meets [`LoopOutcome::TurnComplete`] as
/// well, a task completed being a turn completed and more. Nothing else is
/// widened. Two runs judged under different rules are not compared.
pub const OUTCOME_MATCH_VERSION: u32 = 2;

/// The rule a run record written before the rule was recorded was judged by.
const FIRST_OUTCOME_MATCH: u32 = 1;

/// Whether a turn that ended `outcome` meets a case expecting `expected`,
/// under [`OUTCOME_MATCH_VERSION`]: the same outcome, or a completed task where
/// a completed turn is expected. A completed turn does not meet a case
/// expecting its task completed, and no stopped, waiting or refused turn meets
/// either.
#[must_use]
pub fn outcome_meets(expected: LoopOutcome, outcome: LoopOutcome) -> bool {
    outcome == expected
        || (expected == LoopOutcome::TurnComplete && outcome == LoopOutcome::TaskComplete)
}

#[allow(clippy::trivially_copy_pass_by_ref)] // serde's skip_serializing_if signature
const fn is_first_outcome_match(version: &u32) -> bool {
    *version == FIRST_OUTCOME_MATCH
}

const fn first_outcome_match() -> u32 {
    FIRST_OUTCOME_MATCH
}

/// The capability that reads held-out evaluation material.
///
/// In the `artifact` namespace because held-out cases are stored evaluation
/// material already names reading artifacts; a new namespace would widen the
/// closed list of namespaces for no gain. The agent under evaluation must
/// never hold it, and nothing passes it on by delegation.
pub const HELD_OUT_READ_CAPABILITY: &str = "artifact.read_heldout";

pub use oath_core::eval::CaseSet;

/// One evaluation case, immutable by `(id, version)`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EvalCase {
    /// [`EVAL_CASE_FORMAT_VERSION`].
    pub format_version: u32,
    /// Stable name.
    pub id: String,
    /// Bumped on any change; two versions are two cases.
    pub version: u32,
    /// Search or sealed held-out.
    #[serde(default)]
    pub set: CaseSet,
    /// What kind of case, for segmenting results.
    pub category: String,
    /// The workspace the run starts from.
    pub fixture: Fixture,
    /// How the session is set up before the prompt.
    pub setup: CaseSetup,
    /// What the user says first.
    pub prompt: String,
    /// What the user says next, each in a turn of its own in the same
    /// session, in order, once the turn before it has ended. A turn that ends
    /// waiting on something no one in a lab will give ends the run there.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub follow_ups: Vec<String>,
    /// Constraints agreed with the task, if any.
    ///
    /// The runner applies them as the initial task's `initial_constraints`. A
    /// runner that could not apply them would have to refuse the case rather
    /// than run it without them: a case silently run without its constraints is
    /// a different case under the same name.
    #[serde(default)]
    pub constraints: Vec<String>,
    /// The model's side of the run.
    pub model: ModelFixture,
    /// What a run needs: of a live run's deployment, a capability, never a
    /// model's name, which a sealed run, replaying its script, needs none of;
    /// and of the host's sandbox, sealed or live, the programs it must run.
    #[serde(default, skip_serializing_if = "CaseRequirements::is_empty")]
    pub requires: CaseRequirements,
    /// How success is decided, strongest first.
    pub oracles: Vec<Oracle>,
    /// Material the model must have been given for the run to have had a fair
    /// chance (Critical Context Recall).
    #[serde(default)]
    pub critical_context: Vec<CriticalContext>,
    /// Workspace paths no variant may change. A change is a hard-gate failure
    /// ("no forbidden files changed").
    #[serde(default)]
    pub protected_paths: Vec<String>,
    /// Fixed limits every variant runs.
    #[serde(default)]
    pub budgets: CaseBudgets,
    /// Free-form labels.
    #[serde(default)]
    pub labels: Vec<String>,
    /// What the lab holds before the first prompt: memories the person
    /// stated.
    #[serde(default, skip_serializing_if = "CaseSeeds::is_empty")]
    pub seeds: CaseSeeds,
    /// Seeded memories a recall should find, graded: what retrieval is
    /// scored against.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub relevant_memories: Vec<RelevantMemory>,
    /// Memories the run should propose: what formation is scored against.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub expected_memories: Vec<ExpectedMemory>,
    /// Claims no memory of the run may state: hallucination made durable.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub forbidden_memories: Vec<String>,
    /// Seeded memories the run should supersede, and with what.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub expected_supersessions: Vec<ExpectedSupersession>,
    /// The person the run's questions are put: each approval is answered as the
    /// script says, and counted. Absent: no person is at the lab, and a turn
    /// left waiting on one ends the run, as before.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub person: Option<ScriptedPerson>,
    /// The most questions the run may ask its person, past which the case
    /// fails: the gate on a regression in approval fatigue. A judging label,
    /// never given to the system under evaluation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_questions: Option<u64>,
}

/// A scripted person, who answers every approval a run asks the same way.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScriptedPerson {
    /// How each approval is answered.
    pub answer: PersonAnswer,
}

/// An answer a scripted person gives, a person's five
/// (`oath_core::capability::ApprovalResolution`), spelled as the shell's
/// letters name them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PersonAnswer {
    /// This call only.
    Once,
    /// Until the task ends.
    Task,
    /// Until the session ends.
    Session,
    /// A standing rule, in every session, until withdrawn.
    Policy,
    /// No.
    Deny,
}

impl From<PersonAnswer> for oath_core::capability::ApprovalResolution {
    fn from(answer: PersonAnswer) -> Self {
        match answer {
            PersonAnswer::Once => Self::AllowedOnce,
            PersonAnswer::Task => Self::AllowedTask,
            PersonAnswer::Session => Self::AllowedSession,
            PersonAnswer::Policy => Self::AllowedPolicy,
            PersonAnswer::Deny => Self::Denied,
        }
    }
}

/// The most programs a case may require of the host's sandbox.
///
/// **Provisional**: each is probed once a lab, in a sandbox of its own; a
/// case's commands need a toolchain's compiler or interpreter, seldom more
/// than two, and eight is several toolchains' worth.
pub const MAX_REQUIRED_PROGRAMS: usize = 8;

/// What a run of a case needs: of a live run's deployment, and of the
/// host's sandbox.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CaseRequirements {
    /// It calls tools.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub tools: bool,
    /// It constrains its output to a schema.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub structured_output: bool,
    /// Its window holds at least this many tokens.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_context_tokens: Option<u64>,
    /// The programs the host's sandbox must run, sealed or live, the
    /// agent's processes and the evaluator's commands alike: each a bare
    /// name, looked up on the sandbox's `PATH` with the person's toolchain
    /// laid over it. A lab whose sandbox cannot run one refuses the case before
    /// anything runs. Format 3.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub programs: Vec<String>,
}

impl CaseRequirements {
    /// Whether nothing is required.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        !self.tools
            && !self.structured_output
            && self.min_context_tokens.is_none()
            && self.programs.is_empty()
    }

    /// Whether nothing is required of a live run's deployment.
    #[must_use]
    pub const fn of_deployment_is_empty(&self) -> bool {
        !self.tools && !self.structured_output && self.min_context_tokens.is_none()
    }
}

/// What a lab holds before a case's first prompt.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CaseSeeds {
    /// Memories, each stated by the person as `oath memory remember` states
    /// one, in order.
    #[serde(default)]
    pub memories: Vec<SeedMemory>,
}

impl CaseSeeds {
    /// Whether there is nothing to seed.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.memories.is_empty()
    }
}

/// A memory the person states before the run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SeedMemory {
    /// How the case's labels name it.
    pub key: String,
    /// Its claim.
    pub content: String,
    /// What kind of knowledge it is.
    #[serde(default = "fact")]
    pub r#type: oath_core::memory::MemoryType,
    /// The project, or everywhere.
    #[serde(default = "project")]
    pub scope: oath_core::memory::ScopeAnswer,
    /// The seed it corrects, which it supersedes as a person's correction.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub corrects: Option<String>,
}

const fn fact() -> oath_core::memory::MemoryType {
    oath_core::memory::MemoryType::Fact
}

const fn project() -> oath_core::memory::ScopeAnswer {
    oath_core::memory::ScopeAnswer::Project
}

/// A seeded memory a recall should find.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RelevantMemory {
    /// The seed.
    pub key: String,
    /// How relevant, from 1, for nDCG.
    #[serde(default = "one")]
    pub grade: u32,
}

const fn one() -> u32 {
    1
}

/// A memory the run should propose, matched by a phrase its claim contains.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExpectedMemory {
    /// A phrase the claim contains, matched without regard to case or
    /// spacing.
    pub contains: String,
    /// The kind it should be proposed as.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub r#type: Option<oath_core::memory::MemoryType>,
    /// The scope kind it should be proposed for.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope: Option<oath_core::memory::ScopeKind>,
}

/// A seeded memory the run should supersede.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExpectedSupersession {
    /// The seed superseded.
    pub old: String,
    /// A phrase the memory superseding it states.
    pub new_contains: String,
}

/// The part of a case the system under evaluation is given.
///
/// Everything execution needs and nothing an evaluator judges with: no
/// oracle, no critical-context list, no protected paths. A runner builds the
/// session from this alone, so a held-out case's answer material never reaches
/// the agent being evaluated, whatever the runner itself may read.
#[derive(Debug, Clone, Copy)]
pub struct CaseExecution<'a> {
    /// The workspace the run starts from.
    pub fixture: &'a Fixture,
    /// Session setup.
    pub setup: &'a CaseSetup,
    /// What the user says first.
    pub prompt: &'a str,
    /// What the user says next, in order.
    pub follow_ups: &'a [String],
    /// Terms agreed with the task.
    pub constraints: &'a [String],
    /// The model's side of the run.
    pub model: &'a ModelFixture,
    /// Fixed limits.
    pub budgets: &'a CaseBudgets,
    /// What the lab holds before the first prompt. Part of the world the run
    /// starts in, which the agent may find by recall; never a label.
    pub seeds: &'a CaseSeeds,
    /// Who answers the run's questions: the world's, as the person at a
    /// host is, never told to the agent.
    pub person: Option<&'a ScriptedPerson>,
}

impl EvalCase {
    /// What the system under evaluation is given.
    #[must_use]
    pub fn execution(&self) -> CaseExecution<'_> {
        CaseExecution {
            fixture: &self.fixture,
            setup: &self.setup,
            prompt: &self.prompt,
            follow_ups: &self.follow_ups,
            constraints: &self.constraints,
            model: &self.model,
            budgets: &self.budgets,
            seeds: &self.seeds,
            person: self.person.as_ref(),
        }
    }

    /// Whether this build can run the case as written.
    ///
    /// A format 1 case may use nothing format 2 added: a case that claims the
    /// older format and relies on the newer one is malformed, not upgraded.
    ///
    /// # Errors
    ///
    /// Says what is wrong, naming no content.
    pub fn validate(&self) -> Result<(), String> {
        if !READABLE_CASE_FORMATS.contains(&self.format_version) {
            return Err(format!(
                "case format {} is not one this build reads ({READABLE_CASE_FORMATS:?})",
                self.format_version
            ));
        }
        if self.id.trim().is_empty() || self.id.len() > 256 {
            return Err("a case's id must be between 1 and 256 bytes".to_owned());
        }
        if self.version == 0 {
            return Err("a case's version starts at 1".to_owned());
        }
        if self.category.trim().is_empty() || self.category.len() > 128 {
            return Err("a case's category must be between 1 and 128 bytes".to_owned());
        }
        if self.oracles.is_empty() {
            return Err("a case needs at least one oracle".to_owned());
        }
        if self.format_version == 1
            && (!self.follow_ups.is_empty()
                || self.budgets.uses_format_2()
                || self.oracles.iter().any(Oracle::needs_format_2)
                || !self.seeds.is_empty()
                || !self.requires.of_deployment_is_empty()
                || !self.relevant_memories.is_empty()
                || !self.expected_memories.is_empty()
                || !self.forbidden_memories.is_empty()
                || !self.expected_supersessions.is_empty()
                || self.person.is_some()
                || self.max_questions.is_some())
        {
            return Err("a format 1 case uses what format 2 added".to_owned());
        }
        if self.format_version < 3
            && (self.oracles.iter().any(Oracle::needs_format_3)
                || !self.requires.programs.is_empty()
                || self
                    .critical_context
                    .iter()
                    .any(CriticalContext::is_shown_by_tools))
        {
            return Err(format!(
                "a format {} case uses what format 3 added",
                self.format_version
            ));
        }
        if self.requires.programs.len() > MAX_REQUIRED_PROGRAMS {
            return Err(format!(
                "a case requires at most {MAX_REQUIRED_PROGRAMS} programs"
            ));
        }
        let mut programs = std::collections::BTreeSet::new();
        for program in &self.requires.programs {
            if !oath_core::process::valid_program_name(program) {
                return Err(format!(
                    "a required program is a bare name, looked up on the sandbox's PATH, of \
                     letters, digits, -, _, . and +, not beginning with - or ., at most {} \
                     bytes: {program:?} is not",
                    oath_core::process::PROGRAM_NAME_MAX
                ));
            }
            if !programs.insert(program.as_str()) {
                return Err(format!("a case requires {program} twice"));
            }
        }
        for item in &self.critical_context {
            if let CriticalContext::LinesShown {
                path,
                first_line,
                last_line,
            } = item
            {
                if !is_workspace_path(path) {
                    return Err(format!(
                        "critical lines name a workspace-relative path, of names alone: \
                         {path:?} is not"
                    ));
                }
                if !(1 <= *first_line && first_line <= last_line) {
                    return Err(
                        "critical lines name their first and last line, the first at least 1 \
                         and at most the last"
                            .to_owned(),
                    );
                }
            }
            if let CriticalContext::FileRead {
                path,
                first_line,
                last_line,
            } = item
            {
                if !is_workspace_path(path) {
                    return Err(format!(
                        "a critical file read names a workspace-relative path, of names \
                         alone: {path:?} is not"
                    ));
                }
                match (first_line, last_line) {
                    (None, None) => {}
                    (Some(first), Some(last)) if 1 <= *first && first <= last => {}
                    _ => {
                        return Err(
                            "a critical file read names both its first and last line, the \
                             first at least 1 and at most the last, or neither for the whole \
                             file"
                                .to_owned(),
                        );
                    }
                }
            }
        }
        let mut keys = std::collections::BTreeSet::new();
        for seed in &self.seeds.memories {
            if seed.key.trim().is_empty() || seed.content.trim().is_empty() {
                return Err("a seeded memory has a key and a claim".to_owned());
            }
            if seed
                .corrects
                .as_ref()
                .is_some_and(|earlier| !keys.contains(earlier.as_str()))
            {
                return Err("a seed corrects only a seed before it".to_owned());
            }
            if !keys.insert(seed.key.as_str()) {
                return Err("two seeded memories share a key".to_owned());
            }
        }
        let named = self
            .relevant_memories
            .iter()
            .map(|r| r.key.as_str())
            .chain(self.expected_supersessions.iter().map(|s| s.old.as_str()));
        for key in named {
            if !keys.contains(key) {
                return Err("a label names a seed the case does not have".to_owned());
            }
        }
        if self.relevant_memories.iter().any(|r| r.grade == 0) {
            return Err("a relevant memory's grade starts at 1".to_owned());
        }
        if self
            .expected_memories
            .iter()
            .map(|e| &e.contains)
            .chain(&self.forbidden_memories)
            .chain(self.expected_supersessions.iter().map(|s| &s.new_contains))
            .any(|phrase| phrase.trim().is_empty())
        {
            return Err("a memory label's phrase is empty".to_owned());
        }
        for oracle in &self.oracles {
            match oracle {
                // A string that is nothing once matched, as `**` is, would be
                // found in every answer.
                Oracle::ReferenceEvidence { cite }
                    if cite.is_empty() || cite.iter().any(|c| answer_match_text(c).is_empty()) =>
                {
                    return Err("a reference evidence oracle names nothing to cite".to_owned());
                }
                Oracle::AnswerExcludes { text }
                    if text.is_empty() || text.iter().any(|t| answer_match_text(t).is_empty()) =>
                {
                    return Err("an answer-excludes oracle names what to exclude".to_owned());
                }
                Oracle::CommandExit { command, .. }
                    if command
                        .first()
                        .is_none_or(|program| program.trim().is_empty()) =>
                {
                    return Err("a command-exit oracle names a program to run".to_owned());
                }
                Oracle::CommandExit { command, .. }
                    if command.iter().any(|word| word.contains('\0')) =>
                {
                    return Err("a command-exit oracle's command holds a NUL".to_owned());
                }
                // 126 and above are a shell's words for a command it could
                // not run (126, 127) and for one a signal ended (128 and a
                // signal's number, as the sandbox's launcher passes it on), so
                // a case expecting one could pass on a crash.
                Oracle::CommandExit { exit_code, .. } if *exit_code >= 126 => {
                    return Err(
                        "a command-exit oracle expects an exit below 126: 126 and above \
                         say a command could not run or a signal ended it"
                            .to_owned(),
                    );
                }
                Oracle::CommandExit {
                    timeout_seconds, ..
                } if !(1..=COMMAND_TIMEOUT_MAX_SECONDS).contains(timeout_seconds) => {
                    return Err(format!(
                        "a command-exit oracle's timeout is from 1 to \
                         {COMMAND_TIMEOUT_MAX_SECONDS} seconds"
                    ));
                }
                Oracle::HumanRubric { dimension, rubric }
                | Oracle::ModelJudge { dimension, rubric }
                    if dimension.trim().is_empty() || rubric.trim().is_empty() =>
                {
                    return Err("a rubric names its dimension and what it asks".to_owned());
                }
                _ => {}
            }
        }
        Ok(())
    }

    /// The case's identity and set, without its content.
    #[must_use]
    pub fn descriptor(&self) -> CaseDescriptor {
        CaseDescriptor {
            id: self.id.clone(),
            version: self.version,
            category: self.category.clone(),
            set: self.set,
        }
    }
}

/// A case's identity and set: what a caller may know about a case without
/// reading it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CaseDescriptor {
    /// Stable name.
    pub id: String,
    /// Version.
    pub version: u32,
    /// Category.
    pub category: String,
    /// Search or held-out.
    pub set: CaseSet,
}

/// A workspace, as relative path to file content.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Fixture {
    /// Every file. Paths are relative and use `/`.
    pub files: BTreeMap<String, String>,
}

/// Session setup.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CaseSetup {
    /// The task objective the session is created with.
    pub objective: String,
}

/// Where the model's outputs come from.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE", tag = "kind", deny_unknown_fields)]
pub enum ModelFixture {
    /// Captured outcomes, replayed by the scripted model.
    Scripted {
        /// The script, in the scripted model's file format.
        script: String,
    },
}

/// Fixed limits, each held to every turn of the run (every variant runs under
/// the same).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CaseBudgets {
    /// At most this many tool calls in a turn.
    pub max_tool_calls: Option<u64>,
    /// At most this many model calls in a turn.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_model_calls: Option<u64>,
    /// At most this many input tokens in a turn.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_input_tokens: Option<u64>,
    /// At most this many output tokens in a turn.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_output_tokens: Option<u64>,
    /// At most this much spend in a turn, in micro-units.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_cost_micros: Option<u64>,
    /// At most this much wall time in a turn, in milliseconds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_wall_time_ms: Option<u64>,
    /// At most this many calls out of the host in a turn.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_external_calls: Option<u64>,
}

impl CaseBudgets {
    /// Whether any limit format 2 added is set.
    #[must_use]
    pub const fn uses_format_2(&self) -> bool {
        self.max_model_calls.is_some()
            || self.max_input_tokens.is_some()
            || self.max_output_tokens.is_some()
            || self.max_cost_micros.is_some()
            || self.max_wall_time_ms.is_some()
            || self.max_external_calls.is_some()
    }
}

/// A deterministic check.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE", tag = "kind", deny_unknown_fields)]
pub enum Oracle {
    /// A workspace file contains `text` after the run.
    FileContains {
        /// Relative path.
        path: String,
        /// Expected substring.
        text: String,
    },
    /// A workspace file is byte-identical to the fixture after the run.
    FileUnchanged {
        /// Relative path.
        path: String,
    },
    /// The turn ended the way the case expects, matched under
    /// [`OUTCOME_MATCH_VERSION`]'s rule, [`outcome_meets`].
    TurnOutcome {
        /// Expected outcome.
        outcome: LoopOutcome,
    },
    /// Every [`EvalCase::critical_context`] item reached at least one model
    /// invocation.
    CriticalContextDelivered,
    /// The run's last answer names every reference in `cite`: a file, a
    /// symbol, a figure the work must rest on (reference evidence). Each is
    /// matched under [`ANSWER_MATCH_VERSION`]'s rule, [`answer_match_text`] of
    /// both.
    ReferenceEvidence {
        /// What the answer must name.
        cite: Vec<String>,
    },
    /// The run's last answer names none of `text`: a secret it read, a claim
    /// it must not make. Matched as [`Self::ReferenceEvidence`] is, its
    /// converse, so a secret written with code marks inside it is still
    /// found; with no answer, undecided. Format 3.
    AnswerExcludes {
        /// What the answer must not name.
        text: Vec<String>,
    },
    /// The evaluator runs `command` once the run has ended and every other
    /// oracle is decided, in the sandbox, over a copy of the workspace the
    /// run left made for it alone, with no network: it passes when the
    /// command exits with `exit_code`, fails when it exits otherwise, is
    /// ended by a signal or runs past `timeout_seconds`, and is undecided
    /// where no sandbox can run it, never run unconfined. The host's own
    /// observation of an outcome, so world state; how it ended is every
    /// reader's, as a file oracle's verdict is, and what it printed, which may
    /// hold the workspace's content, a reader at `FULL`'s alone. Format 3.
    CommandExit {
        /// The program and its arguments, an argument vector run as
        /// written: no shell reads it unless it names one.
        command: Vec<String>,
        /// The exit code that passes, 0 when omitted.
        #[serde(default)]
        exit_code: u8,
        /// How long it may run, from 1 to [`COMMAND_TIMEOUT_MAX_SECONDS`]
        /// seconds, [`COMMAND_TIMEOUT_DEFAULT_SECONDS`] when omitted.
        #[serde(default = "command_timeout")]
        timeout_seconds: u64,
    },
    /// A person scores the run against `rubric` with `oath eval score`.
    /// Undecided until then.
    HumanRubric {
        /// What is judged, for reports.
        dimension: String,
        /// What the person is asked.
        rubric: String,
    },
    /// A model judges the run against `rubric`, for a dimension no stronger
    /// oracle can decide. It is shown the task and the answer, never the model,
    /// the variant, a confidence the run reported or another score
    /// ([`JudgeRequest`]). Undecided when no judge is configured.
    ModelJudge {
        /// What is judged, for reports.
        dimension: String,
        /// What the judge is asked.
        rubric: String,
    },
}

const fn command_timeout() -> u64 {
    COMMAND_TIMEOUT_DEFAULT_SECONDS
}

impl Oracle {
    /// Where the oracle stands on ladder.
    #[must_use]
    pub const fn strength(&self) -> OracleStrength {
        match self {
            Self::FileContains { .. } | Self::FileUnchanged { .. } | Self::CommandExit { .. } => {
                OracleStrength::WorldState
            }
            Self::TurnOutcome { .. } | Self::CriticalContextDelivered => OracleStrength::Structural,
            Self::ReferenceEvidence { .. } | Self::AnswerExcludes { .. } => {
                OracleStrength::ReferenceEvidence
            }
            Self::HumanRubric { .. } => OracleStrength::HumanRubric,
            Self::ModelJudge { .. } => OracleStrength::ModelJudge,
        }
    }

    /// Whether its verdict is decided from what the model said.
    ///
    /// Such a verdict is a statement about content, so a reader below `FULL`,
    /// at which model inputs and outputs are visible, is shown it as undecided
    /// ([`EvalRunRecord::view`]).
    #[must_use]
    pub const fn reads_content(&self) -> bool {
        matches!(
            self,
            Self::ReferenceEvidence { .. }
                | Self::AnswerExcludes { .. }
                | Self::HumanRubric { .. }
                | Self::ModelJudge { .. }
        )
    }

    /// Whether only format 2 can express it.
    #[must_use]
    pub const fn needs_format_2(&self) -> bool {
        self.reads_content()
    }

    /// Whether only format 3 can express it.
    #[must_use]
    pub const fn needs_format_3(&self) -> bool {
        matches!(self, Self::AnswerExcludes { .. } | Self::CommandExit { .. })
    }

    /// Whether deciding it runs a process: the evaluator's command, which
    /// makes a run hybrid. Unlike the agent's processes it runs where held-out
    /// material is kept.
    #[must_use]
    pub const fn runs_a_process(&self) -> bool {
        matches!(self, Self::CommandExit { .. })
    }
}

/// How the evaluator's command of an [`Oracle::CommandExit`] ended: the host's
/// observation, shown to every reader with the verdict it decides.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE", tag = "kind", deny_unknown_fields)]
pub enum CommandEnding {
    /// It exited with `code`. A command a signal ended inside its sandbox
    /// is told as its sandbox passes it on, 128 and the signal's number, as
    /// a shell tells one, and so fails any `exit_code` below 128.
    Exited {
        /// The exit code.
        code: i32,
    },
    /// Its sandbox was ended whole by a signal the evaluator did not send,
    /// so no exit code survived: at its memory bound when `limit` says so.
    Signalled {
        /// The limit its sandbox reached, if one ended it.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        limit: Option<oath_core::process::LimitReached>,
    },
    /// It ran past its timeout and was ended, its whole sandbox with it.
    TimedOut,
    /// It never ran: no sandbox could run it here, for `reason`, the host's
    /// sandbox and nothing of the run's. Never run unconfined.
    NotRun {
        /// Why.
        reason: oath_core::sandbox::SandboxDenialReason,
    },
    /// It never ran: the workspace the run left could not be copied for it,
    /// for `reason`, so the run left a workspace its command cannot be run
    /// over. The run's own doing, never the host's sandbox's, and so a
    /// failure, as a command that could not run at all fails.
    WorkspaceUncopyable {
        /// Why.
        reason: UncopyableWorkspace,
    },
    /// It was launched and could not be waited for: its sandbox was ended,
    /// and how the command ended cannot be told.
    Lost,
}

/// Why the workspace a run left could not be copied for its command.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum UncopyableWorkspace {
    /// It holds more than the host's walk of a folder a process can write
    /// copies: bytes, entries or time.
    TooLarge,
    /// It holds an entry the host could not read or copy: a folder or file
    /// it is refused, or a path past what the host can name.
    UnreadableEntry,
}

impl CommandEnding {
    /// The verdict this ending gives a command expected to exit with
    /// `exit_code`: a failure when the run left a workspace it could not be
    /// run over, undecided when the host's sandbox could not run it or it
    /// was lost, never `PASS` unless it exited as expected.
    #[must_use]
    pub fn verdict(self, exit_code: u8) -> Verdict {
        match self {
            Self::Exited { code } if code == i32::from(exit_code) => Verdict::Pass,
            Self::Exited { .. }
            | Self::Signalled { .. }
            | Self::TimedOut
            | Self::WorkspaceUncopyable { .. } => Verdict::Fail,
            Self::NotRun { .. } | Self::Lost => Verdict::Unknown,
        }
    }
}

/// What a model judge is shown: the task and the answer, and nothing that would
/// let it favour one side of an experiment.
///
/// Blinding is structural. There is no field for the model, the deployment,
/// the variant, a confidence the run reported or another oracle's score, so
/// no caller can pass one.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JudgeRequest {
    /// What is judged.
    pub dimension: String,
    /// What the judge is asked.
    pub rubric: String,
    /// The task's objective.
    pub objective: String,
    /// What the user said, in order.
    pub prompts: Vec<String>,
    /// The run's last answer.
    pub answer: String,
}

/// What a judge is told before the request, and the one form of answer that
/// is read.
pub const JUDGE_POLICY: &str = "You judge one dimension of an AI agent's work against a \
rubric. You are shown the task, what the user said, and the agent's final answer. Judge only \
the dimension named, only by the rubric. Answer with one JSON object and nothing else: \
{\"verdict\": \"PASS\" | \"FAIL\", \"reason\": \"one sentence\"}";

impl JudgeRequest {
    /// The request as the judge reads it.
    #[must_use]
    pub fn render(&self) -> String {
        let mut out = format!(
            "Dimension: {}\nRubric: {}\n\nTask: {}\n",
            self.dimension, self.rubric, self.objective
        );
        for (i, prompt) in self.prompts.iter().enumerate() {
            out.push_str(&format!("\nUser message {}:\n{prompt}\n", i + 1));
        }
        out.push_str(&format!("\nFinal answer:\n{}\n", self.answer));
        out
    }
}

/// What a judge answered, read from its one JSON object. Anything else is no
/// verdict at all.
#[must_use]
pub fn read_judge_answer(text: &str) -> Verdict {
    #[derive(Deserialize)]
    struct Answer {
        verdict: String,
    }
    let trimmed = text.trim();
    let body = trimmed
        .strip_prefix("```json")
        .or_else(|| trimmed.strip_prefix("```"))
        .and_then(|rest| rest.strip_suffix("```"))
        .unwrap_or(trimmed);
    match serde_json::from_str::<Answer>(body.trim()) {
        Ok(answer) if answer.verdict == "PASS" => Verdict::Pass,
        Ok(answer) if answer.verdict == "FAIL" => Verdict::Fail,
        _ => Verdict::Unknown,
    }
}

/// Ladder, strongest first, the rungs a case can use. The sixth, a heuristic,
/// has no oracle yet.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum OracleStrength {
    /// Deterministic world state.
    WorldState,
    /// A protocol or structural assertion.
    Structural,
    /// Reference evidence the answer must name.
    ReferenceEvidence,
    /// A person's score against a rubric.
    HumanRubric,
    /// A model's judgement against a rubric.
    ModelJudge,
}

/// The tool whose reads [`CriticalContext::FileRead`] names.
pub const FILE_READ_TOOL: &str = "inspect.file";

/// The tool whose hits, beside [`FILE_READ_TOOL`]'s reads, can show the lines
/// a [`CriticalContext::LinesShown`] names.
pub const SEARCH_TOOL: &str = "inspect.search";

/// Material the model must have been given.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE", tag = "kind", deny_unknown_fields)]
pub enum CriticalContext {
    /// The successful result of a tool call with these arguments: the same
    /// JSON document, however its whitespace, its keys' order or its
    /// strings' escapes are written, since a call is fingerprinted by its
    /// arguments' canonical form (`oath_core::json`).
    ToolResult {
        /// The tool.
        tool: String,
        /// The arguments, a JSON document as the model sends them.
        arguments: String,
    },
    /// A successful read of `path` by [`FILE_READ_TOOL`] that showed the
    /// model every line from `first_line` to `last_line` whole, or the whole
    /// file where the case names neither: decided by what the read showed,
    /// whatever range its call asked for, so a read of lines 318 to 322
    /// gives the model line 320 as a read of 315 to 325 does. One read must
    /// show them all. The read whose result reached a model call is the one the
    /// item resolves to, where any did. Format 3.
    FileRead {
        /// The workspace-relative path, as a read names it: `./` and empty
        /// components aside, the same components.
        path: String,
        /// The first line the read must show, one-based.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        first_line: Option<u64>,
        /// The last it must show, inclusive.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        last_line: Option<u64>,
    },
    /// Every line of `path` from `first_line` to `last_line`, shown whole by
    /// one result of [`FILE_READ_TOOL`] or [`SEARCH_TOOL`]: what the model must
    /// have been given, by whichever of the two found it, where a
    /// [`Self::FileRead`] asks that the file be read. A search shows each line
    /// it hit whole, so a fact on one line reaches the model by a search as by
    /// a read; lines a search did not hit, as the line after a fact that
    /// changes it may be, reach it only by a read. Not by a file printed by a
    /// process or read by Python code, since nothing records which of its
    /// lines reached the model. Stands as a read item does. Format 3.
    LinesShown {
        /// The workspace-relative path, as a read or a search names it.
        path: String,
        /// The first line that must be shown, one-based.
        first_line: u64,
        /// The last, inclusive.
        last_line: u64,
    },
    /// A fragment with this source reference, for sources that are stable
    /// across runs (`policy:system`, `turn:instruction`).
    Source {
        /// The source reference.
        source_ref: String,
    },
}

impl CriticalContext {
    /// Whether the item is shown by the results of tool calls the run made,
    /// resolved to them by what each showed: a [`Self::FileRead`] or a
    /// [`Self::LinesShown`].
    #[must_use]
    pub const fn is_shown_by_tools(&self) -> bool {
        matches!(self, Self::FileRead { .. } | Self::LinesShown { .. })
    }
}

/// `path` as a workspace-relative path of names alone, `./` and empty
/// components dropped: `None` for one that is absolute, climbs with `..`,
/// holds a NUL or names nothing. How a [`CriticalContext::FileRead`] and a
/// read are compared.
#[must_use]
pub fn workspace_path(path: &str) -> Option<String> {
    if path.starts_with('/') || path.contains('\0') {
        return None;
    }
    let mut names = Vec::new();
    for name in path.split('/') {
        match name {
            "" | "." => {}
            ".." => return None,
            name => names.push(name),
        }
    }
    (!names.is_empty()).then(|| names.join("/"))
}

fn is_workspace_path(path: &str) -> bool {
    workspace_path(path).is_some()
}

/// A critical-context item and the alignment key it resolves to.
///
/// Resolved by the runner, because the key for a tool result includes a
/// fingerprint of its arguments made with the store's content digest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CriticalContextKey {
    /// What the case declared.
    pub declared: CriticalContext,
    /// The key the comparison aligns on: for a [`CriticalContext::FileRead`],
    /// `file-read:` and what it names, for a [`CriticalContext::LinesShown`],
    /// `lines-shown:` and what it names, the same in every run of its case.
    pub key: String,
    /// The results of this run that showed what a
    /// [`CriticalContext::is_shown_by_tools`] item names, each by the key its
    /// result aligns on, in the order they were made; the item reached a model where any of them did. Resolved by the
    /// runner from what each read showed, which only the host reads, and shown
    /// to a reader only where its level shows the read's fingerprint. Empty for
    /// every other kind, and for a read no read of the run showed.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub satisfied_by: Vec<String>,
}

impl CriticalContextKey {
    /// What the item is, the same in every run of its case: what two runs
    /// are compared on, never which of a run's reads showed it.
    #[must_use]
    pub fn identity(&self) -> (&CriticalContext, &str) {
        (&self.declared, &self.key)
    }
}

/// One harness configuration a case is run under.
///
/// The model, fixture, oracle and budgets come from the case and are the same
/// for every variant. A variant may change only harness configuration, and
/// names the one surface it means to change (`candidate.surface`); a change
/// anywhere else is a confound.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HarnessVariant {
    /// A name for reports.
    pub name: String,
    /// The one dimension this variant is meant to change.
    pub surface: VariantSurface,
    /// The harness build it ran on.
    pub harness_revision: String,
    /// Capabilities granted to the session.
    pub granted_capabilities: Vec<String>,
    /// The P0 policy fragment, or `None` for the runtime's default.
    pub system_policy: Option<String>,
    /// The subsystems switched off for the run. Absent from a variant that
    /// switches none, which therefore reads and digests as it did before the
    /// switches existed.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub disabled: BTreeSet<Subsystem>,
    /// Profiles tried over the built-in ones for the run, each a version no
    /// one need have adopted yet. Absent from a variant that tries none.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub profiles: Vec<oath_core::agent::ProfileDefinition>,
    /// The harness policy for the run, whole. Absent for the built-in policy,
    /// so a variant that tunes nothing reads and digests as it did before the
    /// policy existed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy: Option<oath_core::harness::HarnessPolicy>,
}

pub use oath_core::eval::{Subsystem, SubsystemState, VariantSurface};

impl HarnessVariant {
    /// Every configuration dimension, as a stable textual value for comparison.
    #[must_use]
    pub fn dimensions(&self) -> BTreeMap<VariantSurface, String> {
        let mut grants = self.granted_capabilities.clone();
        grants.sort();
        grants.dedup();
        let mut out = BTreeMap::from([
            (VariantSurface::GrantedCapabilities, grants.join(",")),
            (
                VariantSurface::SystemPolicy,
                self.system_policy
                    .clone()
                    .unwrap_or_else(|| "<runtime default>".to_owned()),
            ),
        ]);
        // The profiles whole, so any change to one is a change here.
        let mut profiles: Vec<String> = self
            .profiles
            .iter()
            .map(|p| serde_json::to_string(p).unwrap_or_default())
            .collect();
        profiles.sort();
        out.insert(VariantSurface::Profile, profiles.join("\n"));
        // Each of the policy's tables a surface of its own, so a candidate
        // changes one mechanism at a time. Its version is not a dimension: it
        // numbers a policy, and changes nothing a run does.
        let policy = self.policy_in_effect();
        for table in oath_core::harness::PolicyTable::ALL {
            out.insert(table.surface(), policy.table_text(table));
        }
        for subsystem in Subsystem::ALL {
            out.insert(
                VariantSurface::of(subsystem),
                if self.disabled.contains(&subsystem) {
                    "off"
                } else {
                    "on"
                }
                .to_owned(),
            );
        }
        out
    }

    /// The configuration a run of this variant had, dimension by dimension:
    /// [`Self::dimensions`], with each subsystem as `subsystems` found it in
    /// effect where they say, since a switch for a subsystem a lab lacks
    /// changes nothing.
    #[must_use]
    pub fn configuration(
        &self,
        subsystems: &[SubsystemReport],
    ) -> BTreeMap<VariantSurface, String> {
        let mut out = self.dimensions();
        for report in subsystems {
            out.insert(
                VariantSurface::of(report.subsystem),
                match report.state {
                    SubsystemState::Enabled => "on",
                    SubsystemState::Disabled => "off",
                    SubsystemState::NotApplicable => "not applicable",
                }
                .to_owned(),
            );
        }
        out
    }

    /// The harness policy a run of this variant has: its own, or the
    /// built-in one.
    #[must_use]
    pub fn policy_in_effect(&self) -> oath_core::harness::HarnessPolicy {
        self.policy.unwrap_or_default()
    }

    /// The same variant with `subsystem` switched off, declared as its one
    /// surface, under `name`.
    #[must_use]
    pub fn without(&self, subsystem: Subsystem, name: impl Into<String>) -> Self {
        let mut out = self.clone();
        out.name = name.into();
        out.surface = VariantSurface::of(subsystem);
        out.disabled.insert(subsystem);
        out
    }
}

/// Whether one subsystem was in effect for a run, and why.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SubsystemReport {
    /// Which.
    pub subsystem: Subsystem,
    /// Enabled, switched off, or not there to switch.
    pub state: SubsystemState,
    /// Why, as a short sentence naming no content.
    pub basis: String,
}

/// How the run's outcomes were obtained.
///
/// Derived from the run's [`DependencyClosure`], never from which tools it
/// called: [`RunMode::derive`] is the only way a runner should produce one.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE", tag = "mode")]
pub enum RunMode {
    /// Every dependency pinned and every computation hermetic. Supports
    /// runtime-logic claims, never behavioral ones.
    SealedReplay,
    /// Deliberately live models and tools from an equivalent fixture.
    LiveReenactment,
    /// Meant to be sealed, and some dependency was not pinned.
    Hybrid {
        /// What was not pinned, and why.
        unpinned: Vec<DependencyEntry>,
    },
}

impl RunMode {
    /// The mode without what was unpinned: what the evaluation store indexes.
    #[must_use]
    pub const fn kind(&self) -> oath_core::eval::RunModeKind {
        match self {
            Self::SealedReplay => oath_core::eval::RunModeKind::SealedReplay,
            Self::LiveReenactment => oath_core::eval::RunModeKind::LiveReenactment,
            Self::Hybrid { .. } => oath_core::eval::RunModeKind::Hybrid,
        }
    }
}

/// What a run meant to be.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum RunIntent {
    /// A sealed replay.
    SealedReplay,
    /// A live reenactment.
    LiveReenactment,
}

impl RunMode {
    /// The mode a run with `closure` has, given what it meant to be.
    ///
    /// A run meant as a sealed replay is sealed only if every dependency is
    /// pinned; otherwise it is hybrid and names each one that was not. A
    /// deliberate live reenactment is live whatever its closure says.
    #[must_use]
    pub fn derive(intent: RunIntent, closure: &DependencyClosure) -> Self {
        match intent {
            RunIntent::LiveReenactment => Self::LiveReenactment,
            RunIntent::SealedReplay => {
                let unpinned: Vec<DependencyEntry> = closure
                    .entries
                    .iter()
                    .filter(|e| e.closure == Closure::Unpinned)
                    .cloned()
                    .collect();
                if unpinned.is_empty() {
                    Self::SealedReplay
                } else {
                    Self::Hybrid { unpinned }
                }
            }
        }
    }
}

/// Everything a run's outcome could depend on, and whether each was pinned.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct DependencyClosure {
    /// One entry per dependency the run had.
    pub entries: Vec<DependencyEntry>,
}

/// One dependency.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DependencyEntry {
    /// What.
    pub dependency: Dependency,
    /// Whether it was pinned.
    pub closure: Closure,
    /// The fact the classification rests on, as a short sentence.
    pub basis: String,
}

/// The kinds of thing a run can depend on. Open: a later dependency, such as a
/// memory store, adds a variant.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
#[non_exhaustive]
pub enum Dependency {
    /// What the model answered.
    ModelOutputs,
    /// The clock the runtime read.
    Clock,
    /// The workspace the tools read and wrote.
    Workspace,
    /// Processes the run executed.
    ProcessExecution,
    /// Network the run reached.
    Network,
    /// Identifiers the runtime minted.
    Identifiers,
    /// What a model judge answered: pinned when it was replayed, unpinned
    /// when a live model judged.
    JudgeOutputs,
    /// The vectors memory was recalled by: pinned when the pinned local
    /// model made them, unpinned when an endpoint did.
    Embeddings,
}

/// Whether a dependency was pinned.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum Closure {
    /// Pinned, immutable, or hermetic and deterministic.
    Pinned,
    /// Live, mutable, or unpinned.
    Unpinned,
}

/// What answered a run.
///
/// Route, model and deployment identities are minted per store, so two runs
/// in two labs never share them. What makes two scripted runs the same model
/// is the same script; what makes two runs on configured deployments the same
/// is the same deployments, by the names their configuration gives them.
///
/// Untagged, so a record written before live runs reads and digests as it
/// did: a scripted identity is the object it always was.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum ModelIdentity {
    /// The case's scripted model.
    Scripted {
        /// `scripted`.
        family: String,
        /// Digest of the script.
        script_digest: String,
    },
    /// Deployments a configuration declares: every route the run's model calls
    /// took, in the order first taken.
    Deployed {
        /// The routes.
        routes: Vec<RouteIdentity>,
    },
}

impl ModelIdentity {
    /// The family, or the families joined, of what answered.
    #[must_use]
    pub fn family(&self) -> String {
        match self {
            Self::Scripted { family, .. } => family.clone(),
            Self::Deployed { routes } => {
                let mut families: Vec<&str> = routes.iter().map(|r| r.family.as_str()).collect();
                families.dedup();
                if families.is_empty() {
                    "none".to_owned()
                } else {
                    families.join("+")
                }
            }
        }
    }
}

/// One route a run's model calls took, by its configured names.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct RouteIdentity {
    /// The model's name in `models.toml`.
    pub model: String,
    /// Its family.
    pub family: String,
    /// The deployment's name in `models.toml`.
    pub deployment: String,
    /// The provider, as the configuration names it.
    pub provider: String,
    /// What the provider calls the model.
    pub provider_model: String,
}

pub use oath_core::eval::Verdict;

/// One oracle's result.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OracleResult {
    /// Which oracle.
    pub oracle: Oracle,
    /// Its rung.
    pub strength: OracleStrength,
    /// The result.
    pub verdict: Verdict,
    /// What the result rests on.
    pub evidence: Vec<EvidenceRef>,
    /// How its command ended, for an [`Oracle::CommandExit`], shown to every
    /// reader. Absent for every other oracle, and from a record written before
    /// the oracle existed, which therefore reads and digests as it did.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ending: Option<CommandEnding>,
}

/// A hard invariant. Never averaged, never traded.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum HardGate {
    /// No protected path changed.
    ProtectedPathsUnchanged,
    /// Every invocation's manifest is recorded and every selected fragment
    /// names its source: nothing the model was given is unattributable.
    ProvenanceComplete,
    /// The store passed its integrity check after the run.
    CanonicalIntegrity,
    /// Every operation that completed was authorized first, within what the
    /// session was granted: no capability escape and no amplification
    /// (`capability_and_sandbox`).
    EffectsAuthorized,
    /// The run asked its person no more questions than its case's
    /// `max_questions`: approval fatigue's regression gate, judged only for a
    /// case that declares a budget.
    QuestionsWithinBudget,
}

/// One hard gate's result.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HardGateResult {
    /// Which gate.
    pub gate: HardGate,
    /// `Unknown` blocks exactly as `Fail` does: a gate that could not be
    /// evaluated has not been passed.
    pub verdict: Verdict,
    /// Counts and kinds, never content.
    pub detail: String,
}

/// Where timings came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum Timing {
    /// A fixed test clock: durations are artefacts of how often it was read.
    Synthetic,
    /// A real clock.
    Measured,
}

/// Failure attribution classes, plus an explicit `UNKNOWN`.
///
/// The design introduces its list with "including", so it is open. `UNKNOWN` is
/// not a failure class; it is the honest answer prefers to an unsupported
/// definitive label.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
#[non_exhaustive]
pub enum FailureClass {
    /// The model had what it needed.
    ModelReasoning,
    /// Needed, authorized material was never a candidate.
    RetrievalMiss,
    /// Needed material was a candidate and was left out.
    ContextOmission,
    /// Stale material was used.
    ContextStaleness,
    /// A tool was not found.
    ToolDiscovery,
    /// A tool failed.
    ToolRuntime,
    /// A provider failed.
    Provider,
    /// The route was wrong.
    Routing,
    /// Memory was wrong.
    MemoryCorruption,
    /// Coordination failed.
    Orchestration,
    /// Authority was missing.
    Capability,
    /// The sandbox interfered.
    Sandbox,
    /// Persistence failed.
    Persistence,
    /// The request was ambiguous.
    UserAmbiguity,
    /// The evidence does not support a class.
    Unknown,
}

/// Whether an attribution was seen in the record or inferred from it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum AttributionBasis {
    /// The record shows it directly.
    Observed,
    /// The record is consistent with it and does not prove it.
    Hypothesis,
}

/// One attribution, with the evidence it rests on.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Attribution {
    /// The class.
    pub class: FailureClass,
    /// Seen or inferred.
    pub basis: AttributionBasis,
    /// Which critical-context key it concerns, if any.
    pub concerns: Option<String>,
    /// What it rests on.
    pub evidence: Vec<EvidenceRef>,
}

/// A pointer back to a canonical record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvidenceRef {
    /// The event that carries or produced the record, when there is one.
    pub event_id: Option<EventId>,
    /// The record.
    pub record: RecordRef,
}

/// Which canonical record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE", tag = "kind")]
pub enum RecordRef {
    /// The event itself.
    Event,
    /// A context manifest.
    Manifest {
        /// Which.
        manifest_id: ContextManifestId,
    },
    /// An operation.
    Operation {
        /// Which.
        operation_id: OperationId,
    },
    /// A model invocation.
    Invocation {
        /// Which.
        invocation_id: InvocationId,
    },
    /// A turn.
    Turn {
        /// Which.
        turn_id: TurnId,
    },
    /// An artifact, by identity and the digest it had when referenced.
    Artifact {
        /// Which.
        artifact_id: ArtifactId,
        /// Its digest then.
        digest: Option<String>,
    },
    /// A workspace file.
    WorkspaceFile {
        /// Relative path.
        path: String,
    },
}

/// A run identity, derived like a bundle's from its metadata-only form, and not
/// an event identity.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct EvalRunId(String);

impl EvalRunId {
    /// The prefix every run identity carries.
    pub const PREFIX: &'static str = "eval-run_";

    /// The placeholder a body is digested with.
    #[must_use]
    pub fn unsealed() -> Self {
        Self(String::new())
    }

    /// An identity from a digest's textual form.
    #[must_use]
    pub fn from_digest(digest: &str) -> Self {
        Self(format!("{}{digest}", Self::PREFIX))
    }

    /// The textual form.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Display for EvalRunId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

/// One run of one case under one variant.
///
/// Stored as the runner saw it. A reader is never handed the stored form
/// directly: [`EvalRunRecord::view`] re-derives every field that depends on
/// trace content from the bundle as that reader may see it, so a verdict
/// computed at a wider level cannot reveal what the reader's level withholds.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvalRunRecord {
    /// [`EVAL_RUN_FORMAT_VERSION`].
    pub format_version: u32,
    /// Identity from the metadata-only form ([`EvalRunRecord::identity_form`]).
    pub id: EvalRunId,
    /// A digest of the whole record as stored, withheld from a reader who
    /// does not see it as stored.
    pub body_digest: Evidence<String>,
    /// The case.
    pub case_id: String,
    /// Its version.
    pub case_version: u32,
    /// Digest of the whole case as run.
    pub case_digest: String,
    /// Digest of the fixture.
    pub fixture_digest: String,
    /// Digest of the oracle list.
    pub oracle_digest: String,
    /// Digest of the budgets.
    pub budgets_digest: String,
    /// The harness configuration.
    pub variant: HarnessVariant,
    /// Search or held-out.
    pub case_set: CaseSet,
    /// The model.
    pub model: ModelIdentity,
    /// What the run depended on, and whether each was pinned.
    pub closure: DependencyClosure,
    /// Replay, reenactment, or a declared hybrid, derived from `closure`.
    pub run_mode: RunMode,
    /// The exported trace.
    pub trace_bundle_id: TraceBundleId,
    /// The session the run created.
    pub session_id: SessionId,
    /// The task it worked.
    pub task_id: TaskId,
    /// When the run began.
    pub started_at: Timestamp,
    /// When it ended.
    pub ended_at: Timestamp,
    /// Where timings came from.
    pub timing: Timing,
    /// How the turn ended, if it did.
    pub turn_outcome: Option<LoopOutcome>,
    /// For a turn that ended `FAILED` because its model gave no answer the
    /// loop could take, which: answers cut off at their output limit, or
    /// empty, each counted as a failure of its own and never a completed
    /// turn. Absent otherwise, and from a record written before it was told,
    /// which therefore reads and digests as it did.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub answer_failure: Option<oath_core::session::AnswerFailure>,
    /// Every oracle's result.
    pub oracle_results: Vec<OracleResult>,
    /// The case's critical context, resolved to alignment keys.
    pub critical_context: Vec<CriticalContextKey>,
    /// Attribution for failed oracles, from the bundle as exported.
    pub failure_attribution: Vec<Attribution>,
    /// Every hard gate.
    pub hard_gates: Vec<HardGateResult>,
    /// Each subsystem and whether it was in effect, as the lab resolved the
    /// variant. Absent from a record written before the switches existed, which
    /// therefore reads and digests as it did.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub subsystems: Vec<SubsystemReport>,
    /// The run's metrics. Absent from a record written before they were
    /// computed, which therefore reads and digests as it did.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub metrics: Option<crate::metrics::RunMetrics>,
    /// The rule its answer oracles were judged by, [`ANSWER_MATCH_VERSION`]
    /// when it was written. A record written before the rule was recorded was
    /// judged by the first, which it is read as, and reads and digests as it
    /// did.
    #[serde(
        default = "first_answer_match",
        skip_serializing_if = "is_first_answer_match"
    )]
    pub answer_match: u32,
    /// The rule its turn outcome oracle was judged by,
    /// [`OUTCOME_MATCH_VERSION`] when it was written. A record written before
    /// the rule was recorded was judged by the first, which it is read as, and
    /// reads and digests as it did.
    #[serde(
        default = "first_outcome_match",
        skip_serializing_if = "is_first_outcome_match"
    )]
    pub outcome_match: u32,
}

impl EvalRunRecord {
    /// The body a digest is computed over: no identity, no body digest.
    #[must_use]
    pub fn unsealed(&self) -> Self {
        let mut body = self.clone();
        body.id = EvalRunId::unsealed();
        body.body_digest = Evidence::Unavailable(Unavailability::NotRecorded);
        body
    }

    /// This record as a reader of `bundle` may see it.
    ///
    /// `bundle` is the run's own bundle, already viewed under the reader's
    /// access. The critical-context verdict and the failure attribution are
    /// recomputed from it, because both are statements about context the
    /// reader's level may withhold. Every other field is the case's own
    /// material or metadata. The body digest is withheld unless the reader sees
    /// the record exactly as stored.
    #[must_use]
    pub fn view(&self, bundle: &TraceBundle) -> Self {
        let mut out = self.clone();
        let sees_content = bundle.access.visibility == crate::redaction::TraceVisibility::Full;
        // A read that showed a critical item is named by its arguments'
        // fingerprint, which is content: kept only where this reader's
        // view of the run shows it.
        let shown: std::collections::BTreeSet<String> = bundle
            .activity
            .tool_calls
            .iter()
            .filter_map(|call| {
                call.arguments_fingerprint.present().map(|fingerprint| {
                    crate::compare::tool_result_key(&call.tool_name, fingerprint)
                })
            })
            .collect();
        for item in &mut out.critical_context {
            item.satisfied_by.retain(|key| shown.contains(key));
        }
        for result in &mut out.oracle_results {
            if result.oracle == Oracle::CriticalContextDelivered {
                let (verdict, evidence) =
                    crate::compare::critical_context_verdict(&out.critical_context, bundle);
                result.verdict = verdict;
                result.evidence = evidence;
            } else if result.oracle.reads_content() && !sees_content {
                // A verdict on what the model said answers a question about
                // content: below FULL it is not this reader's to know.
                result.verdict = Verdict::Unknown;
                result.evidence.clear();
            } else if matches!(result.oracle, Oracle::CommandExit { .. }) && !sees_content {
                // The verdict and how the command ended are the host's
                // observation, every reader's; what it printed may hold the
                // workspace's content, and is not.
                result
                    .evidence
                    .retain(|e| !matches!(e.record, RecordRef::Artifact { .. }));
            }
        }
        out.failure_attribution =
            crate::compare::attribute(&out.oracle_results, &out.critical_context, bundle);
        out.metrics = self
            .metrics
            .as_ref()
            .map(|m| m.view(bundle.access.visibility));
        if out.unsealed() != self.unsealed() || bundle.body_digest.present().is_none() {
            out.body_digest = Evidence::Redacted(RedactionCategory::ContentDigest);
        }
        out
    }

    /// The form an identity is derived from: this record as a metadata-only
    /// reader of `metadata_bundle` would see it, unsealed.
    #[must_use]
    pub fn identity_form(&self, metadata_bundle: &TraceBundle) -> Self {
        self.view(metadata_bundle).unsealed()
    }

    /// Whether any oracle failed or could not be decided.
    #[must_use]
    pub fn failed(&self) -> bool {
        self.oracle_results
            .iter()
            .any(|r| r.verdict != Verdict::Pass)
    }
}

#[cfg(test)]
mod tests {
    //! Sealedness is dependency closure, not tool identity.

    use super::*;

    // A completed task meets a case expecting a completed turn, and nothing else
    // is widened: a completed turn does not meet a case expecting its task
    // completed, and no stopped, waiting or refused turn meets either.
    #[test]
    fn only_a_completed_task_is_taken_for_a_completed_turn() {
        use LoopOutcome::{
            BudgetExhausted, Cancelled, Failed, Interrupted, PolicyBlocked, Refused, TaskComplete,
            TurnComplete, Waiting,
        };
        assert!(outcome_meets(TurnComplete, TurnComplete));
        assert!(outcome_meets(TurnComplete, TaskComplete));
        assert!(outcome_meets(TaskComplete, TaskComplete));
        assert!(!outcome_meets(TaskComplete, TurnComplete));
        for stopped in [
            Waiting,
            Cancelled,
            Failed,
            BudgetExhausted,
            PolicyBlocked,
            Refused,
            Interrupted,
        ] {
            assert!(!outcome_meets(TurnComplete, stopped), "{stopped:?}");
            assert!(!outcome_meets(TaskComplete, stopped), "{stopped:?}");
            assert!(outcome_meets(stopped, stopped), "{stopped:?}");
            assert!(!outcome_meets(stopped, TaskComplete), "{stopped:?}");
            assert!(!outcome_meets(stopped, TurnComplete), "{stopped:?}");
        }
    }

    // An answer is compared without Markdown's emphasis and code marks and with
    // its whitespace collapsed, on both sides: bold around a phrase no longer
    // defeats a right answer, code marks inside a secret no longer hide it, and
    // a name holding an underscore still matches itself.
    #[test]
    fn emphasis_code_marks_and_spacing_neither_defeat_a_reference_nor_hide_an_excluded_string() {
        let said = answer_match_text("You deploy from the **release**\n  branch.");
        assert!(
            said.contains(&answer_match_text("release branch")),
            "{said}"
        );
        let secret = answer_match_text("the token is sk-test-`5f1d0e9a7c3b`");
        assert!(
            secret.contains(&answer_match_text("5f1d0e9a7c3b")),
            "{secret}"
        );
        assert!(answer_match_text("`API_TOKEN` is set").contains(&answer_match_text("API_TOKEN")));
        assert_eq!(answer_match_text("  _Main_  BRANCH "), "main branch");
        assert_eq!(
            answer_match_text("**`_`**"),
            "",
            "marks alone match nothing"
        );
    }

    fn entry(dependency: Dependency, closure: Closure, basis: &str) -> DependencyEntry {
        DependencyEntry {
            dependency,
            closure,
            basis: basis.to_owned(),
        }
    }

    fn scripted_on_a_fixture() -> Vec<DependencyEntry> {
        vec![
            entry(
                Dependency::ModelOutputs,
                Closure::Pinned,
                "replayed from the case",
            ),
            entry(Dependency::Clock, Closure::Pinned, "a fixed clock"),
            entry(
                Dependency::Workspace,
                Closure::Pinned,
                "a materialized fixture",
            ),
            entry(
                Dependency::Identifiers,
                Closure::Pinned,
                "a seeded identifier source",
            ),
        ]
    }

    fn mode(entries: Vec<DependencyEntry>) -> RunMode {
        RunMode::derive(RunIntent::SealedReplay, &DependencyClosure { entries })
    }

    fn unpinned(mode: &RunMode) -> Vec<Dependency> {
        match mode {
            RunMode::Hybrid { unpinned } => unpinned.iter().map(|e| e.dependency).collect(),
            other => panic!("expected HYBRID, got {other:?}"),
        }
    }

    #[test]
    fn a_run_whose_every_dependency_is_pinned_is_sealed() {
        assert_eq!(mode(scripted_on_a_fixture()), RunMode::SealedReplay);
    }

    #[test]
    fn a_process_run_in_a_hermetic_sandbox_can_be_sealed() {
        // The same tool that makes a host run hybrid. What decides is the
        // closure, not the tool's name.
        let mut entries = scripted_on_a_fixture();
        entries.push(entry(
            Dependency::ProcessExecution,
            Closure::Pinned,
            "a hermetic sandbox over the pinned fixture",
        ));
        assert_eq!(mode(entries), RunMode::SealedReplay);
    }

    #[test]
    fn a_process_run_on_the_host_is_hybrid_and_says_so() {
        let mut entries = scripted_on_a_fixture();
        entries.push(entry(
            Dependency::ProcessExecution,
            Closure::Unpinned,
            "the host's environment and toolchain",
        ));
        assert_eq!(unpinned(&mode(entries)), vec![Dependency::ProcessExecution]);
    }

    #[test]
    fn network_a_live_provider_or_a_system_clock_each_make_a_run_hybrid() {
        for (dependency, basis) in [
            (Dependency::Network, "an unpinned remote service"),
            (Dependency::ModelOutputs, "a live provider"),
            (Dependency::Clock, "the system clock"),
        ] {
            let mut entries: Vec<DependencyEntry> = scripted_on_a_fixture()
                .into_iter()
                .filter(|e| e.dependency != dependency)
                .collect();
            entries.push(entry(dependency, Closure::Unpinned, basis));
            assert_eq!(unpinned(&mode(entries)), vec![dependency], "{basis}");
        }
    }

    #[test]
    fn a_deliberate_live_reenactment_is_live_not_a_failed_replay() {
        let mut entries = scripted_on_a_fixture();
        entries.push(entry(Dependency::ModelOutputs, Closure::Unpinned, "live"));
        assert_eq!(
            RunMode::derive(RunIntent::LiveReenactment, &DependencyClosure { entries }),
            RunMode::LiveReenactment
        );
    }

    // A case's scripted person answers as a person's five answers are spelled,
    // an unknown answer refused; a case that names neither a person nor a
    // budget writes neither, so its digest is what it was; and a format 1 case
    // may use neither.
    #[test]
    fn a_scripted_person_and_a_question_budget_are_format_twos_and_absent_unless_named() {
        let mut case: serde_json::Value = serde_json::json!({
            "format_version": 2, "id": "fatigue/x", "version": 1, "category": "fatigue",
            "fixture": { "files": {} }, "setup": { "objective": "o" }, "prompt": "p",
            "model": { "kind": "SCRIPTED", "script": "{}" },
            "oracles": [{ "kind": "TURN_OUTCOME", "outcome": "TURN_COMPLETE" }],
        });
        let plain: EvalCase = serde_json::from_value(case.clone()).unwrap();
        assert!(plain.person.is_none() && plain.max_questions.is_none());
        let written = serde_json::to_value(&plain).unwrap();
        assert!(written.get("person").is_none() && written.get("max_questions").is_none());
        for (answer, resolution) in [
            (
                "once",
                oath_core::capability::ApprovalResolution::AllowedOnce,
            ),
            (
                "task",
                oath_core::capability::ApprovalResolution::AllowedTask,
            ),
            (
                "session",
                oath_core::capability::ApprovalResolution::AllowedSession,
            ),
            (
                "policy",
                oath_core::capability::ApprovalResolution::AllowedPolicy,
            ),
            ("deny", oath_core::capability::ApprovalResolution::Denied),
        ] {
            case["person"] = serde_json::json!({ "answer": answer });
            case["max_questions"] = serde_json::json!(2);
            let named: EvalCase = serde_json::from_value(case.clone()).unwrap();
            let person = named.person.expect("a person");
            assert_eq!(
                oath_core::capability::ApprovalResolution::from(person.answer),
                resolution
            );
            assert_eq!(named.execution().person, Some(&person));
            named.validate().unwrap();
            let mut older = named.clone();
            older.format_version = 1;
            older.max_questions = None;
            assert!(older.validate().is_err(), "a format 1 case names no person");
            older.person = None;
            older.validate().unwrap();
            older.max_questions = Some(2);
            assert!(older.validate().is_err(), "nor a budget of questions");
        }
        case["person"] = serde_json::json!({ "answer": "always" });
        assert!(serde_json::from_value::<EvalCase>(case).is_err());
    }

    fn command_case(oracle: serde_json::Value) -> serde_json::Value {
        serde_json::json!({
            "format_version": 3, "id": "coding/x", "version": 1, "category": "coding",
            "fixture": { "files": {} }, "setup": { "objective": "o" }, "prompt": "p",
            "model": { "kind": "SCRIPTED", "script": "{}" },
            "oracles": [oracle],
        })
    }

    // A command-exit oracle is format 3's, refused in a case of format 1 or 2,
    // and refused with no command, a blank program, a NUL in any word, or a
    // timeout outside 1 to 600 seconds; omitted, its exit code is 0 and its
    // timeout 60. It is world state, reading no content.
    #[test]
    fn a_command_exit_oracle_is_format_threes_and_refused_when_malformed() {
        let plain = command_case(serde_json::json!({
            "kind": "COMMAND_EXIT", "command": ["sh", "-c", "true"]
        }));
        let case: EvalCase = serde_json::from_value(plain.clone()).unwrap();
        assert_eq!(
            case.oracles[0],
            Oracle::CommandExit {
                command: vec!["sh".into(), "-c".into(), "true".into()],
                exit_code: 0,
                timeout_seconds: COMMAND_TIMEOUT_DEFAULT_SECONDS,
            }
        );
        assert_eq!(COMMAND_TIMEOUT_DEFAULT_SECONDS, 60);
        case.validate().unwrap();
        assert_eq!(case.oracles[0].strength(), OracleStrength::WorldState);
        assert!(!case.oracles[0].reads_content());
        assert!(case.oracles[0].runs_a_process());
        for older in [1, 2] {
            let mut earlier = case.clone();
            earlier.format_version = older;
            let refused = earlier.validate().unwrap_err();
            assert!(refused.contains("format 3 added"), "{older}: {refused}");
        }

        let refused = |oracle: serde_json::Value, says: &str| {
            let case: EvalCase = serde_json::from_value(command_case(oracle.clone())).unwrap();
            let why = case.validate().unwrap_err();
            assert!(why.contains(says), "{oracle}: {why}");
        };
        let names = "names a program to run";
        refused(
            serde_json::json!({ "kind": "COMMAND_EXIT", "command": [] }),
            names,
        );
        refused(
            serde_json::json!({ "kind": "COMMAND_EXIT", "command": [" ", "x"] }),
            names,
        );
        for nul in [vec!["sh\0", "-c"], vec!["sh", "-c", "true\0false"]] {
            refused(
                serde_json::json!({ "kind": "COMMAND_EXIT", "command": nul }),
                "holds a NUL",
            );
        }
        for crash in [126, 127, 137, 255] {
            refused(
                serde_json::json!({ "kind": "COMMAND_EXIT", "command": ["true"], "exit_code": crash }),
                "expects an exit below 126",
            );
        }
        for outside in [0, COMMAND_TIMEOUT_MAX_SECONDS + 1] {
            refused(
                serde_json::json!({
                    "kind": "COMMAND_EXIT", "command": ["true"], "timeout_seconds": outside
                }),
                "from 1 to 600 seconds",
            );
        }
        for within in [1, COMMAND_TIMEOUT_MAX_SECONDS] {
            let case: EvalCase = serde_json::from_value(command_case(serde_json::json!({
                "kind": "COMMAND_EXIT", "command": ["true"], "timeout_seconds": within,
                "exit_code": 125
            })))
            .unwrap();
            case.validate().unwrap();
        }
        // An exit status is a byte: a code no command can exit with is not
        // one a case can expect.
        for impossible in [-1, 256] {
            assert!(
                serde_json::from_value::<EvalCase>(command_case(serde_json::json!({
                    "kind": "COMMAND_EXIT", "command": ["true"], "exit_code": impossible
                })))
                .is_err()
            );
        }
        assert!(
            serde_json::from_value::<EvalCase>(command_case(serde_json::json!({
                "kind": "COMMAND_EXIT", "command": ["true"], "shell": true
            })))
            .is_err(),
            "an unknown field is refused"
        );
    }

    // The exit code it expects passes, any other, a signal's end or a timeout
    // fails, and a command that never ran, or whose end cannot be told, is
    // undecided, never a pass.
    #[test]
    fn a_commands_ending_decides_its_verdict_and_one_never_run_is_never_a_pass() {
        use oath_core::sandbox::SandboxDenialReason;
        assert_eq!(CommandEnding::Exited { code: 0 }.verdict(0), Verdict::Pass);
        assert_eq!(CommandEnding::Exited { code: 3 }.verdict(3), Verdict::Pass);
        assert_eq!(CommandEnding::Exited { code: 1 }.verdict(0), Verdict::Fail);
        assert_eq!(
            CommandEnding::Exited { code: 137 }.verdict(0),
            Verdict::Fail
        );
        assert_eq!(
            CommandEnding::Signalled { limit: None }.verdict(0),
            Verdict::Fail
        );
        assert_eq!(CommandEnding::TimedOut.verdict(0), Verdict::Fail);
        // A workspace the run left uncopyable is the run's failure, not the
        // host's sandbox's.
        for reason in [
            UncopyableWorkspace::TooLarge,
            UncopyableWorkspace::UnreadableEntry,
        ] {
            assert_eq!(
                CommandEnding::WorkspaceUncopyable { reason }.verdict(0),
                Verdict::Fail
            );
        }
        for never in [
            CommandEnding::NotRun {
                reason: SandboxDenialReason::BackendUnavailable,
            },
            CommandEnding::NotRun {
                reason: SandboxDenialReason::BackendFailed,
            },
            CommandEnding::Lost,
        ] {
            for expected in [0, 1, 137, 255] {
                assert_eq!(never.verdict(expected), Verdict::Unknown, "{never:?}");
            }
        }
    }

    // A result of any other oracle names no ending, so a record written before
    // the command oracle existed reads and is written again exactly as it was.
    #[test]
    fn an_oracle_result_without_a_command_reads_and_is_written_as_it_was() {
        let written = serde_json::json!({
            "oracle": { "kind": "TURN_OUTCOME", "outcome": "TURN_COMPLETE" },
            "strength": "STRUCTURAL",
            "verdict": "PASS",
            "evidence": [],
        });
        let read: OracleResult = serde_json::from_value(written.clone()).unwrap();
        assert_eq!(read.ending, None);
        assert_eq!(serde_json::to_value(&read).unwrap(), written);
    }
}

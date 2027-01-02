//! One agent-loop continuation.
//!
//! State machine, transaction boundaries, pseudocode, in that order:
//!
//! ```text
//! READY → PLAN_CONTEXT_DEMAND → ROUTE_INFERENCE → COMPILE_FINAL_CONTEXT
//!       → INVOKE_MODEL → PROCESS_RESPONSE
//!            ├── final response ──► COMPLETE
//!            ├── direct tools ────► EXECUTE_ACTIONS → COMMIT_RESULTS ──┐
//!            └── task proposals ──► COMMIT_STATE ─────────────────────┘
//!                                                                      │
//!                            more work needed ◄─────────────────────────┘
//! ```
//!
//! Core rule: **the model proposes actions; the runtime owns execution and
//! continuity.**
//!
//! # Everything durable, before it happens
//!
//! "Before expensive/effectful work, the loop records intent […] The runtime
//! should never infer completion solely from an in-memory future resolving."
//! Every arrow above commits an event and its state change together, which is
//! why a process killed mid-turn leaves a record that says exactly how far it
//! got.
//!
//! # Where it is
//!
//! `TurnRunner` is the one coordinator, and its methods are its
//! responsibilities, in this file unless named (moved in mechanical steps,
//! nothing changed by a move):
//!
//! - admission, spans, the start and end of a turn and its resumption:
//!   `run`, `finish`, `resume`, `withdraw_held` and the gates they pass;
//! - the loop itself, one iteration at a time: `iterate`, and what an
//!   answer it cannot take is told (`answer_untaken`);
//! - a call's way from request to effect: `execute`, `run_tool`,
//!   `request_operation`, `authorize_and_run`, `begin_operation`,
//!   `record_dispatch`, and the tools offered (`offered_tools`);
//! - code's calls: `run_python`, `run_skill`, `run_sdk_call`, with what an
//!   execution's result tells the model in `turn/python_result.rs`;
//! - questions, answers and waits: `hold`, `raise_question`,
//!   `wait_for_answer`, `join_inside`, `wait_for_processes`,
//!   `wait_for_sign_in`, `ask_person`;
//! - outcomes recorded: `record_tool_outcome`, `journal_outcome`,
//!   `commit_with_held`;
//! - task state proposed: `apply_proposal`, `propose_from_code`,
//!   `propose_state`;
//! - invocations and routing: `close_invocation`, `observe`, the view's
//!   route, `routing_role`, `profile_requirements`, `intent`;
//! - what the model is shown, assembled, in `turn/context.rs`:
//!   instructions, recall, the transcript and its checkpoints, notices and
//!   `build_situation`;
//! - the output contract and delivery: `output_contract`, `check_output`,
//!   `deliver`, `reject`, `commit`.
//!
//! Its own unit tests are `turn/tests.rs`.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use oath_cognition::context::{Compiler, FragmentSource, Situation, TokenEstimator, plan_demand};
use oath_cognition::task::TaskStateProposal;
use oath_core::checkpoint::{CheckpointBody, ContextCheckpoint};
use oath_core::context::ContextUnsatisfied;
use oath_core::event::{ContentRef, CutBy, DomainEvent, EventEnvelope, NewEvent, StreamRef};
use oath_core::ids::{
    ContextDemandId, ContextManifestId, DeploymentId, EventId, InvocationId, OperationId,
    RouteDecisionId, TurnId,
};
use oath_core::inference::{
    Billing, FallbackStep, InferenceIntent, InferenceRequirements, InvocationStatus,
    OutputRejectionReason, RetryReason, StructuredOutputMechanism, Usage, WorkloadClass,
    first_attempt,
};
use oath_core::operation::OperationStatus;
use oath_core::session::{LoopOutcome, Turn, TurnStatus};
use oath_core::task::{Task, TaskConstraint, TaskConstraintStatus, TaskState, TaskStatus};
use oath_core::time::Clock;
use oath_execution::python::kernel::{Execution, HostCallHandler, Interrupted};
use oath_execution::python::protocol::HostCallError;
use oath_execution::{CapabilityContext, OperationBinding, SettingContext};
use oath_inference::contract::{ElementMark, InferenceRequest, InferenceResult};
use oath_inference::health::Observed;
use oath_inference::validation::{JsonSchemaValidator, SchemaValidator, ValidationError};
use oath_inference::{Router, RoutingPermissions, output_mechanism};
use oath_store::repository::agent as agent_repo;
use oath_store::repository::constraint as constraint_repo;
use oath_store::repository::context as context_repo;
use oath_store::repository::memory as memory_repo;
use oath_store::{EventQuery, EventStore, EventWriter, StateMutation};

use crate::action::{HarnessAction, InterpretedOutput, interpret};
use crate::budget::{BudgetExhausted, TurnBudget, TurnLimits};
use crate::error::{RuntimeError, RuntimeResult};
use crate::session::SessionHandle;
use crate::situation;
use crate::tools::{ToolCatalog, ToolOutcome};

/// How many consecutive iterations of nothing but refusals end the turn.
///
/// **Provisional.** The design lists "same tool call repeatedly fails" as a
/// no-progress signal and permits the host to stop; it fixes no number. Two
/// gives a model one chance to adapt to a refusal and stops it asking a third
/// time, which is where continuing stops being adaptation and starts being a
/// loop.
pub const MAX_CONSECUTIVE_REFUSED_ITERATIONS: u32 = 2;

/// What one turn did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TurnOutcome {
    /// The turn.
    pub turn_id: TurnId,
    /// Why the loop stopped.
    pub outcome: LoopOutcome,
    /// Which lifecycle state the turn reached.
    pub status: TurnStatus,
    /// The final user-visible message, when the model produced one.
    pub assistant_message: Option<String>,
    /// What went wrong, when something did.
    pub failure: Option<String>,
    /// Why the model gave no answer the loop could take, when a `FAILED`
    /// turn ended for that: its answers cut off, or empty, twice in a row.
    /// Evaluation counts each apart.
    pub answer_failure: Option<oath_core::session::AnswerFailure>,
    /// Model invocations made.
    pub model_calls: u64,
    /// Tool calls dispatched.
    pub tool_calls: u64,
    /// The task's status when the turn ended.
    pub task_status: TaskStatus,
    /// The approvals a waiting turn waits for, which a person answers to let
    /// it resume. Empty unless [`TurnOutcome::outcome`] is
    /// [`LoopOutcome::Waiting`].
    pub waiting_on: Vec<oath_core::ids::ApprovalRequestId>,
    /// The child agents it waits for, when it stopped to join them.
    pub waiting_on_agents: Vec<oath_core::ids::AgentId>,
    /// The remote tasks it waits for, when it stopped to join them.
    pub waiting_on_remote: Vec<oath_core::ids::RemoteTaskId>,
    /// The tasks given to agent programs it waits for, in the same way.
    pub waiting_on_programs: Vec<oath_core::ids::ProgramTaskId>,
    /// Whether it waits on its session's pause, at a point where it would
    /// have started a model call: a person's `session.resume` continues it.
    /// False unless [`TurnOutcome::outcome`] is [`LoopOutcome::Waiting`].
    pub paused: bool,
    /// The background processes it waits for, any one of whose ends lets it
    /// go on. Empty unless it waits.
    pub waiting_on_processes: Vec<oath_core::ids::ProcessId>,
    /// The question it waits for its person to answer. `None` unless it waits.
    pub waiting_on_question: Option<oath_core::ids::PersonQuestionId>,
    /// The integration whose person must sign in before the calls it holds
    /// are sent, when it waits on one.
    pub waiting_on_sign_in: Option<oath_core::ids::ExtensionId>,
}

/// A cooperative cancellation signal.
///
/// Cancellation is cooperative then forceful, to be durable. The loop checks
/// the flag at its safe boundaries; what is in flight when it is raised waits
/// on [`Cancellation:: watch`] instead: a provider call is abandoned and the
/// provider asked to stop, and a running process tree is ended by the
/// supervisor. Child agents are the session's: one running in this process is
/// reached through its own cancellation, linked to its parent's, and any other
/// is ended by the session.
///
/// A host that is stopping raises it as [`Cancellation::interrupt`]: the loop
/// stops at the same boundaries, and its turn ends `INTERRUPTED` rather than
/// `CANCELLED`.
#[derive(Debug, Clone)]
pub struct Cancellation(
    Arc<AtomicBool>,
    Arc<std::sync::atomic::AtomicUsize>,
    Arc<tokio::sync::watch::Sender<bool>>,
    /// Whether it was raised because the host is stopping.
    Arc<AtomicBool>,
);

impl Default for Cancellation {
    fn default() -> Self {
        Self(
            Arc::new(AtomicBool::new(false)),
            Arc::new(0.into()),
            Arc::new(tokio::sync::watch::channel(false).0),
            Arc::new(AtomicBool::new(false)),
        )
    }
}

impl Cancellation {
    /// A signal that has not been raised.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// A signal that raises itself once the loop has checked it `checks` times.
    ///
    /// A testing affordance, in the same family as
    /// [`oath_core::time::FixedClock`] and
    /// [`oath_inference::ScriptedModel`]: cancelling a running turn from another
    /// thread is a race, and a race is not a test. Counting the loop's own
    /// checks makes "cancel *during* the turn" reproducible — the mid-turn
    /// branch that cancels an in-flight invocation is otherwise unreachable
    /// without timing, for cancellation to be covered.
    ///
    /// `checks` of zero is cancelled from the start, which is the same thing
    /// [`Cancellation::cancel`] does before a turn begins.
    #[must_use]
    pub fn after(checks: usize) -> Self {
        Self(
            Arc::new(AtomicBool::new(false)),
            Arc::new(checks.into()),
            Arc::new(tokio::sync::watch::channel(false).0),
            Arc::new(AtomicBool::new(false)),
        )
    }

    /// [`Self::after`], raised as a host's stop ([`Self::interrupt`]) when
    /// it raises itself: the same testing affordance for a stop landing at
    /// a reproducible point.
    #[must_use]
    pub fn interrupt_after(checks: usize) -> Self {
        let signal = Self::after(checks);
        signal.3.store(true, Ordering::SeqCst);
        signal
    }

    /// Ask the loop to stop at its next safe boundary, and whatever is in
    /// flight to stop now.
    pub fn cancel(&self) {
        self.0.store(true, Ordering::SeqCst);
        self.2.send_replace(true);
    }

    /// Ask the loop to stop as [`Self::cancel`] does, because its host is
    /// stopping: the turn ends `INTERRUPTED`, as a host's stop is defined to
    /// end it, and one about to wait waits, since stopping the
    /// host is not the person cancelling their task.
    pub fn interrupt(&self) {
        self.3.store(true, Ordering::SeqCst);
        self.cancel();
    }

    /// Whether it is a host's stop: raised by [`Self::interrupt`], or made
    /// by [`Self::interrupt_after`] to be raised as one.
    #[must_use]
    pub fn is_interrupted(&self) -> bool {
        self.3.load(Ordering::SeqCst)
    }

    /// A receiver that becomes `true` when cancellation is requested, for
    /// work in flight to wait on.
    #[must_use]
    pub fn watch(&self) -> tokio::sync::watch::Receiver<bool> {
        let receiver = self.2.subscribe();
        if self.0.load(Ordering::SeqCst) {
            self.2.send_replace(true);
        }
        receiver
    }

    /// Resolves once cancellation has been requested.
    pub async fn cancelled(&self) {
        let mut receiver = self.watch();
        // An error means the sender is gone, which cannot happen while `self`
        // holds it; waiting forever is then the correct answer.
        if receiver.wait_for(|raised| *raised).await.is_err() {
            std::future::pending::<()>().await;
        }
    }

    /// Whether cancellation has been requested.
    ///
    /// Consumes one of the countdown [`Cancellation::after`] set, if any, so the
    /// signal raises itself at a reproducible point in the loop.
    #[must_use]
    pub fn is_cancelled(&self) -> bool {
        if self.0.load(Ordering::SeqCst) {
            return true;
        }
        let remaining = self.1.load(Ordering::SeqCst);
        if remaining == 0 {
            return false;
        }
        if self.1.fetch_sub(1, Ordering::SeqCst) == 1 {
            self.cancel();
            return true;
        }
        false
    }
}

/// Everything one turn needs.
pub(crate) struct TurnRunner<'a> {
    pub(crate) writer: &'a EventWriter,
    pub(crate) events: &'a dyn EventStore,
    pub(crate) artifacts: &'a Arc<dyn oath_store::artifact::ArtifactStore>,
    pub(crate) router: &'a Router,
    pub(crate) catalog: &'a ToolCatalog,
    pub(crate) clock: &'a dyn Clock,
    pub(crate) estimator: &'a dyn TokenEstimator,
    pub(crate) system_policy: &'a str,
    pub(crate) limits: TurnLimits,
    /// Whether `limits` are a person's `[turn]`, so a root turn stopped at
    /// one says how to go on and which key raises it
    /// ([`BudgetExhausted::for_person`]); a child's are its allocation.
    pub(crate) limits_from_settings: bool,
    /// For how long each of its calls may wait for room to be served at less, where nobody waits.
    pub(crate) can_wait: Option<std::time::Duration>,
    /// What a root turn this runner starts is admitted with, recorded with
    /// its `turn.started` as its own budget of `limits`; `None` for a child's
    /// turn, which runs within its agent's budget, and for a resume, whose turn
    /// has its allocation already.
    pub(crate) admitting: Option<Admitting>,
    /// Whether a person watches the root turn this runner runs or resumes,
    /// as it was admitted, for what a stop at a limit tells them; `None`
    /// for a child's turn and a turn recorded before intents were.
    pub(crate) intent: Option<oath_core::session::TurnIntent>,
    /// The person's `[turn]` limits in force, for naming which table set the
    /// bound an unattended turn stopped at ([`BudgetExhausted::for_person_as`]).
    pub(crate) watched: TurnLimits,
    /// The level the host prefers its sessions' turns to reason at where a
    /// session sets none, `[turn] reasoning`; none asks a deployment for the
    /// least it offers, as a host built with no default does.
    pub(crate) default_reasoning: Option<oath_core::inference::ReasoningIntensity>,
    pub(crate) cancellation: Cancellation,
    /// Where a call that needs a principal's answer raises its question.
    pub(crate) approvals: &'a oath_execution::ApprovalDesk,
    /// The host's Python kernels, when it runs Python. Without one,
    /// `python.execute` is neither offered nor run.
    pub(crate) python: Option<&'a crate::kernels::PythonHost>,
    /// Native memory, when the host keeps it: what each model call is shown
    /// of what was remembered.
    pub(crate) memory: Option<&'a crate::memory::MemoryHost>,
    /// Whether the context compiler is the baseline's, for a lab's run with
    /// it switched off: then no checkpoint is made and nothing is compacted.
    pub(crate) baseline_compiler: bool,
    /// The harness policy: how recall is requested, the compiler's optional
    /// budget, and the transcript tail.
    pub(crate) harness: oath_core::harness::HarnessPolicy,
    /// Whether this is a child's first turn, which records that the child
    /// started (`agent.started`).
    pub(crate) starts_agent: bool,
    /// The host's model slots, one held for each invocation in flight.
    pub(crate) model_slots: &'a tokio::sync::Semaphore,
    /// How long a failed route's retry waits.
    pub(crate) retry_timing: oath_inference::chain::RetryTiming,
    /// The gate a child passes at each step boundary, closed while its
    /// parent works after an early wake. A root's turn has none.
    pub(crate) pause: Option<&'a crate::pause::PauseGate>,
    /// How a call from an execution's code waits inside its execution: whether
    /// a person may be asked, and who is told of each question.
    pub(crate) waits: &'a crate::waits::ExecutionWaits,
    /// What runs the session's children and follows its remote tasks while
    /// an execution's join waits for them: a root's turn has it; a child's,
    /// which runs no Python, has none.
    pub(crate) children: Option<&'a dyn SessionChildren>,
    /// The project instruction files a root turn reads: `AGENTS.md` and
    /// the compatible names the host was configured.
    pub(crate) instruction_names: &'a crate::instructions::InstructionNames,
    /// The free space a turn needs on the disk holding the store, read
    /// before it starts and at each iteration.
    pub(crate) disk_floor: &'a crate::disk::DiskFloor,
    /// The host's restore points, for a root turn of a host that takes them: a
    /// restore point at each span of the turn's work in its folder, and the
    /// gate no operation of a span passes before its point is taken. `None` for
    /// a child's turn, which works in its view, and for a host that takes none.
    pub(crate) restore: Option<crate::restore_points::TurnPoints>,
    /// The turn's commands, run beside the rest of its work.
    pub(crate) commands: crate::let_go::Commands<'a>,
}

/// Runs a session's children, and follows its remote tasks, while its
/// root's execution waits for them in a join: a child runs while its parent waits, and a
/// parent's code waiting in a join is its parent waiting, as its turn's wait is.
#[async_trait::async_trait]
pub(crate) trait SessionChildren: Send + Sync {
    /// Run them until `done` says what the join waits for has come, `stop`
    /// is raised, or nothing more can move now, and then let each child
    /// running finish its turn, starting none: none is left in the middle of
    /// a turn when the parent's code goes on, so a parent's work never runs
    /// beside its children's (`crate::agents::AgentHost::cancel_child`).
    async fn run_while_joined(
        &self,
        cancellation: &Cancellation,
        stop: tokio::sync::watch::Receiver<bool>,
        done: &(dyn Fn() -> bool + Send + Sync),
    ) -> RuntimeResult<()>;
}

/// State carried between iterations of one turn.
/// One answer's reasoning, as its turn holds it.
#[derive(Debug, Clone)]
struct KeptReasoning {
    /// Which of the turn's model calls left it, counted from 0, as its calls'
    /// [`oath_core::context::AnsweredCall::response`] counts them.
    response: u32,
    /// The deployment whose model gave it: meaningless to any other, but where its
    /// provider says it reads what another of its models left.
    deployment_id: DeploymentId,
    provider: oath_core::inference::ProviderKind,
    /// What it left.
    state: oath_inference::contract::ReasoningState,
}

/// The most of a call's input budget the reasoning a turn carries may take,
/// as a divisor: an eighth.
///
/// **Provisional**: room for several answers' reasoning at `MEDIUM` on a large
/// window, without letting state the host cannot read crowd a smaller one. A
/// benchmark of real turns can move it.
const CARRIED_REASONING_SHARE: u64 = 8;

/// The same share where a provider takes an earlier answer back whole, or else as
/// text in the prompt's opening, which all it keeps of the prompt begins with: a half.
///
/// **Provisional**: what is let go is written into the prompt all the same, so a
/// small share saves little and costs the whole of the cache each time.
const WHOLE_ANSWERS_SHARE: u64 = 2;

struct TurnProgress {
    task: Task,
    state: TaskState,
    /// What the provider of the turn's last answer holds of its prompt in a
    /// cache, in tokens, and which deployment's it was.
    cached: Option<(DeploymentId, u64)>,
    /// Whether the turn's last call had a prompt its deployment charges more
    /// for.
    long_prompt: bool,
    /// The turn's own notes for the next compilation: an overflow, a refused
    /// proposal, a tool that is not available.
    observations: Vec<FragmentSource>,
    /// The results of the tools this turn ran, rendered fresh for each
    /// compilation so their fidelity and freshness are decided then.
    results: Vec<crate::observation::Observation>,
    /// The last images the turns before this one looked at, still shown, with
    /// their results: none read until the turn's first compilation.
    earlier_looks: Option<Vec<crate::observation::Observation>>,
    /// What the images of a call may take of its model's input, in tokens, by
    /// the last one compiled: none known before the session's first.
    looks_room: crate::looks::Room,
    /// The files with words of their own the session's model was shown, the newest last:
    /// what an answer may say it took something from.
    looked: Vec<crate::citing::Looked>,
    /// The pages the session's searches of the web found, which it may cite.
    pages: Vec<crate::searching::Seen>,
    /// How many of its results are a worker's that says where in a file something stands.
    said_on: usize,
    /// The files the person gave with the message the turn answers, not looked at yet: read
    /// from it at the turn's first iteration.
    given: Option<Vec<crate::given::ToLook>>,
    /// Whether a picture among them asks for a model that takes one: until none can be had.
    given_seen: bool,
    /// Which of the turn's model calls asked for the calls now running,
    /// counted from 0: what each result's call says, so the calls one answer
    /// made are sent together. Set as an answer's actions are carried out; a
    /// resumed turn's held calls are its last answer's.
    answering: u32,
    /// Which of that answer's calls the loop carries out now, counted from
    /// 0: with the turn and `answering`, the identity of a call it carries
    /// out itself and records nothing of (`crate::observation::loop_call_id`).
    calling: usize,
    /// Each operation a call of the model's was recorded as, with its place among its answer's.
    placed: std::collections::HashMap<OperationId, u32>,
    /// What this turn has already learned, so a repeat is recognisable.
    ///
    /// No-progress signals are all forms of "the same thing happened again",
    /// which needs a memory of what happened before.
    seen_observations: std::collections::BTreeSet<String>,
    last_event: EventId,
    consecutive_refused: u32,
    assistant_message: Option<String>,
    /// The model that answers for this task in place of one that declined, by
    /// its configured name: every call is routed to it.
    instead: Option<String>,
    /// This turn's last refusal, for the words it ends with if it ends so.
    refusal: Option<declined::Refusal>,
    /// The runtime constraints currently binding, rendered into every
    /// compilation. Resolved from `state.active_constraint_ids`.
    constraints: Vec<TaskConstraint>,
    /// The output contract every invocation of this turn requests, when the
    /// task has a `result_schema`.
    output_contract: Option<OutputContract>,
    /// Whether a structured value that validated was recorded this turn. A
    /// schema-bearing turn that finishes without one fails (`MISSING`).
    delivered: bool,
    /// The questions this turn raised and has not yet seen answered, with
    /// the operation each holds: what `turn.waiting` names, and what is
    /// withdrawn if the turn ends instead.
    held: Vec<(oath_core::ids::ApprovalRequestId, OperationId)>,
    /// Joins held until their children and remote tasks end, with what each
    /// waits for.
    held_joins: Vec<(OperationId, crate::agents::JoinTargets)>,
    /// The question this turn asked its parent and waits to have answered: what
    /// `turn.waiting` names.
    awaiting: Option<oath_core::ids::AgentMessageId>,
    /// The state's version just before this answer delivered a value, when
    /// it did: a `task.update` in the same answer proposed against it is not
    /// stale for the delivery alone.
    delivered_from: Option<u64>,
    /// What ambient recall showed this turn, recalled once at its start.
    ambient: Option<Vec<FragmentSource>>,
    /// What proactive recall showed, and the query it answered: recalled
    /// again only when the situation's query changes, so a turn's every step
    /// does not record the same recall.
    recalled: Vec<FragmentSource>,
    recall_query: Option<String>,
    /// The instructions of the profile this agent runs as, read once a
    /// turn: `Some(None)` for a profile with none.
    profile_instructions: Option<Option<FragmentSource>>,
    /// Whether this turn's context was compacted because it did not fit: a
    /// checkpoint covering all before a quarter-length tail, kept for the rest
    /// of the turn, since what did not fit once would not fit again.
    compacted: bool,
    /// The host's notices: for a turn that continues a task its host's
    /// death interrupted, what stopped and what each call came; and for a
    /// fork's first turn, that its folder is as it is now, not as it was at the
    /// cut. In every compilation of the turn, those after a resume included.
    notice: Vec<FragmentSource>,
    /// Whether the loop stopped because its session is paused: what
    /// `turn.waiting` names.
    paused: bool,
    /// `process.wait` calls held until one of their processes ends, with
    /// the processes each names: what `turn.waiting` names, and what is
    /// cancelled if the turn ends instead.
    held_waits: Vec<(OperationId, Vec<oath_core::ids::ProcessId>)>,
    /// The question this turn asked its person and waits to have answered: what
    /// `turn.waiting` names, and what is withdrawn if the turn ends instead.
    asked: Option<oath_core::ids::PersonQuestionId>,
    /// Calls held until their remote MCP server's person signs in, or
    /// consents to more, with the integration each is: each operation
    /// `REQUESTED` and nothing of it sent. The first's integration is what
    /// `turn.waiting` names; each is cancelled if the turn ends instead.
    held_sign_ins: Vec<(OperationId, oath_core::ids::ExtensionId)>,
    /// What the route of the model call whose answer is being acted on is
    /// to an `artifact.view`: whether it takes an image, which the view is
    /// refused by when it does not, and whether it reaches its model on this
    /// host's network, without which an image classed to stay on the host is
    /// refused. None until a call is routed, and a resumed turn reads its last
    /// one's.
    view_route: Option<crate::tools::ViewRoute>,
    /// The reasoning each of the turn's answers left, opaque, oldest first,
    /// for the turn's later calls to its deployment: held here and nowhere
    /// else, never recorded, so a resumed turn starts with none.
    reasoning: Vec<KeptReasoning>,
    /// The folder's project instruction files this turn holds, read at its
    /// start and for each directory its work reaches, each held for the rest
    /// of the turn. A child's turn reads its own the same way, from the
    /// person's folder at its parent's standing: the root's, those of the paths
    /// its delegation offered, and those its own work reaches. Some
    /// for every turn once `TurnRunner::begin_instructions` has run, root or
    /// child; None only before it.
    instructions: Option<crate::instructions::Held>,
    /// What the turn's answers that could not be taken came to, cut off or
    /// empty.
    answers: Answers,
    /// The host's note that the turn has gone half its no-progress bound
    /// without progress, for the next call alone: appended after everything
    /// else, as an answer's note is, and taken when shown.
    reassess: Option<Box<FragmentSource>>,
    /// What the turn's count limits have told its model, and the tool-call
    /// limit once the model asked past it.
    count_limits: CountLimits,
    /// This span's restore point, being taken or taken, for a root turn of
    /// a host that takes them: the gate every operation of the span waits on,
    /// and what the span's end closes.
    span: Option<crate::restore_points::Span>,
    /// The commands that run on after their calls were answered.
    commands: Vec<crate::let_go::Command>,
    /// What its person said to the turn as it worked, in order, each given to its model.
    said: Vec<said::Said>,
    /// What its calls to a provider share, which ends with it, or where it waits.
    conversation: oath_inference::connection::Conversation,
    /// Whether the last of that is not answered yet: what the model next says beside its calls
    /// is said to its person.
    reply_due: bool,
    /// Why the rest of the answer being carried out is not run, where its person spoke since:
    /// what its model is told of each call.
    skips: Option<&'static str>,
    /// Each call it holds until what it waits for has come, as its model made it.
    kept_calls: std::collections::HashMap<OperationId, oath_inference::contract::ToolCall>,
    /// The call that asked its person something, for the answer to go with.
    asked_call: Option<oath_core::context::AnsweredCall>,
    /// The last of its answers that anything can stand after: none before the first.
    last_answer: Option<u32>,
    /// What had arrived of the answer its person's words ended, until it is kept.
    spoken_over: Option<String>,
    /// The limit that answer crossed, where it did.
    crossed: Option<BudgetExhausted>,
}

impl TurnProgress {
    /// The place of the call being carried out among its answer's.
    fn place(&self) -> Option<u32> {
        u32::try_from(self.calling).ok()
    }
}

/// How many continuations an answer cut off at its output limit is given,
/// and how many nudges an empty one is, before a second in a row fails the
/// turn.
///
/// **Provisional**: one continuation is enough for an answer that ran a
/// little long, and no more is spent on one that cannot fit; one nudge,
/// likewise, for a model that gave nothing.
pub const MAX_ANSWER_RETRIES: u32 = 1;

/// The host's words to a model whose last answer was cut off exactly.
pub const CUT_OFF_OBSERVATION: &str = "Your last answer was cut off at the output limit. Its \
     text was kept and marked; none of its tool calls ran. Continue, within the limit: make fewer \
     or smaller calls, or write long content to a file in parts.";

/// The host's words to a model whose last answer was empty exactly.
pub const EMPTY_OBSERVATION: &str = "Your last answer was empty: no text and no tool calls. \
     Answer the person, or say why you cannot.";

/// How many answers in a row may say what the model is doing and do nothing
/// before the next fails the turn.
///
/// **Provisional**: more than an empty answer is given, since a model that says
/// what it is about to do has begun.
pub const MAX_PROGRESS_ALONE: u32 = 3;

/// The host's words to a model whose last answer said what it was doing and did
/// nothing.
pub const PROGRESS_ONLY_OBSERVATION: &str = "Your last answer said what you are doing and held \
     nothing else: no tool call and no answer. Go on: make the call it speaks of, or answer the \
     person.";

/// The host's words to a model whose turn has gone `stalled` iterations
/// without progress, half its bound of `limit`: what progress is here, where
/// the turn stops, and the ways on. Never "try harder" or "a different model":
/// a stuck agent is not rerouted.
#[must_use]
pub fn reassess_observation(stalled: u32, limit: u32) -> String {
    format!(
        "No progress for {stalled} iterations: no call returned anything new and the task \
         state has not changed. At {limit} the turn stops. Reassess before going on: say \
         what is in the way, try another approach, or end the turn and say why."
    )
}

/// What a turn's count limits have told its model, and the tool-call limit
/// once the model asked past it. A turn that reached a limit used to end with
/// nothing from its model: a tool call past the tool-call limit ended it where
/// it was asked for, and the results of the tools the last allowed model call
/// asked for reached no model.
#[derive(Debug, Default)]
struct CountLimits {
    /// The tool-call limit, once the model asked for a call past it: each such
    /// call is refused unrun, and the next model call, where every other limit
    /// admits one, is the turn's last, offered no tools and told why; the turn
    /// then ends on it, stopped by this limit, with its answer.
    reached: Option<BudgetExhausted>,
    /// Whether a model call told one tool call is left was answered.
    one_tool_left_told: bool,
}

/// The host's words to a model whose turn reached its tool-call `limit`, on
/// the call that follows, offered no tools: say where it stopped.
#[must_use]
pub fn tool_limit_observation(limit: u64) -> String {
    format!(
        "This turn's limit of {limit} tool calls is reached: no more tools run in it, and the \
         calls past it were not run. Answer now: say what you did, what you found, and what is \
         left undone."
    )
}

/// The host's words to a model with one tool call left of its turn's `limit`.
#[must_use]
pub fn one_tool_left_observation(limit: u64) -> String {
    format!(
        "One tool call is left of this turn's {limit}: use it for what matters most, or answer."
    )
}

/// The host's words to a model whose call is its turn's last of `limit`.
#[must_use]
pub fn last_model_call_observation(limit: u64) -> String {
    format!(
        "This is the last of this turn's {limit} model calls: a tool you call now still runs, \
         but no model reads its result. Answer now, saying what you did and what is left; if \
         you call a tool, say with it what it does."
    )
}

/// A turn's answers that could not be taken.
#[derive(Debug, Default)]
struct Answers {
    /// Answers cut off in a row, the latest included.
    cut_off: u32,
    /// Empty answers in a row, the latest included.
    empty: u32,
    /// Answers in a row that said what the model was doing and did nothing, the
    /// latest included.
    only_progress: u32,
    /// The host's note for the next call, after the last of its answers:
    /// appended at the end of the compiled input, so the cached prefix is
    /// kept. Boxed: a turn's progress is moved through the deepest frames a
    /// turn polls.
    note: Option<Box<FragmentSource>>,
    /// Why the turn failed, when it was for its answers.
    failure: Option<oath_core::session::AnswerFailure>,
}

/// A task's `result_schema`, stored once per turn so every invocation can
/// cite the exact schema it requested.
#[derive(Debug, Clone)]
struct OutputContract {
    schema: serde_json::Value,
    artifact_id: oath_core::ids::ArtifactId,
    digest: String,
    /// Whether the value carries a verifier's verdict, whose pass must rest
    /// on the checks it reports: a rule of the contract the host sets a
    /// verifier, held in the same validation as its schema.
    verdict: bool,
}

/// What an invocation produced against a requested schema, after the one host
/// validation both mechanisms pass through.
enum Checked {
    /// Nothing to judge.
    Nothing,
    /// A value that satisfied the schema.
    Valid(serde_json::Value),
    /// An output-contract failure, with the raw value or text it concerned.
    Rejected {
        reason: OutputRejectionReason,
        detail: String,
        raw: String,
    },
}

/// Judge what was produced against the contract. Pure: records nothing.
fn check(contract: &OutputContract, produced: Produced) -> Checked {
    match produced {
        Produced::Nothing => Checked::Nothing,
        Produced::NotParseable { text, detail } => Checked::Rejected {
            reason: OutputRejectionReason::NotParseable,
            detail,
            raw: text,
        },
        Produced::Value(value) => {
            match JsonSchemaValidator::new().validate(&contract.schema, &value) {
                Ok(()) if contract.verdict && !verdict_rests_on_its_checks(&value) => {
                    Checked::Rejected {
                        reason: OutputRejectionReason::ValueRejected,
                        detail: "/details: a PASS rests on at least one check that PASSED and \
                                 none that FAILED; give the checks that show it, or a FAIL"
                            .to_owned(),
                        raw: value.to_string(),
                    }
                }
                Ok(()) => Checked::Valid(value),
                Err(ValidationError::InvalidSchema { detail }) => Checked::Rejected {
                    reason: OutputRejectionReason::SchemaInvalid,
                    detail,
                    raw: value.to_string(),
                },
                Err(ValidationError::ValueRejected {
                    detail,
                    instance_path,
                }) => Checked::Rejected {
                    reason: OutputRejectionReason::ValueRejected,
                    detail: format!("{instance_path}: {detail}"),
                    raw: value.to_string(),
                },
                Err(other) => Checked::Rejected {
                    reason: OutputRejectionReason::ValueRejected,
                    detail: other.to_string(),
                    raw: value.to_string(),
                },
            }
        }
    }
}

/// Whether a verifier's value, its schema already satisfied, gives a verdict
/// its checks support. Details that do not read as a verdict support none.
fn verdict_rests_on_its_checks(value: &serde_json::Value) -> bool {
    value
        .get("details")
        .and_then(|details| {
            serde_json::from_value::<oath_core::workspace::VerifierDetails>(details.clone()).ok()
        })
        .is_some_and(|details| details.rests_on_its_checks())
}

/// What an invocation produced against a requested schema, before validation.
enum Produced {
    /// No structured value: none was requested, or the answer was not the
    /// one that ends the turn on a fallback route.
    Nothing,
    /// A value, by the route's mechanism.
    Value(serde_json::Value),
    /// A fallback route's turn-ending answer held no value the parser accepts.
    NotParseable { text: String, detail: String },
}

impl<'a> TurnRunner<'a> {
    /// Run one continuation to a stop.
    ///
    /// # Errors
    ///
    /// Returns [`RuntimeError`] only for host failures — a ledger that will not
    /// commit, a task that has vanished. A model failure, a refused tool, or an
    /// exhausted budget is a [`TurnOutcome`], not an error: the turn happened,
    /// and its record is the answer.
    pub(crate) async fn run(
        &self,
        handle: &SessionHandle,
        task: Task,
        state: TaskState,
        instruction: &str,
        trigger_event: EventId,
    ) -> RuntimeResult<TurnOutcome> {
        // Boxed, as what it holds is polled deep in a debug build's two-megabyte stack.
        let work = Box::pin(self.run_through(handle, task, state, instruction, trigger_event));
        self.commands.beside(work).await
    }

    /// [`Self::run`], its commands run beside it.
    async fn run_through(
        &self,
        handle: &SessionHandle,
        task: Task,
        state: TaskState,
        instruction: &str,
        trigger_event: EventId,
    ) -> RuntimeResult<TurnOutcome> {
        // Below the floor a new turn is refused before anything of it is
        // recorded.
        self.disk_floor
            .check(self.writer.database().path())
            .map_err(RuntimeError::Refused)?;
        let turn_id: TurnId = self.writer.ids().next();
        let mut budget = TurnBudget::new(self.limits);
        // A root turn's own allocation, inserted before the turn that names
        // it, in the commit of its `turn.started`: what it runs within from
        // here to its end, whatever a reload or a restart changes in the host's
        // limits.
        let allocation = self.admitting.map(|admitting| oath_core::budget::Budget {
            id: self.writer.ids().next(),
            owner: oath_core::budget::BudgetOwner::Turn(turn_id),
            parent_budget_id: admitting.parent_budget_id,
            limits: self.limits.turn_budget(),
            max_no_progress_iterations: self.limits.max_no_progress_iterations,
            created_at: self.clock.now(),
        });
        let intent = self.admitting.map(|admitting| admitting.intent);
        let budget_id = allocation.as_ref().map(|allocation| allocation.id);

        let started_event = (
            NewEvent::builder(
                StreamRef::turn(turn_id),
                self.clock.now(),
                DomainEvent::TurnStarted(oath_core::event::TurnStarted {
                    turn_id,
                    trigger_event_id: trigger_event,
                    intent,
                    budget_id,
                }),
            )
            .principal(handle.principal_id)
            .session(handle.session_id)
            .task(task.id)
            .agent(handle.agent_id)
            .workspace(handle.workspace_id)
            .caused_by(trigger_event)
            .build(),
            allocation
                .map(|allocation| StateMutation::InsertBudget(Box::new(allocation)))
                .into_iter()
                .chain([StateMutation::InsertTurn(Box::new(Turn {
                    // Every turn names the agent whose loop it is, the root's
                    // included.
                    agent_id: Some(handle.agent_id),
                    id: turn_id,
                    session_id: handle.session_id,
                    task_id: Some(task.id),
                    root_agent_id: handle.root_agent_id,
                    status: TurnStatus::Running,
                    trigger_event_id: trigger_event,
                    intent,
                    budget_id,
                    started_at: self.clock.now(),
                    completed_at: None,
                }))])
                .collect(),
        );
        let mut batch = vec![started_event];
        // A child's first turn is when it starts: recorded with the turn's own
        // start, and the instance moves to `RUNNING`.
        if self.starts_agent {
            batch.push((
                NewEvent::builder(
                    StreamRef::agent(handle.agent_id),
                    self.clock.now(),
                    DomainEvent::AgentStarted(oath_core::event::AgentStarted {
                        agent_id: handle.agent_id,
                        turn_id,
                    }),
                )
                .principal(handle.principal_id)
                .session(handle.session_id)
                .turn(turn_id)
                .task(task.id)
                .agent(handle.agent_id)
                .caused_by(trigger_event)
                .build(),
                vec![StateMutation::SetAgentStatus {
                    agent_id: handle.agent_id,
                    status: oath_core::agent::AgentStatus::Running,
                }],
            ));
        }
        let started = self.writer.commit_all(batch)?.remove(0);
        // A root turn's wall-time limit is its running time from here; a
        // child's is its timer's.
        if handle.agent_id == handle.root_agent_id {
            budget = budget.with_running(0, started.recorded_at);
        }
        // The span's restore point, taken on a thread of its own beside the
        // turn's first compilation and model call, which write nothing.
        let span = self.open_span(
            handle,
            turn_id,
            task.id,
            oath_core::restore::RestorePointReason::TurnStarted,
            started.id,
            false,
        );

        let mut progress = TurnProgress {
            task,
            state,
            observations: Vec::new(),
            results: Vec::new(),
            earlier_looks: None,
            looks_room: crate::looks::Room::default(),
            looked: Vec::new(),
            pages: Vec::new(),
            said_on: 0,
            given: None,
            given_seen: true,
            answering: 0,
            calling: 0,
            placed: std::collections::HashMap::new(),
            seen_observations: std::collections::BTreeSet::new(),
            last_event: started.id,
            consecutive_refused: 0,
            assistant_message: None,
            instead: None,
            refusal: None,
            cached: None,
            long_prompt: false,
            constraints: Vec::new(),
            output_contract: None,
            delivered: false,
            held: Vec::new(),
            held_joins: Vec::new(),
            awaiting: None,
            delivered_from: None,
            ambient: None,
            recalled: Vec::new(),
            recall_query: None,
            profile_instructions: None,
            compacted: false,
            notice: Vec::new(),
            paused: false,
            held_waits: Vec::new(),
            asked: None,
            held_sign_ins: Vec::new(),
            view_route: None,
            reasoning: Vec::new(),
            instructions: None,
            answers: Answers::default(),
            reassess: None,
            count_limits: CountLimits::default(),
            span,
            commands: Vec::new(),
            said: Vec::new(),
            conversation: oath_inference::connection::Conversation::default(),
            reply_due: false,
            skips: None,
            kept_calls: std::collections::HashMap::new(),
            asked_call: None,
            last_answer: None,
            spoken_over: None,
            crossed: None,
        };
        progress.instead = self.answers_instead(handle, &progress.task);
        progress.output_contract = self.output_contract(handle, &progress.task)?;
        progress.notice = self.notices(handle, turn_id, &progress.task)?;
        // The folder's instruction files, read once as the root turn begins
        // and held for it.
        progress.instructions = self.begin_instructions(handle, &progress.task);

        // "The runtime should prefer deterministic updates where semantics are
        // obvious." A turn beginning work on a task is that case, and leaving the
        // task in `CREATED` until a model happens to call `task.update` would make
        // the durable record say work never started. This is a host update, not a
        // proposal — it moves execution state and touches no contract field.
        if !progress.state.status.is_terminal() && progress.state.status != TaskStatus::Running {
            self.set_task_running(handle, turn_id, &mut progress)?;
        }
        // A person may have denied something between turns.
        self.activate_recorded_constraints(handle, turn_id, &mut progress)?;

        self.work_until_over(
            handle,
            turn_id,
            &mut progress,
            instruction,
            &mut budget,
            None,
        )
        .await
    }

    /// [`Self::finish`], then the span's restore point closed by a scan
    /// right after the turn's `turn.waiting` or `turn.completed`; one whose end
    /// was not committed is left open, for the next start to close.
    async fn finish_closing(
        &self,
        handle: &SessionHandle,
        turn_id: TurnId,
        progress: &mut TurnProgress,
        budget: &TurnBudget,
        stop: Result<LoopOutcome, StopReason>,
    ) -> RuntimeResult<Option<TurnOutcome>> {
        let mut ended = None;
        let finished = self.finish(handle, turn_id, progress, budget, stop, &mut ended);
        // Said something as it answered, it is not over: its span goes on.
        if matches!(
            &finished,
            Err(RuntimeError::Store(oath_store::StoreError::Unheard(_)))
        ) {
            return Ok(None);
        }
        let span = progress.span.take();
        self.close_span(turn_id, span, ended).await;
        finished.map(Some)
    }

    /// Work on `turn_id` until it ends or waits: `stop`, where it has stopped already, and else
    /// what the loop comes to, gone on with each time its person says something as it ends.
    #[allow(clippy::too_many_arguments)]
    async fn work_until_over(
        &self,
        handle: &SessionHandle,
        turn_id: TurnId,
        progress: &mut TurnProgress,
        instruction: &str,
        budget: &mut TurnBudget,
        mut stop: Option<Result<LoopOutcome, StopReason>>,
    ) -> RuntimeResult<TurnOutcome> {
        loop {
            let came = match stop.take() {
                Some(stop) => stop,
                None => {
                    self.iterate(handle, turn_id, progress, instruction, budget)
                        .await
                }
            };
            // A turn that would wait goes on beside its commands once what it
            // waits for has come.
            let Some(came) = self
                .settle_commands(handle, turn_id, progress, budget, came)
                .await
            else {
                continue;
            };
            if let Some(outcome) = self
                .finish_closing(handle, turn_id, progress, budget, came)
                .await?
            {
                return Ok(outcome);
            }
        }
    }

    /// Begin taking this span's restore point, for a root turn of a host
    /// that takes them: a child's turn, and one whose workspace is not its
    /// session's root, takes none.
    fn open_span(
        &self,
        handle: &SessionHandle,
        turn_id: TurnId,
        task_id: oath_core::ids::TaskId,
        reason: oath_core::restore::RestorePointReason,
        caused_by: EventId,
        resumed: bool,
    ) -> Option<crate::restore_points::Span> {
        let restore = self.restore.as_ref()?;
        if handle.agent_id != handle.root_agent_id {
            return None;
        }
        // The checkpoint before the turn, which only its first span's
        // runner carries: a resumption's carries none.
        let checkpoint_id = restore.checkpoint_id;
        let taking = restore.points.taking(
            handle.session_id,
            handle.principal_id,
            handle.workspace_id,
            crate::restore_points::SpanOf::Turn {
                turn_id,
                reason,
                checkpoint_id,
                task_id: Some(task_id),
                agent_id: handle.agent_id,
            },
            Some(caused_by),
            resumed,
        );
        Some(restore.points.open(taking))
    }

    /// The gate: wait until this span's restore point is taken, or recorded
    /// with nothing, before anything of an operation starts.
    async fn restore_gate(&self, progress: &mut TurnProgress) {
        if let Some(span) = progress.span.as_mut() {
            span.taken().await;
        }
    }

    /// Close `span`'s restore point once the turn's end, `ended`, is
    /// committed: `WAITED` for a turn that waits, `ENDED` for one that
    /// ended. A turn whose end was not committed leaves it open, its
    /// taking waited for, for the next start to close `RECOVERY`.
    async fn close_span(
        &self,
        turn_id: TurnId,
        span: Option<crate::restore_points::Span>,
        ended: Option<EventId>,
    ) {
        let (Some(mut span), Some(restore)) = (span, self.restore.as_ref()) else {
            return;
        };
        let status = self
            .writer
            .database()
            .reader()
            .and_then(|reader| oath_store::repository::session::get_turn(&reader, turn_id))
            .ok()
            .flatten()
            .map(|turn| turn.status);
        let Some(ended) = ended else {
            span.taken().await;
            return;
        };
        let closed_by = if status == Some(TurnStatus::Waiting) {
            oath_core::restore::RestorePointClosedBy::Waited
        } else {
            oath_core::restore::RestorePointClosedBy::Ended
        };
        let closing = restore.points.closing(closed_by, Some(ended));
        restore.points.close(span, closing).await;
    }

    /// Record why the loop stopped, and report it.
    fn finish(
        &self,
        handle: &SessionHandle,
        turn_id: TurnId,
        progress: &mut TurnProgress,
        budget: &TurnBudget,
        stop: Result<LoopOutcome, StopReason>,
        ended: &mut Option<EventId>,
    ) -> RuntimeResult<TurnOutcome> {
        let mut provider_attempts = Vec::new();
        let bound = match &stop {
            Err(StopReason::Budget(exhausted)) => exhausted.turn_bound(),
            _ => None,
        };
        let (outcome, failure) = match stop {
            Ok(outcome) => (outcome, None),
            Err(StopReason::Budget(exhausted)) => (
                exhausted.outcome(),
                Some(
                    if self.limits_from_settings && handle.agent_id == handle.root_agent_id {
                        exhausted.for_person_as(
                            self.intent
                                .unwrap_or(oath_core::session::TurnIntent::Interactive),
                            &self.watched,
                            self.admitting.is_none_or(|admitting| admitting.declared),
                        )
                    } else {
                        exhausted.to_string()
                    },
                ),
            ),
            Err(StopReason::PolicyBlocked(detail)) => (LoopOutcome::PolicyBlocked, Some(detail)),
            Err(StopReason::Failed(detail)) => (LoopOutcome::Failed, Some(detail)),
            Err(StopReason::Provider { detail, attempts }) => {
                provider_attempts = attempts;
                (LoopOutcome::Failed, Some(detail))
            }
            Err(StopReason::Host(error)) => return Err(error),
        };

        // Cancelled while it held a call: the cancellation wins, and the
        // question is withdrawn below rather than left waiting. A host's stop
        // is not a cancel: a turn about to wait waits, and one the stop ended
        // is `INTERRUPTED`, continued as a host's death leaves one.
        let interrupted = self.cancellation.is_interrupted();
        let outcome = match outcome {
            LoopOutcome::Waiting if !interrupted && self.cancellation.is_cancelled() => {
                LoopOutcome::Cancelled
            }
            LoopOutcome::Cancelled if interrupted => LoopOutcome::Interrupted,
            other => other,
        };
        let (failure, stopped_at) = if outcome == LoopOutcome::Interrupted {
            (
                Some("its host was stopped while it ran".to_owned()),
                Some(self.clock.now()),
            )
        } else {
            (failure, None)
        };
        // One that failed first after a change of its person's settings says so, whatever
        // else it says cut to leave room for it.
        let failure = failure.map(|said| {
            let after = (matches!(
                outcome,
                LoopOutcome::Failed | LoopOutcome::BudgetExhausted | LoopOutcome::PolicyBlocked
            ) && !self.catalog.is_childs())
            .then(|| crate::proposals::failed_after(self.writer.database(), turn_id))
            .flatten();
            let Some(after) = after else { return said };
            let room = oath_core::session::TurnEnding::DETAIL_CHARS
                .saturating_sub(after.chars().count() + 2);
            let said: String = said.chars().take(room).collect();
            format!("{said}; {after}")
        });
        // The ending's words: the loop's, or for a cancel and a refusal,
        // which gave none, their own. The outcome's `failure` is not given
        // them: a refusal is no failure.
        let ending_words = failure.clone().or_else(|| {
            progress
                .refusal
                .as_ref()
                .filter(|_| outcome == LoopOutcome::Refused)
                .map(declined::Refusal::detail)
                .or_else(|| unexplained(outcome))
        });
        let status = outcome.turn_status();
        let waiting_on: Vec<_> = progress
            .held
            .iter()
            .map(|(approval, _)| *approval)
            .collect();
        let waited = progress.held_joins.iter().fold(
            crate::agents::JoinTargets::default(),
            |all, (_, targets)| all.union(targets),
        );
        let waiting_on_agents = waited.agents.clone();
        // Every process a held wait names, each once.
        let mut waiting_on_processes: Vec<oath_core::ids::ProcessId> = Vec::new();
        for (_, process_ids) in &progress.held_waits {
            for process_id in process_ids {
                if !waiting_on_processes.contains(process_id) {
                    waiting_on_processes.push(*process_id);
                }
            }
        }
        if outcome == LoopOutcome::Waiting {
            // Not an ending: `turn.waiting` names what the turn waits for, and
            // `turn.completed` waits for the real end.
            let waited = self.commit(
                NewEvent::builder(
                    StreamRef::turn(turn_id),
                    self.clock.now(),
                    DomainEvent::TurnWaiting(oath_core::event::TurnWaiting {
                        // The first call held for its person's sign-in; one
                        // to another integration is held again, if it still
                        // needs one, when this wait is over.
                        integration_id: progress.held_sign_ins.first().map(|(_, id)| *id),
                        paused: progress.paused,
                        process_ids: waiting_on_processes.clone(),
                        question_id: progress.asked,
                        message_id: progress.awaiting,
                        agent_ids: waiting_on_agents.clone(),
                        remote_task_ids: waited.remote.clone(),
                        program_task_ids: waited.programs.clone(),
                        turn_id,
                        approval_ids: waiting_on.clone(),
                    }),
                )
                .principal(handle.principal_id)
                .session(handle.session_id)
                .task(progress.task.id)
                .agent(handle.agent_id)
                .caused_by(progress.last_event),
                vec![StateMutation::WaitTurn { turn_id }],
            )?;
            // The span ends here.
            *ended = Some(waited.id);
            if !progress.held_sign_ins.is_empty() {
                // The wait on a sign-in is committed, its held calls still
                // `REQUESTED` and nothing of them sent.
                oath_core::failpoint!("sign_in.waiting");
            }
        } else {
            self.withdraw_held(handle, turn_id, progress)?;
            // A turn that ends without joining a child it delegated, cancelled,
            // out of budget or failed, takes the child with it: one admitted
            // and never run would otherwise outlive the turn that wanted it.
            self.cancel_unrun_children(handle)?;
            let completed = self.commit(
                NewEvent::builder(
                    StreamRef::turn(turn_id),
                    self.clock.now(),
                    DomainEvent::TurnCompleted(turn_completed(
                        turn_id,
                        outcome,
                        ending_words.as_deref(),
                        Whence {
                            attempts: provider_attempts,
                            host_last_alive_at: stopped_at,
                            bound: bound.filter(|_| outcome == LoopOutcome::BudgetExhausted),
                        },
                        // What it used, summed over every invocation of
                        // every run of its loop.
                        crate::usage::of_turn_in(self.writer.database(), turn_id),
                    )),
                )
                .principal(handle.principal_id)
                .session(handle.session_id)
                .task(progress.task.id)
                .agent(handle.agent_id)
                .caused_by(progress.last_event),
                std::iter::once(StateMutation::CompleteTurn { turn_id, status })
                    // One that answered ends only having heard everything said to it.
                    .chain(
                        matches!(
                            outcome,
                            LoopOutcome::TurnComplete | LoopOutcome::TaskComplete
                        )
                        .then_some(StateMutation::RequireHeard { turn_id }),
                    )
                    .collect(),
            )?;
            // The span ends here.
            *ended = Some(completed.id);
            // The grants a task bounded end with it, not at the next start.
            if progress.state.status.is_terminal() {
                crate::grant_sweep::sweep_session(
                    self.writer.database(),
                    self.writer,
                    self.clock,
                    handle.session_id,
                    Some(completed.id),
                )?;
            }
            // And its lease: a task that has ended holds no route.
            if progress.state.status.is_terminal() {
                crate::leases::end_for_task(
                    self.writer.database(),
                    self.writer,
                    self.clock.now(),
                    &crate::leases::Holder {
                        principal_id: Some(handle.principal_id),
                        session_id: handle.session_id,
                        agent_id: Some(handle.agent_id),
                        task_id: Some(progress.task.id),
                        workload: self.routing_role(handle, &progress.task)?.workload,
                    },
                    Some(completed.id),
                )?;
            }
            // A task that has ended takes its agent's notes with it; a child's
            // are expired again, harmlessly, when the host ends it, which
            // covers a child whose task did not end here.
            if progress.state.status.is_terminal() {
                crate::working_memory::expire_all(
                    self.writer.database(),
                    self.writer,
                    self.artifacts.as_ref(),
                    self.clock.now(),
                    None,
                    crate::working_memory::NoteOwner {
                        principal_id: handle.principal_id,
                        session_id: handle.session_id,
                        agent_id: handle.agent_id,
                        task_id: progress.task.id,
                    },
                )?;
            }
        }

        Ok(TurnOutcome {
            turn_id,
            outcome,
            status,
            assistant_message: progress.assistant_message.clone(),
            failure,
            model_calls: budget.spend().model_calls,
            tool_calls: budget.spend().tool_calls,
            task_status: progress.state.status,
            waiting_on: if outcome == LoopOutcome::Waiting {
                waiting_on
            } else {
                Vec::new()
            },
            waiting_on_agents: if outcome == LoopOutcome::Waiting {
                waiting_on_agents
            } else {
                Vec::new()
            },
            waiting_on_remote: if outcome == LoopOutcome::Waiting {
                waited.remote
            } else {
                Vec::new()
            },
            waiting_on_programs: if outcome == LoopOutcome::Waiting {
                waited.programs
            } else {
                Vec::new()
            },
            paused: outcome == LoopOutcome::Waiting && progress.paused,
            waiting_on_processes: if outcome == LoopOutcome::Waiting {
                waiting_on_processes
            } else {
                Vec::new()
            },
            waiting_on_question: progress.asked.filter(|_| outcome == LoopOutcome::Waiting),
            waiting_on_sign_in: progress
                .held_sign_ins
                .first()
                .map(|(_, id)| *id)
                .filter(|_| outcome == LoopOutcome::Waiting),
            answer_failure: progress
                .answers
                .failure
                .filter(|_| outcome == LoopOutcome::Failed),
        })
    }

    /// The files a child's contract offers it, as P3 fragments read through
    /// its own authority from its own view: what it could not read is offered as a
    /// pointer saying why. Nothing for the root, whose contract offers none.
    async fn offered_files(&self, handle: &SessionHandle, task: &Task) -> Vec<FragmentSource> {
        if handle.agent_id == handle.root_agent_id {
            return Vec::new();
        }
        let context = CapabilityContext {
            principal_id: handle.principal_id,
            agent_id: handle.agent_id,
            task_id: task.id,
            session_id: handle.session_id,
            workspace_id: handle.workspace_id,
            operation: None,
        };
        let mut fragments = Vec::new();
        for path in &task.context_spec.files {
            // One that is no text is looked at instead, and its look says what it is.
            if oath_core::look::by_ending(path).is_some() {
                continue;
            }
            let text = match self.catalog.read_offered(&context, path).await {
                Ok(content) => {
                    let mut text = format!("offered file {path}:\n");
                    for line in &content.lines {
                        text.push_str(&format!("{:>5}  {}\n", line.number, line.text));
                    }
                    if content.truncated {
                        text.push_str(&format!(
                            "(more of its {} lines with inspect.file)\n",
                            content.total_lines
                        ));
                    }
                    text
                }
                Err(error) => format!("offered file {path}: not read for you ({error})"),
            };
            fragments.push(
                FragmentSource::full(
                    oath_core::context::FragmentKind::Code,
                    oath_core::context::SemanticRole::ToolObservation,
                    oath_core::context::ContextAuthority::ExternalEvidence,
                    oath_core::context::ContextPriority::WorkingSet,
                    format!("offered:{path}"),
                    text,
                )
                .with_rendering(
                    oath_core::context::Fidelity::Pointer,
                    format!("offered file {path}; read it with inspect.file"),
                ),
            );
        }
        // A change set it is handed: its file list and its diff, as primary
        // evidence, never what its maker concluded.
        let mut shown = std::collections::BTreeSet::new();
        for changeset_id in task.context_spec.changesets() {
            if shown.insert(changeset_id) {
                fragments.push(self.handed_changeset(changeset_id));
            }
        }
        // A result it is handed, as much of it as its sibling reasoning allows:
        // at `HIDDEN` its child's `exec` outputs and the change sets it made;
        // at `SUMMARY` its summary as well; at `FULL` the whole result.
        for result_id in task.context_spec.results() {
            fragments.extend(self.handed_result(
                handle,
                result_id,
                task.context_spec.sibling_reasoning,
                &mut shown,
            ));
        }
        fragments
    }

    /// The most `exec` outputs of one handed-on result shown. **Provisional**:
    /// the last eight a sibling ran show what it ran without one sibling's
    /// long session crowding out the rest; each is a tool's observation,
    /// already bounded as every observation is.
    const HANDED_EXEC_OUTPUTS: usize = 8;

    /// One handed-on result as fragments.
    fn handed_result(
        &self,
        handle: &SessionHandle,
        result_id: oath_core::ids::AgentResultId,
        reasoning: oath_core::task::SiblingReasoning,
        shown: &mut std::collections::BTreeSet<oath_core::ids::ChangeSetId>,
    ) -> Vec<FragmentSource> {
        use oath_core::context::{
            ContextAuthority, ContextPriority, Fidelity, FragmentKind, SemanticRole,
        };
        use oath_core::task::SiblingReasoning;
        let Some(result) = self.writer.database().reader().ok().and_then(|reader| {
            oath_store::repository::agent::get_result(&reader, result_id)
                .ok()
                .flatten()
        }) else {
            let missing = format!("result {result_id} could not be read");
            return vec![FragmentSource::full(
                FragmentKind::ArtifactGist,
                SemanticRole::ToolObservation,
                ContextAuthority::ExternalEvidence,
                ContextPriority::WorkingSet,
                format!("handed:{result_id}"),
                missing,
            )];
        };
        let mut fragments = Vec::new();

        // Primary evidence: what the sibling's commands printed, as the host
        // recorded it, and never what it concluded.
        let events = self
            .events
            .read(&oath_store::EventQuery::for_session(handle.session_id))
            .unwrap_or_default();
        let execs: Vec<oath_core::ids::OperationId> = events
            .iter()
            .filter_map(|e| match &e.payload {
                DomainEvent::ToolCallRequested(r)
                    if r.tool_name == "exec"
                        && result.agent_id.is_some()
                        && e.agent_id == result.agent_id =>
                {
                    Some(r.operation_id)
                }
                _ => None,
            })
            .collect();
        let outputs: Vec<(oath_core::ids::OperationId, String)> = events
            .iter()
            .filter_map(|e| match &e.payload {
                DomainEvent::OperationCompleted(c) if execs.contains(&c.operation_id) => {
                    let text = match &c.observation {
                        oath_core::event::ContentRef::Inline { text, .. } => text.clone(),
                        oath_core::event::ContentRef::Artifact { artifact_id, .. } => self
                            .artifacts
                            .get(*artifact_id)
                            .map(|bytes| String::from_utf8_lossy(&bytes).into_owned())
                            .unwrap_or_default(),
                    };
                    Some((c.operation_id, text))
                }
                _ => None,
            })
            .collect();
        let skip = outputs.len().saturating_sub(Self::HANDED_EXEC_OUTPUTS);
        for (operation_id, text) in outputs.into_iter().skip(skip) {
            fragments.push(
                FragmentSource::full(
                    FragmentKind::ArtifactGist,
                    SemanticRole::ToolObservation,
                    ContextAuthority::ExternalEvidence,
                    ContextPriority::WorkingSet,
                    format!("handed:{result_id}:{operation_id}"),
                    format!(
                        "what a command {} ran printed (operation {operation_id}):\n{text}",
                        crate::agents::source_of(&result)
                    ),
                )
                .with_rendering(
                    Fidelity::Pointer,
                    format!(
                        "{} ran a command (operation {operation_id})",
                        crate::agents::source_of(&result)
                    ),
                ),
            );
        }
        for changeset_id in &result.changesets {
            if shown.insert(*changeset_id) {
                fragments.push(self.handed_changeset(*changeset_id));
            }
        }

        // Its conclusions, as far as the policy allows: never to a verifier.
        let conclusions = match reasoning {
            SiblingReasoning::Hidden => None,
            SiblingReasoning::Summary => Some(format!(
                "{} reported, {}: {}",
                crate::agents::source_of(&result),
                crate::agents::standing_of(&result),
                result.summary
            )),
            SiblingReasoning::Full => {
                let mut text = format!(
                    "{} reported, {}: {}\n",
                    crate::agents::source_of(&result),
                    crate::agents::standing_of(&result),
                    result.summary
                );
                for finding in &result.findings {
                    text.push_str(&format!(
                        "  - {}: {}\n",
                        serde_json::to_value(finding.epistemic_type)
                            .ok()
                            .and_then(|v| v.as_str().map(str::to_owned))
                            .unwrap_or_default(),
                        finding.claim
                    ));
                }
                for open in &result.unresolved {
                    text.push_str(&format!("  unresolved: {open}\n"));
                }
                text.push_str(&format!(
                    "  whole result: artifact {}\n",
                    result.artifact_id
                ));
                Some(text)
            }
        };
        if let Some(text) = conclusions {
            fragments.push(
                FragmentSource::full(
                    FragmentKind::AgentResult,
                    SemanticRole::AgentResult,
                    ContextAuthority::ExternalEvidence,
                    ContextPriority::WorkingSet,
                    format!("handed:{result_id}:result"),
                    text,
                )
                .with_rendering(
                    Fidelity::Pointer,
                    format!(
                        "{}'s result is artifact {}",
                        crate::agents::source_of(&result),
                        result.artifact_id
                    ),
                ),
            );
        }
        fragments
    }

    /// The most of a handed-on change set's diff shown inline. **Provisional**:
    /// 16 KiB shows a modest change whole; a larger one is shown up to here and
    /// read in full with `artifact.read`, as any artifact is.
    const HANDED_DIFF_BYTES: usize = 16 * 1024;

    /// One handed-on change set as a fragment: `ARTIFACT_GIST`, in the role of
    /// a tool's observation, as external evidence, at `POINTER` under pressure.
    fn handed_changeset(&self, changeset_id: oath_core::ids::ChangeSetId) -> FragmentSource {
        let changeset = self.writer.database().reader().ok().and_then(|reader| {
            oath_store::repository::changeset::get(&reader, changeset_id)
                .ok()
                .flatten()
        });
        let (text, pointer) = match changeset {
            Some(changeset) => {
                let mut text = format!(
                    "change set {changeset_id}, {} file(s):\n",
                    changeset.file_changes.len()
                );
                for change in &changeset.file_changes {
                    let kind = serde_json::to_value(change.kind)
                        .ok()
                        .and_then(|v| v.as_str().map(str::to_owned))
                        .unwrap_or_default();
                    text.push_str(&format!("  {kind} {}\n", change.path));
                }
                if !changeset.excluded_paths.is_empty() {
                    text.push_str(&format!(
                        "  ({} path(s) Git ignores were left out)\n",
                        changeset.excluded_paths.len()
                    ));
                }
                let diff = self
                    .artifacts
                    .get(changeset.diff_artifact_id)
                    .map(|bytes| String::from_utf8_lossy(&bytes).into_owned())
                    .unwrap_or_default();
                if diff.len() > Self::HANDED_DIFF_BYTES {
                    let cut = (0..=Self::HANDED_DIFF_BYTES)
                        .rev()
                        .find(|i| diff.is_char_boundary(*i))
                        .unwrap_or(0);
                    text.push_str(&format!(
                        "diff (the first {cut} bytes; all of it is artifact {}):\n{}\n",
                        changeset.diff_artifact_id,
                        &diff[..cut]
                    ));
                } else {
                    text.push_str(&format!("diff:\n{diff}\n"));
                }
                let pointer = format!(
                    "change set {changeset_id}: {} file(s); its diff is artifact {}, read it with \
                     artifact.read",
                    changeset.file_changes.len(),
                    changeset.diff_artifact_id
                );
                (text, pointer)
            }
            None => {
                let missing = format!("change set {changeset_id} could not be read");
                (missing.clone(), missing)
            }
        };
        FragmentSource::full(
            oath_core::context::FragmentKind::ArtifactGist,
            oath_core::context::SemanticRole::ToolObservation,
            oath_core::context::ContextAuthority::ExternalEvidence,
            oath_core::context::ContextPriority::WorkingSet,
            format!("handed:{changeset_id}"),
            text,
        )
        .with_rendering(oath_core::context::Fidelity::Pointer, pointer)
    }

    /// End `CANCELLED` each child of this turn's agent that was admitted
    /// and never run. A child that is running or waiting has a turn of its
    /// own, and ends through it.
    fn cancel_unrun_children(&self, handle: &SessionHandle) -> RuntimeResult<()> {
        let Some(host) = self.catalog.agent_host() else {
            return Ok(());
        };
        let reader = self.writer.database().reader()?;
        let unrun: Vec<oath_core::ids::AgentId> =
            oath_store::repository::agent::list_children(&reader, handle.agent_id)?
                .into_iter()
                .filter(|child| child.status == oath_core::agent::AgentStatus::Admitted)
                .map(|child| child.id)
                .collect();
        drop(reader);
        for child in unrun {
            host.end_child(child, crate::agents::ChildEnd::Cancelled, None)?;
        }
        Ok(())
    }

    /// The children of this turn's agent still running, if any, which the
    /// loop joins before it ends. Pass the pause gate, if this is a child's
    /// turn: a step boundary, where a paused child parks until its parent joins
    /// again.
    async fn pass_gate(&self) {
        if let Some(gate) = self.pause {
            gate.pass(&self.cancellation).await;
        }
    }

    /// Whether this turn's session is `PAUSED`, read from the store each time
    /// the loop would start a model call, so a pause from any client reaches a
    /// turn already running.
    fn session_paused(&self, handle: &SessionHandle) -> Result<bool, StopReason> {
        Ok(oath_store::repository::session::get(
            &self.writer.database().reader()?,
            handle.session_id,
        )?
        .is_some_and(|session| session.status == oath_core::session::SessionStatus::Paused))
    }

    /// The caller's children still running, the remote tasks it still follows
    /// and the agent programs at work for it, and the programs whose results it
    /// has not read: what the host's own join at a turn's end waits for and
    /// shows. A child runs only while its parent waits, so its result is read;
    /// a program works beside it and may end unseen.
    fn running_children(
        &self,
        handle: &SessionHandle,
    ) -> Result<Option<crate::agents::JoinTargets>, StopReason> {
        let Some(host) = self.catalog.agent_host() else {
            return Ok(None);
        };
        let running = host
            .join_targets(handle.agent_id, &[], &[], &[])
            .map_err(|e| StopReason::Failed(e.to_string()))?;
        Ok((!running.is_empty()).then_some(running))
    }

    /// Withdraw every question this turn still waits on, and record the call
    /// each held as cancelled: the turn is ending without them. No question
    /// outlives the turn that asked it. Revoke what a held call's own answer
    /// minted for it once, if the call is settled without spending it: refused
    /// before it was authorized, denied, unanswered, or ended with its turn. A
    /// one-use grant is for the request it was raised for, and one left behind
    /// would authorize the next call that asks for the same capability over the
    /// same resource, a publish of another change set among them. A grant for
    /// the session, which the person chose, is kept.
    fn revoke_unspent_answer(
        &self,
        handle: &SessionHandle,
        progress: &mut TurnProgress,
        approval_id: oath_core::ids::ApprovalRequestId,
    ) -> RuntimeResult<()> {
        use oath_core::capability::{GrantIssuer, GrantLifetime, GrantSubject};
        let unspent: Vec<_> = oath_store::repository::grant::list_active_for_subject(
            &self.writer.database().reader()?,
            GrantSubject::Agent(handle.agent_id),
        )?
        .into_iter()
        .filter(|grant| {
            grant.lifetime == GrantLifetime::OneUse
                && grant.issued_by == GrantIssuer::Approval { approval_id }
        })
        .collect();
        for grant in unspent {
            progress.last_event = self
                .commit(
                    NewEvent::builder(
                        StreamRef::capability(grant.id),
                        self.clock.now(),
                        DomainEvent::CapabilityGrantRevoked(
                            oath_core::event::CapabilityGrantRevoked {
                                grant_id: grant.id,
                                reason: "the call it was answered for did not spend it".to_owned(),
                            },
                        ),
                    )
                    .principal(handle.principal_id)
                    .session(handle.session_id)
                    .task(progress.task.id)
                    .agent(handle.agent_id)
                    .caused_by(progress.last_event),
                    vec![StateMutation::RevokeCapabilityGrant { grant_id: grant.id }],
                )?
                .id;
        }
        Ok(())
    }

    fn withdraw_held(
        &self,
        handle: &SessionHandle,
        turn_id: TurnId,
        progress: &mut TurnProgress,
    ) -> RuntimeResult<()> {
        // A join held for children the turn no longer waits for ends with it.
        let task_id = progress.task.id;
        let attribute = |builder: oath_core::event::NewEventBuilder| {
            builder
                .principal(handle.principal_id)
                .session(handle.session_id)
                .turn(turn_id)
                .task(task_id)
                .agent(handle.agent_id)
                .workspace(handle.workspace_id)
        };
        // Each call ends unsent, and an answer held for it ends with it in
        // the same commit.
        let cancel = |progress: &mut TurnProgress,
                      operation_id: OperationId,
                      why: String|
         -> RuntimeResult<()> {
            progress.last_event = self.commit_with_held(
                attribute(NewEvent::builder(
                    StreamRef::operation(operation_id),
                    self.clock.now(),
                    DomainEvent::OperationCancelled(oath_core::event::OperationCancelled {
                        operation_id,
                        reason: why.clone(),
                    }),
                ))
                .caused_by(progress.last_event),
                vec![StateMutation::SetOperationStatus {
                    operation_id,
                    status: OperationStatus::Cancelled,
                    error: Some(why),
                }],
                operation_id,
                crate::grants::Held::EndedUnsent,
                attribute,
            )?;
            Ok(())
        };
        for (operation_id, _) in std::mem::take(&mut progress.held_joins) {
            cancel(
                progress,
                operation_id,
                "the turn ended before the children it waited for did".to_owned(),
            )?;
        }
        // A wait held for processes ends with it; the processes keep running.
        for (operation_id, _) in std::mem::take(&mut progress.held_waits) {
            cancel(
                progress,
                operation_id,
                "the turn ended before any process it waited for did".to_owned(),
            )?;
        }
        // A call held for its person's sign-in ends unsent with it.
        for (operation_id, _) in std::mem::take(&mut progress.held_sign_ins) {
            cancel(
                progress,
                operation_id,
                "the turn ended before its person signed in to the integration".to_owned(),
            )?;
        }
        // And the question it asked its person, unanswered.
        if let Some(question_id) = progress.asked.take()
            && let Some(withdrawn) = crate::questions::withdraw(
                self.writer,
                self.clock,
                handle.principal_id,
                question_id,
                Some(progress.last_event),
            )?
        {
            progress.last_event = withdrawn;
        }
        for (approval_id, operation_id) in std::mem::take(&mut progress.held) {
            match self.approvals.cancel(approval_id) {
                // Answered, expired or withdrawn by someone else meanwhile:
                // either way it no longer waits.
                Ok(()) | Err(oath_execution::ApprovalError::NotPending { .. }) => {}
                Err(oath_execution::ApprovalError::Store(error)) => return Err(error.into()),
                Err(other) => return Err(RuntimeError::Refused(other.to_string())),
            }
            cancel(
                progress,
                operation_id,
                "the turn ended before its approval was answered".to_owned(),
            )?;
            // Anything its answer minted that nothing held: a grant for once
            // raised for no operation, or one for longer.
            self.revoke_unspent_answer(handle, progress, approval_id)?;
        }
        Ok(())
    }

    /// Resume a turn that waited for answers.
    ///
    /// The turn's working state is rebuilt from its own events, so a host that
    /// restarted while it waited resumes it the same way one that did not
    /// does: the observations its calls produced, what it has spent, whether
    /// it delivered. Then each held call is decided by its own answer: run if
    /// the answer granted it and its task is still live, refused otherwise, so
    /// the model is told rather than left to wonder. Then the loop continues. A
    /// turn whose question was withdrawn is not resumed: the session ends it.
    ///
    /// If the resumption stops before reaching every held call, cancelled or
    /// failed, the calls it did not reach are recorded cancelled with the
    /// turn's end, rather than left requested.
    ///
    /// What the rebuild cannot recover is anything that was never an event:
    /// a call to an action this build does not offer, a task proposal's
    /// observation, and the loop's no-progress counters, which restart. The
    /// model is not shown those again.
    pub(crate) async fn resume(
        &self,
        handle: &SessionHandle,
        resumption: Resumption,
    ) -> RuntimeResult<TurnOutcome> {
        let work = Box::pin(self.resume_through(handle, resumption));
        self.commands.beside(work).await
    }

    /// [`Self::resume`], its commands run beside it.
    async fn resume_through(
        &self,
        handle: &SessionHandle,
        resumption: Resumption,
    ) -> RuntimeResult<TurnOutcome> {
        let Resumption {
            turn_id,
            task,
            state,
            instruction,
            mut history,
            held,
            held_joins,
            answer,
            held_waits,
            held_sign_ins,
            person_answers,
            caused_by,
        } = resumption;
        let resumed = self.commit(
            NewEvent::builder(
                StreamRef::turn(turn_id),
                self.clock.now(),
                DomainEvent::TurnResumed(oath_core::event::TurnResumed { turn_id }),
            )
            .principal(handle.principal_id)
            .session(handle.session_id)
            .task(task.id)
            .agent(handle.agent_id)
            .workspace(handle.workspace_id)
            .caused_by(caused_by),
            vec![StateMutation::ResumeTurn { turn_id }],
        )?;
        // A new span begins: what the person did while the turn waited is not
        // the agent's. Its scan is bounded at the resumed span's time, since
        // the calls the wait held run before any model call and wait for it.
        let span = self.open_span(
            handle,
            turn_id,
            task.id,
            oath_core::restore::RestorePointReason::TurnResumed,
            resumed.id,
            true,
        );

        let given = self.given_of(handle, &task, &history);
        let mut progress = TurnProgress {
            task,
            state,
            observations: Vec::new(),
            results: Vec::new(),
            earlier_looks: None,
            looks_room: crate::looks::Room::default(),
            looked: Vec::new(),
            pages: Vec::new(),
            said_on: 0,
            given: Some(given),
            given_seen: true,
            answering: u32::try_from(history.spend.model_calls.saturating_sub(1))
                .unwrap_or(u32::MAX),
            calling: 0,
            placed: std::mem::take(&mut history.placed),
            seen_observations: std::collections::BTreeSet::new(),
            last_event: resumed.id,
            consecutive_refused: 0,
            assistant_message: None,
            instead: None,
            refusal: None,
            cached: None,
            long_prompt: false,
            constraints: Vec::new(),
            output_contract: None,
            delivered: history.delivered,
            held: Vec::new(),
            held_joins: Vec::new(),
            awaiting: None,
            delivered_from: None,
            ambient: None,
            recalled: Vec::new(),
            recall_query: None,
            profile_instructions: None,
            compacted: false,
            notice: Vec::new(),
            paused: false,
            held_waits: Vec::new(),
            asked: None,
            held_sign_ins: Vec::new(),
            view_route: None,
            reasoning: Vec::new(),
            instructions: None,
            answers: Answers::default(),
            reassess: None,
            count_limits: CountLimits::default(),
            span,
            commands: Vec::new(),
            said: Vec::new(),
            conversation: oath_inference::connection::Conversation::default(),
            reply_due: false,
            skips: None,
            kept_calls: std::collections::HashMap::new(),
            asked_call: None,
            last_answer: u32::try_from(history.spend.model_calls)
                .ok()
                .and_then(|calls| calls.checked_sub(1)),
            spoken_over: None,
            crossed: None,
        };
        self.heard_before(handle, turn_id, &mut progress)?;
        progress.output_contract = self.output_contract(handle, &progress.task)?;
        // A resumed turn reads its folder's instruction files again: what it
        // held was never recorded, and a wait may outlast its host.
        progress.instructions = self.begin_instructions(handle, &progress.task);
        // The route a held `artifact.view` is judged by is the one whose
        // answer called it, the turn's last, as it stands now.
        progress.view_route = Some(self.last_view_route(turn_id)?);
        // The host's notices hold for the whole turn, a resumed one's too:
        // neither was ever an event, so the rebuild from the ledger cannot
        // bring them back, and each is computed again as the turn began
        // with it.
        progress.notice = self.notices(handle, turn_id, &progress.task)?;
        progress.instead = self.answers_instead(handle, &progress.task);
        for result in &history.observations {
            progress
                .seen_observations
                .insert(format!("{}:{}", result.tool, result.text));
            progress.results.push(result.clone());
        }
        self.activate_recorded_constraints(handle, turn_id, &mut progress)?;
        let mut budget = TurnBudget::resumed(self.limits, history.spend);
        // A turn that waited with its tool calls spent resumes to its last
        // call, told the limit is reached: a refusal of a call past the limit
        // is never recorded, so whether one was made before it waited is read
        // from what it spent. A turn whose task has a result schema is given
        // no such call, as before it waited.
        if budget.tool_calls_left() == Some(0) && progress.output_contract.is_none() {
            progress.count_limits.reached = Some(BudgetExhausted {
                bound: crate::budget::TOOL_CALLS,
                limit: budget.limits().max_tool_calls.unwrap_or(0),
                spent: budget.spend().tool_calls,
            });
        }
        // What it ran before, and from now.
        if handle.agent_id == handle.root_agent_id {
            budget = budget.with_running(history.ran_ms, self.clock.now());
        }
        // The person's answers to its questions are the calls' results. They
        // are their words, and authorize nothing.
        for answer in person_answers {
            let fragment = situation::observation_fragment(crate::questions::TOOL, &answer.text);
            progress.observations.push(match answer.call {
                Some(call) => fragment.answering(call),
                None => fragment,
            });
        }
        // The answer it waited for, or why there is none, is what it goes on
        // with; an answer is read now, and not compiled again as unread.
        if let Some(answer) = answer {
            progress.observations.push(situation::observation_fragment(
                "agent:answer",
                &answer.text,
            ));
            if let Some(read) = answer.read {
                crate::messages::mark_read(
                    self.writer,
                    self.clock,
                    crate::messages::Reader {
                        agent_id: handle.agent_id,
                        session_id: handle.session_id,
                        task_id: progress.task.id,
                        principal_id: handle.principal_id,
                    },
                    &[read],
                    resumed.id,
                )?;
            }
        }

        let stop = self
            .take_up(
                handle,
                turn_id,
                &mut progress,
                &mut budget,
                TakingUp {
                    held,
                    joins: held_joins,
                    waits: held_waits,
                    sign_ins: held_sign_ins,
                },
            )
            .await;
        self.work_until_over(
            handle,
            turn_id,
            &mut progress,
            &instruction,
            &mut budget,
            stop,
        )
        .await
    }

    /// The loop proper: plan, route, compile, invoke, act, decide.
    async fn iterate(
        &self,
        handle: &SessionHandle,
        turn_id: TurnId,
        progress: &mut TurnProgress,
        instruction: &str,
        budget: &mut TurnBudget,
    ) -> Result<LoopOutcome, StopReason> {
        // The route a context that did not fit is compiled for again, once
        // compacted: the next decision is that route's, if it can still be
        // routed to.
        let mut compact_on: Option<oath_inference::routing::Fallback> = None;
        // The window a route must exceed once a compacted context still did
        // not fit one: a larger route, for the rest of the turn.
        let mut larger_than: Option<u64> = None;
        // The files its contract offers a child, read once as this stretch
        // of its loop begins.
        let offered = self.offered_files(handle, &progress.task).await;
        // The attempt the next invocation retries, if it retries one: its
        // identity, why it ended, and the next attempt's index. Cleared once an
        // invocation carries it, so a later iteration that is not a retry
        // starts a new chain at attempt 1.
        let mut retrying: Option<(InvocationId, RetryReason, u32)> = None;
        // The attempt index of the invocation in flight.
        let mut attempt_index;
        // A failed invocation's chain, carried to its next attempt and ended
        // by an answer.
        let mut attempting: Option<oath_inference::chain::Chain> = None;
        // Each failed invocation since the last answer, which a turn ended by
        // its provider names, every attempt and not only its last.
        let mut tried = Tried::default();
        // How long it has waited for limits to pass since the last answer.
        let mut waited = waiting::Waited::default();
        // Overflows met by compacting before any chain began: attempts all
        // the same, which the chain counts when it begins.
        let mut compacted_attempts: u32 = 0;
        // The routes those overflows were met on: called, though no step
        // excludes them, so a plan among them holds the chain off paid
        // deployments.
        let mut overflowed_on: Vec<DeploymentId> = Vec::new();
        // How this agent is routed: a verifier as `VERIFICATION`, preferring
        // a family other than its implementer's.
        let RoutingRole {
            workload,
            prefers_another_family,
            other_family,
        } = self.routing_role(handle, &progress.task)?;
        // What its profile requires of a model.
        let profile_requires = self.profile_requirements(handle)?;

        'attempt: loop {
            self.pass_gate().await;
            self.collect_commands(handle, turn_id, progress, budget)?;
            self.hear(handle, turn_id, progress, budget)?;
            if self.cancellation.is_cancelled() {
                return Ok(LoopOutcome::Cancelled);
            }
            // Below the floor a running turn ends `FAILED` here, at its next
            // iteration, with room left to record why.
            self.disk_floor
                .check(self.writer.database().path())
                .map_err(StopReason::Failed)?;
            // A paused session starts no model call: here, where the loop would
            // start one, whatever was in flight has finished, and the turn
            // waits durably on the pause until a person resumes the session. A
            // child's turn too: it belongs to the paused session.
            if self.session_paused(handle)? {
                // Seen, its wait not yet recorded: a host stopped here leaves
                // the turn running, which recovery interrupts, and its task
                // waits on the pause, continued by the person's resume.
                oath_core::failpoint!("turn.paused");
                progress.paused = true;
                return Ok(LoopOutcome::Waiting);
            }
            // Each answer is its own: a delivery excuses only its own update.
            progress.delivered_from = None;

            let task = progress.task.clone();
            let state = progress.state.clone();
            let mut observations = progress.observations.clone();
            observations.extend(offered.iter().cloned());
            observations.extend(self.said_fragments(progress));
            // The profile's instructions, then the constraints, before the
            // rest of what the loop gathered: among the anchors, after the
            // task record.
            if let Some(instructions) = self.profile_instructions(handle, progress) {
                observations.insert(0, instructions);
            }
            // The folder's instruction files, among the anchors, a nested
            // one from the call after its directory was reached; or, for an
            // untrusted folder, the notice that they exist.
            for fragment in self.instruction_fragments(progress).into_iter().rev() {
                observations.insert(0, fragment);
            }
            if let Some(constraints) = situation::constraints_fragment(&progress.constraints) {
                observations.insert(0, constraints);
            }
            // The person's constraints, the task's terms they gave and what
            // they refused, at their own standing above the project's, in
            // every call of the task.
            if let Some(persons) =
                situation::user_constraints_fragment(&progress.task, &progress.constraints)
            {
                observations.insert(0, persons);
            }
            for notice in progress.notice.iter().rev() {
                observations.insert(0, notice.clone());
            }
            // The tools this agent selected that their server changed since
            // a person accepted them, no longer offered, named in the host's
            // words in every call while they are. A store that cannot be read
            // costs the turn the notice, never the turn, and the tools stay
            // unoffered.
            if let Some(extensions) = self.catalog.extensions() {
                match extensions.held_back_notice(handle.agent_id, progress.task.id) {
                    Ok(Some(notice)) => observations.insert(0, notice),
                    Ok(None) => {}
                    Err(error) => tracing::warn!(%error, "held-back tools could not be read"),
                }
            }
            observations.extend(self.recall_for(handle, progress, instruction));
            // What was looked at, this turn and lately: held to its room, each
            // classed as its record says now, and told of where its file changed.
            self.settle_looks(handle, turn_id, progress);
            observations.extend(
                self.result_fragments(&progress.results, crate::observation::Standing::CurrentTurn),
            );
            observations.extend(self.recent_fragments(handle, turn_id, progress));
            // Its unread messages, and only its own. A store that cannot be
            // read costs the turn its messages, never the turn.
            let mut shown_messages = Vec::new();
            if self.catalog.offers_messages() {
                match crate::messages::fragment(self.writer.database(), handle.agent_id) {
                    Ok(Some((fragment, shown))) => {
                        observations.push(fragment);
                        shown_messages = shown;
                    }
                    Ok(None) => {}
                    Err(error) => tracing::warn!(%error, "messages could not be read"),
                }
            }
            // The host's note on an answer it could not take, after
            // everything else gathered, so the cached prefix is kept.
            if let Some(note) = &progress.answers.note {
                observations.push(FragmentSource::clone(note));
            }
            // Halfway to the no-progress bound, the host's note, after the
            // rest for the same reason, once.
            if let Some(note) = progress.reassess.take() {
                observations.push(*note);
            }
            // The count limits' notes, after the rest for the same reason,
            // counting what the turn's children hold of it now: the tool-call
            // limit reached, for the call it leaves the model; else one tool
            // call left, until a call that carried it is answered; else the
            // turn's last model call, which only one charged call can be.
            self.count_children(handle, turn_id, budget)?;
            let mut told_one_left = false;
            if let Some(reached) = &progress.count_limits.reached {
                observations.push(situation::answer_note(
                    "host.tool_limit",
                    &tool_limit_observation(reached.limit),
                ));
            } else {
                if budget.tool_calls_left() == Some(1) && !progress.count_limits.one_tool_left_told
                {
                    told_one_left = true;
                    observations.push(situation::answer_note(
                        "host.tool_limit",
                        &one_tool_left_observation(budget.limits().max_tool_calls.unwrap_or(1)),
                    ));
                }
                if budget.model_calls_left() == Some(1) {
                    observations.push(situation::answer_note(
                        "host.model_call_limit",
                        &last_model_call_observation(
                            budget.limits().resources.max_calls.unwrap_or(1),
                        ),
                    ));
                }
            }
            let situation =
                self.build_situation(handle, turn_id, &task, &state, observations, instruction);
            let demand_id: ContextDemandId = self.writer.ids().next();
            let mut demand = plan_demand(demand_id, &situation, self.estimator, self.clock.now());
            // What it was given or handed asks for a model that can make something of it, as a
            // picture looked at does.
            let written_down = self
                .catalog
                .files()
                .is_some_and(crate::files::Files::writes_down);
            let mut given_to_see = false;
            if progress.given_seen {
                for file in self.given(handle, progress) {
                    if let Some(needed) = crate::given::needs(&file.media_type, written_down) {
                        given_to_see = true;
                        if !demand.modality_requirements.contains(&needed) {
                            demand.modality_requirements.push(needed);
                        }
                    }
                }
            }

            progress.last_event = self
                .commit(
                    NewEvent::builder(
                        StreamRef::turn(turn_id),
                        self.clock.now(),
                        DomainEvent::ContextDemandPlanned(oath_core::event::ContextDemandPlanned {
                            context_demand_id: demand_id,
                            estimated_mandatory_tokens: demand.estimated_mandatory_tokens,
                            estimated_desired_tokens: demand.estimated_desired_tokens,
                            expected_output_tokens: demand.expected_output_tokens,
                        }),
                    )
                    .principal(handle.principal_id)
                    .session(handle.session_id)
                    .turn(turn_id)
                    .task(progress.task.id)
                    .agent(handle.agent_id)
                    .caused_by(progress.last_event),
                    vec![StateMutation::InsertContextDemand(Box::new(demand.clone()))],
                )?
                .id;

            // Route and compile; if the chosen route cannot hold the
            // mandatory material even compacted, reconsider once for a larger
            // route.
            let mut reconsidered = false;
            let mut unsatisfied: Option<ContextUnsatisfied> = None;
            // A person's pin and reasoning level, read as the session holds
            // them now, so each binds from the next route decision, a
            // running turn's included; without a level of the session's, the
            // host's default.
            let session_now = oath_store::repository::session::get(
                &self.writer.database().reader()?,
                handle.session_id,
            )?;
            let pin = session_now
                .as_ref()
                .and_then(|session| session.route_pin.clone());
            let speed = session_now
                .as_ref()
                .and_then(|session| session.speed)
                .map(|own| own.speed);
            let preferred = session_now
                .and_then(|session| session.reasoning)
                .map(|reasoning| reasoning.level)
                .or(self.default_reasoning);
            // Policy, evaluated once for this attempt.
            let permissions = self.routing_permissions(handle, &task, &demand);
            // The steps this attempt routes through: one decision for a first
            // attempt; after a failure, the failed route again or each fallback
            // step in turn until one finds a route. A compacted context is
            // compiled for the route it did not fit first, and for any other
            // only if that cannot be routed to.
            let compacting = compact_on.take();
            let mut steps: std::collections::VecDeque<Option<FallbackStep>> = match &attempting {
                _ if compacting.is_some() => {
                    std::collections::VecDeque::from([Some(FallbackStep::SameRoute), None])
                }
                None => std::collections::VecDeque::from([None]),
                Some(chain) => {
                    let minimum = self.router.registry().minimum_quality(workload);
                    chain
                        .next_steps(permissions.degraded_fallback, minimum.is_some())
                        .into_iter()
                        .map(Some)
                        .collect()
                }
            };
            let (route, compiled, adapter) = loop {
                let mut intent = self.intent(
                    handle,
                    &task,
                    &demand,
                    workload,
                    &profile_requires,
                    preferred,
                );
                intent.requirements.prefer_different_model_family = prefers_another_family;
                // Past a window a compacted context did not fit, only a larger
                // one is a candidate, and a decision says so of each it
                // excludes.
                if let Some(window) = larger_than {
                    let larger = window.saturating_add(1);
                    intent.requirements.min_context_tokens = Some(
                        intent
                            .requirements
                            .min_context_tokens
                            .map_or(larger, |profile| profile.max(larger)),
                    );
                }
                let route_id: RouteDecisionId = self.writer.ids().next();
                // The agent holds a lease for its task, read as it stands now:
                // an earlier decision of this turn may have begun it.
                let holder = crate::leases::Holder {
                    principal_id: Some(handle.principal_id),
                    session_id: handle.session_id,
                    agent_id: Some(handle.agent_id),
                    task_id: Some(progress.task.id),
                    workload: intent.workload_class,
                };
                let lease = crate::leases::held(self.writer.database(), &holder)?;
                let step = steps.front().copied().flatten();
                // What no step of this chain routes to: the routes it gave up.
                let excluded: Vec<DeploymentId> = attempting
                    .as_ref()
                    .map(|chain| chain.given_up().to_vec())
                    .unwrap_or_default();
                let request = oath_inference::routing::RouteRequest {
                    schema: progress.output_contract.as_ref().map(|c| &c.schema),
                    permissions,
                    pin: pin
                        .as_ref()
                        .filter(|pin| declined::pin_stands(Some(pin), progress.instead.as_deref())),
                    only_model: progress.instead.as_deref(),
                    cost_ceiling: budget.limits().resources.max_cost_micros.is_some(),
                    already_tried: &excluded,
                    called: &overflowed_on,
                    lease: lease.as_ref(),
                    other_family_than: other_family.as_deref(),
                    fallback: step.and_then(|step| match compacting {
                        Some(route) if step == FallbackStep::SameRoute => Some(route),
                        _ => attempting.as_ref().and_then(|chain| chain.fallback(step)),
                    }),
                    ..oath_inference::routing::RouteRequest::new(&intent, &demand)
                };
                let selected = self.router.route(route_id, &request, self.clock.now());
                // With no route but one a passing limit holds out, the turn
                // waits for it rather than failing, and begins its attempts
                // again: what gave each route up was the limit.
                let mut not_waited = None;
                if selected.is_err() && steps.len() <= 1 {
                    match self.worth_waiting(&request, budget, &waited) {
                        Some(Ok((wait, returning))) => {
                            if !self
                                .wait_for_limit(
                                    handle,
                                    turn_id,
                                    progress,
                                    wait,
                                    &returning,
                                    &mut waited,
                                )
                                .await?
                            {
                                return Ok(LoopOutcome::Cancelled);
                            }
                            attempting = None;
                            continue 'attempt;
                        }
                        Some(Err(too_long)) => not_waited = Some(too_long),
                        None => {}
                    }
                }
                let (mut route, verdict) = match selected {
                    Ok(routed) => (routed.decision, routed.lease),
                    // A step that finds nothing gives way to the next; a
                    // retry that cannot be routed, its route cooling or its
                    // circuit open, gives the route up.
                    Err(_) if steps.len() > 1 => {
                        if let (Some(FallbackStep::SameRoute), None, Some(chain)) =
                            (step, compacting, attempting.as_mut())
                            && let Some(failed) = chain.failed()
                        {
                            chain.give_up(failed.deployment_id);
                        }
                        steps.pop_front();
                        continue;
                    }
                    // The model named to answer in another's place cannot be
                    // asked: this turn's refusal stands, and an earlier turn's
                    // is no reason to ask no one.
                    Err(routing) if progress.instead.is_some() => {
                        let why = self.routing_detail(&routing);
                        if Self::could_not_answer_instead(progress, &why) {
                            return Ok(LoopOutcome::Refused);
                        }
                        continue 'attempt;
                    }
                    // No model that sees or hears it can be had: it is looked at by the one
                    // there is, which is told what it is.
                    Err(_) if given_to_see => {
                        progress.given_seen = false;
                        continue 'attempt;
                    }
                    // An image asks for a route that takes one, a hard filter
                    // never softened; when no such route can be had, the image
                    // is withheld, its result's line kept and saying why, and
                    // the call is planned and routed again without it, rather
                    // than the turn failing for content that was optional.
                    Err(routing) if crate::looks::withhold(&mut progress.results, &routing) => {
                        continue 'attempt;
                    }
                    // After a failure, a turn with nowhere left to go failed,
                    // naming what was excluded and why, whatever excluded it.
                    Err(routing) if attempting.is_some() => {
                        let mut tail = format!(
                            "and the fallback found no route: {}",
                            self.routing_detail(&routing)
                        );
                        if let Some(too_long) = not_waited {
                            tail.push_str(&format!("; it was not waited for, since {too_long}"));
                        }
                        return Err(tried.stop(Some(&tail)));
                    }
                    // A pin, or policy, that leaves no route blocks the turn
                    // rather than failing it.
                    Err(blocked @ oath_inference::RoutingError::PolicyBlocked { .. }) => {
                        return Err(StopReason::PolicyBlocked(blocked.to_string()));
                    }
                    // When routing has nothing left *and* a compilation already
                    // told us why, the compiler's reason is the useful one. "No
                    // deployment satisfies the request" is true and says nothing
                    // about what could not be made to fit.
                    Err(routing) => {
                        return Err(StopReason::Failed(match &unsatisfied {
                            Some(condition) => format!(
                                "{}; and no other route was available ({routing})",
                                unsatisfied_detail(condition)
                            ),
                            None => routing.to_string(),
                        }));
                    }
                };

                // What the decision did to the lease commits with it.
                let (mut batch, cause) = crate::leases::follow(
                    self.writer,
                    self.clock.now(),
                    &holder,
                    lease.as_ref(),
                    verdict,
                    &mut route,
                    Some(progress.last_event),
                );
                batch.push((
                    NewEvent::builder(
                        StreamRef::turn(turn_id),
                        self.clock.now(),
                        DomainEvent::RouteSelected(oath_core::event::RouteSelected {
                            route_decision_id: route.id,
                            inference_intent_id: route.inference_intent_id,
                            selected_model_id: route.selected_model_id,
                            selected_deployment_id: route.selected_deployment_id,
                            reasoning_effort: route.reasoning_effort,
                            reasoning_asked: route.reasoning_asked,
                        }),
                    )
                    .principal(handle.principal_id)
                    .session(handle.session_id)
                    .turn(turn_id)
                    .task(progress.task.id)
                    .agent(handle.agent_id)
                    .caused_by(cause.unwrap_or(progress.last_event))
                    .build(),
                    vec![StateMutation::InsertRouteDecision(Box::new(route.clone()))],
                ));
                progress.last_event = self
                    .writer
                    .commit_all(batch)?
                    .pop()
                    .expect("the decision's event was committed")
                    .id;
                // A lease begun now remembers how its deployment was, for the
                // decision that later judges it.
                if verdict != oath_inference::routing::LeaseVerdict::Held
                    && let Some(lease_id) = route.route_lease_id
                {
                    self.router.health().lease_began(
                        lease_id,
                        route.selected_deployment_id,
                        self.clock.now(),
                    );
                }

                let entry = self
                    .router
                    .registry()
                    .get(route.selected_deployment_id)
                    .ok_or_else(|| {
                        StopReason::Failed("the router chose a deployment it does not hold".into())
                    })?;

                progress.last_event = self
                    .commit(
                        NewEvent::builder(
                            StreamRef::turn(turn_id),
                            self.clock.now(),
                            DomainEvent::ContextCompilationStarted(
                                oath_core::event::ContextCompilationStarted {
                                    context_demand_id: demand.id,
                                    route_decision_id: route.id,
                                },
                            ),
                        )
                        .principal(handle.principal_id)
                        .session(handle.session_id)
                        .turn(turn_id)
                        .task(progress.task.id)
                        .agent(handle.agent_id)
                        .caused_by(progress.last_event),
                        Vec::new(),
                    )?
                    .id;

                let manifest_id: ContextManifestId = self.writer.ids().next();
                // The selected route's own estimator, corrected by what any
                // overflow on it showed.
                let route_estimator =
                    crate::session::AdapterEstimator::new(Arc::clone(&entry.adapter)).scaled(
                        self.router
                            .health()
                            .estimate_scale(route.selected_deployment_id),
                    );
                // Its window, narrowed to what it was seen to serve where a
                // call showed it cut a prompt short.
                let constraints = self.router.constraints_of(entry);
                let view_route = self.view_route(route.selected_deployment_id);
                // What the person gave with their message is looked at first, by the model
                // that will answer, and what it saw compiled with all else.
                if !self.given(handle, progress).is_empty() {
                    let input = constraints
                        .context_limit
                        .saturating_sub(constraints.output_limit);
                    progress.view_route = Some(crate::tools::ViewRoute {
                        room: Some(input / crate::looks::SHARE),
                        ..view_route
                    });
                    self.look_at_given(handle, turn_id, progress, budget)
                        .await?;
                    continue 'attempt;
                }
                let mut compiler = Compiler::new(&route_estimator)
                    .with_ids(self.writer.ids().as_ref())
                    .with_policy(self.harness.context)
                    .reaching(view_route.on_host);
                if self.baseline_compiler {
                    compiler = compiler.baseline();
                }
                match compiler.compile(
                    manifest_id,
                    route.id,
                    &constraints,
                    &demand,
                    &situation,
                    self.clock.now(),
                ) {
                    Ok(compiled) => break (route, compiled, Arc::clone(&entry.adapter)),
                    // The first remedy is compaction from the records, for this
                    // same route, with no model call.
                    Err(_) if self.compacts(handle, progress) => {
                        compact_on = Some(oath_inference::routing::Fallback {
                            step: FallbackStep::SameRoute,
                            deployment_id: route.selected_deployment_id,
                            model_id: route.selected_model_id,
                            provider: entry.deployment.provider,
                        });
                        continue 'attempt;
                    }
                    Err(condition) => {
                        // Return the condition to routing, which considers only
                        // a larger route. One reconsideration, because a second
                        // would be trying the same filter with the same inputs.
                        if reconsidered {
                            return Err(StopReason::Failed(unsatisfied_detail(&condition)));
                        }
                        reconsidered = true;
                        larger_than = larger_than.max(Some(constraints.context_limit));
                        unsatisfied = Some(condition);
                    }
                }
            };

            // What `artifact.view` is judged by, for the calls this answer
            // makes: its route as routing judged it, before the call.
            let mut view_route = self.view_route(route.selected_deployment_id);
            progress.looks_room = crate::looks::Room {
                tokens: Some(compiled.manifest.input_budget / crate::looks::SHARE),
                ..self.looks_room(route.selected_deployment_id)
            };
            view_route.room = progress.looks_room.tokens;
            progress.view_route = Some(view_route);
            progress.last_event = self
                .commit(
                    NewEvent::builder(
                        StreamRef::turn(turn_id),
                        self.clock.now(),
                        DomainEvent::ContextCompiled(oath_core::event::ContextCompiled {
                            context_manifest_id: compiled.manifest.id,
                            selected_fragment_count: compiled.manifest.selected_fragments.len()
                                as u32,
                            excluded_candidate_count: compiled.manifest.excluded_candidates.len()
                                as u32,
                            input_budget: compiled.manifest.input_budget,
                            output_reserve: compiled.manifest.output_reserve,
                        }),
                    )
                    .principal(handle.principal_id)
                    .session(handle.session_id)
                    .turn(turn_id)
                    .task(progress.task.id)
                    .agent(handle.agent_id)
                    .caused_by(progress.last_event),
                    vec![StateMutation::InsertContextManifest(Box::new(
                        compiled.manifest.clone(),
                    ))],
                )?
                .id;

            // What its children hold of this turn comes out of it too: a
            // child's allocation while it runs, its spend once it ended.
            self.count_children(handle, turn_id, budget)?;
            // Past its tool-call limit, the call this would be is the turn's
            // last, and a limit that will not admit it leaves the tool-call
            // limit what stopped the turn.
            let final_call = progress.count_limits.reached;
            let stopped = |exhausted| StopReason::Budget(final_call.unwrap_or(exhausted));
            budget.check_running(self.clock.now()).map_err(stopped)?;
            budget.charge_model_call().map_err(stopped)?;

            let invocation_id: InvocationId = self.writer.ids().next();
            let retry = retrying.take();
            attempt_index = retry.map_or(first_attempt(), |(_, _, index)| index);
            // A route that can constrain natively is asked to; one admitted by
            // fallback parsing is not, because it cannot honour the constraint,
            // and is parsed instead. Either way the model was told the schema
            // in the task contract's fragment.
            let mechanism = progress
                .output_contract
                .as_ref()
                .map(|contract| output_mechanism(adapter.as_ref(), &contract.schema));
            let mut request = InferenceRequest::new(
                invocation_id,
                compiled.context.clone(),
                route.reasoning_effort,
            )
            // Past its tool-call limit, the turn's last call is offered no
            // tools; the calls before it go as text, as with any request that
            // offers none.
            .with_tools(if progress.count_limits.reached.is_some() {
                Vec::new()
            } else {
                self.offered_tools(handle.session_id, handle.agent_id, progress.task.id)
            })
            // Its elements carry this workspace's mark, which nothing it reads
            // can.
            .marked(ElementMark::of(handle.workspace_id))
            // With the cloud denied, the call connects only on this host's
            // network, wherever its deployment's name resolves now.
            .within_this_network(!permissions.cloud)
            // A model that reasons is told none at `OFF`, not left to its
            // default.
            .reasoning_by_default(adapter.constraints().reasons())
            .at_speed(speed)
            .waiting(self.can_wait)
            // A child's share is not told: one that is small makes a model decline its work.
            .telling_budget(
                budget
                    .limits()
                    .resources
                    .max_output_tokens
                    .filter(|_| handle.agent_id == handle.root_agent_id),
            )
            // A person who watches it may take longer to answer it than a
            // provider keeps a prompt.
            .watched_by_a_person(self.intent == Some(oath_core::session::TurnIntent::Interactive))
            .owing_a_reply(progress.reply_due)
            .within(progress.conversation.clone());
            // The bytes of each image the context carries, as read when it
            // was viewed: the adapter puts them beside the result that showed
            // them.
            let looks = progress.earlier_looks.iter().flatten();
            for content in crate::looks::contents(&compiled.context, looks.chain(&progress.results))
            {
                request = request.with_attachment(content);
            }
            if let (Some(contract), Some(StructuredOutputMechanism::ProviderConstrained)) =
                (&progress.output_contract, mechanism)
            {
                request = request.with_output_schema(contract.schema.clone());
            }
            // The reasoning the turn's earlier answers left on this
            // deployment, the newest first, in what the compiled context
            // leaves of its input budget and within its share of it, never in
            // its place; another deployment's is let go. What does not fit is
            // given too, marked so, and not sent: its answer's calls then go in
            // the order the model made them, as they went when the later
            // answers' reasoning was given (there).
            request = request.keeping_reasoning(true);
            // One that made no call is sent only where something came after it.
            let followed: std::collections::HashSet<u32> = compiled
                .context
                .messages
                .iter()
                .filter_map(|message| message.after)
                .collect();
            progress.reasoning.retain(|kept| {
                (kept.deployment_id == route.selected_deployment_id
                    || adapter.takes_state_of(kept.provider))
                    && (!kept.state.made_no_call() || followed.contains(&kept.response))
            });
            if !progress.reasoning.is_empty() {
                let bare = adapter.estimate_input_tokens(&request).unwrap_or(u64::MAX);
                let input_budget = compiled.manifest.input_budget;
                let whole = adapter.state_goes_back_whole();
                let room = input_budget.saturating_sub(bare).min(
                    input_budget
                        / if whole {
                            WHOLE_ANSWERS_SHARE
                        } else {
                            CARRIED_REASONING_SHARE
                        },
                );
                // Where letting one go changes the prompt's opening, as many go at
                // once as make room for a good while.
                let all: u64 = progress
                    .reasoning
                    .iter()
                    .map(|kept| kept.state.tokens())
                    .sum();
                if whole && all > room {
                    let mut kept = all;
                    progress.reasoning.retain(|one| {
                        let stays = kept <= room / 2;
                        if !stays {
                            kept = kept.saturating_sub(one.state.tokens());
                        }
                        stays
                    });
                }
                let mut taken = 0_u64;
                let fitting = progress
                    .reasoning
                    .iter()
                    .rev()
                    .take_while(|kept| {
                        taken = taken.saturating_add(kept.state.tokens());
                        taken <= room
                    })
                    .count();
                let unfitting = progress.reasoning.len() - fitting;
                for (at, kept) in progress.reasoning.iter().enumerate() {
                    request = request.carrying(oath_inference::contract::CarriedReasoning {
                        response: kept.response,
                        state: kept.state.clone(),
                        fits: at >= unfitting,
                    });
                }
            }

            // What may still be spent decides the call before it is made: its
            // output held to what is left of the turn's output and, at its
            // deployment's price, of its cost once its input is paid for, and
            // a call with no room left refused, so a turn's ceilings bound
            // what it spends rather than stopping only the call after the one
            // that crossed them.
            let pricing_now = self.charged_now(route.selected_deployment_id, speed);
            // What it is expected to send, counted by its provider where that
            // decides anything; and what the host estimated, against which a
            // provider's count corrects the route.
            let context_limit = self
                .router
                .registry()
                .get(route.selected_deployment_id)
                .map_or(u64::MAX, |entry| {
                    self.router.constraints_of(entry).context_limit
                });
            let expected = self
                .expected(
                    &adapter,
                    route.selected_deployment_id,
                    &request,
                    context_limit,
                    budget,
                    pricing_now.as_ref(),
                )
                .await;
            let estimated_input = expected.estimated;
            if let Some(most) = budget
                .admit_call(
                    expected.input,
                    adapter.constraints().output_limit,
                    pricing_now.as_ref(),
                )
                .map_err(stopped)?
            {
                request.max_output_tokens =
                    Some(request.max_output_tokens.map_or(most, |m| m.min(most)));
            }
            // Its place among the calls about to go to its deployment, where
            // its provider said how much of its limits is left.
            let Some(place) = self
                .pace(
                    handle,
                    turn_id,
                    progress,
                    budget,
                    route.selected_deployment_id,
                    expected.input,
                )
                .await?
            else {
                self.router
                    .health()
                    .release_trial(route.selected_deployment_id);
                return Ok(LoopOutcome::Cancelled);
            };
            // The most the call may cost, recorded as it starts: what the
            // turn charges for it where what it was billed is not known.
            let admitted = oath_core::inference::AdmittedSpend::at(
                expected.input,
                request
                    .max_output_tokens
                    .unwrap_or(adapter.constraints().output_limit),
                pricing_now.as_ref(),
            );
            self.start_invocation(
                handle,
                turn_id,
                progress,
                &calling::Starting {
                    invocation_id,
                    route_decision_id: route.id,
                    context_manifest_id: compiled.manifest.id,
                    attempt_index,
                    retry: retry.map(|(id, reason, _)| (id, reason)),
                    continues: None,
                    admitted,
                },
            )?;

            // Its person is told before a call costs what a long prompt does.
            let long = pricing_now
                .as_ref()
                .and_then(|pricing| pricing.long)
                .map(|long| long.over_input_tokens)
                .filter(|over| expected.input > *over);
            if let Some(over) = long
                && !progress.long_prompt
            {
                let name = self
                    .router
                    .registry()
                    .get(route.selected_deployment_id)
                    .map(|entry| entry.deployment.name.clone())
                    .unwrap_or_default();
                if self.newly_long(handle, &name, over) {
                    self.noted(
                        handle,
                        turn_id,
                        progress,
                        invocation_id,
                        route.selected_deployment_id,
                        oath_core::inference::ServingNote::LongPrompt {
                            over_input_tokens: over,
                        },
                    )?;
                }
            }
            progress.long_prompt = long.is_some();

            // A message is read once a context that holds it whole has been
            // sent to its recipient's model: one the compiler left out, or cut
            // short, is shown again.
            if !shown_messages.is_empty()
                && compiled.manifest.selected_fragments.iter().any(|f| {
                    f.source_ref == crate::messages::SOURCE_REF
                        && f.fidelity == oath_core::context::Fidelity::Full
                })
            {
                crate::messages::mark_read(
                    self.writer,
                    self.clock,
                    crate::messages::Reader {
                        agent_id: handle.agent_id,
                        session_id: handle.session_id,
                        task_id: progress.task.id,
                        principal_id: handle.principal_id,
                    },
                    &shown_messages,
                    progress.last_event,
                )
                .map_err(StopReason::Host)?;
            }

            if self.cancellation.is_cancelled() {
                let _ = adapter.cancel(invocation_id).await;
                // Cancelled before the call was made: nothing was sent.
                self.close_invocation(
                    handle,
                    turn_id,
                    progress,
                    invocation_id,
                    InvocationCompletion::cancelled(Billing::NotSent),
                )?;
                return Ok(LoopOutcome::Cancelled);
            }

            // Counted past its window, it is an overflow already: sent, it
            // would only be refused.
            let refused = (expected.counted && expected.input > context_limit).then(|| {
                oath_inference::ProviderError::new(
                    oath_inference::ErrorClass::ContextOverflow,
                    format!(
                        "the provider counts {} tokens in this prompt, and the window holds \
                         {context_limit}",
                        expected.input
                    ),
                )
                .with_reported_input_tokens(expected.input)
                .not_sent()
            });
            let sent = request.clone();
            let Some((answered, latency)) = self
                .called(
                    handle,
                    turn_id,
                    progress,
                    budget,
                    calling::Calling {
                        deployment_id: route.selected_deployment_id,
                        adapter: &adapter,
                        request,
                        place,
                        refused,
                        estimated_input,
                        admitted,
                    },
                )
                .await?
            else {
                let Some(arrived) = progress.spoken_over.take() else {
                    return Ok(LoopOutcome::Cancelled);
                };
                // What it had written stands as it is, and the words after it.
                if !arrived.trim().is_empty() && progress.output_contract.is_none() {
                    let by = Some(CutBy::PersonSpoke);
                    self.record_message(handle, turn_id, progress, &arrived, by)?;
                    progress.last_answer = u32::try_from(budget.spend().model_calls)
                        .ok()
                        .and_then(|calls| calls.checked_sub(1));
                }
                if let Some(crossed) = progress.crossed.take() {
                    return Err(StopReason::Budget(crossed));
                }
                attempting = None;
                tried = Tried::default();
                waited = waiting::Waited::default();
                compacted_attempts = 0;
                overflowed_on.clear();
                continue;
            };
            let result = match answered {
                Ok(result) => {
                    self.observe(
                        route.selected_deployment_id,
                        Observed::Answered { latency },
                        progress,
                    )?;
                    self.learn_from(route.selected_deployment_id, &expected, &result);
                    // What its provider now holds in its cache, which the next
                    // call's prompt begins with.
                    progress.cached =
                        Some((route.selected_deployment_id, going_on::now_cached(&result)));
                    crate::looks::seen(&mut progress.results, view_route.takes_images);
                    attempting = None;
                    tried = Tried::default();
                    waited = waiting::Waited::default();
                    compacted_attempts = 0;
                    overflowed_on.clear();
                    result
                }
                // A refusal returned as an error is the model's answer,
                // recorded as a refusal item, and ends the turn `REFUSED` as
                // one would. Never a failure, never retried.
                Err(error) if error.class.is_refusal() => {
                    self.router
                        .health()
                        .release_trial(route.selected_deployment_id);
                    refusal_result(invocation_id, error)
                }
                Err(error) => {
                    self.observe(
                        route.selected_deployment_id,
                        Observed::failed(&error),
                        progress,
                    )?;
                    tried.push(
                        route.selected_deployment_id,
                        self.router.registry().get(route.selected_deployment_id),
                        &error,
                    );
                    // A refused answer the provider billed is still accounted
                    // for, on the record and against the budget. What had
                    // arrived of one is kept first, whatever stops the turn.
                    let within = self.end_failed(
                        handle,
                        turn_id,
                        progress,
                        budget,
                        (invocation_id, &admitted),
                        &error,
                    )?;
                    self.keep_arrived(handle, turn_id, progress, &error)?;
                    within.map_err(stopped)?;
                    // A provider that reports an overflow the estimate did not
                    // predict corrects the route's estimate by what it counted,
                    // and the context is compacted and compiled for the same
                    // route again, a new attempt in the same chain. Only an
                    // overflow after that is the chain's, for a larger route.
                    if error.class.prefers_compaction_over_rerouting() {
                        // The window held less than was sent: the reasoning
                        // the turn carries is let go before the context is.
                        progress.reasoning.clear();
                        if let Some(counted) = error.reported_input_tokens() {
                            self.router.health().correct_estimate(
                                route.selected_deployment_id,
                                counted.saturating_sub(expected.images),
                                estimated_input - expected.images,
                            );
                        }
                        if self.compacts(handle, progress) {
                            // The overflowed invocation is an attempt, and
                            // the chain's bound counts it.
                            let more = match attempting.as_mut() {
                                Some(chain) => chain.count_compaction(),
                                None => {
                                    compacted_attempts += 1;
                                    compacted_attempts < oath_inference::chain::MAX_ATTEMPTS
                                }
                            };
                            if !more {
                                return Err(tried.stop(Some(&format!(
                                    "the attempt chain made its {} invocations",
                                    oath_inference::chain::MAX_ATTEMPTS
                                ))));
                            }
                            if !overflowed_on.contains(&route.selected_deployment_id) {
                                overflowed_on.push(route.selected_deployment_id);
                            }
                            compact_on = Some(oath_inference::routing::Fallback {
                                step: FallbackStep::SameRoute,
                                deployment_id: route.selected_deployment_id,
                                model_id: route.selected_model_id,
                                provider: self
                                    .router
                                    .registry()
                                    .get(route.selected_deployment_id)
                                    .map_or(oath_core::inference::ProviderKind::Scripted, |e| {
                                        e.deployment.provider
                                    }),
                            });
                            retrying = Some((
                                invocation_id,
                                RetryReason::from(error.class),
                                attempt_index + 1,
                            ));
                            progress.observations.push(situation::observation_fragment(
                                "context.overflow",
                                &format!(
                                    "the provider reported a context overflow the estimate did \
                                     not predict ({error}); the context is compacted from the \
                                     records and compiled again"
                                ),
                            ));
                            continue;
                        }
                        larger_than = larger_than.max(Some(self.router.health().context_limit(
                            route.selected_deployment_id,
                            adapter.constraints().context_limit,
                        )));
                    }

                    // Everything else is the attempt chain's. Each attempt is a
                    // new invocation under a new decision, so it is planned and
                    // routed again.
                    let entry = self.router.registry().get(route.selected_deployment_id);
                    let failed = oath_inference::chain::FailedRoute {
                        deployment_id: route.selected_deployment_id,
                        model_id: route.selected_model_id,
                        provider: entry.map_or(oath_core::inference::ProviderKind::Scripted, |e| {
                            e.deployment.provider
                        }),
                    };
                    let chain = attempting.get_or_insert_with(|| {
                        oath_inference::chain::Chain::after_compactions(compacted_attempts)
                    });
                    // A limit that named no wait is waited for as long as the
                    // deployment is held out for it.
                    let mut error = error;
                    let passing = self.held_out(route.selected_deployment_id, &mut error);
                    // A stalled stream is retried on its route once.
                    match chain.after_error(failed, &error, self.retry_timing) {
                        oath_inference::chain::Next::Retry { wait } => {
                            if !self
                                .wait_to_retry(
                                    handle,
                                    turn_id,
                                    progress,
                                    route.selected_deployment_id,
                                    invocation_id,
                                    wait,
                                    passing,
                                )
                                .await?
                            {
                                return Ok(LoopOutcome::Cancelled);
                            }
                        }
                        oath_inference::chain::Next::Fallback => {}
                        // Its attempts spent on a limit that passes: routing says
                        // whether anything is worth waiting for.
                        oath_inference::chain::Next::Stop(
                            oath_inference::chain::Stopped::Spent,
                        ) if passing.is_some() => attempting = None,
                        oath_inference::chain::Next::Stop(stopped) => {
                            let spent = format!(
                                "the attempt chain made its {} invocations",
                                oath_inference::chain::MAX_ATTEMPTS
                            );
                            return Err(tried.stop(match stopped {
                                oath_inference::chain::Stopped::Terminal => None,
                                oath_inference::chain::Stopped::Spent => Some(&spent),
                            }));
                        }
                    }
                    retrying = Some((
                        invocation_id,
                        RetryReason::from(error.class),
                        attempt_index + 1,
                    ));
                    continue;
                }
            };

            // An answer its provider cut off and goes on with is gone on with,
            // and is then what it is as a whole.
            let (invocation_id, result, settled, mut crossed) = if result.unfinished.is_some() {
                let cut = going_on::CutAnswer {
                    speed,
                    route: &route,
                    context_manifest_id: compiled.manifest.id,
                    adapter: &adapter,
                    request: sent,
                    invocation_id,
                    result,
                    last: final_call.is_some(),
                };
                match self.go_on(handle, turn_id, progress, budget, cut).await? {
                    going_on::WentOn::Answered(id, result, crossed) => (id, *result, true, crossed),
                    going_on::WentOn::Cancelled => return Ok(LoopOutcome::Cancelled),
                }
            } else {
                (invocation_id, result, false, None)
            };

            // Interpreted before the invocation is closed, because the
            // mechanism it records is known only from the answer: it is set
            // when a value was produced, and absent otherwise. An answer cut
            // off produced nothing, whatever it holds: it is continued before
            // any output contract judges it. What the provider set aside of
            // what was carried it sets aside again, and on Anthropic every
            // block after it with it: let go.
            if let Some(carried) = &result.reasoning_carried {
                progress
                    .reasoning
                    .retain(|kept| !carried.let_go.contains(&kept.response));
            }
            if let Some(note) = result.learned {
                self.noted(
                    handle,
                    turn_id,
                    progress,
                    invocation_id,
                    route.selected_deployment_id,
                    note,
                )?;
            }
            // The reasoning the answer left, held for the turn's later calls
            // to its deployment.
            if let Some(state) = result.reasoning_state.clone() {
                progress.reasoning.push(KeptReasoning {
                    response: u32::try_from(budget.spend().model_calls.saturating_sub(1))
                        .unwrap_or(u32::MAX),
                    deployment_id: route.selected_deployment_id,
                    provider: adapter.provider_kind(),
                    state,
                });
            }
            let interpretation = interpret(&result);
            let cut_off = crate::action::cut_off(result.finish_reason);
            let produced = match (&interpretation, mechanism) {
                (Ok(interpreted), Some(mechanism)) if !cut_off => produced(interpreted, mechanism),
                _ => Produced::Nothing,
            };
            // Validated before the invocation is closed, because the mechanism
            // it records belongs only to a value that passed: makes it absent
            // "when a schema was requested and the result did not satisfy it",
            // and a client shown a mechanism is told a structured value was
            // produced.
            let checked = match &progress.output_contract {
                Some(contract) => check(contract, produced),
                None => Checked::Nothing,
            };
            let recorded_mechanism = match checked {
                Checked::Valid(_) => mechanism,
                Checked::Nothing | Checked::Rejected { .. } => None,
            };
            // One gone on with was ended and charged for as each of its calls
            // was.
            if !settled {
                self.close_invocation(
                    handle,
                    turn_id,
                    progress,
                    invocation_id,
                    InvocationCompletion::completed(result.usage, result.finish_reason)
                        .with_mechanism(recorded_mechanism)
                        .carrying(carried_counts(&result)),
                )?;
                // The turn's last call past its tool-call limit ends it
                // whatever it spent, so what its usage crosses does not lose its
                // answer.
                crossed = budget
                    .record_usage(&result.usage)
                    .err()
                    .filter(|_| final_call.is_none());
            }

            // A result that is not a shape permits ends the turn. Not a host
            // failure (`RuntimeError`) — the host did its job and the provider
            // answered — and not a budget or policy stop. The model's output
            // could not be read, which is a failed turn.
            let interpreted =
                interpretation.map_err(|error| StopReason::Failed(error.to_string()))?;

            // A refusal is the whole of its answer, and no harness action: it
            // ends the turn, unless its person named the model that then
            // answers in its place.
            //
            // `REFUSED`, not `TURN_COMPLETE`: the loop stopped because the model
            // declined, and a reader who cannot tell that apart from a turn that
            // answered has lost the distinction turns on. It is not `FAILED`
            // either. Nothing malfunctioned, the provider answered, the
            // invocation is `COMPLETED`, and `LoopOutcome::Refused` maps to
            // `TurnStatus::Completed` for exactly that reason. The task is not
            // touched: a refusal leaves it as it was, unsatisfied.
            if let Some(declined) = &interpreted.refusal {
                let model = self
                    .router
                    .registry()
                    .get(route.selected_deployment_id)
                    .map_or_else(
                        || route.selected_model_id.to_string(),
                        |entry| entry.model.name.clone(),
                    );
                if self.declined(handle, turn_id, progress, invocation_id, model, declined)? {
                    continue;
                }
                progress.assistant_message = Some(declined.message.clone());
                return Ok(LoopOutcome::Refused);
            }

            // What crossed one of the turn's limits is paid for, so it is not lost:
            // an answer that ends the turn is its answer, and of one that asks for
            // more, which would spend more, its words are kept and nothing is run.
            // One cut off is kept as one, and the limit stops the turn at its next
            // call.
            if let Some(exhausted) = crossed
                && !cut_off
                && !interpreted.actions.is_empty()
            {
                for text in &interpreted.progress {
                    self.record_said_working(handle, turn_id, progress, invocation_id, text)?;
                }
                if interpreted.has_answer() {
                    self.record_message(
                        handle,
                        turn_id,
                        progress,
                        &interpreted.assistant_text,
                        None,
                    )?;
                }
                return Err(StopReason::Budget(exhausted));
            }

            // An answer cut off is never acted on and never the turn's answer.
            // Its text is recorded as said and marked, its calls stay on its
            // invocation, none of them run or made an operation, and the model
            // is called once more with the host's note; a second in a row fails
            // the turn. The note was this call's, and is given again only if
            // this answer earns it.
            for text in &interpreted.progress {
                self.record_said_working(handle, turn_id, progress, invocation_id, text)?;
            }
            if !interpreted.progress.is_empty() || interpreted.has_answer() {
                progress.reply_due = false;
            }
            if self.answer_untaken(handle, turn_id, progress, &interpreted, cut_off)? {
                continue;
            }

            // One host validation for both mechanisms, before any action in the
            // same answer runs. A value that fails it is never a deliverable,
            // the turn fails, and the invocation stays `COMPLETED`.
            if let Some(mechanism) = mechanism {
                self.check_output(handle, turn_id, progress, invocation_id, mechanism, checked)?;
            }
            progress.count_limits.one_tool_left_told |= told_one_left;
            let acted = self
                .execute(handle, turn_id, progress, budget, &interpreted)
                .await?;

            if interpreted.has_answer() {
                let said = self.record_message(
                    handle,
                    turn_id,
                    progress,
                    &interpreted.assistant_text,
                    None,
                )?;
                progress.assistant_message = Some(said);
            }

            // The call that followed the tool-call limit was the turn's last:
            // it ends here, stopped by that limit, with this answer. A turn
            // whose task has a result schema is given no such call, since a
            // value is what its every answer is read as: it ends where its
            // calls passed the limit.
            if let Some(reached) = final_call.or(progress
                .count_limits
                .reached
                .filter(|_| progress.output_contract.is_some()))
            {
                return Err(StopReason::Budget(reached));
            }

            // A call waits on a principal's answer. The turn stops here holding
            // no model slot, and resumes the same call once every question it
            // raised is answered.
            if acted.held || progress.awaiting.is_some() || progress.asked.is_some() {
                return Ok(LoopOutcome::Waiting);
            }

            if acted.every_action_refused && !interpreted.has_answer() {
                progress.consecutive_refused += 1;
                if progress.consecutive_refused >= MAX_CONSECUTIVE_REFUSED_ITERATIONS {
                    return Err(StopReason::PolicyBlocked(
                        "every requested action was refused by authority, twice running".into(),
                    ));
                }
            } else {
                progress.consecutive_refused = 0;
            }

            // A final message does not complete a task. The loop stops when the
            // model asked for nothing further, and the *task* is complete only
            // if a validated proposal moved it there.
            //
            // Checked before the no-progress bound is charged: signal is about
            // iterations that *continue* without moving, and a turn that answers
            // and stops has not failed to make progress — it has finished.
            if !interpreted.has_actions() {
                // Nor while a command of its runs on: what that comes to is
                // given to it, and it goes on.
                if !progress.commands.is_empty() {
                    let left = budget.running_left(self.clock.now());
                    self.a_command_ends(turn_id, progress, left).await;
                    continue;
                }
                // Nor over what its person said and it has not heard, which
                // the commit that ends it judges.
                if self.is_spoken_to(turn_id) {
                    continue;
                }
                // A turn does not end while a child it delegated runs: the
                // host joins them first, and the turn resumes with their
                // results.
                if let Some(running) = self.running_children(handle)? {
                    budget
                        .check_running(self.clock.now())
                        .map_err(StopReason::Budget)?;
                    budget.charge_tool_call().map_err(StopReason::Budget)?;
                    if self
                        .host_join(handle, turn_id, progress, budget, running)
                        .await?
                        .is_none()
                    {
                        return Ok(LoopOutcome::Waiting);
                    }
                    continue;
                }
                // A schema-bearing turn that finishes must
                // have delivered a value that validated.
                if progress.output_contract.is_some() && !progress.delivered {
                    let detail = "the turn finished without a structured value that satisfies \
                                  the task's result schema"
                        .to_owned();
                    self.reject(
                        handle,
                        turn_id,
                        progress,
                        invocation_id,
                        OutputRejectionReason::Missing,
                        &detail,
                        None,
                    )?;
                    return Err(StopReason::Failed(detail));
                }
                return Ok(if progress.state.status == TaskStatus::Completed {
                    LoopOutcome::TaskComplete
                } else {
                    LoopOutcome::TurnComplete
                });
            }

            // An iteration whose calls went past the tool-call limit is
            // followed by the turn's last call, which the no-progress bound,
            // like no other limit but the model-call, token, cost and time
            // ones, may not take from it.
            if progress.count_limits.reached.is_some() {
                continue;
            }
            budget
                .record_progress(acted.made_progress)
                .map_err(StopReason::Budget)?;
            // Half the no-progress bound gone without progress: the next
            // call is told so, once, so the model reassesses before the
            // bound stops the turn.
            if !acted.made_progress && budget.reassess_due() {
                let stalled = budget.spend().no_progress_iterations;
                let limit = budget
                    .limits()
                    .max_no_progress_iterations
                    .unwrap_or(stalled);
                progress.reassess = Some(Box::new(situation::answer_note(
                    "host.no_progress",
                    &reassess_observation(stalled, limit),
                )));
            }
        }
    }

    /// Whether the answer `interpreted` is one the loop does not take,
    /// cut off at its output limit or empty, and calls the model again for,
    /// its note for the next call set. A second in a row fails the turn, saying
    /// why. A cut-off answer's text is recorded as its message, marked; its
    /// calls are never run or made an operation. The note was the last call's,
    /// and is given again only if this answer earns it.
    fn answer_untaken(
        &self,
        handle: &SessionHandle,
        turn_id: TurnId,
        progress: &mut TurnProgress,
        interpreted: &InterpretedOutput,
        cut_off: bool,
    ) -> Result<bool, StopReason> {
        progress.answers.note = None;
        if cut_off {
            progress.answers.empty = 0;
            progress.answers.cut_off += 1;
            if interpreted.has_answer() {
                self.record_message(
                    handle,
                    turn_id,
                    progress,
                    &interpreted.assistant_text,
                    Some(CutBy::OutputLimit),
                )?;
            }
            if progress.answers.cut_off > MAX_ANSWER_RETRIES {
                progress.answers.failure = Some(oath_core::session::AnswerFailure::CutOff);
                return Err(StopReason::Failed(
                    "the model's answers were cut off at the output limit, twice in a row; none \
                     of their tool calls ran"
                        .to_owned(),
                ));
            }
            progress.answers.note = Some(Box::new(situation::answer_note(
                "host.answer_cut_off",
                &going_on::with_calls(
                    CUT_OFF_OBSERVATION,
                    interpreted.actions.iter().map(HarnessAction::call),
                ),
            )));
            return Ok(true);
        }
        progress.answers.cut_off = 0;
        // One that only says what the model is doing has another call follow it.
        if interpreted.is_empty() && !interpreted.progress.is_empty() {
            progress.answers.only_progress += 1;
            if progress.answers.only_progress > MAX_PROGRESS_ALONE {
                progress.answers.failure = Some(oath_core::session::AnswerFailure::Empty);
                return Err(StopReason::Failed(format!(
                    "the model said what it was doing and did nothing, {} times in a row",
                    progress.answers.only_progress
                )));
            }
            progress.answers.note = Some(Box::new(situation::answer_note(
                "host.answer_only_progress",
                PROGRESS_ONLY_OBSERVATION,
            )));
            return Ok(true);
        }
        progress.answers.only_progress = 0;
        // An empty answer, whitespace alone included, is nudged once, and a
        // second in a row fails the turn.
        if interpreted.is_empty() {
            progress.answers.empty += 1;
            if progress.answers.empty > MAX_ANSWER_RETRIES {
                progress.answers.failure = Some(oath_core::session::AnswerFailure::Empty);
                return Err(StopReason::Failed(
                    "the model gave no answer, twice in a row".to_owned(),
                ));
            }
            progress.answers.note = Some(Box::new(situation::answer_note(
                "host.answer_empty",
                EMPTY_OBSERVATION,
            )));
            return Ok(true);
        }
        progress.answers.empty = 0;
        Ok(false)
    }

    /// Record the model's `text` as its assistant message, what it says it took from a file
    /// looked for there, and what cut it off where anything did, so every client shows it
    /// so: the message as recorded.
    fn record_message(
        &self,
        handle: &SessionHandle,
        turn_id: TurnId,
        progress: &mut TurnProgress,
        text: &str,
        cut_by: Option<CutBy>,
    ) -> Result<String, StopReason> {
        self.record_words(handle, turn_id, progress, text, cut_by, None)
    }

    /// As [`Self::record_message`], given among the progress of the call
    /// `progress_of`.
    fn record_words(
        &self,
        handle: &SessionHandle,
        turn_id: TurnId,
        progress: &mut TurnProgress,
        text: &str,
        cut_by: Option<CutBy>,
        progress_of: Option<InvocationId>,
    ) -> Result<String, StopReason> {
        let read = |id| self.words_kept(id);
        let (text, citations) = crate::citing::Cites {
            looked: &progress.looked,
            pages: &progress.pages,
            read: &read,
        }
        .settled(text);
        progress.last_event = self
            .commit(
                NewEvent::builder(
                    StreamRef::session(handle.session_id),
                    self.clock.now(),
                    DomainEvent::AssistantMessageCompleted(
                        oath_core::event::AssistantMessageCompleted {
                            content: externalize(
                                self.artifacts,
                                &text,
                                oath_core::artifact::ArtifactKind::Report,
                            )
                            .map_err(StopReason::Host)?,
                            cut_off: cut_by.is_some(),
                            cut_by,
                            citations,
                            progress_of,
                        },
                    ),
                )
                .principal(handle.principal_id)
                .session(handle.session_id)
                .turn(turn_id)
                .task(progress.task.id)
                .agent(handle.agent_id)
                .caused_by(progress.last_event),
                Vec::new(),
            )?
            .id;
        Ok(text)
    }

    /// What `handle`'s session has recorded, all of its agents; nothing where it cannot be
    /// read.
    fn session_events(&self, handle: &SessionHandle) -> Vec<oath_core::event::EventEnvelope> {
        self.events
            .read_history(handle.session_id, None, None)
            .unwrap_or_default()
    }

    /// The words of a file kept as the artifact `id`.
    fn words_kept(&self, id: oath_core::ids::ArtifactId) -> Option<String> {
        let bytes = self.artifacts.get(id).ok()?;
        Some(String::from_utf8_lossy(&bytes).into_owned())
    }

    /// Record what the model wrote for its person as it worked, in the call
    /// `invocation_id`: a message to them, where they had said something and it
    /// has not answered it yet.
    fn record_said_working(
        &self,
        handle: &SessionHandle,
        turn_id: TurnId,
        progress: &mut TurnProgress,
        invocation_id: InvocationId,
        text: &str,
    ) -> Result<(), StopReason> {
        if progress.reply_due {
            let of = Some(invocation_id);
            self.record_words(handle, turn_id, progress, text, None, of)?;
            return Ok(());
        }
        progress.last_event = self
            .commit(
                NewEvent::builder(
                    StreamRef::session(handle.session_id),
                    self.clock.now(),
                    DomainEvent::AssistantProgressRecorded(
                        oath_core::event::AssistantProgressRecorded {
                            invocation_id,
                            content: externalize(
                                self.artifacts,
                                text,
                                oath_core::artifact::ArtifactKind::Report,
                            )
                            .map_err(StopReason::Host)?,
                        },
                    ),
                )
                .principal(handle.principal_id)
                .session(handle.session_id)
                .turn(turn_id)
                .task(progress.task.id)
                .agent(handle.agent_id)
                .caused_by(progress.last_event),
                Vec::new(),
            )?
            .id;
        Ok(())
    }

    /// `result`, or, where it shows its Chat Completions deployment cut the
    /// prompt short without saying so, the overflow that was: the window it
    /// served noted for routing and compiling until the host restarts or
    /// its operator declares another, and the person told what to change. Any
    /// other provider refuses an overlong prompt, and is not judged.
    fn silent_overflow(
        &self,
        deployment_id: DeploymentId,
        estimated_input: u64,
        answered: Result<InferenceResult, oath_inference::ProviderError>,
    ) -> Result<InferenceResult, oath_inference::ProviderError> {
        let result = answered?;
        let Some(entry) = self.router.registry().get(deployment_id) else {
            return Ok(result);
        };
        let Some(served) = oath_inference::health::silent_overflow(
            entry.deployment.provider,
            estimated_input,
            &result.usage,
        ) else {
            return Ok(result);
        };
        let declared = entry.adapter.constraints().context_limit;
        self.router
            .health()
            .served_window(deployment_id, declared, served);
        let said = format!(
            "deployment `{}` declares a window of {declared} tokens and served {served} of the \
             {estimated_input} the host sent, so it cut the prompt short without saying so; set its \
             `context_limit` in models.toml to the window its server serves, or raise the server's \
             own context length",
            oath_core::text::reveal(&entry.deployment.name)
        );
        tracing::warn!(deployment = %entry.deployment.name, declared, served, "{said}");
        // The answer arrived whole, so its usage is what it was billed.
        Err(
            oath_inference::ProviderError::new(oath_inference::ErrorClass::ContextOverflow, said)
                .with_usage(result.usage)
                .with_reached(result.reached)
                .reported(),
        )
    }

    /// Carry out one iteration's actions.
    async fn execute(
        &self,
        handle: &SessionHandle,
        turn_id: TurnId,
        progress: &mut TurnProgress,
        budget: &mut TurnBudget,
        interpreted: &InterpretedOutput,
    ) -> Result<ActionSummary, StopReason> {
        let mut summary = ActionSummary {
            every_action_refused: interpreted.has_actions(),
            made_progress: false,
            held: false,
        };
        // The answer these actions came from: the turn's model calls so far,
        // the last of them this one.
        progress.answering =
            u32::try_from(budget.spend().model_calls.saturating_sub(1)).unwrap_or(u32::MAX);

        // How many of the calls ahead have run already, beside the one before them.
        let mut ran_beside = 0;
        progress.last_answer = Some(progress.answering);
        progress.skips = None;
        for (position, action) in interpreted.actions.iter().enumerate() {
            if ran_beside > 0 {
                ran_beside -= 1;
                continue;
            }
            self.pass_gate().await;
            if self.cancellation.is_cancelled() {
                break;
            }
            if self.is_told_now(handle, turn_id) {
                progress.skips = Some(said::NOT_RUN_NOW);
            }
            // Neighbours that only read run together, recorded in the model's order: none can
            // change what another sees, and the model wrote each before it read any.
            let reads: Vec<_> = interpreted.actions[position..]
                .iter()
                .map_while(|action| self.only_reads(action))
                .take(READS_AT_ONCE)
                .collect();
            if reads.len() > 1 && progress.skips != Some(said::NOT_RUN_NOW) {
                Box::pin(self.read_at_once(
                    handle,
                    turn_id,
                    progress,
                    budget,
                    position,
                    &reads,
                    &mut summary,
                ))
                .await?;
                ran_beside = reads.len() - 1;
                continue;
            }
            progress.calling = position;
            // What was written to follow a command that still runs does not run beside it: its
            // model is told, and asks for it again when it will.
            if let Some(why) = progress
                .skips
                .filter(|why| *why == said::NOT_RUN_NOW || self.only_reads(action).is_none())
            {
                let call = action.call();
                let answered = loop_call(turn_id, progress, call, true);
                progress.observations.push(
                    situation::observation_fragment(format!("tool:{}", call.name), why)
                        .answering(answered),
                );
                summary.every_action_refused = false;
                continue;
            }
            match action {
                HarnessAction::DirectToolCall(call) if call.name == crate::tools::EXEC_END => {
                    let ended = self
                        .end_command(handle, turn_id, progress, budget, call)
                        .await?;
                    summary.every_action_refused = false;
                    summary.made_progress |= ended;
                }
                HarnessAction::DirectToolCall(call) if call.name == crate::tools::EXEC_WAIT => {
                    let further = self
                        .wait_for_command(handle, turn_id, progress, budget, call)
                        .await?;
                    summary.every_action_refused = false;
                    summary.made_progress |= further;
                }
                HarnessAction::TaskStateProposal(call) => {
                    let effect = self.apply_proposal(handle, turn_id, progress, call)?;
                    summary.every_action_refused = false;
                    // "no task-state delta across N iterations": a proposal
                    // refused, or one that changed nothing, is no delta, so a
                    // model repeating one makes no progress.
                    summary.made_progress |= effect == ProposalEffect::Changed;
                }
                // Carried out by the loop, as a task-state proposal is: it
                // asks no capability and has no effect beyond the session's
                // own records.
                HarnessAction::DirectToolCall(call) if call.name == crate::questions::TOOL => {
                    budget
                        .check_running(self.clock.now())
                        .map_err(StopReason::Budget)?;
                    if let Err(reached) = budget.charge_tool_call() {
                        refuse_past_tool_limit(turn_id, progress, call, reached);
                        summary.every_action_refused = false;
                        continue;
                    }
                    let asked = self.ask_person(handle, turn_id, progress, call)?;
                    summary.every_action_refused = false;
                    summary.made_progress |= asked;
                }
                HarnessAction::DirectToolCall(call)
                | HarnessAction::PythonExecutionRequest(call)
                | HarnessAction::MemoryProposal(call)
                | HarnessAction::AgentDelegationRequest(call)
                    if self.carries_out(handle, action) =>
                {
                    // A Python execution is one tool call against the budget,
                    // whatever host calls it makes. **Provisional**: its host
                    // calls are journaled as operations each, and a budget on
                    // them waits for the budgets later milestones.
                    budget
                        .check_running(self.clock.now())
                        .map_err(StopReason::Budget)?;
                    if let Err(reached) = budget.charge_tool_call() {
                        refuse_past_tool_limit(turn_id, progress, call, reached);
                        summary.every_action_refused = false;
                        continue;
                    }
                    let Some(outcome) = self
                        .run_tool(handle, turn_id, progress, budget, call)
                        .await?
                    else {
                        // Held for an answer, not refused: the other calls of
                        // this response still run, and the turn then waits.
                        summary.held = true;
                        summary.every_action_refused = false;
                        continue;
                    };
                    Self::count(&mut summary, progress, call, &outcome);
                }
                unavailable => {
                    // Interpreted, and refused as unavailable rather than
                    // dispatched. The subsystem does not exist; saying so is
                    // more useful than a tool-not-found.
                    //
                    // The refusal is fed back as an observation and *not*
                    // journaled as an operation. Nothing was attempted, so
                    // there is no effect to record — and an earlier version
                    // that minted an operation id without inserting the row
                    // committed a status update for a row that did not exist,
                    // which rolled the transaction back and killed the turn
                    // before `turn.completed` was written. One ordinary model
                    // output left the turn `RUNNING` forever.
                    let call = unavailable.call();
                    summary.every_action_refused = false;
                    let said = match unavailable.awaited_milestone() {
                        Some(detail) => format!(
                            "`{}` is a {} action and is not available in this build; \
                             it arrives with {detail}",
                            call.name,
                            unavailable.name()
                        ),
                        None if matches!(unavailable, HarnessAction::MemoryProposal(_)) => {
                            format!(
                                "`{}` is not available: this host keeps no memory",
                                call.name
                            )
                        }
                        None if matches!(unavailable, HarnessAction::AgentDelegationRequest(_)) => {
                            format!(
                                "`{}` is not available: this agent cannot delegate",
                                call.name
                            )
                        }
                        None if handle.agent_id != handle.root_agent_id => format!(
                            "`{}` is not available: a delegated agent does not run Python",
                            call.name
                        ),
                        None => {
                            format!("`{}` is not available: this host runs no Python", call.name)
                        }
                    };
                    progress.observations.push(
                        situation::observation_fragment(format!("tool:{}", call.name), &said)
                            .answering(loop_call(turn_id, progress, call, true)),
                    );
                }
            }
        }
        Ok(summary)
    }

    /// `action`'s call, where it is one that only reads: it leaves nothing behind for a host
    /// to settle, holds nothing of the turn's, and may run beside another.
    fn only_reads<'c>(
        &self,
        action: &'c HarnessAction,
    ) -> Option<&'c oath_inference::contract::ToolCall> {
        use oath_core::operation::RecoveryStrategy as Recovery;
        let HarnessAction::DirectToolCall(call) = action else {
            return None;
        };
        let reads = matches!(
            self.catalog.recovery_of(&call.name, &call.arguments),
            Recovery::SafeRetry | Recovery::Recompute
        );
        // What waits, for a child or a process, ends its answer's calls by holding the turn;
        // what takes something up changes what the calls after it may do.
        let alone = matches!(
            call.name.as_str(),
            crate::questions::TOOL
                | "agents.join"
                | "process.wait"
                | "skills.activate"
                | "integrations.use"
        ) || call.name.starts_with("skill.");
        // One its model will not wait out is answered by itself.
        let waited_out = call.name != "exec"
            || !serde_json::from_str::<serde_json::Value>(&call.arguments).is_ok_and(|asked| {
                asked
                    .get("wait_seconds")
                    .is_some_and(|wait| !wait.is_null())
            });
        (reads && !alone && waited_out).then_some(call)
    }

    /// Run `reads`, an answer's calls from `first` on, at the same time. Each is requested,
    /// authorized and started in the model's order, as a call alone is; they run beside one
    /// another; and what each came to is recorded in the model's order again, so the record and
    /// what the model reads are what they would be had each waited for the one before.
    #[allow(clippy::too_many_arguments)]
    async fn read_at_once(
        &self,
        handle: &SessionHandle,
        turn_id: TurnId,
        progress: &mut TurnProgress,
        budget: &mut TurnBudget,
        first: usize,
        reads: &[&oath_inference::contract::ToolCall],
        summary: &mut ActionSummary,
    ) -> Result<(), StopReason> {
        let origin = CallOrigin::Model;
        // What stops the turn part way: those started by then end all the same, and are
        // recorded, before it does.
        let mut stopped = None;
        // Every one asked for before the first starts: a call asked for while another of the
        // turn runs is one its code makes.
        let mut asked = Vec::with_capacity(reads.len());
        for (beside, call) in reads.iter().copied().enumerate() {
            progress.calling = first + beside;
            if let Err(reached) = budget.check_running(self.clock.now()) {
                stopped = Some(StopReason::Budget(reached));
                break;
            }
            if let Err(reached) = budget.charge_tool_call() {
                refuse_past_tool_limit(turn_id, progress, call, reached);
                summary.every_action_refused = false;
                continue;
            }
            let caused_by = progress.last_event;
            let operation_id = self.request_operation(
                handle,
                turn_id,
                progress,
                call,
                progress.place(),
                caused_by,
            )?;
            asked.push((first + beside, call, operation_id, progress.last_event));
        }
        let mut running = Vec::with_capacity(asked.len());
        let mut waits = Vec::with_capacity(asked.len());
        for (position, call, operation_id, requested) in asked {
            progress.calling = position;
            progress.last_event = requested;
            let started = self
                .authorize_and_start(
                    handle,
                    turn_id,
                    progress,
                    budget,
                    operation_id,
                    call,
                    &origin,
                )
                .await;
            match started {
                Err(stop) => {
                    stopped = Some(stop);
                    break;
                }
                Ok(Started::Held) => {
                    summary.held = true;
                    summary.every_action_refused = false;
                }
                Ok(Started::Ended(outcome)) => Self::count(summary, progress, call, &outcome),
                Ok(Started::Running(started)) => {
                    let Running {
                        mut prepared,
                        ended,
                        mcp_integration,
                    } = *started;
                    // What one may pay other models is its share of what is left.
                    prepared.on_route(crate::tools::ViewRoute {
                        may_spend_micros: budget
                            .cost_left_micros()
                            .map(|left| left / reads.len() as u64),
                        may_write: budget.output_left().map(|left| left / reads.len() as u64),
                        ..progress.view_route.unwrap_or_default()
                    });
                    running.push((operation_id, call, prepared));
                    waits.push((position, call, ended, mcp_integration));
                }
            }
        }
        let (outcomes, by_words) = self.run_reads(handle, turn_id, progress, running).await;
        for ((position, call, ended, mcp_integration), ran) in waits.into_iter().zip(outcomes) {
            progress.calling = position;
            let outcome = match ran {
                commands::Ran::Ended(outcome) => *outcome,
                commands::Ran::RunsOn(command) => {
                    self.let_go(progress, call, command);
                    summary.every_action_refused = false;
                    continue;
                }
            };
            match self
                .conclude(
                    handle,
                    turn_id,
                    progress,
                    budget,
                    call,
                    &origin,
                    outcome,
                    ended,
                    mcp_integration,
                )
                .await?
            {
                Some(outcome) => Self::count(summary, progress, call, &outcome),
                None => {
                    summary.held = true;
                    summary.every_action_refused = false;
                }
            }
        }
        // What the same answer asked for after them was written to follow them.
        if by_words {
            progress.skips = progress.skips.or(Some(said::NOT_RUN_BESIDE));
        }
        stopped.map_or(Ok(()), Err)
    }

    /// Count what `call` came to towards what its answer's calls did.
    fn count(
        summary: &mut ActionSummary,
        progress: &mut TurnProgress,
        call: &oath_inference::contract::ToolCall,
        outcome: &ToolOutcome,
    ) {
        if !outcome.denied {
            summary.every_action_refused = false;
        }
        // Progress is learning something, not merely succeeding.
        // Lists "same tool call repeatedly fails" and "same memory
        // search repeated" as no-progress signals, and both are
        // invisible if any completed operation counts — a loop
        // reading the same file forever would look productive right
        // up to its model-call ceiling.
        let novel = progress
            .seen_observations
            .insert(format!("{}:{}", call.name, outcome.observation));
        summary.made_progress |= outcome.status == OperationStatus::Completed && novel;
    }

    /// Dispatch one direct tool call, journaling it as an operation.
    ///
    /// Every effectful action becomes an [`Operation`]. A request is not proof
    /// that an effect occurred, so `tool.call.requested`, `operation.started`,
    /// and the outcome are three events rather than one.
    async fn run_tool(
        &self,
        handle: &SessionHandle,
        turn_id: TurnId,
        progress: &mut TurnProgress,
        budget: &mut TurnBudget,
        call: &oath_inference::contract::ToolCall,
    ) -> Result<Option<ToolOutcome>, StopReason> {
        let caused_by = progress.last_event;
        let operation_id =
            self.request_operation(handle, turn_id, progress, call, progress.place(), caused_by)?;
        self.authorize_and_run(
            handle,
            turn_id,
            progress,
            budget,
            operation_id,
            call,
            &CallOrigin::Model,
        )
        .await
    }

    /// The host's own join of a turn's `running` children at its end,
    /// which never returns early: marked so by the host on the call it makes
    /// and in what it records of it, never by an identity or arguments a model
    /// could write. `None` when it was held, as [`Self::run_tool`]'s is.
    async fn host_join(
        &self,
        handle: &SessionHandle,
        turn_id: TurnId,
        progress: &mut TurnProgress,
        budget: &mut TurnBudget,
        running: crate::agents::JoinTargets,
    ) -> Result<Option<ToolOutcome>, StopReason> {
        let join = crate::agents::JoinRequest {
            agent_ids: running.agents,
            remote_task_ids: running.remote,
            program_task_ids: running.programs,
            at_turn_end: false,
        };
        let call = oath_inference::contract::ToolCall {
            call_id: crate::tools::HOSTS.to_owned(),
            name: "agents.join".to_owned(),
            arguments: serde_json::to_string(&join)
                .map_err(|e| StopReason::Failed(e.to_string()))?,
        };
        let record = crate::messages::RecordedJoin::host(&join);
        let recorded =
            serde_json::to_string(&record).map_err(|e| StopReason::Failed(e.to_string()))?;
        let caused_by = progress.last_event;
        let operation_id =
            self.request_recorded(handle, turn_id, progress, &call, &recorded, None, caused_by)?;
        // Marked by what the host recorded of it, as a resumption reads it.
        self.authorize_and_run(
            handle,
            turn_id,
            progress,
            budget,
            operation_id,
            &call,
            CallOrigin::of_join(record.at_turn_end),
        )
        .await
    }

    /// The files this turn's agent was given, not looked at yet ([`Self::given_of`]).
    fn given<'p>(
        &self,
        handle: &SessionHandle,
        progress: &'p mut TurnProgress,
    ) -> &'p [crate::given::ToLook] {
        let task = &progress.task;
        progress
            .given
            .get_or_insert_with(|| self.given_of(handle, task, &TurnHistory::default()))
    }

    /// The files the host looks at for this turn's agent, but for those it looked at in the
    /// turn's `history`: for the root those its person gave with the message this turn
    /// answers, and with the answers to what it asked; for a child those its `task` was
    /// handed. Text is given with the words, or offered, itself.
    fn given_of(
        &self,
        handle: &SessionHandle,
        task: &Task,
        history: &TurnHistory,
    ) -> Vec<crate::given::ToLook> {
        use crate::given::ToLook;
        let mut files: Vec<ToLook> = if handle.agent_id == handle.root_agent_id {
            let trigger = self.events.read_one(handle.trigger_event).ok().flatten();
            let message = trigger
                .as_ref()
                .and_then(|event| event.payload.said_by_the_person())
                .map(|message| message.files.clone())
                .unwrap_or_default();
            message
                .into_iter()
                .chain(history.answered_files.iter().cloned())
                .map(ToLook::from)
                .collect()
        } else {
            crate::given::handed(
                self.writer.database(),
                handle.session_id,
                &task.context_spec,
            )
        };
        files.retain(|file| {
            !file.media_type.starts_with("text/") && !history.given_seen.contains(&file.at)
        });
        files
    }

    /// Look at each file this turn's agent was given, as it would look at one itself, and
    /// record it as the host's own look.
    async fn look_at_given(
        &self,
        handle: &SessionHandle,
        turn_id: TurnId,
        progress: &mut TurnProgress,
        budget: &mut TurnBudget,
    ) -> Result<(), StopReason> {
        for file in progress.given.replace(Vec::new()).unwrap_or_default() {
            let call = oath_inference::contract::ToolCall {
                call_id: crate::tools::HOSTS.to_owned(),
                name: "artifact.view".to_owned(),
                arguments: file.arguments(),
            };
            let caused_by = progress.last_event;
            let operation_id = self.request_recorded(
                handle,
                turn_id,
                progress,
                &call,
                &call.arguments,
                None,
                caused_by,
            )?;
            self.authorize_and_run(
                handle,
                turn_id,
                progress,
                budget,
                operation_id,
                &call,
                &CallOrigin::HostLook,
            )
            .await?;
        }
        Ok(())
    }

    /// What records a call of this agent's, for its task, made in `turn_id`.
    fn ledger(
        &self,
        handle: &SessionHandle,
        turn_id: impl Into<Option<TurnId>>,
        progress: &TurnProgress,
    ) -> crate::calls::CallLedger<'a> {
        crate::calls::CallLedger {
            writer: self.writer,
            clock: self.clock,
            artifacts: self.artifacts,
            catalog: self.catalog,
            of: crate::calls::CallOf {
                principal_id: handle.principal_id,
                session_id: handle.session_id,
                turn_id: turn_id.into(),
                task_id: progress.task.id,
                agent_id: handle.agent_id,
                workspace_id: handle.workspace_id,
            },
        }
    }

    /// Journal a call as requested, an operation in `REQUESTED`, caused by
    /// `caused_by`: the one at `place` among its answer's, where its model
    /// made it.
    fn request_operation(
        &self,
        handle: &SessionHandle,
        turn_id: TurnId,
        progress: &mut TurnProgress,
        call: &oath_inference::contract::ToolCall,
        place: Option<u32>,
        caused_by: EventId,
    ) -> Result<OperationId, StopReason> {
        let recorded = &call.arguments;
        self.request_recorded(handle, turn_id, progress, call, recorded, place, caused_by)
    }

    /// As [`Self::request_operation`], recording `recorded` as the call's
    /// arguments: what the host records of a call it makes itself, its own
    /// join at a turn's end saying so, which a model's arguments are never
    /// let say.
    #[allow(clippy::too_many_arguments)]
    fn request_recorded(
        &self,
        handle: &SessionHandle,
        turn_id: TurnId,
        progress: &mut TurnProgress,
        call: &oath_inference::contract::ToolCall,
        recorded: &str,
        place: Option<u32>,
        caused_by: EventId,
    ) -> Result<OperationId, StopReason> {
        let (operation_id, requested) = self
            .ledger(handle, turn_id, progress)
            .requested(call, recorded, place, caused_by)?;
        progress.last_event = requested;
        progress
            .placed
            .extend(place.map(|place| (operation_id, place)));
        // The paths it names are reached, for the instruction files of
        // their directories from the next call.
        if let Some(held) = progress.instructions.as_mut()
            && let Ok(arguments) = serde_json::from_str::<serde_json::Value>(&call.arguments)
        {
            held.note(&call.name, &arguments);
        }
        // The model's call is recorded and nothing of it has run.
        oath_core::failpoint!("turn.tool_requested");
        Ok(operation_id)
    }

    /// Authorize a requested call, journal the authorization, run it, and
    /// record its outcome; or hold it for an answer.
    ///
    /// `None` when the call was held: an approval was raised for it and the
    /// operation stays `REQUESTED`, to be authorized again, under the same
    /// identity, when the turn resumes. Used for a fresh call and for a held
    /// one alike, so a resumed call goes through exactly the path a first one
    /// does; and for an execution's call of a method, which is its tool's
    /// call made from code: the same preparation, authorization, journal and
    /// outcome, and the same handler for a harness action's. Such a call is
    /// never held by its turn: what would hold the model's holds it inside its
    /// execution instead, a question to its person, a join of what still runs,
    /// a wait for a process, and it is prepared again once what it waited for
    /// has come (`origin`).
    #[allow(clippy::too_many_arguments)]
    async fn authorize_and_run(
        &self,
        handle: &SessionHandle,
        turn_id: TurnId,
        progress: &mut TurnProgress,
        budget: &mut TurnBudget,
        operation_id: OperationId,
        call: &oath_inference::contract::ToolCall,
        origin: &CallOrigin,
    ) -> Result<Option<ToolOutcome>, StopReason> {
        let started = match self
            .authorize_and_start(
                handle,
                turn_id,
                progress,
                budget,
                operation_id,
                call,
                origin,
            )
            .await?
        {
            Started::Held => {
                progress.kept_calls.insert(operation_id, call.clone());
                return Ok(None);
            }
            Started::Ended(outcome) => return Ok(Some(*outcome)),
            Started::Running(started) => *started,
        };
        let Running {
            prepared,
            ended,
            mcp_integration,
        } = started;
        // A call of the model's ends early where its turn is cancelled, or its
        // person has the turn hear them at once.
        let hears = matches!(origin, CallOrigin::Model) && !self.catalog.is_childs();
        let (halt, halted) = tokio::sync::watch::channel(false);
        let stop = if hears {
            halted.clone()
        } else {
            origin.stop(self)
        };
        let halting = async {
            if hears {
                tokio::select! {
                    () = self.cancellation.cancelled() => {}
                    () = self.told_now(handle, turn_id) => {}
                }
                let _ = halt.send(true);
            }
            std::future::pending::<()>().await;
        };
        let running = Box::pin(async {
            let outcome = if prepared.python().is_some() {
                self.run_python(
                    handle,
                    turn_id,
                    progress,
                    budget,
                    operation_id,
                    call,
                    prepared,
                    stop,
                )
                .await?
            } else if prepared.skill().is_some() {
                self.run_skill(
                    handle,
                    turn_id,
                    progress,
                    budget,
                    operation_id,
                    call,
                    prepared,
                    stop,
                )
                .await?
            } else if prepared.works_a_browser() {
                self.run_browser(
                    handle,
                    turn_id,
                    progress,
                    budget,
                    operation_id,
                    call,
                    prepared,
                    origin,
                    stop,
                )
                .await?
            } else if prepared.command().is_some() && matches!(origin, CallOrigin::Model) {
                let ran = Box::pin(self.run_command(
                    handle,
                    turn_id,
                    progress,
                    operation_id,
                    call,
                    prepared,
                    stop,
                ))
                .await?;
                match ran {
                    Some(outcome) => outcome,
                    None => return Ok((true, ToolOutcome::goes_on(operation_id, call))),
                }
            } else {
                // A command of an agent's code, which is not let go of, is one of these.
                let watched = self.ledger(handle, turn_id, progress);
                let mut mark = Marker::new(self, handle, turn_id, progress, operation_id, call);
                let printed = mark.printed.clone();
                let running = (self.catalog).execute_until(prepared, Some(stop), &mut mark);
                let outcome = watched.printing(operation_id, &printed, running).await;
                // The ledger refused the dispatch mark, so nothing was sent and
                // the turn cannot go on recording.
                if let Some(stop) = mark.failure {
                    return Err(stop);
                }
                outcome
            };
            Ok::<_, StopReason>((false, outcome))
        });
        let (goes_on, mut outcome) = tokio::select! {
            biased;
            ran = running => ran?,
            () = halting => unreachable!("it waits for the call to end"),
        };
        if goes_on {
            return Ok(Some(outcome));
        }
        if *halted.borrow()
            && outcome.status != OperationStatus::Completed
            && !self.cancellation.is_cancelled()
        {
            outcome.observation.push_str(said::STOPPED);
        }
        self.conclude(
            handle,
            turn_id,
            progress,
            budget,
            call,
            origin,
            outcome,
            ended,
            mcp_integration,
        )
        .await
    }

    /// Authorize one requested operation and start it, as [`Self::authorize_and_run`] does
    /// before it runs one: held for an answer, ended by a refusal, or journaled as started and
    /// ready to run.
    #[allow(clippy::too_many_arguments)]
    async fn authorize_and_start(
        &self,
        handle: &SessionHandle,
        turn_id: TurnId,
        progress: &mut TurnProgress,
        budget: &mut TurnBudget,
        operation_id: OperationId,
        call: &oath_inference::contract::ToolCall,
        origin: &CallOrigin,
    ) -> Result<Started, StopReason> {
        let requested_by = progress.last_event;
        let context = CapabilityContext {
            principal_id: handle.principal_id,
            agent_id: handle.agent_id,
            task_id: progress.task.id,
            session_id: handle.session_id,
            workspace_id: handle.workspace_id,
            operation: None,
        }
        .for_operation(OperationBinding {
            operation_id,
            requested_by,
        });

        // Authority is decided before the operation starts. A refusal is
        // recorded by the broker, naming this operation, and the operation fails
        // without ever starting; an authorization is journaled, with its grants,
        // before `operation.started`.
        //
        // What would hold the model's call holds code's inside its execution: a
        // question to its person, a join of what still runs, a wait for
        // processes that still run. Once what it waited for has come, it is
        // prepared again under its own operation, authorized again as a held
        // call is when its turn resumes. What a join from code waited for, kept
        // once it has waited (below).
        let mut joined: Option<crate::agents::JoinTargets> = None;
        let prepared = loop {
            let mut prepared = match self.catalog.prepare_as(
                operation_id,
                &context,
                call,
                matches!(origin, CallOrigin::HostJoin),
            ) {
                Ok(prepared) => (prepared.held_to_what_was_asked(self.writer.database()))
                    .map_err(|error| StopReason::Host(error.into()))?,
                Err(refused) if !refused.to_find.is_empty() => {
                    self.catalog.find(&refused.to_find).await;
                    continue;
                }
                Err(refused) => {
                    if let Some(asked) = &refused.approval_required {
                        if origin.can_wait() {
                            self.hold(handle, progress, operation_id, call, asked)?;
                            return Ok(Started::Held);
                        }
                        // Code waits for its person's answer inside its
                        // execution, where there is a person to ask; a host
                        // with none, an evaluation lab's, and a skill's
                        // runner answer `approval_required` at once.
                        if let Some(inside) = origin.inside()
                            && self.waits.asks_a_person()
                        {
                            match self
                                .wait_for_answer(
                                    handle,
                                    turn_id,
                                    progress,
                                    operation_id,
                                    call,
                                    asked,
                                    origin,
                                    inside,
                                )
                                .await?
                            {
                                None => continue,
                                Some(ended) => return Ok(Started::ended(ended)),
                            }
                        }
                    }
                    self.record_call_outcome(handle, turn_id, progress, call, &refused, origin)?;
                    self.activate_recorded_constraints(handle, turn_id, progress)?;
                    return Ok(Started::Ended(refused));
                }
            };

            // A join from code that waited inside its execution joins what
            // it waited for, resolved once, as a held join does: one that
            // named none would otherwise find its children, now ended, no
            // longer running.
            if let Some(targets) = joined.take() {
                let wake = crate::messages::wake_messages(
                    self.writer.database(),
                    handle.agent_id,
                    &targets,
                )
                .map_err(|e| StopReason::Failed(e.to_string()))?;
                prepared.keep_join_targets(targets, wake);
            }
            // A join from code is not woken again by a message an earlier
            // join of its execution showed it.
            if let CallOrigin::Sdk { shown, .. } = origin {
                prepared.without_wake(shown);
            }
            // A join whose children have not all ended is held, as a call that
            // needs an answer is: the turn waits for them, holding nothing, and
            // runs the join when they have. A child's unread question or block
            // ends it at once, without waiting.
            if let Some(targets) = prepared.join_targets() {
                let pending = self
                    .catalog
                    .pending_children(targets)
                    .map_err(|e| StopReason::Failed(e.to_string()))?;
                let spoken = origin.can_wait() && self.is_spoken_to(turn_id);
                if !pending.is_empty() && prepared.join_wake().is_empty() && !spoken {
                    if origin.can_wait() {
                        progress.held_joins.push((operation_id, targets.clone()));
                        return Ok(Started::Held);
                    }
                    // Code waits inside its execution while the children
                    // run and the remote tasks are followed.
                    if let (Some(_), Some(children)) = (origin.inside(), self.children) {
                        let targets = targets.clone();
                        match self
                            .join_inside(
                                handle,
                                turn_id,
                                progress,
                                operation_id,
                                call,
                                origin,
                                children,
                                &targets,
                            )
                            .await?
                        {
                            None => {
                                joined = Some(targets);
                                continue;
                            }
                            Some(ended) => return Ok(Started::ended(ended)),
                        }
                    }
                    return self
                        .cannot_wait(handle, turn_id, progress, operation_id, call, origin, {
                            "a join from code that runs outside an execution, a skill's \
                             runner's, does not wait for what still runs"
                        })
                        .map(Started::ended);
                }
            }
            // A wait whose processes all still run is held as a join is: the
            // turn waits durably, holding nothing, and runs the wait once one
            // of them has ended, when it answers with how each did. One with a
            // process already ended answers at once.
            if self.catalog.waits_for_processes(&prepared)
                && !(origin.can_wait() && self.is_spoken_to(turn_id))
            {
                if origin.can_wait() {
                    let process_ids = prepared.waited_processes().unwrap_or_default().to_vec();
                    progress.held_waits.push((operation_id, process_ids));
                    return Ok(Started::Held);
                }
                // Code waits inside its execution until one ends.
                if origin.inside().is_some() {
                    match self
                        .wait_for_processes(
                            handle,
                            turn_id,
                            progress,
                            operation_id,
                            call,
                            origin,
                            &prepared,
                        )
                        .await?
                    {
                        None => continue,
                        Some(ended) => return Ok(Started::ended(ended)),
                    }
                }
                return self
                    .cannot_wait(handle, turn_id, progress, operation_id, call, origin, {
                        "a wait from code that runs outside an execution, a skill's runner's, \
                         does not wait for processes that still run"
                    })
                    .map(Started::ended);
            }
            // A call to a remote MCP server whose person must sign in, or
            // consent to more, is held before anything of it is sent: its
            // operation stays `REQUESTED`, and the turn waits durably until
            // the integration's `integration.signed_in` commits or the person
            // declines. It is held after its authorization and any approval, so
            // a call the person would refuse never asks them to sign in.
            //
            // Code's call is held inside its execution instead, where there
            // is a person to ask, and prepared again once they sign. Either
            // hold is recorded by `integration.sign_in.requested`.
            if let Some(need) = self.catalog.sign_in_need(&prepared).await {
                if origin.can_wait() {
                    self.record_sign_in_hold(
                        handle,
                        turn_id,
                        progress,
                        operation_id,
                        call,
                        need.integration_id,
                        false,
                    )?;
                    progress
                        .held_sign_ins
                        .push((operation_id, need.integration_id));
                    return Ok(Started::Held);
                }
                if let Some(inside) = origin.inside()
                    && self.waits.asks_a_person()
                {
                    match self
                        .wait_for_sign_in(
                            handle,
                            turn_id,
                            progress,
                            operation_id,
                            call,
                            (need.integration_id, &need.integration),
                            origin,
                            inside,
                        )
                        .await?
                    {
                        None => continue,
                        Some(ended) => return Ok(Started::ended(ended)),
                    }
                }
                // With no person to ask, an evaluation lab's host and a
                // skill's runner, code is told at once, definitely, as it
                // is told `approval_required`.
                let refused = ToolCatalog::failed(
                    operation_id,
                    call,
                    &oath_execution::CapabilityError::SignInNeeded {
                        integration: need.integration,
                        scopes: need.scopes,
                        detail: need.detail,
                    },
                );
                self.record_call_outcome(handle, turn_id, progress, call, &refused, origin)?;
                return Ok(Started::ended(refused));
            }
            break prepared;
        };

        // An `artifact.view` is judged by the route whose answer called it,
        // and refused where that route takes no image, or reaches its model off
        // this host's network for an image classed to stay on it.
        let mut prepared = prepared;
        prepared.on_route(crate::tools::ViewRoute {
            may_spend_micros: budget.cost_left_micros(),
            may_write: budget.output_left(),
            ..progress.view_route.unwrap_or_default()
        });
        // A send to a remote agent counts against the turn's external-call
        // budget once it is authorized, before it starts; one past the limit is
        // refused, and the turn stops.
        if prepared.sends_to_another_agent()
            && let Err(exhausted) = budget.charge_external_call()
        {
            let refused = ToolCatalog::failed(
                operation_id,
                call,
                &oath_execution::CapabilityError::UnsupportedOperation {
                    detail: format!("the turn's {exhausted}, so nothing was sent"),
                },
            );
            self.record_call_outcome(handle, turn_id, progress, call, &refused, origin)?;
            // An execution in flight is not stopped part way: the code is
            // told, and every later send it makes is refused the same way
            // (budgets).
            if !origin.can_wait() {
                return Ok(Started::ended(refused));
            }
            return Err(StopReason::Budget(exhausted));
        }
        // Python runs only from the model's call: an execution's code never
        // starts another execution (`python.execute` has no method).
        if prepared.python().is_some() && !origin.can_wait() {
            return self
                .cannot_wait(handle, turn_id, progress, operation_id, call, origin, {
                    "python.execute is not reached from Python"
                })
                .map(Started::ended);
        }
        // A tainted task's agent keeps no process running on network its
        // taint did not answer: ended before this call runs, so nothing the
        // call carries reaches one.
        let ended = self
            .end_networks_before_taint(handle, progress, false)
            .await;
        self.begin_operation(handle, turn_id, progress, operation_id, call, &prepared)
            .await?;
        // The integration an MCP call is to, should its server refuse it as
        // needing a sign-in.
        let mcp_integration = prepared.mcp_integration();
        Ok(Started::Running(Box::new(Running {
            prepared,
            ended,
            mcp_integration,
        })))
    }

    /// Record what a call came to, and what follows from it, as [`Self::authorize_and_run`]
    /// does once one has run. `None` where it is to be made again once its person signs in.
    #[allow(clippy::too_many_arguments)]
    async fn conclude(
        &self,
        handle: &SessionHandle,
        turn_id: TurnId,
        progress: &mut TurnProgress,
        budget: &mut TurnBudget,
        call: &oath_inference::contract::ToolCall,
        origin: &CallOrigin,
        mut outcome: ToolOutcome,
        mut ended: Vec<oath_core::ids::ProcessId>,
        mcp_integration: Option<oath_core::ids::ExtensionId>,
    ) -> Result<Option<ToolOutcome>, StopReason> {
        // What the call paid other models is the turn's: a ceiling it passes is met before
        // the turn's next model call, as one of its own is.
        for usage in &outcome.spent {
            let _ = budget.record_usage(usage);
        }
        // A result that taints the task ends them too, before the agent or
        // its code reads it, and the agent is told which.
        if !outcome.taints.is_empty() {
            ended.extend(self.end_networks_before_taint(handle, progress, true).await);
        }
        if !ended.is_empty() {
            outcome.observation.push_str(&ended_for_taint(&ended));
        }
        self.record_call_outcome(handle, turn_id, progress, call, &outcome, origin)?;
        // A call its server refused before acting as needing its person's
        // sign-in, or more consent, ended definitely, and cannot return to
        // `REQUESTED` (forward only): the model's call is asked again as a new
        // operation, held unsent until the person signs in, then sent once.
        if outcome.needs_sign_in
            && origin.can_wait()
            && let Some(integration) = mcp_integration
        {
            let place = progress.placed.get(&outcome.operation_id).copied();
            let refused = progress.last_event;
            let again = self.request_operation(handle, turn_id, progress, call, place, refused)?;
            self.record_sign_in_hold(handle, turn_id, progress, again, call, integration, false)?;
            progress.held_sign_ins.push((again, integration));
            progress.kept_calls.insert(again, call.clone());
            return Ok(None);
        }
        // The messages a join showed whole are read with it, and not
        // compiled again as unread; one it had no room for is. A message is
        // read once its recipient's model is told of it, so what a join from
        // code showed the code is read with its execution's outcome, which says
        // which of them the model is told of, and not here.
        if outcome.status == OperationStatus::Completed {
            if origin.can_wait() {
                crate::messages::mark_read(
                    self.writer,
                    self.clock,
                    crate::messages::Reader {
                        agent_id: handle.agent_id,
                        session_id: handle.session_id,
                        task_id: progress.task.id,
                        principal_id: handle.principal_id,
                    },
                    &outcome.read_messages,
                    progress.last_event,
                )
                .map_err(StopReason::Host)?;
            }
            // A child that asked and waits for the answer: its turn waits
            // once this response's calls have run. Only the model's call: the
            // kernel's agent is the session's root, which has no parent to ask.
            if origin.can_wait()
                && call.name == "agents.message"
                && outcome
                    .value
                    .as_ref()
                    .is_some_and(|v| v["await_answer"] == serde_json::Value::Bool(true))
            {
                progress.awaiting = outcome
                    .value
                    .as_ref()
                    .and_then(|v| serde_json::from_value(v["message_id"].clone()).ok());
            }
        }
        // A policy denial during the call may have recorded a constraint.
        self.activate_recorded_constraints(handle, turn_id, progress)?;
        Ok(Some(outcome))
    }

    /// Journal an authorized call's authorization, then its start:
    /// `operation.authorized`, with its grants, before `operation.started`.
    async fn begin_operation(
        &self,
        handle: &SessionHandle,
        turn_id: TurnId,
        progress: &mut TurnProgress,
        operation_id: OperationId,
        call: &oath_inference::contract::ToolCall,
        prepared: &crate::tools::PreparedCall,
    ) -> Result<(), StopReason> {
        // The gate: nothing of an operation starts, a read's included, before
        // its span's restore point is taken.
        self.restore_gate(progress).await;
        progress.last_event = self.ledger(handle, turn_id, progress).began(
            operation_id,
            call,
            prepared,
            progress.last_event,
        )?;
        Ok(())
    }

    /// Mark an operation dispatched, in a commit of its own, immediately
    /// before its effect leaves the host: the next host settles an operation
    /// `STARTED` and unmarked `CANCELLED`, since its effect never left, and one
    /// marked by its strategy.
    fn record_dispatch(
        &self,
        handle: &SessionHandle,
        turn_id: TurnId,
        progress: &mut TurnProgress,
        operation_id: OperationId,
        files: Vec<oath_core::event::DispatchedFile>,
    ) -> Result<(), StopReason> {
        progress.last_event = self.ledger(handle, turn_id, progress).dispatched(
            operation_id,
            files,
            progress.last_event,
        )?;
        Ok(())
    }

    /// The tools offered to the model: the catalogue's, and `python.execute`
    /// where the host runs Python.
    fn offered_tools(
        &self,
        session: oath_core::ids::SessionId,
        agent: oath_core::ids::AgentId,
        task: oath_core::ids::TaskId,
    ) -> Vec<oath_inference::contract::ToolDescriptor> {
        let mut tools = self.catalog.offered_descriptors();
        if self.python.is_some() {
            tools.push(ToolCatalog::python_descriptor());
        }
        if self.memory.is_some() {
            tools.extend(ToolCatalog::memory_descriptors());
        }
        if self.catalog.offers_history() {
            tools.extend(crate::history_tools::descriptors());
        }
        if self.catalog.offers_about() {
            tools.push(crate::about_oath::descriptor());
        }
        if self.catalog.offers_mining() {
            tools.push(crate::eval::mining::MiningSource::descriptor());
        }
        // Offered where a deployment this host routes to takes an image, or the host
        // reads files of other kinds, whose words any model takes: so a host with
        // neither never offers a tool that could only be refused; each call is judged by
        // its own route.
        let reads = self.catalog.files().is_some();
        if reads
            || self.router.registry().deployments().iter().any(|entry| {
                entry
                    .adapter
                    .constraints()
                    .supported_modalities
                    .contains(&oath_core::inference::Modality::Image)
            })
        {
            tools.push(ToolCatalog::view_descriptor(reads));
        }
        if self.catalog.offers_notes() {
            tools.push(ToolCatalog::note_descriptor());
        }
        // A root with remote agents to delegate to is offered the delegation,
        // and joins and answers its remote tasks.
        // So is one whose person set up agent programs.
        let others = self.catalog.other_workers(session);
        if self.catalog.offers_messages() {
            tools.push(ToolCatalog::message_descriptor_for(others));
        }
        if self.catalog.offers_agents() {
            tools.extend(ToolCatalog::agent_descriptors_for(others));
        }
        tools.extend(self.catalog.web_descriptor());
        tools.extend(self.catalog.browser_descriptor());
        tools.extend(self.catalog.remote_descriptor());
        tools.extend(self.catalog.program_descriptor());
        // A session's root may ask its person, since its turn waits durably
        // for the answer; a child asks its parent.
        // And what the session is called is for its root to say.
        if !self.catalog.is_childs() {
            tools.push(crate::questions::descriptor());
            crate::titles::offer(&mut tools);
        }
        crate::examples::give(&mut tools);
        if let Some(extensions) = self.catalog.extensions() {
            if !self.catalog.is_childs() {
                tools.extend(crate::extensions::descriptors(&extensions.tool_policy()));
            } else if self.writer.database().reader().is_ok_and(|reader| {
                oath_store::repository::extension::activations(&reader, agent, task)
                    .is_ok_and(|active| !active.is_empty())
            }) {
                // A child has no catalog and no discovery tool; one handed
                // a skill loads its files.
                tools.push(crate::handed::activate_descriptor());
            }
            // The tools this agent selected for its task, by their local
            // names. A store that cannot be read costs the turn its selections,
            // never the turn.
            match extensions.selected_descriptors(agent, task) {
                Ok(selected) => tools.extend(selected),
                Err(error) => tracing::warn!(%error, "selected tools could not be read"),
            }
        }
        tools
    }

    /// Run a `python.execute` in the session's kernel, starting and
    /// restoring one if it has none.
    ///
    /// The SDK calls the code makes are operations of their own, each caused
    /// by this one's start, authorized and run by the same capabilities the
    /// direct tools use. The namespace is saved afterwards.
    #[allow(clippy::too_many_arguments)]
    async fn run_python(
        &self,
        handle: &SessionHandle,
        turn_id: TurnId,
        progress: &mut TurnProgress,
        budget: &mut TurnBudget,
        operation_id: OperationId,
        call: &oath_inference::contract::ToolCall,
        prepared: crate::tools::PreparedCall,
        stop: tokio::sync::watch::Receiver<bool>,
    ) -> Result<ToolOutcome, StopReason> {
        let unsupported = |detail: String| {
            ToolCatalog::failed(
                operation_id,
                call,
                &oath_execution::CapabilityError::UnsupportedOperation { detail },
            )
        };
        let Some(python) = self.python else {
            return Ok(unsupported("this host runs no Python".to_owned()));
        };
        let access = match self.catalog.python_access(&prepared) {
            Ok(access) => access,
            Err(error) => return Ok(ToolCatalog::failed(operation_id, call, &error)),
        };
        let request = prepared
            .python()
            .cloned()
            .expect("run_python is reached only for a Python execution");
        let owner = crate::kernels::KernelOwner {
            principal_id: handle.principal_id,
            session_id: handle.session_id,
            agent_id: handle.agent_id,
            task_id: progress.task.id,
            workspace_id: handle.workspace_id,
        };
        // A kernel waited for, where the host's are all in use, is waited
        // for no longer than the execution's own timeout.
        let (session, mut in_use) = match python
            .kernel_for(
                owner,
                access,
                progress.last_event,
                operation_id,
                request.timeout(),
                Some(stop.clone()),
            )
            .await
        {
            Ok(given) => given,
            // No code ran: a definite failure, said plainly.
            Err(error) => {
                return Ok(ToolCatalog::failed(
                    operation_id,
                    call,
                    &oath_execution::CapabilityError::ProcessFailed {
                        detail: format!("no kernel could be started: {error}"),
                    },
                ));
            }
        };

        // Its start causes every call it makes, and its request is written to
        // its kernel next, so it is marked dispatched now.
        let started = progress.last_event;
        self.record_dispatch(handle, turn_id, progress, operation_id, Vec::new())?;
        let watched = self.ledger(handle, turn_id, progress);
        let mut calls = SdkCalls::new(self, handle, turn_id, progress, budget, started, None)
            .displaying(session.record.id, operation_id)
            .waiting_inside();
        // Whether its code waits on its person, for what the host says when
        // its kernels are all in use.
        in_use
            .watching_person(oath_execution::python::kernel::HostCallHandler::person_waits(&calls));
        let printed = calls.printed.clone();
        let execution = operation_id.to_string();
        let running = session.kernel.execute(
            &execution,
            &request.code,
            request.timeout(),
            Some(stop),
            &mut calls,
        );
        let ran = watched.printing(operation_id, &printed, running).await;
        // A person's restart of the kernel, asked for while the code ran:
        // read in the one step that marks the code finished, with the
        // restart's own reading of what it found, so that the two agree on
        // whether the code was interrupted. The restart saves the namespace, or
        // sets it aside, and ends the kernel once this is done with it, so
        // nothing here saves or ends it.
        let restart = in_use.finish(
            ran.is_ok(),
            matches!(&ran, Ok(execution) if execution.interrupted == Some(Interrupted::Restarted)),
        );
        if restart.is_some() {
            // The restart's interrupt answered or given up, the execution's
            // outcome not recorded, the kernel neither saved nor ended.
            oath_core::failpoint!("kernel.restart_interrupted");
        }
        // The ledger refused a host call's record: the turn cannot go on
        // recording, whatever the code did next.
        if let Some(stop) = calls.failure.take() {
            return Err(stop);
        }
        // What its calls returned bounds what its result may claim, whether the
        // code finished or its kernel was lost.
        let evidence = calls.evidence();
        // What its joins read, said to the model whatever became of the
        // code; a message they showed the code is read only once the model is
        // told of it.
        let joined = calls.joined();
        let outcome = match ran {
            Ok(execution) => {
                let saved = match restart {
                    Some(_) => crate::kernels::SaveReport::default(),
                    None => python.save(&session).await,
                };
                if saved.ended.is_some() {
                    in_use.broken();
                }
                // A restart asked for once the code had finished, while this
                // saved: it interrupted nothing, and the execution's outcome
                // stands, but the next kernel is a new one.
                let restarted_after = match restart {
                    Some(_) => None,
                    None => session.restart_asked(),
                };
                let mut notes: Vec<String> = session
                    .restore_note
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .take()
                    .into_iter()
                    .collect();
                if let Some(restart) = restart {
                    notes.push(restart_note(
                        restart,
                        if execution.interrupted == Some(Interrupted::Restarted) {
                            "while this ran"
                        } else {
                            "as this ended"
                        },
                    ));
                } else if let Some(restart) = restarted_after {
                    notes.push(restart_note(restart, "once this had ended"));
                }
                // What could not be saved is said, every time.
                if restart.is_some() {
                    // Saved, or not, by the restart, which says so.
                } else if let Some(why) = &saved.failure {
                    notes.push(if restarted_after.is_some() {
                        format!("the namespace could not be saved ({why})")
                    } else if saved.ended.is_some() {
                        format!(
                            "the namespace could not be saved ({why}); the kernel was ended, \
                             and the next python.execute starts one restored from the last save"
                        )
                    } else {
                        format!("the namespace could not be saved ({why}); the last save stands")
                    });
                } else {
                    // A module or a function is never saved, and the catalog
                    // marks it; what is said here is what the code might
                    // have expected to keep.
                    let unexpected: Vec<_> = saved
                        .skipped
                        .iter()
                        .filter(|s| s.reason != oath_core::kernel::SkipReason::NotDurable)
                        .cloned()
                        .collect();
                    if !unexpected.is_empty() {
                        notes.push(format!(
                            "not saved: {}",
                            crate::kernels::listed(&unexpected)
                        ));
                    }
                    if saved.unlisted > 0 {
                        notes.push(format!(
                            "{} more name(s) not saved, past what one save lists",
                            saved.unlisted
                        ));
                    }
                }
                let unsaved: std::collections::BTreeSet<&str> =
                    saved.skipped.iter().map(|s| s.name.as_str()).collect();
                python_outcome(
                    self.artifacts,
                    operation_id,
                    call,
                    session.record.id,
                    &execution,
                    &notes,
                    &joined,
                    &unsaved,
                )
                .map_err(StopReason::Host)
            }
            Err(error) => {
                // A restart ends the kernel it interrupted itself.
                if restart.is_none()
                    && let Some(reason) = crate::kernels::ends_the_kernel(&error)
                {
                    python.discard(&owner, reason).await;
                }
                // The code may have done anything before the kernel was lost:
                // ambiguous, never collapsed into a failure.
                let mut lost = ToolCatalog::failed(
                    operation_id,
                    call,
                    &oath_execution::CapabilityError::ProcessFailed {
                        detail: format!("the kernel was lost: {error}"),
                    },
                );
                lost.status = OperationStatus::Unknown;
                let restored = session
                    .restore_note
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .take()
                    .map_or_else(String::new, |note| format!("\n{note}"));
                let head = match restart {
                    Some(restart) => format!(
                        "the person restarted the kernel while this ran, and the kernel ended \
                         before the code finished ({error}); what the code did before then is \
                         not known. The next python.execute starts a new kernel, {}{restored}",
                        next_kernel(restart),
                    ),
                    None => format!(
                        "the kernel was lost while running this ({error}); what the code did \
                         before then is not known. The next python.execute starts a new kernel, \
                         restored from the last save{restored}"
                    ),
                };
                let section =
                    joined_section(self.artifacts, &joined, false, joined_room(head.len()))
                        .map_err(StopReason::Host)?;
                // What an execution whose kernel stopped answering had
                // received before the kernel was ended: kept, said to be
                // partial, its output whole in an artifact where it does not
                // fit.
                let mut kept = Vec::new();
                let (partial, partial_reason) = match &error {
                    oath_execution::python::kernel::KernelError::Unresponsive {
                        partial: Some(execution),
                    } => {
                        let mut said =
                            "\nwhat it had printed and called before then, partial:\n".to_owned();
                        said.push_str(&failed_and_late(execution));
                        let artifacts = self.artifacts;
                        output_lines(&mut said, execution, &mut |text, kind| {
                            let artifact = artifacts.put(
                                text.as_bytes(),
                                oath_store::artifact::PutRequest::new(kind, "text/plain"),
                            )?;
                            kept.push(artifact.id);
                            Ok(artifact.id.to_string())
                        })
                        .map_err(StopReason::Host)?;
                        if !kept.is_empty() {
                            oath_core::failpoint!("execution.output_stored");
                        }
                        let reason = format!(
                            "\nwhat it had printed and called before then, partial:{}{}",
                            lines_of(&failed_and_late(execution)),
                            where_it_stopped(execution)
                        );
                        (said, reason)
                    }
                    _ => (String::new(), String::new()),
                };
                lost.observation = bounded(
                    &format!("{head}{}{partial}", section.lines()),
                    crate::tools::MAX_OBSERVATION_BYTES,
                );
                if restart.is_some() {
                    lost.error = Some("interrupted: the person restarted the kernel".to_owned());
                }
                // The observation of an outcome left unknown is not kept, so
                // what the code's joins read is carried in its reason, for
                // this turn's resumption and every later one; the messages they
                // read stay unread. So is what an unresponsive kernel's
                // execution had received.
                lost.error = lost
                    .error
                    .map(|error| format!("{error}{}{partial_reason}", section.lines()));
                lost.artifacts.extend(section.artifacts);
                lost.artifacts.extend(kept);
                Ok(lost)
            }
        };
        outcome.map(|outcome| with_evidence(outcome, evidence))
    }

    /// Run an invocation of an executable skill's export. Its host calls are
    /// SDK calls, each an operation of its own caused by the invocation's
    /// start, as a Python execution's are; the skill manager admits only those
    /// the invocation's intersection covers.
    #[allow(clippy::too_many_arguments)]
    async fn run_skill(
        &self,
        handle: &SessionHandle,
        turn_id: TurnId,
        progress: &mut TurnProgress,
        budget: &mut TurnBudget,
        operation_id: OperationId,
        call: &oath_inference::contract::ToolCall,
        prepared: crate::tools::PreparedCall,
        stop: tokio::sync::watch::Receiver<bool>,
    ) -> Result<ToolOutcome, StopReason> {
        let started = progress.last_event;
        let dispatching = Dispatching::new(
            operation_id,
            self.catalog.recovery_of(&call.name, &call.arguments),
        );
        let watched = self.ledger(handle, turn_id, progress);
        let mut calls = SdkCalls::new(
            self,
            handle,
            turn_id,
            progress,
            budget,
            started,
            Some(dispatching),
        );
        let printed = calls.printed.clone();
        let running = (self.catalog).execute_skill(prepared, &mut calls, Some(stop));
        let outcome = watched.printing(operation_id, &printed, running).await;
        // The ledger refused a host call's record: the turn cannot go on.
        if let Some(stop) = calls.failure.take() {
            return Err(stop);
        }
        Ok(outcome)
    }

    /// Do a list of steps in the agent's browser. Where a page leads elsewhere its person is
    /// asked, and what is done on a page of the web is recorded, as calls of the host's own
    /// caused by the list's start; one that waits for an answer waits as code's does, inside
    /// what waits for the list.
    #[allow(clippy::too_many_arguments)]
    async fn run_browser(
        &self,
        handle: &SessionHandle,
        turn_id: TurnId,
        progress: &mut TurnProgress,
        budget: &mut TurnBudget,
        operation_id: OperationId,
        call: &oath_inference::contract::ToolCall,
        prepared: crate::tools::PreparedCall,
        origin: &CallOrigin,
        stop: tokio::sync::watch::Receiver<bool>,
    ) -> Result<ToolOutcome, StopReason> {
        let started = progress.last_event;
        let dispatching = Dispatching::new(
            operation_id,
            self.catalog.recovery_of(&call.name, &call.arguments),
        );
        let mut calls = SdkCalls::new(
            self,
            handle,
            turn_id,
            progress,
            budget,
            started,
            Some(dispatching),
        );
        calls.of_a_browser = true;
        calls = if origin.can_wait() {
            calls.waiting_inside()
        } else {
            SdkCalls {
                inside: origin.inside().cloned(),
                ..calls
            }
        };
        let outcome = self
            .catalog
            .execute_browser(prepared, &mut calls, stop)
            .await;
        if let Some(stop) = calls.failure.take() {
            return Err(stop);
        }
        Ok(outcome)
    }

    /// Run one SDK host call as an operation of its own: requested, caused by
    /// the execution's start, then authorized, run and recorded by
    /// [`Self::authorize_and_run`], the path the model's call of the same tool
    /// takes. Nothing reaches the model: the code that made the call receives
    /// the result.
    ///
    /// A call that needs approval waits inside its execution for its
    /// person's answer, where `inside` says it can and the host has a person
    /// to ask, and runs once, under the grant the answer minted, or is refused;
    /// otherwise it fails with `approval_required`. An "allow once" answer is
    /// held for its operation, so its outcome's commit spends or ends it, as
    /// for any call.
    #[allow(clippy::too_many_arguments)]
    async fn run_sdk_call(
        &self,
        handle: &SessionHandle,
        turn_id: TurnId,
        progress: &mut TurnProgress,
        budget: &mut TurnBudget,
        execution_started: EventId,
        call: &oath_inference::contract::ToolCall,
        stop: tokio::sync::watch::Receiver<bool>,
        shown: Vec<oath_core::ids::AgentMessageId>,
        inside: Option<Inside>,
    ) -> Result<ToolOutcome, StopReason> {
        let mut operation_id =
            self.request_operation(handle, turn_id, progress, call, None, execution_started)?;
        let origin = CallOrigin::Sdk {
            stop,
            shown,
            inside,
        };
        loop {
            let outcome = self
                .authorize_and_run(
                    handle,
                    turn_id,
                    progress,
                    budget,
                    operation_id,
                    call,
                    &origin,
                )
                .await?
                .expect("a call from code is answered, never held");
            // A need its server revealed only in its answer to the call's own
            // request, a second `401` or a `403` asking more scope, ended
            // that operation `FAILED`, never back to `REQUESTED`; the code's
            // call goes on waiting inside its execution, held again as a new
            // `REQUESTED` operation, and is prepared again under it once the
            // person signs.
            if outcome.needs_sign_in
                && self.waits.asks_a_person()
                && let Some(inside) = origin.inside()
                && let Some(integration_id) = self
                    .catalog
                    .extensions()
                    .and_then(|host| host.extension_of(&call.name))
            {
                let refused = progress.last_event;
                operation_id =
                    self.request_operation(handle, turn_id, progress, call, None, refused)?;
                let name = self
                    .catalog
                    .extensions()
                    .and_then(|host| host.integration_name(integration_id))
                    .unwrap_or_else(|| integration_id.to_string());
                match self
                    .wait_for_sign_in(
                        handle,
                        turn_id,
                        progress,
                        operation_id,
                        call,
                        (integration_id, &name),
                        &origin,
                        inside,
                    )
                    .await?
                {
                    None => continue,
                    Some(ended) => return Ok(ended),
                }
            }
            return Ok(outcome);
        }
    }

    /// Record a call's outcome: the model's as a result of the turn's, which
    /// the next compilation shows; code's in the ledger alone, since its
    /// execution's result is what the model reads.
    fn record_call_outcome(
        &self,
        handle: &SessionHandle,
        turn_id: TurnId,
        progress: &mut TurnProgress,
        call: &oath_inference::contract::ToolCall,
        outcome: &ToolOutcome,
        origin: &CallOrigin,
    ) -> Result<(), StopReason> {
        if origin.can_wait() {
            let by_the_model = matches!(origin, CallOrigin::Model);
            self.record_tool_outcome(handle, turn_id, progress, call, outcome, by_the_model)
        } else {
            self.journal_outcome(handle, turn_id, progress, outcome)
        }
    }

    /// Answer a call of what would hold the model's turn with `unsupported`,
    /// recorded as the call's failure, where the code that made it cannot
    /// wait: a skill's runner's, which runs outside any execution, and
    /// `python.execute` from code. An execution's code waits inside it instead;
    /// the model's call of the same tool waits in its turn.
    #[allow(clippy::too_many_arguments)]
    fn cannot_wait(
        &self,
        handle: &SessionHandle,
        turn_id: TurnId,
        progress: &mut TurnProgress,
        operation_id: OperationId,
        call: &oath_inference::contract::ToolCall,
        origin: &CallOrigin,
        why: &str,
    ) -> Result<ToolOutcome, StopReason> {
        let refused = ToolCatalog::failed(
            operation_id,
            call,
            &oath_execution::CapabilityError::UnsupportedOperation {
                detail: why.to_owned(),
            },
        );
        self.record_call_outcome(handle, turn_id, progress, call, &refused, origin)?;
        Ok(refused)
    }

    /// Raise an approval for a held call, and hold it: what `turn.waiting`
    /// names.
    fn hold(
        &self,
        handle: &SessionHandle,
        progress: &mut TurnProgress,
        operation_id: OperationId,
        call: &oath_inference::contract::ToolCall,
        asked: &(
            oath_core::capability::Capability,
            oath_core::ids::WorkspaceId,
            oath_core::capability::ResourceScope,
        ),
    ) -> Result<(), StopReason> {
        let raised = self.raise_question(handle, progress, operation_id, call, asked, false)?;
        progress.held.push((raised.id, operation_id));
        Ok(())
    }

    /// Raise the question a call needs answered: a held call's, or one an
    /// execution's code waits on (`from_code`), which says so.
    ///
    /// The question names the capability the broker asked about, over the
    /// workspace it was asked over (a child's view for what acts on its
    /// files), and the operation it holds, so the grant an answer mints is for
    /// exactly this.
    fn raise_question(
        &self,
        handle: &SessionHandle,
        progress: &TurnProgress,
        operation_id: OperationId,
        call: &oath_inference::contract::ToolCall,
        asked: &(
            oath_core::capability::Capability,
            oath_core::ids::WorkspaceId,
            oath_core::capability::ResourceScope,
        ),
        from_code: bool,
    ) -> Result<oath_core::capability::ApprovalRequest, StopReason> {
        let asker = if from_code {
            crate::calls::Asker::Code
        } else {
            crate::calls::Asker::Model
        };
        self.ledger(handle, None, progress)
            .asked(self.approvals, operation_id, call, asked, asker)
            .map_err(StopReason::Host)
    }

    /// Wait inside an execution for the person's answer to the question a
    /// call from its code needs: raised as a held call's is, its operation
    /// `REQUESTED`, the question told to the session's clients by
    /// `approval.requested` and to a host whose person reads its terminal
    /// ([`crate::waits::ExecutionWaits::subscribe`]); the time waited is added
    /// to the execution's deadline.
    ///
    /// `None` when the answer allowed the call: it is authorized again
    /// under its own operation and run. Otherwise the outcome it ended with,
    /// recorded, the call never run: denied, or past its time, or its task
    /// ended, as a held call's answer refuses it (`denied`, so code raises
    /// `oath.CapabilityDenied`); or its execution ended first, which
    /// withdraws the question and ends the call `CANCELLED`.
    #[allow(clippy::too_many_arguments)]
    async fn wait_for_answer(
        &self,
        handle: &SessionHandle,
        turn_id: TurnId,
        progress: &mut TurnProgress,
        operation_id: OperationId,
        call: &oath_inference::contract::ToolCall,
        asked: &(
            oath_core::capability::Capability,
            oath_core::ids::WorkspaceId,
            oath_core::capability::ResourceScope,
        ),
        origin: &CallOrigin,
        inside: &Inside,
    ) -> Result<Option<ToolOutcome>, StopReason> {
        use crate::waits::Answer;
        let raised = self.raise_question(handle, progress, operation_id, call, asked, true)?;
        self.waits.tell(crate::waits::WaitingQuestion {
            session_id: handle.session_id,
            approval_id: raised.id,
            operation_id,
            tool: call.name.clone(),
            capability: raised.capability.to_string(),
            reason: raised.reason.clone(),
            taint: raised.taint,
        });
        // Asked, and nothing of the call run: a host that ends here leaves
        // the execution `UNKNOWN`, the question withdrawn and the call
        // never run (fault row).
        oath_core::failpoint!("sdk.waiting_for_answer");
        let mut stop = origin.stop(self);
        inside.person.begin();
        let answered = crate::waits::answer(
            self.writer,
            self.approvals,
            self.clock,
            raised.id,
            &mut stop,
        )
        .await;
        inside.person.end();
        let (why, status) = match answered.map_err(StopReason::Host)? {
            Answer::Granted if progress.state.status.is_terminal() => (
                "its task ended before it could run",
                OperationStatus::Failed,
            ),
            Answer::Granted => return Ok(None),
            Answer::Denied => ("the person asked denied it", OperationStatus::Failed),
            Answer::Lapsed => (
                "the approval it waited for expired without an answer",
                OperationStatus::Failed,
            ),
            Answer::Withdrawn => (
                "its question was withdrawn before it was answered",
                OperationStatus::Failed,
            ),
            Answer::Stopped => {
                match self.approvals.cancel(raised.id) {
                    // Answered, expired or withdrawn meanwhile: either way
                    // it no longer waits, and the call is not run.
                    Ok(()) | Err(oath_execution::ApprovalError::NotPending { .. }) => {}
                    Err(oath_execution::ApprovalError::Store(error)) => {
                        return Err(StopReason::Host(error.into()));
                    }
                    Err(other) => {
                        return Err(StopReason::Host(RuntimeError::Refused(other.to_string())));
                    }
                }
                (
                    "its execution ended before its question was answered, and the question \
                     was withdrawn",
                    OperationStatus::Cancelled,
                )
            }
        };
        let ended = self.unrun(operation_id, call, why, status);
        self.record_call_outcome(handle, turn_id, progress, call, &ended, origin)?;
        // A person's no is a constraint, recorded with the answer, which
        // binds the task's next request alike.
        self.activate_recorded_constraints(handle, turn_id, progress)?;
        Ok(Some(ended))
    }

    /// Wait inside an execution for what a join from its code names: the
    /// session's children run and its remote tasks are followed while the code
    /// waits, as while a turn waits, until each it names has ended or a message
    /// from one wakes it, or the execution ends first. Counted against the
    /// execution's timeout, since no person is waited for.
    ///
    /// `None` when the join is to be prepared again and run; otherwise its
    /// outcome, recorded, never run: the execution ended first.
    #[allow(clippy::too_many_arguments)]
    async fn join_inside(
        &self,
        handle: &SessionHandle,
        turn_id: TurnId,
        progress: &mut TurnProgress,
        operation_id: OperationId,
        call: &oath_inference::contract::ToolCall,
        origin: &CallOrigin,
        children: &dyn SessionChildren,
        targets: &crate::agents::JoinTargets,
    ) -> Result<Option<ToolOutcome>, StopReason> {
        let shown: Vec<oath_core::ids::AgentMessageId> = match origin {
            CallOrigin::Sdk { shown, .. } => shown.clone(),
            CallOrigin::Model | CallOrigin::HostJoin | CallOrigin::HostLook => Vec::new(),
        };
        let mut stop = origin.stop(self);
        let watching = stop.clone();
        let catalog = self.catalog;
        let database = self.writer.database();
        let agent_id = handle.agent_id;
        // What the join waits for has come: each it names has ended, or one
        // sent a message that wakes it, which the code has not been shown;
        // or the execution is ending. A store that cannot be read ends the
        // wait, and the join's own preparation then says why.
        let done = move || -> bool {
            *watching.borrow()
                || catalog
                    .pending_children(targets)
                    .is_ok_and(|pending| pending.is_empty())
                || crate::messages::wake_messages(database, agent_id, targets)
                    .is_ok_and(|wake| wake.iter().any(|message| !shown.contains(&message.id)))
        };
        let mut bus = self.writer.subscribe();
        let session_id = handle.session_id;
        while !done() {
            children
                .run_while_joined(&self.cancellation, stop.clone(), &done)
                .await
                .map_err(StopReason::Host)?;
            if done() {
                break;
            }
            // Nothing moves now: a child waits for its person, or a remote
            // task on its agent. Something in the session may move it.
            crate::waits::something_changes(&mut bus, &mut stop, |event| {
                event.session_id == Some(session_id)
            })
            .await;
        }
        if !*stop.borrow() {
            return Ok(None);
        }
        let ended = self.unrun(
            operation_id,
            call,
            "its execution ended before what it joins had",
            OperationStatus::Cancelled,
        );
        self.record_call_outcome(handle, turn_id, progress, call, &ended, origin)?;
        Ok(Some(ended))
    }

    /// Wait inside an execution until one of the processes a wait from its
    /// code names ends, heard from the supervisor's record of its end;
    /// counted against the execution's timeout.
    ///
    /// `None` when the wait is to be prepared again and run; otherwise its
    /// outcome, recorded, never run: the execution ended first, and the
    /// processes go on.
    #[allow(clippy::too_many_arguments)]
    async fn wait_for_processes(
        &self,
        handle: &SessionHandle,
        turn_id: TurnId,
        progress: &mut TurnProgress,
        operation_id: OperationId,
        call: &oath_inference::contract::ToolCall,
        origin: &CallOrigin,
        prepared: &crate::tools::PreparedCall,
    ) -> Result<Option<ToolOutcome>, StopReason> {
        let mut stop = origin.stop(self);
        let mut bus = self.writer.subscribe();
        while self.catalog.waits_for_processes(prepared) {
            if *stop.borrow() {
                let ended = self.unrun(
                    operation_id,
                    call,
                    "its execution ended before any process it waited for did; the processes \
                     go on",
                    OperationStatus::Cancelled,
                );
                self.record_call_outcome(handle, turn_id, progress, call, &ended, origin)?;
                return Ok(Some(ended));
            }
            crate::waits::something_changes(&mut bus, &mut stop, |event| {
                matches!(event.payload, DomainEvent::ProcessEnded(_))
            })
            .await;
        }
        Ok(None)
    }

    /// Record that a call to a remote MCP server is held unsent for its
    /// person's sign-in, the model's or a call from an execution's code:
    /// `integration.sign_in.requested`, on the session's stream, naming the
    /// integration, the held operation, still `REQUESTED`, its turn and agent,
    /// the tool and `from_code`, so every client presents the held call as it
    /// is held. Nothing of a token, an address or a scope's consent text.
    #[allow(clippy::too_many_arguments)]
    fn record_sign_in_hold(
        &self,
        handle: &SessionHandle,
        turn_id: TurnId,
        progress: &mut TurnProgress,
        operation_id: OperationId,
        call: &oath_inference::contract::ToolCall,
        integration_id: oath_core::ids::ExtensionId,
        from_code: bool,
    ) -> Result<EventEnvelope, StopReason> {
        let held = self.ledger(handle, turn_id, progress).held_for_sign_in(
            turn_id,
            operation_id,
            call,
            integration_id,
            from_code,
            progress.last_event,
        )?;
        progress.last_event = held.id;
        Ok(held)
    }

    /// Wait inside an execution for the person's sign-in a call from its
    /// code needs, as [`Self::wait_for_answer`] waits for an answer: the call
    /// held unsent, its operation `REQUESTED`, the hold recorded and told to
    /// the session's clients by `integration.sign_in.requested` and to a host
    /// whose person reads its terminal
    /// ([`crate::waits::ExecutionWaits::subscribe_sign_ins`]); the time waited
    /// added to the execution's deadline.
    ///
    /// `None` when the integration was signed in to since the hold: the call
    /// is prepared again under its own operation, authorized again as a held
    /// call is, and sent once, or held again if it still needs a sign-in.
    /// Otherwise the outcome it ended with, recorded, nothing of it sent: the
    /// person declined, read here from the decline's record so the writer
    /// of an operation in flight stays this process, `FAILED` and raised as
    /// `oath.SignInDeclined`; no sign-in came within
    /// [`crate::waits::SIGN_IN_LIFETIME`], `FAILED` and raised as
    /// `oath.SignInRequired`; or the execution ended first, `CANCELLED`.
    #[allow(clippy::too_many_arguments)]
    async fn wait_for_sign_in(
        &self,
        handle: &SessionHandle,
        turn_id: TurnId,
        progress: &mut TurnProgress,
        operation_id: OperationId,
        call: &oath_inference::contract::ToolCall,
        (integration_id, integration): (oath_core::ids::ExtensionId, &str),
        origin: &CallOrigin,
        inside: &Inside,
    ) -> Result<Option<ToolOutcome>, StopReason> {
        use crate::waits::SignInSettled;
        let held = self.record_sign_in_hold(
            handle,
            turn_id,
            progress,
            operation_id,
            call,
            integration_id,
            true,
        )?;
        self.waits.tell_sign_in(crate::waits::WaitingSignIn {
            session_id: handle.session_id,
            operation_id,
            tool: call.name.clone(),
            integration_id,
            integration: integration.to_owned(),
        });
        // Held, and nothing of the call sent: a host that ends here leaves
        // the execution `UNKNOWN` and the call, never marked dispatched,
        // settled `CANCELLED` at the next start (row).
        oath_core::failpoint!("sdk.waiting_for_sign_in");
        let mut stop = origin.stop(self);
        inside.person.begin();
        let settled = self
            .ledger(handle, turn_id, progress)
            .sign_in(&held, operation_id, integration_id, &mut stop)
            .await;
        inside.person.end();
        let mut ended = match settled.map_err(StopReason::Host)? {
            SignInSettled::SignedIn => return Ok(None),
            SignInSettled::Declined => ToolCatalog::failed(
                operation_id,
                call,
                &oath_execution::CapabilityError::SignInDeclined {
                    integration: integration.to_owned(),
                },
            ),
            SignInSettled::Lapsed => ToolCatalog::failed(
                operation_id,
                call,
                &oath_execution::CapabilityError::SignInNeeded {
                    integration: integration.to_owned(),
                    scopes: Vec::new(),
                    detail: format!(
                        "no sign-in to integration {integration} came within a day of the call \
                         waiting for it, so the call was not sent; sign in with `oath extension \
                         login {integration}` and call it again"
                    ),
                },
            ),
            SignInSettled::Stopped => self.unrun(
                operation_id,
                call,
                "its execution ended before its person signed in, and nothing of it was sent",
                OperationStatus::Cancelled,
            ),
        };
        // Ended here, never sent: nothing of it is held again.
        ended.needs_sign_in = false;
        self.record_call_outcome(handle, turn_id, progress, call, &ended, origin)?;
        Ok(Some(ended))
    }

    /// The outcome of a call that was never run, saying `why`: `CANCELLED`
    /// as a call its turn ended is, or refused (`denied`) as a held call its
    /// answer refused is.
    fn unrun(
        &self,
        operation_id: OperationId,
        call: &oath_inference::contract::ToolCall,
        why: &str,
        status: OperationStatus,
    ) -> ToolOutcome {
        not_run(self.catalog, operation_id, call, why, status)
    }

    /// Bring recorded constraints into force, and load the ones in force.
    ///
    /// The broker and the approval desk *record* a constraint when a person or
    /// a rule denies something; they never touch `TaskState`. This runtime is
    /// `TaskState`'s writer for the turn and holds its version, so a second
    /// writer would make every one of its own updates a version conflict.
    /// Activation is therefore here, as an ordinary `task.state.updated` naming
    /// `ACTIVE_CONSTRAINT_IDS`, and it adds only: a recorded constraint that is
    /// `ACTIVE` and not yet in force joins `active_constraint_ids`, and nothing
    /// is removed by this path.
    fn activate_recorded_constraints(
        &self,
        handle: &SessionHandle,
        turn_id: TurnId,
        progress: &mut TurnProgress,
    ) -> RuntimeResult<()> {
        let reader = self.writer.database().reader()?;
        let recorded = constraint_repo::list_for_task(&reader, progress.task.id)?;
        let newly_binding: Vec<_> = recorded
            .iter()
            .filter(|c| {
                c.status == TaskConstraintStatus::Active
                    && !progress.state.active_constraint_ids.contains(&c.id)
            })
            .map(|c| c.id)
            .collect();

        if !newly_binding.is_empty() && !progress.state.status.is_terminal() {
            let mut next = progress.state.clone();
            next.version = progress.state.version + 1;
            next.active_constraint_ids.extend(newly_binding);
            next.updated_at = self.clock.now();
            next.source_events.push(progress.last_event);
            let changed = progress.state.changed_fields(&next);
            let expected_version = progress.state.version;
            progress.last_event = self
                .commit(
                    NewEvent::builder(
                        StreamRef::task(progress.task.id),
                        self.clock.now(),
                        DomainEvent::TaskStateUpdated(oath_core::event::TaskStateUpdated {
                            task_id: next.task_id,
                            status: next.status,
                            version: next.version,
                            changed,
                        }),
                    )
                    .principal(handle.principal_id)
                    .session(handle.session_id)
                    .turn(turn_id)
                    .task(progress.task.id)
                    .agent(handle.agent_id)
                    .caused_by(progress.last_event),
                    vec![StateMutation::ReplaceTaskState {
                        state: Box::new(next.clone()),
                        expected_version,
                    }],
                )?
                .id;
            progress.state = next;
        }

        progress.constraints = recorded
            .into_iter()
            .filter(|c| progress.state.active_constraint_ids.contains(&c.id))
            .collect();
        Ok(())
    }

    /// End this agent's processes that still run holding network its
    /// task's private-data taint did not answer, when the task is tainted
    /// or `tainting`, a result about to taint it
    /// ([`crate::tools::ToolCatalog::end_networks_before_taint`]). A store
    /// that cannot say whether the task is tainted ends them, failing
    /// closed. Returns those ended.
    async fn end_networks_before_taint(
        &self,
        handle: &SessionHandle,
        progress: &TurnProgress,
        tainting: bool,
    ) -> Vec<oath_core::ids::ProcessId> {
        let tainted = tainting
            || self
                .writer
                .database()
                .reader()
                .and_then(|reader| {
                    oath_store::repository::taint::get(
                        &reader,
                        progress.task.id,
                        oath_core::task::TaintKind::PrivateData,
                    )
                })
                .map_or(true, |taint| taint.is_some());
        if !tainted {
            return Vec::new();
        }
        self.end_commands_before_taint(progress).await;
        self.catalog
            .end_networks_before_taint(
                progress.task.id,
                oath_execution::background::Starter {
                    agent_id: handle.agent_id,
                    workspace_id: handle.workspace_id,
                },
            )
            .await
    }

    /// Commit a tool's result and keep its observation for the next compilation.
    ///
    /// A tool result is not appended to a conversation array. It becomes an
    /// event, artifacts, and a bounded observation, and the next context
    /// compilation decides what to include.
    ///
    /// `by_the_model` where the model made the call: its result carries the
    /// call, sent with it as their provider's own pair; the host's own join
    /// at a turn's end, which the model never asked for, carries none.
    fn record_tool_outcome(
        &self,
        handle: &SessionHandle,
        turn_id: TurnId,
        progress: &mut TurnProgress,
        call: &oath_inference::contract::ToolCall,
        outcome: &ToolOutcome,
        by_the_model: bool,
    ) -> Result<(), StopReason> {
        self.journal_outcome(handle, turn_id, progress, outcome)?;
        if call.name == "artifact.view" && outcome.status == OperationStatus::Completed {
            progress
                .looked
                .extend(crate::files::looked_at(&outcome.observation));
        }
        if call.name == crate::searching::TOOL && outcome.status == OperationStatus::Completed {
            progress
                .pages
                .extend(crate::searching::seen_of(&outcome.observation, |id| {
                    self.words_kept(id)
                }));
        }
        progress.results.push(crate::observation::Observation {
            tool: call.name.clone(),
            operation_id: outcome.operation_id,
            text: outcome.observation.clone(),
            artifacts: outcome.artifacts.clone(),
            sources: outcome.sources.clone(),
            failed: outcome.status != OperationStatus::Completed,
            evidence: outcome.evidence_authority,
            shown: outcome.viewed.iter().map(|one| one.artifact_id).collect(),
            image: (outcome.status == OperationStatus::Completed && !outcome.viewed.is_empty())
                .then(|| crate::observation::PendingImage::new(outcome.viewed.clone())),
            carried: false,
            notes: Vec::new(),
            asked: by_the_model.then(|| crate::observation::Asked {
                arguments: call.arguments.clone(),
                response: progress.answering,
                place: progress.placed.get(&outcome.operation_id).copied(),
            }),
            after: None,
        });
        Ok(())
    }

    /// Commit a call's outcome to the ledger, and nothing else.
    fn journal_outcome(
        &self,
        handle: &SessionHandle,
        turn_id: TurnId,
        progress: &mut TurnProgress,
        outcome: &ToolOutcome,
    ) -> Result<(), StopReason> {
        progress.last_event = self
            .ledger(handle, turn_id, progress)
            .ended(outcome, progress.last_event)?;
        Ok(())
    }

    /// Commit an operation's event with what it does to the answers held
    /// for it, in one transaction, and return the operation's event's identity.
    fn commit_with_held(
        &self,
        builder: oath_core::event::NewEventBuilder,
        mutations: Vec<StateMutation>,
        operation_id: OperationId,
        held: crate::grants::Held,
        attribute: impl Fn(oath_core::event::NewEventBuilder) -> oath_core::event::NewEventBuilder,
    ) -> RuntimeResult<EventId> {
        Ok(crate::grants::commit_with_held(
            self.writer,
            builder.build(),
            mutations,
            operation_id,
            held,
            self.clock.now(),
            attribute,
        )?
        .id)
    }

    /// Validate and apply a model's task-state proposal.
    ///
    /// Returns what the proposal did to the task's state. A rejection is fed
    /// back as an observation rather than raised: makes rejection a validation
    /// outcome, and a model that gets told why can supply a correct version.
    fn apply_proposal(
        &self,
        handle: &SessionHandle,
        turn_id: TurnId,
        progress: &mut TurnProgress,
        call: &oath_inference::contract::ToolCall,
    ) -> Result<ProposalEffect, StopReason> {
        let caused_by = progress.last_event;
        // One result for the call, sent with it as their pair, however many
        // things it says.
        let said = |progress: &mut TurnProgress, lines: &[String], failed: bool| {
            let answered = loop_call(turn_id, progress, call, failed);
            progress.observations.push(
                situation::observation_fragment("task.update", &lines.join("\n"))
                    .answering(answered),
            );
        };
        match self.propose_state(handle, turn_id, progress, call, caused_by, true)? {
            Proposed::Rejected(reason) => {
                said(
                    progress,
                    &[format!("the task-state proposal was rejected: {reason}")],
                    true,
                );
                Ok(ProposalEffect::Refused)
            }
            Proposed::Unchanged { title } => {
                let mut lines = vec!["the proposal changed nothing of the task".to_owned()];
                lines.extend(title);
                said(progress, &lines, false);
                Ok(ProposalEffect::Unchanged)
            }
            Proposed::Applied {
                changed,
                changeset,
                title,
            } => {
                let mut lines = Vec::new();
                if let Some(changeset) = changeset {
                    lines.push(format!(
                        "your changes were recorded as change set {} ({} file(s){}); it is \
                         published only once a verifier passes it",
                        changeset.id,
                        changeset.file_changes.len(),
                        if changeset.excluded_paths.is_empty() {
                            String::new()
                        } else {
                            format!(
                                ", {} path(s) Git ignores left out",
                                changeset.excluded_paths.len()
                            )
                        }
                    ));
                }
                let version = progress.state.version;
                lines.push(format!(
                    "execution state is now version {version} ({} field(s) changed)",
                    changed.len()
                ));
                lines.extend(title);
                said(progress, &lines, false);
                Ok(ProposalEffect::Changed)
            }
        }
    }

    /// Carry out a `task.update` an execution's code made, by the handler
    /// the model's reaches: the same validation, the same records, caused by the
    /// execution's start, and the turn's own state follows, so the model's next
    /// context shows the update. A rejection, a stale version among them, which names
    /// the current one, is `invalid_arguments`.
    fn propose_from_code(
        &self,
        handle: &SessionHandle,
        turn_id: TurnId,
        progress: &mut TurnProgress,
        execution_started: EventId,
        call: &oath_inference::contract::ToolCall,
    ) -> Result<Result<serde_json::Value, HostCallError>, StopReason> {
        Ok(
            match self.propose_state(handle, turn_id, progress, call, execution_started, false)? {
                Proposed::Rejected(reason) => Err(HostCallError {
                    kind: "invalid_arguments".to_owned(),
                    message: bounded(&reason, MAX_REJECTION_DETAIL_BYTES),
                }),
                Proposed::Unchanged { title } => Ok(serde_json::json!({
                    "task_id": progress.state.task_id,
                    "version": progress.state.version,
                    "status": progress.state.status,
                    "changed": [],
                    "title": title,
                })),
                Proposed::Applied {
                    changed,
                    changeset,
                    title,
                } => Ok(serde_json::json!({
                    "task_id": progress.state.task_id,
                    "version": progress.state.version,
                    "status": progress.state.status,
                    "changed": changed,
                    "changeset_id": changeset.map(|changeset| changeset.id),
                    "event_id": progress.last_event,
                    "title": title,
                })),
            },
        )
    }

    /// Validate a task-state proposal and, if it changes anything, commit
    /// it, caused by `caused_by`, and make it the turn's state: the one
    /// handler a model's and code's `task.update` reach. `model` is whether the
    /// proposal came in the model's answer, where an answer delivering its
    /// result and proposing in the same breath is not stale for the delivery
    /// alone.
    fn propose_state(
        &self,
        handle: &SessionHandle,
        turn_id: TurnId,
        progress: &mut TurnProgress,
        call: &oath_inference::contract::ToolCall,
        caused_by: EventId,
        model: bool,
    ) -> Result<Proposed, StopReason> {
        let mut proposal = match TaskStateProposal::parse(&call.arguments) {
            Ok(proposal) => proposal,
            Err(rejection) => return Ok(Proposed::Rejected(rejection.to_string())),
        };
        // An answer that delivers its result and proposes in the same breath
        // saw the state as it was before its own delivery; that delivery,
        // and nothing else, is not a reason to call the proposal stale.
        if model
            && progress.delivered_from == Some(proposal.expected_task_state_version)
            && progress.state.version == proposal.expected_task_state_version + 1
        {
            proposal.expected_task_state_version = progress.state.version;
        }
        let next = match proposal.apply(&progress.state, caused_by, self.clock.now()) {
            Ok(next) => next,
            Err(rejection) => return Ok(Proposed::Rejected(rejection.to_string())),
        };
        // A task with a result schema completes only with its result
        // delivered: saying so is not doing it.
        if next.status == TaskStatus::Completed
            && progress.state.status != TaskStatus::Completed
            && progress.task.result_schema.is_some()
            && next.deliverable_ref.is_none()
        {
            return Ok(Proposed::Rejected(
                "this task has a result schema, so it completes only once its result is \
                 delivered as structured output; deliver it, and propose COMPLETED in the same \
                 answer"
                    .to_owned(),
            ));
        }
        let changed = progress.state.changed_fields(&next);
        if changed.is_empty() {
            return Ok(Proposed::Unchanged {
                title: self.named(handle, turn_id, progress, &proposal, caused_by),
            });
        }

        // An implementer's completion makes its overlay into a change set,
        // committed with the completion, so a child never completes without
        // its change set and no change set is made from a view already ended. A
        // finalization that refuses refuses the completion, naming why, and the
        // child may fix it and complete again.
        let mut batch = Vec::new();
        let mut made = None;
        if next.status == TaskStatus::Completed
            && progress.state.status != TaskStatus::Completed
            && let Some((workspaces, view)) = self.catalog.overlay()
        {
            match workspaces.prepare_changeset(*view, Vec::new()) {
                Ok(None) => {}
                Ok(Some(changeset)) => {
                    let by = oath_execution::isolation::Attribution {
                        principal_id: handle.principal_id,
                        session_id: Some(handle.session_id),
                        task_id: Some(progress.task.id),
                        agent_id: Some(handle.agent_id),
                    };
                    let (event, mutations) =
                        workspaces.changeset_created(&changeset, &by, Some(caused_by));
                    batch.push((event, mutations));
                    made = Some(changeset);
                }
                Err(oath_execution::isolation::WorkspaceError::Unpublishable { reason }) => {
                    return Ok(Proposed::Rejected(format!(
                        "what you changed cannot be made into a change set ({reason}); remove \
                         it and propose COMPLETED again"
                    )));
                }
                Err(error) => {
                    return Err(StopReason::Host(RuntimeError::Refused(format!(
                        "the child's change set could not be made: {error}"
                    ))));
                }
            }
        }

        let expected_version = progress.state.version;
        batch.push((
            NewEvent::builder(
                StreamRef::task(progress.task.id),
                self.clock.now(),
                DomainEvent::TaskStateUpdated(oath_core::event::TaskStateUpdated {
                    task_id: next.task_id,
                    status: next.status,
                    version: next.version,
                    changed: changed.clone(),
                }),
            )
            .principal(handle.principal_id)
            .session(handle.session_id)
            .turn(turn_id)
            .task(progress.task.id)
            .agent(handle.agent_id)
            .caused_by(caused_by)
            .build(),
            vec![StateMutation::ReplaceTaskState {
                state: Box::new(next.clone()),
                expected_version,
            }],
        ));
        let recorded = self
            .writer
            .commit_all(batch)
            .map_err(|e| StopReason::Host(e.into()))?;
        progress.last_event = recorded.last().map(|e| e.id).unwrap_or(progress.last_event);
        progress.state = next;
        let title = self.named(handle, turn_id, progress, &proposal, caused_by);
        Ok(Proposed::Applied {
            changed,
            changeset: made.map(Box::new),
            title,
        })
    }

    /// Call the session what `proposal` calls it, where it does, and what its agent is told of
    /// that. A title that cannot be kept costs the update nothing.
    fn named(
        &self,
        handle: &SessionHandle,
        turn_id: TurnId,
        progress: &TurnProgress,
        proposal: &TaskStateProposal,
        caused_by: EventId,
    ) -> Option<String> {
        let title = proposal.title.as_deref()?;
        // Said, and the update taken without it: what the agent has done is not refused for a name.
        if handle.agent_id != handle.root_agent_id {
            return Some(
                "`title` was not taken: it names the session, which its own agent does".into(),
            );
        }
        if oath_core::session::title_of(title).is_none() {
            return Some("`title` was not taken: nothing in it can be read".into());
        }
        let given = crate::titles::give(
            self.writer,
            handle.session_id,
            oath_core::session::TitleGiver::Agent,
            Some(title),
            self.clock.now(),
            |builder| {
                builder
                    .principal(handle.principal_id)
                    .turn(turn_id)
                    .task(progress.task.id)
                    .agent(handle.agent_id)
                    .caused_by(caused_by)
            },
        );
        Some(match given {
            Ok((called, _)) => crate::titles::told(&called),
            Err(error) => {
                tracing::warn!(session_id = %handle.session_id, %error, "a title was not kept");
                "the title could not be kept".to_owned()
            }
        })
    }

    /// Whether this host carries out `action` for the agent `handle` names:
    /// an ordinary tool's call always reaches its preparation, which refuses
    /// what is not offered; a harness action only where its subsystem is. The
    /// one rule for the model's call and for an SDK method's.
    fn carries_out(&self, handle: &SessionHandle, action: &HarnessAction) -> bool {
        match action {
            HarnessAction::DirectToolCall(_) | HarnessAction::TaskStateProposal(_) => true,
            // `python.execute` is authorized as `process.exec` and runs in
            // the session's one kernel, so a child's `exec` would reach it: a
            // delegated agent never runs Python, whatever it holds.
            HarnessAction::PythonExecutionRequest(_) => {
                self.python.is_some() && handle.agent_id == handle.root_agent_id
            }
            HarnessAction::MemoryProposal(_) => self.memory.is_some(),
            HarnessAction::AgentDelegationRequest(_) => self.catalog.offers_agents(),
        }
    }

    /// Move the task to `RUNNING` because a turn has begun working it.
    ///
    /// A deterministic host update, evented like any other execution change so
    /// the ledger shows when work actually started.
    fn set_task_running(
        &self,
        handle: &SessionHandle,
        turn_id: TurnId,
        progress: &mut TurnProgress,
    ) -> RuntimeResult<()> {
        let mut next = progress.state.clone();
        next.version = progress.state.version + 1;
        next.status = TaskStatus::Running;
        next.updated_at = self.clock.now();
        next.source_events.push(progress.last_event);
        let changed = progress.state.changed_fields(&next);
        let expected_version = progress.state.version;

        progress.last_event = self
            .commit(
                NewEvent::builder(
                    StreamRef::task(progress.task.id),
                    self.clock.now(),
                    DomainEvent::TaskStateUpdated(oath_core::event::TaskStateUpdated {
                        task_id: next.task_id,
                        status: next.status,
                        version: next.version,
                        changed,
                    }),
                )
                .principal(handle.principal_id)
                .session(handle.session_id)
                .turn(turn_id)
                .task(progress.task.id)
                .agent(handle.agent_id)
                .caused_by(progress.last_event),
                vec![StateMutation::ReplaceTaskState {
                    state: Box::new(next.clone()),
                    expected_version,
                }],
            )?
            .id;
        progress.state = next;
        Ok(())
    }

    fn close_invocation(
        &self,
        handle: &SessionHandle,
        turn_id: TurnId,
        progress: &mut TurnProgress,
        invocation_id: InvocationId,
        completion: InvocationCompletion,
    ) -> RuntimeResult<()> {
        let InvocationCompletion {
            status,
            usage,
            finish_reason,
            structured_output_mechanism,
            error_class,
            reasoning_carried,
            billing,
            goes_on,
        } = completion;
        progress.last_event = self
            .commit(
                NewEvent::builder(
                    StreamRef::inference(invocation_id),
                    self.clock.now(),
                    DomainEvent::InferenceInvocationCompleted(
                        oath_core::event::InferenceInvocationCompleted {
                            invocation_id,
                            // The status is the fallback, not `Error`: a
                            // cancelled invocation its own finish reason, and
                            // recording one durably as an error would make a
                            // cancellation indistinguishable from a provider
                            // failure for the life of the ledger.
                            finish_reason: finish_reason
                                .unwrap_or_else(|| InvocationCompletion::reason_for(status)),
                            usage,
                            structured_output_mechanism,
                            error_class,
                            reasoning_carried,
                            billing: Some(billing),
                            goes_on,
                        },
                    ),
                )
                .principal(handle.principal_id)
                .session(handle.session_id)
                .turn(turn_id)
                .task(progress.task.id)
                .agent(handle.agent_id)
                .caused_by(progress.last_event),
                vec![StateMutation::CompleteInferenceInvocation {
                    invocation_id,
                    status,
                    usage,
                    finish_reason,
                    structured_output_mechanism,
                    error_class,
                    reasoning_carried,
                    billing: Some(billing),
                }],
            )?
            .id;
        Ok(())
    }

    /// Record what a call observed of `deployment`'s health, and a change of
    /// its state as `inference.deployment.health.changed` on the system's
    /// stream.
    fn observe(
        &self,
        deployment: DeploymentId,
        observed: Observed,
        progress: &mut TurnProgress,
    ) -> RuntimeResult<()> {
        // Committed as it is made, so that sessions observing one
        // deployment at once record its changes in order.
        let now = self.clock.now();
        self.router
            .health()
            .record_then(deployment, observed, now, |changed| {
                crate::models::record_health(self.writer, now, changed, Some(progress.last_event))
            })
    }

    /// Settle what the next compilation shows of the images looked at, this turn's
    /// and the last of the turns before, those read once: held to the room they may
    /// take; each classed as its artifact's record says now, never lower than a
    /// compilation before read it; and each whose file has changed said to be, once.
    fn settle_looks(&self, handle: &SessionHandle, turn_id: TurnId, progress: &mut TurnProgress) {
        use oath_store::artifact::ArtifactCatalog as _;
        let cost = |attachment: &oath_core::context::Attachment| {
            self.estimator.estimate_attachment(attachment)
        };
        let mut earlier = match progress.earlier_looks.take() {
            Some(earlier) => earlier,
            None => {
                let (tokens, looked, earlier) =
                    self.earlier_looks(handle, turn_id, progress.looks_room, &cost);
                progress.looks_room.tokens = progress.looks_room.tokens.or(tokens);
                // Before what this turn has looked at itself, where it waited since.
                let since = progress
                    .results
                    .iter()
                    .filter(|result| result.is_a_look())
                    .filter_map(|result| crate::files::looked_at(&result.text));
                progress.looked = looked.into_iter().chain(since).collect();
                progress.pages =
                    crate::searching::seen_by_any(&self.session_events(handle), |id| {
                        self.words_kept(id)
                    });
                earlier
            }
        };
        // A worker says where in what it looked at each thing stands, and an answer that
        // says it on is checked against what the worker saw: before what this agent looked
        // at itself, which a name both know means first.
        let said_on = progress
            .results
            .iter()
            .filter(|result| result.tool.starts_with("agents.") && result.text.contains("[["))
            .count();
        if said_on > progress.said_on {
            progress.said_on = said_on;
            let events = self.session_events(handle);
            let theirs = crate::citing::looked_at_by_any(&events);
            progress.looked.splice(0..0, theirs);
            progress.pages = crate::searching::seen_by_any(&events, |id| self.words_kept(id));
        }
        crate::looks::make_room(
            &mut earlier,
            &mut progress.results,
            progress.looks_room,
            cost,
        );
        crate::looks::tell_of_changes(&mut earlier, &mut progress.results, |path| {
            self.catalog.current_hash(path)
        });
        let catalog =
            oath_store::artifact::SqliteArtifactCatalog::new(Arc::clone(self.writer.database()));
        crate::looks::reclass(earlier.iter_mut().chain(&mut progress.results), |id| {
            catalog
                .get(id)
                .ok()
                .flatten()
                .map(|record| (record.sensitivity, record.shown_by_yes))
        });
        progress.earlier_looks = Some(earlier);
    }

    /// What the route of `turn_id`'s last model call is to an
    /// `artifact.view`: the route whose answer a resumed turn's held calls
    /// came, as it stands now. Neither where the turn made none, or its
    /// deployment is gone.
    fn last_view_route(&self, turn_id: TurnId) -> RuntimeResult<crate::tools::ViewRoute> {
        let reader = self.writer.database().reader()?;
        let Some(manifest) =
            oath_store::repository::inference::list_manifests_for_turn(&reader, turn_id)?.pop()
        else {
            return Ok(crate::tools::ViewRoute::default());
        };
        let Some(route) =
            oath_store::repository::inference::get_route(&reader, manifest.route_decision_id)?
        else {
            return Ok(crate::tools::ViewRoute::default());
        };
        Ok(crate::tools::ViewRoute {
            room: Some(manifest.input_budget / crate::looks::SHARE),
            ..self.view_route(route.selected_deployment_id)
        })
    }

    /// The most a call to `deployment` may carry of what was looked at.
    fn looks_room(&self, deployment: DeploymentId) -> crate::looks::Room {
        let Some(entry) = self.router.registry().get(deployment) else {
            return crate::looks::Room::default();
        };
        crate::looks::Room {
            tokens: None,
            bytes: entry.adapter.attached_bytes(),
            beside: entry.adapter.attached_beside_documents(),
            heard: entry.adapter.files_taken().heard_in_all,
        }
    }

    /// What a route to `deployment` is to an `artifact.view`: whether its
    /// model takes an image, and whether the call stays on this host's network,
    /// the scripted model or a deployment reached at a loopback or a private
    /// address, as routing judges it. Neither for a deployment the router does
    /// not hold.
    fn view_route(&self, deployment: DeploymentId) -> crate::tools::ViewRoute {
        let on_host = self.router.keeps_on_host(deployment);
        let Some(entry) = self.router.registry().get(deployment) else {
            return crate::tools::ViewRoute {
                on_host,
                ..crate::tools::ViewRoute::default()
            };
        };
        let adapter = &entry.adapter;
        crate::tools::ViewRoute {
            takes_images: adapter
                .constraints()
                .supported_modalities
                .contains(&oath_core::inference::Modality::Image),
            image_side: adapter.constraints().image_long_edge,
            on_host,
            files: adapter.files_taken(),
            room: None,
            page_tokens: crate::files::page_tokens(|page| adapter.estimate_attachment_tokens(page)),
            may_spend_micros: None,
            may_write: None,
        }
    }

    fn routing_detail(&self, error: &oath_inference::RoutingError) -> String {
        let exclusions = match error {
            oath_inference::RoutingError::NoCandidate { exclusions }
            | oath_inference::RoutingError::PolicyBlocked { exclusions } => exclusions,
            other => return other.to_string(),
        };
        let named: Vec<String> = exclusions
            .iter()
            .map(|e| {
                let name = self.router.registry().get(e.deployment_id).map_or_else(
                    || e.deployment_id.to_string(),
                    |d| d.deployment.name.clone(),
                );
                format!("{name}: {}", e.reason)
            })
            .collect();
        format!("{error}; {}", named.join("; "))
    }

    /// How `handle`'s agent is routed for `task`: as `VERIFICATION` for a
    /// verifier, `AGENT_SUBTASK` for any other child and `AGENT_FOREGROUND` for the
    /// conversation's own agent; and for a verifier
    /// whose profile prefers it, the model family of the implementer whose
    /// change set it checks, read from the model of the implementer's latest
    /// lease, which every decision it made was made under. None where the
    /// records name no such model: the preference is soft, and finding nothing
    /// to prefer away from is not a failure.
    fn routing_role(&self, handle: &SessionHandle, task: &Task) -> RuntimeResult<RoutingRole> {
        use oath_core::agent::EpistemicRole;
        use oath_store::repository::agent as agent_repo;
        let reader = self.writer.database().reader()?;
        let role = if handle.agent_id == handle.root_agent_id {
            RoutingRole::FOREGROUND
        } else {
            RoutingRole::WORKER
        };
        let Some(profile) = agent_repo::get_agent(&reader, handle.agent_id)?
            .map(|agent| agent_repo::get_profile(&reader, agent.profile_id))
            .transpose()?
            .flatten()
        else {
            return Ok(role);
        };
        if profile.epistemic_role != EpistemicRole::Verifier {
            return Ok(role);
        }
        let verifying = RoutingRole {
            workload: WorkloadClass::Verification,
            prefers_another_family: profile.inference_requirements.prefer_different_model_family,
            other_family: None,
        };
        if !verifying.prefers_another_family {
            return Ok(verifying);
        }
        drop(reader);
        let family = match task.context_spec.changesets().next() {
            Some(changeset) => {
                crate::program_tasks::maker_family(self.writer.database(), changeset)?
            }
            None => None,
        };
        Ok(RoutingRole {
            other_family: family,
            ..verifying
        })
    }

    /// What `handle`'s agent's profile requires of a model, its
    /// `[inference]` (a profile expresses requirements such as
    /// reasoning strength, tool support, a context minimum, modalities and
    /// structured output); none where the agent has no profile. The built-in
    /// profiles state none but a verifier's preference for another family, so
    /// it is a file a person writes, a `root.toml` among them, that gives one.
    fn profile_requirements(&self, handle: &SessionHandle) -> RuntimeResult<InferenceRequirements> {
        let reader = self.writer.database().reader()?;
        Ok(agent_repo::get_agent(&reader, handle.agent_id)?
            .map(|agent| agent_repo::get_profile(&reader, agent.profile_id))
            .transpose()?
            .flatten()
            .map(|profile| profile.inference_requirements)
            .unwrap_or_default())
    }

    /// The intent an invocation of `task`'s is routed by: what `demand`
    /// needs, what the agent's `profile` requires on top of it, and the
    /// level a person `preferred`, the session's or the host's default. A
    /// requirement only ever adds to the demand's: the larger minimum, either's
    /// modalities, either's need of tools or of a schema.
    #[allow(clippy::too_many_arguments)]
    fn intent(
        &self,
        handle: &SessionHandle,
        task: &Task,
        demand: &oath_core::context::ContextDemand,
        workload: WorkloadClass,
        profile: &InferenceRequirements,
        preferred: Option<oath_core::inference::ReasoningIntensity>,
    ) -> InferenceIntent {
        let mut modalities = demand.modality_requirements.clone();
        for modality in &profile.required_modalities {
            if !modalities.contains(modality) {
                modalities.push(*modality);
            }
        }
        InferenceIntent {
            id: self.writer.ids().next(),
            workload_class: workload,
            session_id: handle.session_id,
            agent_id: Some(handle.agent_id),
            task_id: Some(task.id),
            budget_id: task.budget_id,
            context_demand_id: Some(demand.id),
            requirements: InferenceRequirements {
                min_context_tokens: profile.min_context_tokens,
                min_output_tokens: match (demand.minimum_output_capacity, profile.min_output_tokens)
                {
                    (Some(demand), Some(profile)) => Some(demand.max(profile)),
                    (demand, profile) => demand.or(profile),
                },
                required_modalities: modalities,
                requires_tools: !demand.tool_requirements.is_empty() || profile.requires_tools,
                requires_structured_output: demand.structured_output_required
                    || profile.requires_structured_output,
                // The level the profile requires, if it states one, which no
                // deployment is asked to approximate.
                desired_reasoning: profile.desired_reasoning,
                // The profile's, set by the caller with the family it prefers
                // away.
                prefer_different_model_family: false,
            },
            // The person's, met by the nearest level a deployment offers
            // where it lacks it (approximation, their policy).
            desired_reasoning: preferred,
            created_at: self.clock.now(),
        }
    }

    /// The output contract a task's `result_schema` asks for, stored once so
    /// every invocation can cite it; for a verifier's task, with the rule its
    /// verdict is held to.
    fn output_contract(
        &self,
        handle: &SessionHandle,
        task: &Task,
    ) -> RuntimeResult<Option<OutputContract>> {
        let Some(schema) = &task.result_schema else {
            return Ok(None);
        };
        let verdict = {
            use oath_store::repository::agent as agent_repo;
            let reader = self.writer.database().reader()?;
            agent_repo::get_agent(&reader, handle.agent_id)?
                .map(|agent| agent_repo::get_profile(&reader, agent.profile_id))
                .transpose()?
                .flatten()
                .is_some_and(|profile| {
                    profile.epistemic_role == oath_core::agent::EpistemicRole::Verifier
                })
        };
        let bytes = serde_json::to_vec(schema)
            .map_err(|e| RuntimeError::Configuration(format!("the result schema: {e}")))?;
        // `Blob`: nothing closed list names a schema, and a schema is not a
        // report, a trace or a result set.
        let artifact = self.artifacts.put(
            &bytes,
            oath_store::artifact::PutRequest::new(
                oath_core::artifact::ArtifactKind::Blob,
                "application/schema+json",
            ),
        )?;
        Ok(Some(OutputContract {
            schema: schema.clone(),
            artifact_id: artifact.id,
            digest: artifact.digest.to_string(),
            verdict,
        }))
    }

    /// What policy permits routing to do for this invocation, asked afresh each
    /// time, as fallback parsing always was.
    fn routing_permissions(
        &self,
        handle: &SessionHandle,
        task: &Task,
        demand: &oath_core::context::ContextDemand,
    ) -> RoutingPermissions {
        crate::models::permissions(
            self.writer.database(),
            SettingContext {
                principal_id: handle.principal_id,
                session_id: Some(handle.session_id),
                task_id: Some(task.id),
                workspace_id: Some(handle.workspace_id),
            },
            demand.structured_output_required,
        )
    }

    /// Validate what an invocation produced, and record the outcome.
    ///
    /// A valid value becomes the task's deliverable. Anything else is an
    /// output-contract failure: recorded, and the turn fails.
    #[allow(clippy::too_many_arguments)]
    fn check_output(
        &self,
        handle: &SessionHandle,
        turn_id: TurnId,
        progress: &mut TurnProgress,
        invocation_id: InvocationId,
        mechanism: StructuredOutputMechanism,
        checked: Checked,
    ) -> Result<(), StopReason> {
        let (reason, detail, raw) = match checked {
            Checked::Nothing => return Ok(()),
            Checked::Valid(value) => {
                self.deliver(handle, turn_id, progress, invocation_id, mechanism, &value)?;
                return Ok(());
            }
            Checked::Rejected {
                reason,
                detail,
                raw,
            } => (reason, detail, raw),
        };
        self.reject(
            handle,
            turn_id,
            progress,
            invocation_id,
            reason,
            &detail,
            Some(&raw),
        )?;
        Err(StopReason::Failed(format!(
            "the structured output was rejected ({reason:?}): {detail}"
        )))
    }

    /// Record a validated value as the task's deliverable.
    ///
    /// Two events: `task.deliverable.produced` names where it came from, and
    /// `task.state.updated`, caused by it, sets `deliverable_ref`, because
    /// every execution-state change goes through that event. The task's status
    /// is untouched: an answer completes nothing.
    fn deliver(
        &self,
        handle: &SessionHandle,
        turn_id: TurnId,
        progress: &mut TurnProgress,
        invocation_id: InvocationId,
        mechanism: StructuredOutputMechanism,
        value: &serde_json::Value,
    ) -> RuntimeResult<()> {
        let bytes = serde_json::to_vec(value)
            .map_err(|e| RuntimeError::Configuration(format!("the deliverable: {e}")))?;
        let artifact = self.artifacts.put(
            &bytes,
            oath_store::artifact::PutRequest::new(
                oath_core::artifact::ArtifactKind::Blob,
                "application/json",
            ),
        )?;
        progress.last_event = self
            .commit(
                NewEvent::builder(
                    StreamRef::task(progress.task.id),
                    self.clock.now(),
                    DomainEvent::TaskDeliverableProduced(
                        oath_core::event::TaskDeliverableProduced {
                            task_id: progress.task.id,
                            invocation_id,
                            mechanism,
                            deliverable_ref: artifact.id,
                        },
                    ),
                )
                .principal(handle.principal_id)
                .session(handle.session_id)
                .turn(turn_id)
                .task(progress.task.id)
                .agent(handle.agent_id)
                .caused_by(progress.last_event),
                Vec::new(),
            )?
            .id;

        let mut next = progress.state.clone();
        next.version = progress.state.version + 1;
        next.deliverable_ref = Some(artifact.id);
        next.updated_at = self.clock.now();
        next.source_events.push(progress.last_event);
        let changed = progress.state.changed_fields(&next);
        let expected_version = progress.state.version;
        progress.last_event = self
            .commit(
                NewEvent::builder(
                    StreamRef::task(progress.task.id),
                    self.clock.now(),
                    DomainEvent::TaskStateUpdated(oath_core::event::TaskStateUpdated {
                        task_id: next.task_id,
                        status: next.status,
                        version: next.version,
                        changed,
                    }),
                )
                .principal(handle.principal_id)
                .session(handle.session_id)
                .turn(turn_id)
                .task(progress.task.id)
                .agent(handle.agent_id)
                .caused_by(progress.last_event),
                vec![StateMutation::ReplaceTaskState {
                    state: Box::new(next.clone()),
                    expected_version,
                }],
            )?
            .id;
        progress.delivered_from = Some(progress.state.version);
        progress.state = next;
        progress.delivered = true;
        Ok(())
    }

    /// Record an output-contract failure.
    ///
    /// The raw value, when there is one, is kept as an artifact for diagnosis
    /// under ordinary retention; it is never a deliverable.
    #[allow(clippy::too_many_arguments)]
    fn reject(
        &self,
        handle: &SessionHandle,
        turn_id: TurnId,
        progress: &mut TurnProgress,
        invocation_id: InvocationId,
        reason: OutputRejectionReason,
        detail: &str,
        raw: Option<&str>,
    ) -> RuntimeResult<()> {
        let raw_value_ref = match raw {
            Some(raw) => Some(
                self.artifacts
                    .put(
                        raw.as_bytes(),
                        oath_store::artifact::PutRequest::new(
                            oath_core::artifact::ArtifactKind::ModelIoTrace,
                            "text/plain",
                        ),
                    )?
                    .id,
            ),
            None => None,
        };
        progress.last_event = self
            .commit(
                NewEvent::builder(
                    StreamRef::inference(invocation_id),
                    self.clock.now(),
                    DomainEvent::InferenceOutputRejected(
                        oath_core::event::InferenceOutputRejected {
                            invocation_id,
                            reason,
                            detail: bounded(detail, MAX_REJECTION_DETAIL_BYTES),
                            raw_value_ref,
                        },
                    ),
                )
                .principal(handle.principal_id)
                .session(handle.session_id)
                .turn(turn_id)
                .task(progress.task.id)
                .agent(handle.agent_id)
                .caused_by(progress.last_event),
                Vec::new(),
            )?
            .id;
        Ok(())
    }

    fn commit(
        &self,
        builder: oath_core::event::NewEventBuilder,
        mutations: Vec<StateMutation>,
    ) -> RuntimeResult<EventEnvelope> {
        Ok(self.writer.commit(builder.build(), mutations)?)
    }

    /// Carry out a `person.ask`: the root's question recorded `PENDING` with
    /// `session.question.asked`, after which the turn waits for its person's
    /// answer once this response's other calls have run. A child's call, a
    /// second question in one turn, and a question that is not well formed are
    /// refused with an observation and record nothing, as an unavailable action
    /// is. Returns whether it asked.
    ///
    /// The answer, when it comes, grants nothing: it is
    /// shown to the model as the call's result, and authority is decided as
    /// it always is.
    fn ask_person(
        &self,
        handle: &SessionHandle,
        turn_id: TurnId,
        progress: &mut TurnProgress,
        call: &oath_inference::contract::ToolCall,
    ) -> Result<bool, StopReason> {
        let refuse = |progress: &mut TurnProgress, why: &str| {
            let answered = loop_call(turn_id, progress, call, true);
            progress.observations.push(
                situation::observation_fragment(
                    format!("tool:{}", call.name),
                    &format!("`{}` was refused: {why}", call.name),
                )
                .answering(answered),
            );
            Ok(false)
        };
        // A child asks its parent, and is never offered the tool: one that
        // calls it anyway is refused.
        if handle.agent_id != handle.root_agent_id {
            return refuse(
                progress,
                "a delegated agent asks its parent, with agents.message, not the person",
            );
        }
        if progress.asked.is_some() {
            return refuse(
                progress,
                "this turn already waits on a question to the person; one is asked at a time",
            );
        }
        let request = match crate::questions::AskRequest::parse(&call.arguments) {
            Ok(request) => request,
            Err(why) => return refuse(progress, &why),
        };
        let question = oath_core::session::PersonQuestion {
            id: self.writer.ids().next(),
            session_id: handle.session_id,
            task_id: progress.task.id,
            agent_id: handle.agent_id,
            question: request.question,
            choices: request.choices,
            status: oath_core::session::PersonQuestionStatus::Pending,
            answer: None,
            answered_by: None,
            asked_at: self.clock.now(),
            answered_at: None,
        };
        let asked = self.commit(
            NewEvent::builder(
                StreamRef::session(handle.session_id),
                self.clock.now(),
                DomainEvent::PersonQuestionAsked(oath_core::event::PersonQuestionAsked {
                    question_id: question.id,
                    task_id: question.task_id,
                    agent_id: question.agent_id,
                    question: question.question.clone(),
                    choices: question.choices.clone(),
                    place: progress.place(),
                }),
            )
            .principal(handle.principal_id)
            .session(handle.session_id)
            .turn(turn_id)
            .task(progress.task.id)
            .agent(handle.agent_id)
            .caused_by(progress.last_event),
            vec![StateMutation::InsertPersonQuestion(Box::new(
                question.clone(),
            ))],
        )?;
        progress.last_event = asked.id;
        progress.asked = Some(question.id);
        progress.asked_call = Some(crate::observation::loop_call(
            crate::observation::question_call_id(question.id),
            crate::questions::TOOL,
            &crate::questions::asked_arguments(&question),
            progress.answering,
            progress.place(),
            false,
        ));
        Ok(true)
    }
}

/// The model's call `call`, which the loop carries out itself, as the
/// result the loop gives it answers it: named by its turn, its answer and its
/// place in that answer, since nothing recorded of it would name it.
/// Refuse `call`, past the turn's tool-call limit, unrun: the model is told
/// why as its result, and the limit is kept for the call that follows, the
/// turn's last.
fn refuse_past_tool_limit(
    turn_id: TurnId,
    progress: &mut TurnProgress,
    call: &oath_inference::contract::ToolCall,
    reached: BudgetExhausted,
) {
    let said = format!(
        "`{}` was not run: this turn's limit of {} tool calls is reached",
        call.name, reached.limit
    );
    progress.observations.push(
        situation::observation_fragment(format!("tool:{}", call.name), &said)
            .answering(loop_call(turn_id, progress, call, true)),
    );
    progress.count_limits.reached.get_or_insert(reached);
}

fn loop_call(
    turn_id: TurnId,
    progress: &TurnProgress,
    call: &oath_inference::contract::ToolCall,
    failed: bool,
) -> oath_core::context::AnsweredCall {
    crate::observation::loop_call(
        crate::observation::loop_call_id(turn_id, progress.answering, progress.calling),
        &call.name,
        &call.arguments,
        progress.answering,
        progress.place(),
        failed,
    )
}

/// The event that ends an operation that did not complete, by how it ended:
/// `operation.unknown` for an outcome nobody can confirm, `operation.cancelled`
/// for an effect that never happened by a stop, and `operation.failed` only for
/// a definite failure.
pub(crate) fn operation_ending(
    operation_id: OperationId,
    status: OperationStatus,
    error: String,
) -> DomainEvent {
    match status {
        OperationStatus::Unknown => {
            DomainEvent::OperationUnknown(oath_core::event::OperationUnknown {
                operation_id,
                reason: error,
            })
        }
        OperationStatus::Cancelled => {
            DomainEvent::OperationCancelled(oath_core::event::OperationCancelled {
                operation_id,
                reason: error,
            })
        }
        status => DomainEvent::OperationFailed(oath_core::event::OperationFailed {
            operation_id,
            status,
            error,
        }),
    }
}

/// How long a rejection's detail may be.
///
/// **Provisional.** A validator's message names the path and the violated
/// keyword; 1 KiB holds that with room, and keeps a hostile value from writing
/// itself into the ledger through its own error message. The value itself is
/// in the artifact.
const MAX_REJECTION_DETAIL_BYTES: usize = 1024;

fn bounded(text: &str, limit: usize) -> String {
    if text.len() <= limit {
        return text.to_owned();
    }
    let mut end = limit;
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}…", &text[..end])
}

/// What a root turn is admitted with, besides its limits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Admitting {
    /// Whether a person watches it, as the act that admitted it declared.
    pub(crate) intent: oath_core::session::TurnIntent,
    /// False where the request admitting it declared nothing and it was
    /// admitted unattended for that.
    pub(crate) declared: bool,
    /// The allocation it is carved from: none for a turn a person's act
    /// admits, its predecessor's for a continuation its host starts.
    pub(crate) parent_budget_id: Option<oath_core::ids::BudgetId>,
}

/// What a model's task-state proposal did to its turn's state, for the
/// iteration's summary: only a change is progress.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ProposalEffect {
    /// Refused, and told why.
    Refused,
    /// Valid, and it changed nothing.
    Unchanged,
    /// Committed, changing at least one field.
    Changed,
}

/// What a task-state proposal came.
enum Proposed {
    /// Refused, and why, in the host's words.
    Rejected(String),
    /// Valid, and it changed nothing of the task; with what came of the title it gave.
    Unchanged { title: Option<String> },
    /// Committed: the fields it changed, the change set an implementer's
    /// completion made, and what came of the title it gave.
    Applied {
        changed: Vec<oath_core::task::TaskStateField>,
        changeset: Option<Box<oath_core::workspace::WorkspaceChangeSet>>,
        title: Option<String>,
    },
}

/// Who made a call, which decides only what happens where the call cannot
/// go on at once: what it is authorized by, and how, is the same.
enum CallOrigin {
    /// The model: its turn may wait, durably, for an answer, a child or a
    /// process.
    Model,
    /// The host's own join of a turn's running children at the turn's end,
    /// which never returns early: its turn waits for it as for the model's
    /// join. The mark is the host's, on the call it makes.
    HostJoin,
    /// The host's own look at a file the person gave with the message the turn answers.
    HostLook,
    /// An execution's code, through an SDK method, or a skill's runner: its
    /// turn never waits for it, and `stop` ends what the call started, and
    /// withdraws a question it waits on, when the execution's time runs out,
    /// it is cancelled, its kernel is restarted or its kernel ends. `shown`
    /// are the messages its joins showed the code already, which its model
    /// has yet to be told of: they stay unread until it is, and a later join
    /// from the code is not woken by them again. `inside` is how it waits
    /// inside its execution, `None` for a skill's runner's call, which never
    /// waits.
    Sdk {
        stop: tokio::sync::watch::Receiver<bool>,
        shown: Vec<oath_core::ids::AgentMessageId>,
        inside: Option<Inside>,
    },
}

/// How a call from an execution's code waits inside its execution.
#[derive(Debug, Clone)]
struct Inside {
    /// The execution's clock of its waits for a person, whose time is not
    /// counted against its timeout.
    person: Arc<oath_execution::python::kernel::PersonClock>,
}

impl CallOrigin {
    /// The origin of a join whose record says `at_turn_end`: the host's
    /// own where it does, the model's otherwise. One rule for the host's
    /// join as it is made and as a resumption finds it held, the record
    /// being the host's alone to write so.
    const fn of_join(at_turn_end: bool) -> &'static Self {
        if at_turn_end {
            &Self::HostJoin
        } else {
            &Self::Model
        }
    }

    /// Whether the turn may hold the call for what it waits on.
    const fn can_wait(&self) -> bool {
        matches!(self, Self::Model | Self::HostJoin | Self::HostLook)
    }

    /// How the call waits inside its execution, if it can.
    const fn inside(&self) -> Option<&Inside> {
        match self {
            Self::Sdk {
                inside: Some(inside),
                ..
            } => Some(inside),
            _ => None,
        }
    }

    /// What ends the call early: the turn's cancellation for the model's,
    /// the execution's own for code's.
    fn stop(&self, runner: &TurnRunner<'_>) -> tokio::sync::watch::Receiver<bool> {
        match self {
            Self::Model | Self::HostJoin | Self::HostLook => runner.cancellation.watch(),
            Self::Sdk { stop, .. } => stop.clone(),
        }
    }
}

/// An execution's outcome, carrying `evidence` when what its calls returned
/// is weaker than a direct observation, and saying so in its observation.
fn with_evidence(
    mut outcome: ToolOutcome,
    (authority, from): (oath_core::authority::EvidenceAuthority, Vec<String>),
) -> ToolOutcome {
    if let Some(line) = crate::sdk::weaker_than_direct(authority, &from) {
        outcome.evidence_authority = Some(authority);
        // First, so a long result cannot push it past the bound.
        let (head, rest) = outcome
            .observation
            .split_once('\n')
            .map_or((outcome.observation.as_str(), ""), |(head, rest)| {
                (head, rest)
            });
        outcome.observation = bounded(
            &format!("{head}\n{}\n{rest}", bounded(&line, 300)),
            crate::tools::MAX_OBSERVATION_BYTES,
        );
    }
    outcome
}

/// Answers a Python execution's host calls by running each as an operation.
struct SdkCalls<'r, 'a> {
    runner: &'r TurnRunner<'a>,
    handle: &'r SessionHandle,
    turn_id: TurnId,
    progress: &'r mut TurnProgress,
    /// The turn's budget, which a call's sends and children spend as the
    /// model's would.
    budget: &'r mut TurnBudget,
    /// The execution's `operation.started`, which causes every call it makes.
    execution_started: EventId,
    /// The skill invocation these calls answer, whose operation is marked
    /// dispatched when its runner is spawned; `None` for a Python
    /// execution's, which the loop marks before writing its request.
    dispatching: Option<Dispatching>,
    /// Why the turn must stop, if recording a call failed.
    failure: Option<StopReason>,
    /// The weakest evidence authority among what the calls returned, and
    /// the tools whose results made it so.
    weakest: oath_core::authority::EvidenceAuthority,
    weakened_by: Vec<String>,
    /// The memory proposals the code has made, bounded per execution.
    proposals: usize,
    /// The operations of the calls that completed, in order, but the
    /// memory tools': what a proposal naming no citation cites, the most
    /// recent of them.
    completed: Vec<OperationId>,
    /// What the code's joins read, for the execution's observation.
    joined: crate::sdk::JoinRead,
    /// The kernel and the execution whose displays these calls' code makes,
    /// recorded as they arrive; `None` for a skill's invocation, whose runner
    /// displays nothing, so a display it sends is refused.
    displaying: Option<(oath_core::ids::KernelId, OperationId)>,
    /// What the code prints.
    printed: crate::printing::Printed,
    /// How these calls wait inside their execution; `None` for a skill's
    /// invocation, whose calls never wait.
    inside: Option<Inside>,
    /// Whether they are the host's own, made as a list of a browser's steps is done, and no
    /// code's.
    of_a_browser: bool,
}

impl<'r, 'a> SdkCalls<'r, 'a> {
    fn new(
        runner: &'r TurnRunner<'a>,
        handle: &'r SessionHandle,
        turn_id: TurnId,
        progress: &'r mut TurnProgress,
        budget: &'r mut TurnBudget,
        execution_started: EventId,
        dispatching: Option<Dispatching>,
    ) -> Self {
        Self {
            runner,
            handle,
            turn_id,
            progress,
            budget,
            execution_started,
            dispatching,
            failure: None,
            weakest: oath_core::authority::EvidenceAuthority::ToolDirectObservation,
            weakened_by: Vec::new(),
            proposals: 0,
            completed: Vec::new(),
            joined: crate::sdk::JoinRead::new(),
            displaying: None,
            printed: crate::printing::Printed::default(),
            inside: None,
            of_a_browser: false,
        }
    }

    /// Let these calls wait inside their execution: for a person's answer, the
    /// time not counted against its timeout, and for what a join or a process
    /// wait names.
    fn waiting_inside(mut self) -> Self {
        self.inside = Some(Inside {
            person: Arc::new(oath_execution::python::kernel::PersonClock::new()),
        });
        self
    }

    /// Record the displays of `operation_id`, an execution in `kernel_id`.
    const fn displaying(
        mut self,
        kernel_id: oath_core::ids::KernelId,
        operation_id: OperationId,
    ) -> Self {
        self.displaying = Some((kernel_id, operation_id));
        self
    }

    /// What the code's joins read, for the execution's observation.
    fn joined(&mut self) -> crate::sdk::JoinRead {
        std::mem::take(&mut self.joined)
    }

    /// The weakest authority among what the calls returned, with the tools
    /// that returned it.
    fn evidence(&self) -> (oath_core::authority::EvidenceAuthority, Vec<String>) {
        (self.weakest, self.weakened_by.clone())
    }

    /// Lower the weakest to what a call of `tool` returned.
    fn returned(&mut self, tool: &str, authority: oath_core::authority::EvidenceAuthority) {
        /// How many tools the line naming them lists. **Provisional**: enough
        /// to say where a weak result came from, short of crowding the
        /// observation.
        const NAMED: usize = 4;
        if authority < oath_core::authority::EvidenceAuthority::ToolDirectObservation
            && !self.weakened_by.iter().any(|named| named == tool)
            && self.weakened_by.len() < NAMED
        {
            self.weakened_by.push(tool.to_owned());
        }
        self.weakest = self.weakest.min(authority);
    }
}

impl oath_execution::DispatchMark for SdkCalls<'_, '_> {
    fn dispatched(
        &mut self,
        files: Vec<oath_core::event::DispatchedFile>,
    ) -> oath_execution::CapabilityResult<()> {
        let Some(dispatching) = self.dispatching.as_mut() else {
            // Fail closed: an effect that has no operation to mark is not
            // sent unrecorded.
            return Err(oath_execution::CapabilityError::UnsupportedOperation {
                detail: "these calls answer no invocation whose dispatch could be marked"
                    .to_owned(),
            });
        };
        dispatching.mark(
            self.runner,
            self.handle,
            self.turn_id,
            self.progress,
            &mut self.failure,
            files,
        )
    }
}

/// One operation's dispatch mark, made once.
#[derive(Debug, Clone, Copy)]
struct Dispatching {
    operation_id: OperationId,
    strategy: oath_core::operation::RecoveryStrategy,
    marked: bool,
}

impl Dispatching {
    const fn new(
        operation_id: OperationId,
        strategy: oath_core::operation::RecoveryStrategy,
    ) -> Self {
        Self {
            operation_id,
            strategy,
            marked: false,
        }
    }

    /// Record the mark, unless the strategy leaves the operation unmarked or
    /// it is marked already. A mark the ledger refuses is kept in `failure`
    /// for the loop, and refused to the capability, which then sends
    /// nothing.
    fn mark(
        &mut self,
        runner: &TurnRunner<'_>,
        handle: &SessionHandle,
        turn_id: TurnId,
        progress: &mut TurnProgress,
        failure: &mut Option<StopReason>,
        files: Vec<oath_core::event::DispatchedFile>,
    ) -> oath_execution::CapabilityResult<()> {
        if self.marked || !self.strategy.is_dispatch_marked() {
            return Ok(());
        }
        let unrecorded = || oath_execution::CapabilityError::UnsupportedOperation {
            detail: "the host could not record that the call was dispatched, so it was not sent"
                .to_owned(),
        };
        if failure.is_some() {
            return Err(unrecorded());
        }
        match runner.record_dispatch(handle, turn_id, progress, self.operation_id, files) {
            Ok(()) => {
                self.marked = true;
                Ok(())
            }
            Err(stop) => {
                *failure = Some(stop);
                Err(unrecorded())
            }
        }
    }
}

/// The most calls of one answer that run at the same time.
///
/// **Provisional**: a model asks for a handful of files at once, and each may be a program in a
/// sandbox of its own.
const READS_AT_ONCE: usize = 8;

/// What became of a call as it was authorized.
enum Started {
    /// It waits for its person, and runs once they answer.
    Held,
    /// It was refused, which is recorded.
    Ended(Box<ToolOutcome>),
    /// It is journaled as started, and runs next.
    Running(Box<Running>),
}

impl Started {
    fn ended(outcome: ToolOutcome) -> Self {
        Self::Ended(Box::new(outcome))
    }
}

/// A call authorized and journaled as started.
struct Running {
    prepared: crate::tools::PreparedCall,
    /// The networks ended before it for what the task holds now.
    ended: Vec<oath_core::ids::ProcessId>,
    /// The integration it is to, where it is an MCP server's.
    mcp_integration: Option<oath_core::ids::ExtensionId>,
}

/// What marks a direct call dispatched for the turn that runs it, handed to
/// the capability that performs its effect.
struct Marker<'r, 'a> {
    runner: &'r TurnRunner<'a>,
    handle: &'r SessionHandle,
    turn_id: TurnId,
    progress: &'r mut TurnProgress,
    dispatching: Dispatching,
    /// Why the turn must stop, if the mark could not be recorded.
    failure: Option<StopReason>,
    /// What it prints, where it is a command.
    printed: crate::printing::Printed,
}

impl<'r, 'a> Marker<'r, 'a> {
    fn new(
        runner: &'r TurnRunner<'a>,
        handle: &'r SessionHandle,
        turn_id: TurnId,
        progress: &'r mut TurnProgress,
        operation_id: OperationId,
        call: &oath_inference::contract::ToolCall,
    ) -> Self {
        Self {
            runner,
            handle,
            turn_id,
            progress,
            dispatching: Dispatching::new(
                operation_id,
                runner.catalog.recovery_of(&call.name, &call.arguments),
            ),
            failure: None,
            printed: crate::printing::Printed::default(),
        }
    }
}

impl oath_execution::DispatchMark for Marker<'_, '_> {
    fn printing(&mut self, printing: oath_execution::capability::dispatch::Printing) {
        self.printed.is(printing);
    }

    fn dispatched(
        &mut self,
        files: Vec<oath_core::event::DispatchedFile>,
    ) -> oath_execution::CapabilityResult<()> {
        self.dispatching.mark(
            self.runner,
            self.handle,
            self.turn_id,
            self.progress,
            &mut self.failure,
            files,
        )
    }
}

#[async_trait::async_trait]
impl HostCallHandler for SdkCalls<'_, '_> {
    fn prints(&mut self, printing: oath_execution::capability::dispatch::Printing) {
        self.printed.is(printing);
    }

    fn waits_for_its_person(&mut self, begins: bool) {
        match (&self.inside, begins) {
            (Some(inside), true) => inside.person.begin(),
            (Some(inside), false) => inside.person.end(),
            (None, _) => {}
        }
    }

    async fn call(
        &mut self,
        service: &str,
        method: &str,
        arguments: serde_json::Value,
        stop: tokio::sync::watch::Receiver<bool>,
    ) -> Result<serde_json::Value, HostCallError> {
        if self.failure.is_some() {
            return Err(HostCallError {
                kind: "failed".to_owned(),
                message: "the host can no longer record calls".to_owned(),
            });
        }
        // The table, and nothing else, says what a method reaches: a pair
        // absent from it is no capability at all.
        let unsupported = |message: String| HostCallError {
            kind: "unsupported".to_owned(),
            message,
        };
        let named = if self.of_a_browser {
            Some((
                crate::browsers::inner(service, method)?.to_owned(),
                arguments,
            ))
        } else {
            let Some(row) = crate::sdk::method(service, method) else {
                return Err(unsupported(format!(
                    "the host offers no `{service}.{method}`"
                )));
            };
            crate::sdk::tool_call(row, arguments)?
        };
        let Some((tool, arguments)) = named else {
            // `task.current`, the one method with no tool: the agent's own
            // task as the turn holds it, which its context already shows,
            // so no capability is asked and nothing is recorded.
            return serde_json::to_value(crate::sdk::TaskView::of(
                &self.progress.task,
                &self.progress.state,
            ))
            .map_err(|e| HostCallError {
                kind: "failed".to_owned(),
                message: e.to_string(),
            });
        };
        let mut call = oath_inference::contract::ToolCall {
            call_id: format!("sdk:{service}.{method}"),
            name: tool,
            arguments: arguments.to_string(),
        };
        // Offered where the tool is, by the loop's own rule: a harness action
        // this host does not carry out answers `unsupported` and records
        // nothing, as the model's is refused unrecorded; any other tool reaches
        // its preparation, which refuses one this agent is not offered, an MCP
        // tool not selected among them, exactly as it refuses the model's call
        // of it.
        let action = crate::action::interpret_call(&call);
        if !self.runner.carries_out(self.handle, &action) {
            return Err(unsupported(format!(
                "`{service}.{method}` is `{}`, which this host does not carry out here",
                call.name
            )));
        }
        // A memory proposal from code: at most so many per execution, so a loop
        // cannot flood the curator; and one naming no citation cites the
        // execution, which is in flight and has no outcome of its own yet, so
        // it cites what its calls returned so far, the most recent of them up
        // to the bound a proposal's citations keep, each named in the call's
        // recorded arguments, each edge then keeping its own call's authority
        // and never more.
        if call.name == "memory.propose" {
            if self.proposals >= crate::sdk::MAX_PROPOSALS_PER_EXECUTION {
                return Err(HostCallError {
                    kind: "invalid_arguments".to_owned(),
                    message: format!(
                        "an execution makes at most {} memory proposals, and this one has made \
                         them; propose the rest from a later execution or with the direct tool",
                        crate::sdk::MAX_PROPOSALS_PER_EXECUTION
                    ),
                });
            }
            self.proposals += 1;
            // Only an object takes a citation; anything else is refused by
            // the tool's own parse, as the model's would be.
            if let serde_json::Value::Object(mut object) = arguments
                && !object.contains_key("cites")
                && !self.completed.is_empty()
            {
                let recent = self
                    .completed
                    .len()
                    .saturating_sub(crate::memory::MAX_CITATIONS);
                object.insert(
                    "cites".to_owned(),
                    serde_json::json!(self.completed[recent..]),
                );
                call.arguments = serde_json::Value::Object(object).to_string();
            }
        }
        // A task-state proposal is the loop's own action, carried out by the
        // handler the model's reaches.
        if call.name == "task.update" {
            return match self.runner.propose_from_code(
                self.handle,
                self.turn_id,
                self.progress,
                self.execution_started,
                &call,
            ) {
                Ok(answer) => answer,
                Err(stop) => {
                    self.failure = Some(stop);
                    Err(HostCallError {
                        kind: "failed".to_owned(),
                        message: "the host could not record the call".to_owned(),
                    })
                }
            };
        }
        let ran = self
            .runner
            .run_sdk_call(
                self.handle,
                self.turn_id,
                self.progress,
                self.budget,
                self.execution_started,
                &call,
                stop,
                self.joined.shown(),
                self.inside.clone(),
            )
            .await;
        match ran {
            Ok(outcome) => {
                let completed = outcome.status == OperationStatus::Completed;
                let failure = (!completed).then(|| outcome.error_kind.unwrap_or("failed"));
                let mut authority = crate::sdk::result_authority(
                    &call.name,
                    &call.arguments,
                    failure,
                    outcome.value.as_ref(),
                );
                // A read of an artifact a child's or a remote task's result
                // names may show another agent's words, decided as the
                // memory pipeline decides it, where the store is.
                if completed
                    && call.name == "artifact.read"
                    && crate::memory::reads_a_relayed_artifact(
                        self.runner.writer.database(),
                        &call.arguments,
                    )
                {
                    authority =
                        authority.min(oath_core::authority::EvidenceAuthority::AgentInference);
                }
                self.returned(&call.name, authority);
                if completed {
                    // A memory tool's call is never evidence for a memory
                    // (a note's; a recall's), so a proposal's default citation
                    // leaves it out.
                    if !call.name.starts_with("memory.") {
                        self.completed.push(outcome.operation_id);
                    }
                    if call.name == "agents.join"
                        && let Some(value) = &outcome.value
                    {
                        // Each said once, however often the code joined; a
                        // message it showed is read once the model is told.
                        self.joined.add(value);
                    }
                    Ok(crate::sdk::naming_operation(
                        outcome.value,
                        outcome.operation_id,
                    ))
                } else {
                    Err(HostCallError {
                        kind: outcome.error_kind.unwrap_or("failed").to_owned(),
                        message: outcome.error.unwrap_or(outcome.observation),
                    })
                }
            }
            Err(stop) => {
                self.failure = Some(stop);
                Err(HostCallError {
                    kind: "failed".to_owned(),
                    message: "the host could not record the call".to_owned(),
                })
            }
        }
    }

    /// Keep a display the execution's code made, as it arrives: its
    /// representations stored and `kernel.display.produced` recorded, caused by
    /// the execution's start. A ledger that refuses the record stops the turn,
    /// as a call's does.
    async fn display(
        &mut self,
        display: oath_execution::python::display::Display,
    ) -> Result<Vec<oath_core::kernel::DisplayRepresentation>, String> {
        if self.failure.is_some() {
            return Err("the host can no longer record".to_owned());
        }
        let Some((kernel_id, operation_id)) = self.displaying else {
            return Err("a skill's invocation keeps no displays".to_owned());
        };
        let recorder = crate::displays::Recorder {
            writer: self.runner.writer,
            artifacts: self.runner.artifacts,
            handle: self.handle,
            turn_id: self.turn_id,
            task_id: self.progress.task.id,
            at: self.runner.clock.now(),
        };
        match crate::displays::record(
            &recorder,
            self.execution_started,
            kernel_id,
            operation_id,
            display,
        ) {
            Ok(kept) => kept,
            Err(error) => {
                self.failure = Some(StopReason::Host(error));
                Err("the host could not record the display".to_owned())
            }
        }
    }

    /// The execution's clock of its waits for a person, which it adds to
    /// its deadline.
    fn person_waits(
        &self,
    ) -> Option<tokio::sync::watch::Receiver<oath_execution::python::kernel::PersonWaits>> {
        self.inside.as_ref().map(|inside| inside.person.watch())
    }
}

/// How one model invocation ended.
///
/// The three fields travel together because they are one fact — an invocation
/// that reports `COMPLETED` with no finish reason, or `CANCELLED` with usage
/// from a response it never received, is a record that contradicts itself.
struct InvocationCompletion {
    status: InvocationStatus,
    usage: Usage,
    finish_reason: Option<oath_core::inference::FinishReason>,
    structured_output_mechanism: Option<StructuredOutputMechanism>,
    /// The class a failed attempt ended.
    error_class: Option<RetryReason>,
    /// How much of the turn's reasoning state the call carried, and how
    /// much its provider set aside, where an answer says.
    reasoning_carried: Option<oath_core::inference::ReasoningCarriedCounts>,
    /// What is known of what the call was billed.
    billing: Billing,
    /// Whether another call goes on with its answer.
    goes_on: bool,
}

impl InvocationCompletion {
    const fn completed(usage: Usage, finish_reason: oath_core::inference::FinishReason) -> Self {
        Self {
            status: InvocationStatus::Completed,
            usage,
            finish_reason: Some(finish_reason),
            structured_output_mechanism: None,
            error_class: None,
            reasoning_carried: None,
            billing: Billing::Reported,
            goes_on: false,
        }
    }

    /// The same completion, recording how a structured value was produced.
    const fn with_mechanism(mut self, mechanism: Option<StructuredOutputMechanism>) -> Self {
        self.structured_output_mechanism = mechanism;
        self
    }

    /// The same completion, saying whether another call goes on with its
    /// answer.
    const fn going_on(mut self, goes_on: bool) -> Self {
        self.goes_on = goes_on;
        self
    }

    /// The same completion, recording how much of the turn's reasoning
    /// state the call carried.
    const fn carrying(
        mut self,
        counts: Option<oath_core::inference::ReasoningCarriedCounts>,
    ) -> Self {
        self.reasoning_carried = counts;
        self
    }

    /// The finish reason a completion with none of its own implies.
    ///
    /// Makes `finish_reason` a closed vocabulary that already distinguishes
    /// these; flattening either into `ERROR` would lose the distinction in the
    /// only record that keeps it.
    const fn reason_for(status: InvocationStatus) -> oath_core::inference::FinishReason {
        match status {
            InvocationStatus::Cancelled => oath_core::inference::FinishReason::Cancelled,
            _ => oath_core::inference::FinishReason::Error,
        }
    }

    /// Cancelled before the provider answered, billed as `billing` says:
    /// nothing where its request was never sent, at most what it was
    /// admitted where it was in flight.
    ///
    /// No usage and no finish reason: provider abstraction partial output is
    /// not treated as final, and reporting usage for a response nobody received
    /// would be worse than reporting none.
    const fn cancelled(billing: Billing) -> Self {
        Self {
            status: InvocationStatus::Cancelled,
            usage: Usage {
                input_tokens: 0,
                output_tokens: 0,
                reasoning_tokens: None,
                thinking_tokens: None,
                cached_input_tokens: None,
                cache_write_tokens: None,
                lasting_cache_write_tokens: None,
                sound_millis: None,
                price_percent: None,
                cost_micros: None,
                provider_reported: false,
                cost_source: None,
                searches: None,
            },
            finish_reason: None,
            structured_output_mechanism: None,
            error_class: None,
            reasoning_carried: None,
            billing,
            goes_on: false,
        }
    }

    /// Cancelled after the provider answered or failed: the answer is not
    /// final, but what it cost is real, billed as `billing` says.
    const fn cancelled_after(usage: Usage, billing: Billing) -> Self {
        Self {
            status: InvocationStatus::Cancelled,
            usage,
            finish_reason: None,
            structured_output_mechanism: None,
            error_class: None,
            reasoning_carried: None,
            billing,
            goes_on: false,
        }
    }

    /// The provider failed with `class`, having billed `usage` if it
    /// reported any, and perhaps more where `billing` says so.
    fn failed_after(usage: Option<Usage>, class: RetryReason, billing: Billing) -> Self {
        let failed = Self {
            error_class: Some(class),
            billing,
            ..Self::failed()
        };
        match usage {
            Some(usage) => Self { usage, ..failed },
            None => failed,
        }
    }

    /// The provider failed.
    const fn failed() -> Self {
        Self {
            status: InvocationStatus::Failed,
            usage: Usage {
                input_tokens: 0,
                output_tokens: 0,
                reasoning_tokens: None,
                thinking_tokens: None,
                cached_input_tokens: None,
                cache_write_tokens: None,
                lasting_cache_write_tokens: None,
                sound_millis: None,
                price_percent: None,
                cost_micros: None,
                provider_reported: false,
                cost_source: None,
                searches: None,
            },
            finish_reason: None,
            structured_output_mechanism: None,
            error_class: None,
            reasoning_carried: None,
            billing: Billing::Reported,
            goes_on: false,
        }
    }
}

/// How much of the turn's reasoning state `result`'s call carried, and how
/// much its provider set aside, as the call's record holds it: none where it
/// carried none.
fn carried_counts(
    result: &oath_inference::contract::InferenceResult,
) -> Option<oath_core::inference::ReasoningCarriedCounts> {
    result
        .reasoning_carried
        .as_ref()
        .and_then(oath_inference::contract::ReasoningCarried::counts)
}

/// What one iteration's actions amounted to.
struct ActionSummary {
    /// Every action the model asked for was refused by authority.
    every_action_refused: bool,
    /// Something actually happened.
    made_progress: bool,
    /// A call waits on a principal's answer, so the turn waits too.
    held: bool,
}

/// What a waiting turn needs to resume, read from the ledger by the session.
pub(crate) struct Resumption {
    /// The turn.
    pub(crate) turn_id: TurnId,
    /// Its task's contract, now.
    pub(crate) task: Task,
    /// Its task's execution state, now.
    pub(crate) state: TaskState,
    /// What the user asked the turn to do.
    pub(crate) instruction: String,
    /// What the turn did before it waited.
    pub(crate) history: TurnHistory,
    /// The calls it held, in the order it held them.
    pub(crate) held: Vec<HeldCall>,
    /// The joins it held, each with the children it waited for, which it now
    /// runs against exactly those, and whether each is the host's own at the
    /// turn's end, as the host recorded it.
    pub(crate) held_joins: Vec<(OperationId, oath_inference::contract::ToolCall, bool)>,
    /// What became of the question it waited to have answered, when it
    /// waited for one.
    pub(crate) answer: Option<AwaitedAnswer>,
    /// The `process.wait` calls it held, one of whose processes has ended
    /// for each, which it now runs.
    pub(crate) held_waits: Vec<(OperationId, oath_inference::contract::ToolCall)>,
    /// The calls it held for their remote MCP server's person to sign in,
    /// with the integration each is to, which it now prepares again, each
    /// sent once if its integration no longer needs a sign-in and held
    /// again if it does.
    pub(crate) held_sign_ins: Vec<(
        OperationId,
        oath_inference::contract::ToolCall,
        oath_core::ids::ExtensionId,
    )>,
    /// The person's answers to the questions it asked, in order, as its
    /// model is told them: each the result of the call that asked.
    pub(crate) person_answers: Vec<PersonAnswer>,
    /// The event that let it resume: the last answer to its questions, or the
    /// last awaited child's recorded result.
    pub(crate) caused_by: EventId,
}

/// A person's answer to a question the turn asked, as its model is told it.
pub(crate) struct PersonAnswer {
    /// The answer, in the host's words.
    pub(crate) text: String,
    /// The `person.ask` call it answers, sent with it as their pair; none where
    /// the ledger does not say which of the turn's model calls asked.
    pub(crate) call: Option<oath_core::context::AnsweredCall>,
}

/// What became of the question a child's turn waited to have answered.
pub(crate) struct AwaitedAnswer {
    /// What the child is told: the answer, or why there is none.
    pub(crate) text: String,
    /// The answer, read once the child is told it.
    pub(crate) read: Option<oath_core::ids::AgentMessageId>,
}

/// What a turn did before it waited, rebuilt from its events.
#[derive(Default)]
pub(crate) struct TurnHistory {
    /// Each operation a call of its model's was recorded as, with its place
    /// among its answer's.
    pub(crate) placed: std::collections::HashMap<OperationId, u32>,
    /// The files its person gave with their answers to what it asked.
    pub(crate) answered_files: Vec<oath_core::event::GivenFile>,
    /// Those of what it was given that the host looked at for it.
    pub(crate) given_seen: std::collections::BTreeSet<crate::given::At>,
    /// Each finished call's result, in order.
    pub(crate) observations: Vec<crate::observation::Observation>,
    /// What it had spent.
    pub(crate) spend: crate::budget::TurnSpend,
    /// How long it had run, for a root turn's wall-time limit.
    pub(crate) ran_ms: u64,
    /// Whether it recorded a deliverable.
    pub(crate) delivered: bool,
}

/// A call held for an answer.
pub(crate) struct HeldCall {
    /// The operation it was held as.
    pub(crate) operation_id: OperationId,
    /// The question it waited on.
    pub(crate) approval_id: oath_core::ids::ApprovalRequestId,
    /// The call, as the model made it.
    pub(crate) call: oath_inference::contract::ToolCall,
    /// What became of the question it waited on.
    pub(crate) answer: HeldAnswer,
}

/// What became of a held call's own question.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum HeldAnswer {
    /// Answered with an allowing resolution: the call is authorized again.
    Granted,
    /// Answered `DENIED`: the call is refused without asking again.
    Denied,
    /// Expired with nobody's answer: refused. A withdrawn question never
    /// reaches a resumption; the session ends its turn instead.
    Unanswered,
}

/// Why the loop stopped short of a clean outcome.
enum StopReason {
    Budget(BudgetExhausted),
    PolicyBlocked(String),
    Failed(String),
    /// Failed in the provider: why, in the person's words, and each attempt
    /// the chain made.
    Provider {
        detail: String,
        attempts: Vec<oath_core::session::TurnAttempt>,
    },
    Host(RuntimeError),
}

/// Each failed invocation since a turn's last answer, as its ending names
/// them: the deployment by name, its endpoint's host and never more of it, the
/// class and the provider's or the transport's message.
#[derive(Debug, Default)]
struct Tried {
    attempts: Vec<oath_core::session::TurnAttempt>,
    /// Each attempt's class, spells it.
    classes: Vec<&'static str>,
    /// What the person is told of the last: its class, the model its
    /// deployment serves, and its words.
    last: Option<(oath_inference::ErrorClass, String, String)>,
}

impl Tried {
    /// Note that a call to `deployment_id`, registered as `entry`, failed
    /// with `error`. Only the latest [`oath_core::session::TurnEnding::ATTEMPTS`]
    /// are kept, as many as a chain makes.
    fn push(
        &mut self,
        deployment_id: DeploymentId,
        entry: Option<&oath_inference::RegisteredDeployment>,
        error: &oath_inference::ProviderError,
    ) {
        let name = entry.map_or_else(
            || deployment_id.to_string(),
            |entry| entry.deployment.name.clone(),
        );
        let host = entry
            .and_then(|entry| oath_inference::error::endpoint_host(&entry.deployment.endpoint));
        // The host's log says each call that failed, where and why: its
        // lines are scrubbed of every credential the resolver handed out, as a
        // provider's words may hold one.
        tracing::warn!(
            deployment = %name,
            host = %host.as_deref().unwrap_or("-"),
            class = %error.class.as_str(),
            why = %error.message,
            "a model call failed"
        );
        if self.attempts.len() == oath_core::session::TurnEnding::ATTEMPTS {
            self.attempts.remove(0);
            self.classes.remove(0);
        }
        self.classes.push(error.class.as_str());
        self.attempts.push(oath_core::session::TurnAttempt::new(
            deployment_id,
            &name,
            host.as_deref(),
            RetryReason::from(error.class),
            Some(&error.message),
        ));
        self.last = Some((
            error.class,
            entry.map_or_else(String::new, |entry| entry.deployment.provider_model.clone()),
            error.message.clone(),
        ));
    }

    /// Why the turn failed, in the person's words: the last attempt, where
    /// it went and what to do next, every other deployment tried after it,
    /// then `tail`.
    fn detail(&self, tail: Option<&str>) -> String {
        use std::fmt::Write as _;
        let mut said = String::from("the provider failed");
        if let (Some(attempt), Some((class, model, message))) = (self.attempts.last(), &self.last) {
            let _ = write!(said, " on {}", attempt.deployment);
            if let Some(host) = &attempt.endpoint_host {
                let _ = write!(said, " ({host})");
            }
            let _ = write!(
                said,
                ": {message}; {}",
                oath_inference::error::next_step(
                    *class,
                    &attempt.deployment,
                    model,
                    attempt.endpoint_host.as_deref()
                )
            );
            if self.attempts.len() > 1 {
                let each: Vec<String> = self
                    .attempts
                    .iter()
                    .zip(&self.classes)
                    .map(|(attempt, class)| match &attempt.endpoint_host {
                        Some(host) => format!("{} ({host}) {class}", attempt.deployment),
                        None => format!("{} {class}", attempt.deployment),
                    })
                    .collect();
                let _ = write!(said, "; tried, in order: {}", each.join(", "));
            }
        }
        if let Some(tail) = tail {
            let _ = write!(said, "; {tail}");
        }
        said
    }

    /// The turn's end, failed in its provider.
    fn stop(&self, tail: Option<&str>) -> StopReason {
        StopReason::Provider {
            detail: self.detail(tail),
            attempts: self.attempts.clone(),
        }
    }
}

impl From<RuntimeError> for StopReason {
    fn from(error: RuntimeError) -> Self {
        Self::Host(error)
    }
}

impl From<oath_store::StoreError> for StopReason {
    fn from(error: oath_store::StoreError) -> Self {
        Self::Host(RuntimeError::Store(error))
    }
}

/// What a turn's end came of, beside its words.
#[derive(Debug, Default)]
struct Whence {
    /// Each attempt of a failure in the provider.
    attempts: Vec<oath_core::session::TurnAttempt>,
    /// When its host, stopped as it ran, last showed that it was alive.
    host_last_alive_at: Option<oath_core::time::Timestamp>,
    /// The bound it reached.
    bound: Option<oath_core::session::TurnBound>,
}

/// A turn's end, saying why in the person's words wherever the loop has
/// words for it, and for a turn its provider failed each attempt: the record
/// the shell, the full-screen client and the editor all read. Held to its own
/// rules before it is committed; one that broke them would be a fault of this
/// function's, and is recorded with no ending rather than refused, so that a
/// turn's end is never lost to how it was explained.
fn turn_completed(
    turn_id: TurnId,
    outcome: LoopOutcome,
    failure: Option<&str>,
    whence: Whence,
    usage: Option<oath_core::session::TurnUsage>,
) -> oath_core::event::TurnCompleted {
    let mut completed = oath_core::event::TurnCompleted::plain(turn_id, outcome);
    // A usage that broke its rules is left out on its own, logged, the
    // ending kept.
    completed.usage = usage.filter(|usage| {
        let holds = usage.validate().is_ok();
        if !holds {
            tracing::warn!(%turn_id, "a turn's usage broke its rules and is left out");
        }
        holds
    });
    // A turn its host's stop interrupted names the stop's own time as its
    // host's last sign of life.
    completed.ending = failure.map(|detail| oath_core::session::TurnEnding {
        attempts: whence.attempts,
        host_last_alive_at: whence.host_last_alive_at,
        bound: whence.bound,
        ..oath_core::session::TurnEnding::new(detail)
    });
    if completed.validate().is_err() {
        tracing::warn!(%turn_id, "a turn's ending broke its rules and is left out");
        completed.ending = None;
    }
    completed
}

/// Why a turn ended `outcome`, in the person's words, where the loop gave
/// no words of its own: a cancel and a model's refusal, which every client
/// says in the same words. A cancel's words name no one,
/// since a person, a parent agent and a host's wind-down all cancel; a
/// refusal's quote nothing of the model's, which the transcript shows. `None`
/// for an outcome with nothing to explain or whose words the loop gives.
fn unexplained(outcome: LoopOutcome) -> Option<String> {
    match outcome {
        LoopOutcome::Cancelled => Some(CANCELLED_DETAIL.to_owned()),
        LoopOutcome::Refused => Some(REFUSED_DETAIL.to_owned()),
        _ => None,
    }
}

/// A cancelled turn's ending.
pub const CANCELLED_DETAIL: &str = "it was cancelled before it finished";

/// A refused turn's ending (not a failure).
pub const REFUSED_DETAIL: &str =
    "the model declined to answer, and no other model is asked instead";

/// A refusal the provider returned as an error, as the answer it is: a
/// refusal item, finishing as a refusal or a content filter.
fn refusal_result(
    invocation_id: InvocationId,
    error: oath_inference::ProviderError,
) -> oath_inference::contract::InferenceResult {
    oath_inference::contract::InferenceResult {
        invocation_id,
        finish_reason: if error.class == oath_inference::ErrorClass::ContentPolicy {
            oath_core::inference::FinishReason::ContentFilter
        } else {
            oath_core::inference::FinishReason::Refusal
        },
        usage: error.usage.as_deref().copied().unwrap_or_default(),
        items: vec![oath_inference::contract::InferenceOutputItem::Refusal {
            message: error.message,
            category: error.provider_code,
        }],
        provider_request_id: None,
        provider_response_id: None,
        provider_state: None,
        reasoning_state: None,
        reasoning_carried: None,
        reasoning_unkept: None,
        learned: None,
        unfinished: None,
        allowances: Vec::new(),
        reached: error.reached,
        found: None,
    }
}

fn unsatisfied_detail(unsatisfied: &ContextUnsatisfied) -> String {
    format!(
        "no route can hold the mandatory context: {unsatisfied}; unmet: {}",
        unsatisfied.unmet_requirements.join("; ")
    )
}

/// A content reference for `text`, storing it when it is too large to inline.
///
/// Large content must not sit in an event payload. Truncating instead would be
/// worse than externalizing — a user's message and an assistant's answer are
/// the two things a transcript exists to preserve, and a silently shortened one
/// is a record that lies.
pub(crate) fn externalize(
    artifacts: &Arc<dyn oath_store::artifact::ArtifactStore>,
    text: &str,
    kind: oath_core::artifact::ArtifactKind,
) -> RuntimeResult<ContentRef> {
    if text.len() <= oath_core::event::MAX_INLINE_CONTENT_BYTES {
        return Ok(ContentRef::inline(text)?);
    }
    let artifact = artifacts.put(
        text.as_bytes(),
        oath_store::artifact::PutRequest::new(kind, "text/plain"),
    )?;
    Ok(ContentRef::artifact(artifact.id, digest_of(text))?)
}

/// A bounded description of externalized content.
fn digest_of(text: &str) -> String {
    let limit = 512;
    let mut end = limit.min(text.len());
    while end > 0 && !text.is_char_boundary(end) {
        end -= 1;
    }
    format!(
        "{} characters, beginning: {}",
        text.chars().count(),
        &text[..end]
    )
}

/// How an agent's turn is routed.
#[derive(Debug, Clone, PartialEq, Eq)]
struct RoutingRole {
    /// Its workload class.
    workload: WorkloadClass,
    /// Whether its profile prefers a family other than its implementer's.
    prefers_another_family: bool,
    /// That implementer's model family, where the records name one.
    other_family: Option<String>,
}

impl RoutingRole {
    /// The conversation's own agent.
    const FOREGROUND: Self = Self {
        workload: WorkloadClass::AgentForeground,
        prefers_another_family: false,
        other_family: None,
    };

    /// A child that is no verifier.
    const WORKER: Self = Self {
        workload: WorkloadClass::AgentSubtask,
        ..Self::FOREGROUND
    };
}

/// `text`, a provider's words, as the host keeps them: every credential
/// this process's resolvers handed out scrubbed from them, a key of no
/// shape the secret gate's patterns know among them. The patterns themselves
/// were applied as the failure was built
/// (`oath_inference::ProviderError::new`), where the inference crate, which
/// cannot reach the resolver, takes the words from the provider.
pub(crate) fn scrubbed_words(text: &str) -> String {
    oath_execution::credential::scrub_handed_out(text)
}

/// `error`, a provider's failure as an adapter gave it, with its words
/// [`scrubbed_words`]: applied once, where the runtime takes a failure
/// from an adapter, so that the turn's ending, its attempts, its outcome,
/// a child's end and anything a client is told hold no key the provider
/// echoed. The curator takes none of a failure's words, only its class
/// (`curator.rs`), so it has no need of this.
pub(crate) fn provider_words(
    mut error: oath_inference::ProviderError,
) -> oath_inference::ProviderError {
    error.message = scrubbed_words(&error.message);
    error
}

/// A call that was never run, for `why`: `CANCELLED` where whoever made it gave
/// it up, and otherwise a definite failure.
pub(crate) fn not_run(
    catalog: &ToolCatalog,
    operation_id: OperationId,
    call: &oath_inference::contract::ToolCall,
    why: &str,
    status: OperationStatus,
) -> ToolOutcome {
    let cancelled = status == OperationStatus::Cancelled;
    ToolOutcome {
        operation_id,
        kind: call.name.clone(),
        recovery_strategy: catalog.recovery_of(&call.name, &call.arguments),
        status,
        observation: format!("{} was not run: {why}", call.name),
        error: Some(why.to_owned()),
        artifacts: Vec::new(),
        denied: !cancelled,
        approval_required: None,
        value: None,
        error_kind: Some(if cancelled { "failed" } else { "denied" }),
        sources: Vec::new(),
        read_messages: Vec::new(),
        state: Vec::new(),
        evidence_authority: None,
        viewed: Vec::new(),
        spent: Vec::new(),
        needs_sign_in: false,
        taints: Vec::new(),
        to_find: Vec::new(),
    }
}

/// What the agent is told of the processes `ended` because its task's
/// private-data taint did not answer the network each held.
pub(crate) fn ended_for_taint(ended: &[oath_core::ids::ProcessId]) -> String {
    let named: Vec<String> = ended.iter().map(ToString::to_string).collect();
    format!(
        "\n[process {} stopped: this task read private data, and the network each was granted \
         before that answers nothing; starting one again is asked about on the taint's account]",
        named.join(", ")
    )
}

mod calling;
mod commands;
mod context;
mod declined;
mod expected;
mod going_on;
mod noted;
mod python_result;
mod said;
mod taking_up;
use taking_up::TakingUp;
mod waiting;
pub use going_on::{LOST_OBSERVATION, WINDOW_OBSERVATION};
use python_result::{
    failed_and_late, joined_room, joined_section, lines_of, next_kernel, output_lines, produced,
    python_outcome, restart_note, where_it_stopped,
};

#[cfg(test)]
mod tests;

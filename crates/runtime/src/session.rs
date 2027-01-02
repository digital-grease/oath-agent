//! The session runtime.
//!
//! > `SessionRuntime` interface supports: `InProcessWorker`, `ProcessWorker`.
//! > V0 can host one/many runtimes inside daemon for speed of development.
//! > **No domain API may assume same-process access.**
//!
//! That last line is the constraint this trait is shaped by, and it is easier to
//! honour now than to retrofit. Every method takes owned, identifier-addressed
//! values and returns owned values. Nothing borrows across the boundary, nothing
//! hands over a trait object, and nothing returns a handle whose meaning depends
//! on being in the same address space. A subprocess implementation therefore
//! needs a transport rather than a redesign.
//!
//! The design adds that transport. The design ships the interface and the
//! in-process implementation behind it.
//!
//! # A restart is an ordinary case
//!
//! [`InProcessSessionRuntime::prompt`] loads the task contract and its execution
//! state from the store on every call and never from memory between calls, so a
//! process that died between turns resumes from the ledger with nothing lost.
//! That is in the ordinary path rather than in a recovery path that only runs
//! after a crash — a recovery path nothing exercises is a recovery path that
//! does not work.

use std::sync::Arc;

use oath_core::agent::{AgentInstance, AgentLineage, AgentStatus};
use oath_core::capability::CapabilityGrant;
use oath_core::eval::Subsystem;
use oath_core::event::{DomainEvent, NewEvent, StreamRef};
use oath_core::ids::{
    AgentId, AgentProfileId, EventId, OperationId, PrincipalId, SessionId, TaskId, WorkspaceId,
};
use oath_core::inference::WorkloadClass;
use oath_core::operation::OperationStatus;
use oath_core::principal::{Principal, PrincipalKind, PrincipalStatus};
use oath_core::session::{
    LoopOutcome, Session, SessionLifecycle, SessionStatus, TurnIntent, TurnStatus,
};
use oath_core::task::{ConstraintOrigin, ContractConstraint, Task, TaskState, TaskStatus};
use oath_core::time::Clock;
use oath_execution::WorkspaceRoot;
use oath_execution::capability::filesystem::LocalFilesystem;
use oath_execution::capability::process::LocalProcess;
use oath_execution::{BubblewrapBackend, ProcessSupervisor, SandboxBackend};
use oath_inference::Router;
use oath_inference::contract::ProviderAdapter;
use oath_inference::validation::{JsonSchemaValidator, SchemaValidator};
use oath_store::artifact::ArtifactStore;
use oath_store::repository::{agent as agent_repo, session as session_repo, task as task_repo};
use oath_store::{Database, DeferredCause, EventWriter, SqliteEventStore, StateMutation};

use crate::interruption::Interruption;

mod checkpoints;
mod delete;
mod fork;
mod kernel_restart;
mod lifecycle;
mod measured_span;
mod programs;
mod restore;
mod restore_listing;
mod restore_plan;
mod said;
pub use said::Said;
pub(crate) use said::{as_it_stands, heard_in, said_to, taken_back_unheard};
pub mod proposals;
mod sign_in_waits;
mod taking;
mod waits;

pub use checkpoints::checkpoint_task_state;
pub use delete::{Deleted, finish_deletions};
pub(crate) use fork::ForkRecords;
pub use fork::Forked;
pub(crate) use fork::fork_notice;
pub(crate) use programs::ProgramWords;
pub use programs::{GoingOn, ProgramAtWork, Reached, persons_paused_words};
pub(crate) use programs::{PROGRAM_TASKS, offers_file, private_folder};
pub use restore::RestoreMade;
pub use restore_listing::{FIRST_LINE_CHARS, HistoryRestore, HistoryTurn, RestoreListing};
pub use restore_plan::RestoreAsk;
pub(crate) use sign_in_waits::code_hold_since;
pub(crate) use sign_in_waits::held_calls as held_sign_in_calls;
pub use sign_in_waits::{DeclinedSignIn, PendingSignIn, decline_in, signed_in_sessions_in};

use crate::config::{ModelSource, RuntimeConfig};

/// The label shown for the principal a host acts for.
///
/// A principal is not a session. A fresh principal per session would make
/// the two one-to-one, so a principal could never own anything across sessions
/// and `session.list --principal` could only ever return one row. There is one
/// local user behind a `0600` socket, so there is one local principal.
///
/// A label only. What identifies it is
/// [`oath_core::principal::LOCAL_USER`](oath_core::principal::LOCAL_USER), a
/// fixed identity, which is why the primary key enforces the singleton and this
/// string does not have to. Renaming it changes what a person is shown and
/// nothing else: a display name is never used for authorization. The label is
/// fixed: unlike a connection's peer identity, it is not yet read from the
/// operating system.
pub(crate) const LOCAL_PRINCIPAL: &str = "local";

/// The name and version of the profile every root agent runs under.
///
/// One reusable definition, not one per session: a profile is a "reusable,
/// versioned behavioral definition", immutable once activated, whose changes
/// create a new version. A fresh row minted per session would collide with
/// the `(name, version)` uniqueness the schema enforces the moment a second
/// session is created in one database. The built-in root profile's version.
pub(crate) const ROOT_PROFILE_VERSION: u32 = 1;
use crate::error::{RuntimeError, RuntimeResult};
use crate::tools::ToolCatalog;
use crate::turn::{Cancellation, TurnOutcome, TurnRunner};

/// The identities one turn runs under.
///
/// The design keeps principal, profile, instance, task, session, grant, and
/// lineage as separate dimensions, so they travel separately here rather than
/// collapsing into a "context" bag.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SessionHandle {
    /// The session.
    pub session_id: SessionId,
    /// Whose authority it exercises.
    pub principal_id: PrincipalId,
    /// The agent whose loop this is: the root, or a child.
    pub agent_id: AgentId,
    /// The root of its tree, the agent itself for the root.
    pub root_agent_id: AgentId,
    /// The workspace view.
    pub workspace_id: WorkspaceId,
    /// The event that triggered the continuation.
    pub trigger_event: EventId,
}

/// A session's durable records, read together.
///
/// The domain records themselves. The client-facing projection of the same
/// session is `oath_protocol::dto::SessionSnapshot`, which own and which
/// carries summaries, a cursor and usage instead. Keeping the two visibly
/// different types is what means by "protocol DTOs are not the domain model".
#[derive(Debug, Clone, PartialEq)]
pub struct SessionRecords {
    /// The session record.
    pub session: Session,
    /// The task in focus, if any.
    pub task: Option<Task>,
    /// Its execution state.
    pub state: Option<TaskState>,
}

/// The contract of the task a session starts.
///
/// The terms agreed at assignment. `initial_constraints` are part of the
/// contract, rendered with it; they are not `TaskConstraint` records, which are
/// discovered while working.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct InitialTask {
    /// What the task is for.
    pub objective: String,
    /// What it should produce, if that is stated.
    pub deliverable: Option<String>,
    /// What counts as done.
    pub success_criteria: Vec<String>,
    /// Terms agreed at assignment.
    pub initial_constraints: Vec<String>,
    /// The JSON Schema (Draft 2020-12) a structured deliverable must satisfy.
    ///
    /// With one, every turn on the task requests a structured value, and a turn
    /// that finishes without one that validates fails.
    pub result_schema: Option<serde_json::Value>,
}

impl InitialTask {
    /// A task with an objective and nothing else agreed.
    #[must_use]
    pub fn new(objective: impl Into<String>) -> Self {
        Self {
            objective: objective.into(),
            ..Self::default()
        }
    }

    /// The same task, with these terms agreed at assignment.
    #[must_use]
    pub fn with_constraints(mut self, constraints: Vec<String>) -> Self {
        self.initial_constraints = constraints;
        self
    }

    /// The same task, whose deliverable must satisfy `schema`.
    #[must_use]
    pub fn with_result_schema(mut self, schema: serde_json::Value) -> Self {
        self.result_schema = Some(schema);
        self
    }
}

/// Why a host that reads no files of its person's has no change of them.
fn no_files() -> RuntimeError {
    RuntimeError::Refused("this host reads no configuration files".to_owned())
}

/// A running agent session.
#[async_trait::async_trait]
pub trait SessionRuntime: Send + Sync + std::fmt::Debug {
    /// Create a session under `principal_id`, with its root agent and the task
    /// contract it works to.
    ///
    /// `None` mints a principal for the session. That is what an embedded caller
    /// and a first-run client both want, and it is the only case where a
    /// principal is created here: a named principal must already exist, because
    /// a caller that can name a principal into existence can grant itself a
    /// subject to work.
    ///
    /// # Errors
    ///
    /// Returns [`RuntimeError::PrincipalNotFound`] if `principal_id` names one
    /// that does not exist, and [`RuntimeError::Store`] if the records cannot be
    /// committed.
    async fn create_session_as(
        &self,
        principal_id: Option<PrincipalId>,
        objective: &str,
    ) -> RuntimeResult<SessionId> {
        self.create_session_with(principal_id, InitialTask::new(objective))
            .await
    }

    /// Create a session under `principal_id` whose initial task has the
    /// contract `task` describes, before any turn is bound to it.
    ///
    /// The contract, including its `initial_constraints`, is fixed when the
    /// task is created. Nothing here puts constraints on the session: `Session`,
    /// `Task`, `TaskState` and `TaskConstraint` stay separate records.
    ///
    /// # Errors
    ///
    /// As [`SessionRuntime::create_session_as`].
    async fn create_session_with(
        &self,
        principal_id: Option<PrincipalId>,
        task: InitialTask,
    ) -> RuntimeResult<SessionId> {
        self.create_session_in(principal_id, task, None).await
    }

    /// As [`SessionRuntime::create_session_with`], working in the folder at
    /// `workspace`, or the host's own when `None`.
    ///
    /// # Errors
    ///
    /// As [`SessionRuntime::create_session_as`], and
    /// [`RuntimeError::Refused`] for a folder a session may not work in.
    async fn create_session_in(
        &self,
        principal_id: Option<PrincipalId>,
        task: InitialTask,
        workspace: Option<std::path::PathBuf>,
    ) -> RuntimeResult<SessionId>;

    /// Create a session under a freshly minted principal.
    ///
    /// # Errors
    ///
    /// Returns [`RuntimeError::Store`] if the records cannot be committed.
    async fn create_session(&self, objective: &str) -> RuntimeResult<SessionId> {
        self.create_session_as(None, objective).await
    }

    /// Run one continuation against `instruction`.
    ///
    /// # Errors
    ///
    /// Returns [`RuntimeError`] for a host failure. A model failure, a refused
    /// tool, or an exhausted budget is a [`TurnOutcome`], not an error: the turn
    /// happened, and its record is the answer.
    async fn prompt(
        &self,
        session_id: SessionId,
        instruction: &str,
        cancellation: Cancellation,
    ) -> RuntimeResult<TurnOutcome>;

    /// Take a file `by` gives to the session, for their next message to name: only its
    /// person gives one, since it is read as they read it. With no session yet it is looked
    /// at, and held for nobody.
    ///
    /// # Errors
    ///
    /// Refused for anyone else, and for a file that cannot be read or shown, saying why.
    async fn give_file(
        &self,
        by: PrincipalId,
        session_id: Option<SessionId>,
        giving: crate::given::Giving,
    ) -> RuntimeResult<crate::given::Given> {
        let _ = (by, session_id, giving);
        Err(RuntimeError::Refused(
            "this runtime takes no files".to_owned(),
        ))
    }

    /// As [`SessionRuntime::prompt`], sent by `sender`, the principal the
    /// host identified for the message, if it identified one, with what the
    /// person's editor attached to it. A message is read for "remember" only
    /// when its sender is the session's person; a connection with no peer
    /// identity may still prompt, but acts on no memory.
    ///
    /// # Errors
    ///
    /// As [`SessionRuntime::prompt`], and [`RuntimeError::Refused`] for an
    /// attachment that may not be taken, recording nothing of the message. A
    /// runtime that cannot check one refuses every attachment.
    async fn prompt_from(
        &self,
        session_id: SessionId,
        instruction: &str,
        attachments: Vec<crate::editor::Attachment>,
        cancellation: Cancellation,
        sender: Option<PrincipalId>,
    ) -> RuntimeResult<TurnOutcome> {
        let _ = sender;
        if !attachments.is_empty() {
            return Err(RuntimeError::Refused(
                "this runtime takes no attachments".to_owned(),
            ));
        }
        self.prompt(session_id, instruction, cancellation).await
    }

    /// As [`SessionRuntime::prompt_from`], with the MCP prompt `invoked`
    /// that its sender invokes with their words, which may be none: the
    /// person's act, so only the session's person invokes one. The host gets
    /// the prompt before the message is recorded, and a prompt that may not be
    /// invoked, or whose server refuses, records nothing of the message.
    ///
    /// # Errors
    ///
    /// As [`SessionRuntime::prompt_from`], and [`RuntimeError::Refused`]
    /// for a sender who is not the session's person and for each refusal of
    /// [`crate::extensions::ExtensionHost::invoke_prompt`]. A runtime that
    /// reaches no MCP server refuses every invocation.
    async fn prompt_invoking(
        &self,
        session_id: SessionId,
        instruction: &str,
        invoked: crate::integration_prompts::PromptRequest,
        cancellation: Cancellation,
        sender: Option<PrincipalId>,
    ) -> RuntimeResult<TurnOutcome> {
        let _ = (session_id, instruction, invoked, cancellation, sender);
        Err(RuntimeError::Refused(
            "this runtime invokes no MCP prompt".to_owned(),
        ))
    }

    /// As [`SessionRuntime::prompt_from`], or as
    /// [`SessionRuntime::prompt_invoking`] where `invoked` is given,
    /// admitting the turn it starts as `intent` declares: a client's request
    /// says whether a person watches the turn, and one that says nothing,
    /// `None`, is admitted unattended, a stop at one of its limits saying its
    /// request did not say. A prompt that answers a waiting question continues
    /// that turn, and its intent is not read.
    ///
    /// # Errors
    ///
    /// As [`SessionRuntime::prompt_from`] and
    /// [`SessionRuntime::prompt_invoking`].
    #[allow(clippy::too_many_arguments)]
    async fn prompt_declaring(
        &self,
        session_id: SessionId,
        instruction: &str,
        attachments: Vec<crate::editor::Attachment>,
        invoked: Option<crate::integration_prompts::PromptRequest>,
        intent: Option<TurnIntent>,
        cancellation: Cancellation,
        sender: Option<PrincipalId>,
    ) -> RuntimeResult<TurnOutcome>;

    /// A request's `session.resume`: as [`SessionRuntime::resume_as`] for
    /// `by`, its identified person, where a turn it starts is admitted as
    /// `intent` declares, unattended where it declares none, and with a new
    /// allocation, the person's act; as
    /// [`SessionRuntime::resume`] where the request has no person, a turn it
    /// starts continuing its predecessor's intent, as the host's own
    /// continuations do. Resuming a turn that waited starts none, and its
    /// intent is not read.
    ///
    /// # Errors
    ///
    /// As [`SessionRuntime::resume_as`] and [`SessionRuntime::resume`].
    async fn resume_declaring(
        &self,
        by: Option<PrincipalId>,
        session_id: SessionId,
        intent: Option<TurnIntent>,
        cancellation: Cancellation,
    ) -> RuntimeResult<Option<TurnOutcome>>;

    /// Where the host keeps what it makes, its agents' own copies of a folder among it; none for a
    /// runtime that keeps nothing on disk.
    fn state_dir(&self) -> Option<&std::path::Path> {
        None
    }

    /// Take the MCP servers `session_id`'s editor offers, as `by`, the
    /// session's person, in place of any it offered before: each recorded for
    /// the session, taking part once a person enables it at its digest, its
    /// headers' values held in this process for the session alone.
    ///
    /// # Errors
    ///
    /// Returns [`RuntimeError::SessionNotFound`] for an unknown session,
    /// [`RuntimeError::Refused`] for another person's session, one that has
    /// ended, or a runtime that reads no extensions, and as
    /// [`crate::extensions::ExtensionHost::offer_editor_servers`] otherwise.
    fn offer_editor_servers(
        &self,
        by: PrincipalId,
        session_id: SessionId,
        servers: Vec<crate::extensions::EditorServer>,
    ) -> RuntimeResult<Vec<crate::extensions::OfferedServer>> {
        let _ = (by, session_id, servers);
        Err(RuntimeError::Refused(
            "this runtime reads no extensions".to_owned(),
        ))
    }

    /// Say `words` to the session's turn as it works, as `by`, its person, with
    /// what their editor attached and the MCP prompt they invoked: its model is
    /// given them after what it is doing, or, `now`, at once, the answer it is
    /// writing ended where it is and so what it is running. Where the turn had
    /// asked them something, they answer it. Where nobody works, nothing is
    /// recorded, and a prompt says it.
    ///
    /// # Errors
    ///
    /// Returns [`RuntimeError::Refused`] for another person's session, a paused
    /// or archived one, or a runtime whose turns hear nothing, and as
    /// [`SessionRuntime::prompt_declaring`] refuses attachments and MCP prompts.
    async fn say(
        &self,
        by: PrincipalId,
        session_id: SessionId,
        words: &str,
        attachments: Vec<crate::editor::Attachment>,
        invoked: Option<crate::integration_prompts::PromptRequest>,
        now: bool,
    ) -> RuntimeResult<Said> {
        let _ = (by, session_id, words, attachments, invoked, now);
        Err(RuntimeError::Refused(
            "this runtime's turns hear nothing as they work".to_owned(),
        ))
    }

    /// Take back, as `by`, its person, what was said to a turn of the session's and recorded at `at`:
    /// its model is not given it where it was not yet, and none is begun to answer it. Which turn is
    /// to be stopped for it, where one is at work on that alone.
    ///
    /// # Errors
    ///
    /// Returns [`RuntimeError::Refused`] for another person's session, where nothing was said there,
    /// and by a runtime whose turns hear nothing.
    fn take_back(
        &self,
        by: PrincipalId,
        session_id: SessionId,
        at: oath_core::event::GlobalSeq,
    ) -> RuntimeResult<Option<oath_core::ids::TurnId>> {
        let _ = (by, session_id, at);
        Err(RuntimeError::Refused(
            "this runtime's turns hear nothing as they work".to_owned(),
        ))
    }

    /// Answer what was said to turns of the session's that ended without answering it, where a turn
    /// that would have been answered before it was stopped alone.
    ///
    /// # Errors
    ///
    /// As [`SessionRuntime::prompt`].
    async fn answer_the_rest(
        &self,
        session_id: SessionId,
        cancellation: Cancellation,
    ) -> RuntimeResult<Option<TurnOutcome>> {
        let _ = (session_id, cancellation);
        Ok(None)
    }

    /// Resume the session's waiting turn, once every question it raised has
    /// been answered. A host's resume: it never resumes a paused session, which
    /// only its person's [`SessionRuntime::resume_as`] does, nor an archived
    /// one.
    ///
    /// # Errors
    ///
    /// Returns [`RuntimeError::Refused`] when no turn is waiting, or one still
    /// waits on an answer, naming the approval, and for a paused or archived
    /// session.
    async fn resume(
        &self,
        session_id: SessionId,
        cancellation: Cancellation,
    ) -> RuntimeResult<TurnOutcome>;

    /// A person's `session.resume`, as `by`: a paused session is resumed first,
    /// `session.resumed` recorded as `by`'s act, and then what
    /// [`SessionRuntime::resume`] does is done. `None` when it resumed a paused
    /// session and nothing then waited to go on. On a session that is not
    /// paused, it is [`SessionRuntime::resume`].
    ///
    /// # Errors
    ///
    /// Returns [`RuntimeError::Refused`] for a paused session that is not
    /// `by`'s, and as [`SessionRuntime::resume`] otherwise.
    async fn resume_as(
        &self,
        by: PrincipalId,
        session_id: SessionId,
        cancellation: Cancellation,
    ) -> RuntimeResult<Option<TurnOutcome>> {
        let _ = by;
        self.resume(session_id, cancellation).await.map(Some)
    }

    /// Pause a session as `by`, its person: `ACTIVE` to `PAUSED`, recorded
    /// as `session.paused`. It starts no model call from then on: a call or
    /// tool in flight finishes, and a turn then waits durably on the pause. Its
    /// processes and kernel keep running, and its approvals may still be
    /// answered.
    ///
    /// # Errors
    ///
    /// Returns [`RuntimeError::Refused`] for a session that is not `by`'s or
    /// not active, or a runtime that does not pause sessions.
    fn pause(&self, by: PrincipalId, session_id: SessionId) -> RuntimeResult<()> {
        let _ = (by, session_id);
        Err(RuntimeError::Refused(
            "this runtime does not pause sessions".to_owned(),
        ))
    }

    /// Restart a session's Python kernel as `by`, its person, clean or not: an
    /// execution running is interrupted and ends `UNKNOWN`; the namespace is
    /// saved, or with `clean` set aside, and the kernel ends `REQUESTED`. The
    /// next kernel starts at the next execution. Answered at once, not behind
    /// the session's work, and never offered to the model.
    ///
    /// # Errors
    ///
    /// Returns [`RuntimeError::SessionNotFound`] for an unknown session, and
    /// [`RuntimeError::Refused`] for one that is not `by`'s, is archived or
    /// was deleted, a second clean restart with nothing saved since and no
    /// kernel running, or a runtime that runs no kernels.
    async fn restart_kernel(
        &self,
        by: PrincipalId,
        session_id: SessionId,
        clean: bool,
    ) -> RuntimeResult<crate::kernels::KernelRestarted> {
        let _ = (by, session_id, clean);
        Err(RuntimeError::Refused(
            "this runtime runs no Python kernels".to_owned(),
        ))
    }

    /// End each kernel no execution has used for the host's idle bound,
    /// saved first and recorded `IDLE`: a serving host's look, made every
    /// [`Self::idle_kernel_look`]. Returns how many ended; a runtime that runs
    /// no kernels ends none.
    async fn end_idle_kernels(&self) -> usize {
        0
    }

    /// What this host holds of its person's settings, in the one place every part of
    /// it reads.
    fn held(&self) -> &crate::held::Held;

    /// Read the person's files again and hold what they say from now on, giving back what
    /// reading them warned about.
    ///
    /// # Errors
    ///
    /// For a file that would refuse a start, nothing taken up then, and on a host that reads
    /// none.
    fn take_files(&self) -> RuntimeResult<Vec<String>>;

    /// Let go of each change proposed to this host's person that their files say by now, once they
    /// were taken up.
    ///
    /// # Errors
    ///
    /// The store's.
    fn let_go_of_made(&self) -> RuntimeResult<()> {
        Ok(())
    }

    /// The changes of their settings that agents proposed to this host's person, of `session` or
    /// of any, those that wait for an answer alone or every one kept, the latest first.
    ///
    /// # Errors
    ///
    /// On a host that reads no files of its person's, and the store's.
    fn setting_proposals(
        &self,
        session: Option<SessionId>,
        waiting: bool,
    ) -> RuntimeResult<Vec<oath_core::setting::SettingProposal>> {
        let _ = (session, waiting);
        Err(no_files())
    }

    /// What proposal `number` would do over their files as they are now, for `by` to be shown,
    /// and whether that is another thing than when it was proposed.
    ///
    /// # Errors
    ///
    /// [`RuntimeError::NotFound`] for one there is none of, and [`RuntimeError::Refused`] for one that
    /// waits no more or no longer fits the files.
    fn look_at_proposal(
        &self,
        by: PrincipalId,
        number: u32,
    ) -> RuntimeResult<crate::proposals::Looked> {
        let _ = (by, number);
        Err(no_files())
    }

    /// Apply it as `by`, whose act it is, having been shown what `shown` is the digest of.
    ///
    /// # Errors
    ///
    /// As [`Self::look_at_proposal`]; for one that would do something else by now; for a yes to one
    /// that is theirs to apply by hand; and where their files could not be written, nothing being
    /// changed then.
    fn apply_proposal(
        &self,
        by: PrincipalId,
        number: u32,
        shown: &str,
        act: oath_core::setting::SettingAct,
        via: Option<String>,
    ) -> RuntimeResult<proposals::Settled> {
        let _ = (by, number, shown, act, via);
        Err(no_files())
    }

    /// Let it go: its person said no.
    ///
    /// # Errors
    ///
    /// As [`Self::look_at_proposal`].
    fn refuse_proposal(&self, number: u32) -> RuntimeResult<()> {
        let _ = number;
        Err(no_files())
    }

    /// What undoing one that was applied would do, for its person to be shown.
    ///
    /// # Errors
    ///
    /// [`RuntimeError::Refused`] for one that is not applied.
    fn look_at_undoing(&self, number: u32) -> RuntimeResult<proposals::Undoing> {
        let _ = number;
        Err(no_files())
    }

    /// Undo it as `by`, having been shown what `shown` is the digest of.
    ///
    /// # Errors
    ///
    /// As [`Self::apply_proposal`].
    fn undo_proposal(
        &self,
        by: PrincipalId,
        number: u32,
        shown: &str,
        via: Option<String>,
    ) -> RuntimeResult<proposals::Settled> {
        let _ = (by, number, shown, via);
        Err(no_files())
    }

    /// Ask each deployment that proposal `number`, once applied, made or changed something, as `by`,
    /// to see that it answers.
    ///
    /// # Errors
    ///
    /// For one that is not applied, on a host that reads no files of its person's, and the store's.
    async fn check_proposal(
        &self,
        by: PrincipalId,
        number: u32,
    ) -> RuntimeResult<Vec<proposals::Checked>> {
        let _ = (by, number);
        Err(no_files())
    }

    /// How often a serving host looks for idle kernels, `None` for a
    /// runtime that runs none.
    fn idle_kernel_look(&self) -> Option<std::time::Duration> {
        None
    }

    /// Archive a session as `by`: refused while a turn of it runs or waits;
    /// `session.archived` names the status it was archived from, and then what
    /// it holds ends as a close ends it, its work consolidated unless it was
    /// closed. It stays inspectable.
    ///
    /// # Errors
    ///
    /// Returns [`RuntimeError::Refused`] for a session that is not `by`'s,
    /// not yet started or already archived, or with a turn running or
    /// waiting, or a runtime that does not archive sessions.
    async fn archive(
        &self,
        by: PrincipalId,
        session_id: SessionId,
        cancellation: Cancellation,
    ) -> RuntimeResult<Archived> {
        let _ = (by, session_id, cancellation);
        Err(RuntimeError::Refused(
            "this runtime does not archive sessions".to_owned(),
        ))
    }

    /// Unarchive a session as `by`, restoring the status it was archived
    /// from, recorded as `session.unarchived`, and returning it. Nothing the
    /// archive ended is restarted.
    ///
    /// # Errors
    ///
    /// Returns [`RuntimeError::Refused`] for a session that is not `by`'s or
    /// not archived, or a runtime that does not archive sessions.
    fn unarchive(&self, by: PrincipalId, session_id: SessionId) -> RuntimeResult<SessionStatus> {
        let _ = (by, session_id);
        Err(RuntimeError::Refused(
            "this runtime does not archive sessions".to_owned(),
        ))
    }

    /// Fork a session as `by` from its latest runtime checkpoint: a new session
    /// whose history is the parent's up to the cut and then its own, with a new
    /// root agent and a task copied from the parent's at the cut, its grants
    /// made anew, the pin copied, in the same folder as it is now. The parent
    /// is untouched.
    ///
    /// # Errors
    ///
    /// Returns [`RuntimeError::SessionNotFound`] for an unknown session, and
    /// [`RuntimeError::Refused`] for one that is not `by`'s, has a turn
    /// running or waiting, or has no checkpoint, or a runtime that does not
    /// fork sessions.
    fn fork(&self, by: PrincipalId, session_id: SessionId) -> RuntimeResult<Forked> {
        let _ = (by, session_id);
        Err(RuntimeError::Refused(
            "this runtime does not fork sessions".to_owned(),
        ))
    }

    /// Delete a session as `by`, its person, or with `confirmed` unset say
    /// what deleting it would remove and keep and remove nothing: its events,
    /// records, kernel saves, checkpoints, working memory and evaluation
    /// copies; an artifact only it references; a memory it was all the evidence
    /// of forgotten, any other losing its evidence. Irreversible, and leaves
    /// only a tombstone. Its folder and what it published are untouched.
    ///
    /// # Errors
    ///
    /// Returns [`RuntimeError::Refused`] for a session that is not `by`'s,
    /// has a turn running or waiting, a process running, a fork or an
    /// effect in flight, or a runtime that does not delete sessions.
    async fn delete(
        &self,
        by: PrincipalId,
        session_id: SessionId,
        confirmed: bool,
        cancellation: Cancellation,
    ) -> RuntimeResult<Deleted> {
        let _ = (by, session_id, confirmed, cancellation);
        Err(RuntimeError::Refused(
            "this runtime does not delete sessions".to_owned(),
        ))
    }

    /// `session_id`'s history as undo sees it, as `by` reads it: its turns, its
    /// own and those it inherited, its restores, the session that continues it,
    /// what its folder's restore points leave out and how far back undo
    /// reaches. Read only.
    ///
    /// # Errors
    ///
    /// Returns [`RuntimeError::SessionNotFound`] for one that is not `by`'s,
    /// and [`RuntimeError::Refused`] for a runtime that keeps no restore
    /// points.
    fn restore_listing(
        &self,
        by: PrincipalId,
        session_id: SessionId,
    ) -> RuntimeResult<RestoreListing> {
        let _ = (by, session_id);
        Err(RuntimeError::Refused(
            "this runtime keeps no restore points".to_owned(),
        ))
    }

    /// The plan of the restore `ask` names, changing nothing: see
    /// [`InProcessSessionRuntime::plan_restore`]. It walks the folder on the
    /// calling thread.
    ///
    /// # Errors
    ///
    /// As [`InProcessSessionRuntime::plan_restore`], and
    /// [`RuntimeError::Refused`] for a runtime that keeps no restore points.
    fn plan_restore(
        &self,
        by: PrincipalId,
        session_id: SessionId,
        ask: &RestoreAsk,
    ) -> RuntimeResult<oath_core::restore::RestorePlan> {
        let _ = (by, session_id, ask);
        Err(RuntimeError::Refused(
            "this runtime keeps no restore points, so nothing can be undone".to_owned(),
        ))
    }

    /// Make the restore `ask` names at `plan_digest`: see
    /// [`InProcessSessionRuntime::restore`]. It scans, plans and writes the
    /// folder on the calling thread, so a host that must not block calls it on
    /// a blocking thread.
    ///
    /// # Errors
    ///
    /// As [`InProcessSessionRuntime::restore`], and
    /// [`RuntimeError::Refused`] for a runtime that keeps no restore points.
    async fn restore(
        &self,
        by: PrincipalId,
        session_id: SessionId,
        ask: &RestoreAsk,
        plan_digest: &oath_core::artifact::ContentDigest,
    ) -> RuntimeResult<RestoreMade> {
        let _ = (by, session_id, ask, plan_digest);
        Err(RuntimeError::Refused(
            "this runtime keeps no restore points, so nothing can be undone".to_owned(),
        ))
    }

    /// Whether the latest root turn of `session_id`, a session of `by`'s,
    /// has ended rather than running or waiting: what a host's worker still
    /// holds of the session after then is that turn's own ending (its
    /// curator, its processes' protected paths, its checkpoint), which a
    /// person's act on the session waits for rather than being refused as
    /// busy. `false` for another principal's session, one with no root
    /// turn, a store that cannot be read, and a runtime that keeps no
    /// record of turns, whose host then refuses such an act at once.
    fn root_turn_ended(&self, by: PrincipalId, session_id: SessionId) -> bool {
        let _ = (by, session_id);
        false
    }

    /// Whether a person's publish of `changeset_id` would wait now for its
    /// folder: see [`InProcessSessionRuntime::publish_would_wait`].
    ///
    /// # Errors
    ///
    /// The store's error.
    fn publish_would_wait(
        &self,
        by: PrincipalId,
        session_id: SessionId,
        changeset_id: oath_core::ids::ChangeSetId,
    ) -> RuntimeResult<bool> {
        let _ = (by, session_id, changeset_id);
        Ok(false)
    }

    /// Record `by`'s answer to a question a session's root put to its
    /// person, with `session.question.answered`: only the session's own
    /// principal answers, only a pending question, and the answer is bounded.
    /// The caller then resumes the session's turn, as an answered approval's is
    /// resumed; a paused session's goes on only once its person resumes it. The
    /// answer grants nothing.
    ///
    /// # Errors
    ///
    /// Returns [`RuntimeError::NotFound`] for an unknown question,
    /// [`RuntimeError::Refused`] for another principal's, one no longer
    /// pending or an answer that is empty or too long, and for a runtime
    /// that asks no questions.
    fn answer_question(
        &self,
        by: PrincipalId,
        question_id: oath_core::ids::PersonQuestionId,
        answer: &str,
    ) -> RuntimeResult<AnsweredQuestion> {
        let _ = (by, question_id, answer);
        Err(RuntimeError::Refused(
            "this runtime asks its person no questions".to_owned(),
        ))
    }

    /// Record that `by` would rather not answer `question_id`, which its turn goes on with as it does
    /// with an answer.
    ///
    /// # Errors
    ///
    /// As [`Self::answer_question`].
    fn decline_question(
        &self,
        by: PrincipalId,
        question_id: oath_core::ids::PersonQuestionId,
    ) -> RuntimeResult<AnsweredQuestion> {
        let _ = (by, question_id);
        Err(RuntimeError::Refused(
            "this runtime asks its person no questions".to_owned(),
        ))
    }

    /// [`Self::answer_question`], with the files they gave with it.
    ///
    /// # Errors
    ///
    /// As [`Self::answer_question`], and for a file that may not be attached.
    fn answer_question_giving(
        &self,
        by: PrincipalId,
        question_id: oath_core::ids::PersonQuestionId,
        answer: &str,
        attachments: Vec<crate::editor::Attachment>,
    ) -> RuntimeResult<AnsweredQuestion> {
        if !attachments.is_empty() {
            return Err(RuntimeError::Refused(
                "this runtime takes no files".to_owned(),
            ));
        }
        self.answer_question(by, question_id, answer)
    }

    /// Hear of each background process's end, once it is recorded, if this
    /// runtime holds processes: a host resumes the session whose turn waits on
    /// one, as it does after an answered approval.
    fn process_endings(
        &self,
    ) -> Option<tokio::sync::broadcast::Receiver<oath_execution::background::ProcessEnding>> {
        None
    }

    /// Whether `session_id`'s waiting root turn waits on `process_id`, so its
    /// end lets the turn go on. Asked once the session's worker is free, so a
    /// turn that was still running when the process ended has written its wait
    /// by then.
    ///
    /// # Errors
    ///
    /// Returns the store's error.
    fn waits_on_process(
        &self,
        session_id: SessionId,
        process_id: oath_core::ids::ProcessId,
    ) -> RuntimeResult<bool> {
        let _ = (session_id, process_id);
        Ok(false)
    }

    /// The calls in `session_id`'s waiting turns that wait for their person
    /// to sign in to a remote MCP server, oldest first: what its snapshot
    /// lists beside its approvals and questions.
    ///
    /// # Errors
    ///
    /// Returns the store's error.
    fn pending_sign_ins(&self, session_id: SessionId) -> RuntimeResult<Vec<PendingSignIn>> {
        let _ = session_id;
        Ok(Vec::new())
    }

    /// The level this host's sessions' turns prefer to reason at where a
    /// session sets none, `[turn] reasoning`: what a snapshot shows for a
    /// session with no level of its own. None for a host built without one,
    /// whose turns ask for the least.
    fn default_reasoning(&self) -> Option<oath_core::inference::ReasoningIntensity> {
        None
    }

    /// What may be set of a session held to each model this host routes to,
    /// as its deployments are now. None for a host that routes to none.
    fn models_take(&self) -> Vec<crate::models::ModelTakes> {
        Vec::new()
    }

    /// What the deployments that may answer an agent of this host's are reached with, and whether each credential is
    /// there and was not refused. Where somebody has signed in, or given a key, just now, `again`, each that was
    /// refused is tried again. It may ask a keyring, and so take a while.
    fn agents_access(&self, again: bool) -> crate::models::AgentsAccess {
        let _ = again;
        crate::models::AgentsAccess::default()
    }

    /// The instruction files at the root of `session_id`'s folder that are
    /// not followed because no person trusts the folder, by name, the
    /// configured names read as a turn reads them: what its snapshot names
    /// ([`crate::instructions::untrusted_at_root`]). None for a session
    /// with no folder, and for a runtime that reads no instruction files.
    ///
    /// # Errors
    ///
    /// Returns the store's error.
    fn untrusted_instructions(&self, session_id: SessionId) -> RuntimeResult<Vec<String>> {
        let _ = session_id;
        Ok(Vec::new())
    }

    /// The active sessions whose turn waits on a sign-in that is over, to
    /// `integration_id`'s alone when it is given: what a host resumes once an
    /// `integration.signed_in` commits, here or in another process.
    ///
    /// # Errors
    ///
    /// Returns the store's error.
    fn signed_in_sessions(
        &self,
        integration_id: Option<oath_core::ids::ExtensionId>,
    ) -> RuntimeResult<Vec<SessionId>> {
        let _ = integration_id;
        Ok(Vec::new())
    }

    /// `by` declines to sign in to `integration_id`: each call `by`'s
    /// waiting turns hold for it, in `session_id` alone when given, fails
    /// definitely. The caller resumes the sessions it names.
    ///
    /// # Errors
    ///
    /// Returns [`RuntimeError::Refused`] when no call waits for it, and for a
    /// runtime that holds no call for a sign-in.
    fn decline_sign_in(
        &self,
        by: PrincipalId,
        integration_id: oath_core::ids::ExtensionId,
        session_id: Option<SessionId>,
    ) -> RuntimeResult<DeclinedSignIn> {
        let _ = (by, integration_id, session_id);
        Err(RuntimeError::Refused(
            "this runtime holds no call for a sign-in".to_owned(),
        ))
    }

    /// Start `by`'s sign-in of the remote MCP server `integration_id` for a
    /// client, or join the one in flight, and return the address its person
    /// opens and what consent shows: the host listens on `127.0.0.1` for the
    /// one callback and opens nothing itself.
    ///
    /// # Errors
    ///
    /// Returns [`RuntimeError::Refused`] for an integration that does not
    /// sign in, a sign-in that failed before its address was known, and a
    /// runtime that reads no integrations.
    async fn start_sign_in(
        &self,
        by: PrincipalId,
        integration_id: oath_core::ids::ExtensionId,
    ) -> RuntimeResult<crate::client_sign_in::StartedSignIn> {
        let _ = (by, integration_id);
        Err(RuntimeError::Refused(
            "this runtime reaches no integration that signs in".to_owned(),
        ))
    }

    /// Read a session's current state.
    ///
    /// # Errors
    ///
    /// Returns [`RuntimeError::SessionNotFound`] if there is no such session.
    async fn snapshot(&self, session_id: SessionId) -> RuntimeResult<SessionRecords>;

    /// Close a session as `by`: withdraw its scope questions, end what it
    /// holds, consolidate it, and end it `COMPLETED`.
    ///
    /// # Errors
    ///
    /// Returns [`RuntimeError::Refused`] where a runtime has no memory, and
    /// as [`InProcessSessionRuntime::close_session`] otherwise.
    async fn close(
        &self,
        by: PrincipalId,
        session_id: SessionId,
        cancellation: Cancellation,
    ) -> RuntimeResult<Option<crate::memory::Consolidation>> {
        let _ = (by, session_id, cancellation);
        Err(RuntimeError::Refused(
            "this runtime does not close sessions".to_owned(),
        ))
    }

    /// Consolidate a session left open: `None` when its work was consolidated
    /// already. Where it is not `awaited`, its curator's model may take its
    /// time, at less.
    ///
    /// # Errors
    ///
    /// Returns [`RuntimeError::Refused`] where a runtime has no memory.
    async fn consolidate(
        &self,
        session_id: SessionId,
        cancellation: Cancellation,
        awaited: bool,
    ) -> RuntimeResult<Option<crate::memory::Consolidation>> {
        let _ = (session_id, cancellation, awaited);
        Err(RuntimeError::Refused(
            "this runtime has no memory to consolidate into".to_owned(),
        ))
    }

    /// Native memory's host side, where a runtime has one.
    fn memory(&self) -> Option<&crate::memory::MemoryHost> {
        None
    }

    /// The host's extensions, where a runtime reads any.
    fn extensions(&self) -> Option<&crate::extensions::ExtensionHost> {
        None
    }

    /// End what this host holds for its sessions, recording each end: its
    /// host is stopping. Long-running processes end `CANCELLED`. Returns once
    /// every end is recorded. A host calls it once, last.
    async fn shutdown(&self) {}

    /// End the session's waiting turn `CANCELLED`, withdrawing every question
    /// it waits for and recording the calls they held as cancelled. `None` when
    /// no turn of the session is waiting: a running turn is cancelled through
    /// its [`Cancellation`] instead.
    ///
    /// # Errors
    ///
    /// Returns [`RuntimeError::SessionNotFound`] for an unknown session.
    async fn cancel_waiting(&self, session_id: SessionId) -> RuntimeResult<Option<TurnOutcome>>;

    /// Expire every approval past its time, returning which. A host runs it
    /// when it starts.
    ///
    /// # Errors
    ///
    /// Returns [`RuntimeError::Store`] if the store fails.
    fn expire_lapsed_approvals(&self) -> RuntimeResult<Vec<oath_core::ids::ApprovalRequestId>>;

    /// Cancel one child agent at a person's request (`agent.cancel`): `by` must
    /// be the session's person, and the root is refused, since it ends with its
    /// session. A child running in this process is asked to stop and ends
    /// `CANCELLED` as its turn does; one waiting on an approval, or admitted
    /// and not yet run, ends `CANCELLED` now, its questions withdrawn. A child
    /// has no children of its own at depth one, so its subtree is itself.
    ///
    /// # Errors
    ///
    /// Returns [`RuntimeError::SessionNotFound`] for an unknown session, and
    /// [`RuntimeError::Refused`] for another person's session, an agent not
    /// the session's, the root, or a child running in another host.
    async fn cancel_agent(
        &self,
        by: PrincipalId,
        session_id: SessionId,
        agent_id: AgentId,
    ) -> RuntimeResult<AgentCancellation>;

    /// A person publishes one of the session's change sets from a client: only
    /// one a verifier passed for the workspace as it is now, never past a
    /// policy `DENY`, recorded with that person's principal.
    ///
    /// # Errors
    ///
    /// Returns [`RuntimeError::Refused`] saying why it may not be published,
    /// and the store's or workspace's error otherwise.
    async fn publish_changeset(
        &self,
        by: PrincipalId,
        session_id: SessionId,
        changeset_id: oath_core::ids::ChangeSetId,
    ) -> RuntimeResult<ChangesetPublication>;

    /// A person rejects one of the session's change sets that is `CREATED`
    /// or `REVIEWED`.
    ///
    /// # Errors
    ///
    /// Returns [`RuntimeError::Refused`] for one in any other status, or not
    /// the session's, and the store's error otherwise.
    async fn reject_changeset(
        &self,
        by: PrincipalId,
        session_id: SessionId,
        changeset_id: oath_core::ids::ChangeSetId,
        reason: &str,
    ) -> RuntimeResult<()>;

    /// The sessions whose latest turn is waiting with none of its questions
    /// still pending: what a host resumes when it starts.
    ///
    /// # Errors
    ///
    /// Returns [`RuntimeError::Store`] if the store fails.
    fn resumable_sessions(&self) -> RuntimeResult<Vec<SessionId>>;

    /// The sessions whose task a host's death interrupted and which a daemon
    /// continues by itself when it starts: every one, whichever host's
    /// recovery interrupted it, below three interruptions in a row
    /// and whose host was down for under an hour, measured from the
    /// interruption's recorded last sign of life to this runtime's start. Each
    /// task it does not continue it records as held, once
    /// (`task.continuation.held`). [`SessionRuntime::resume`] continues one.
    ///
    /// # Errors
    ///
    /// Returns [`RuntimeError::Store`] if the store fails.
    fn continuable_sessions(&self) -> RuntimeResult<Vec<SessionId>> {
        Ok(Vec::new())
    }

    /// Tell an agent program at work on a task something, as its session's
    /// person: recorded as their words, and the agent that gave it the task told
    /// that they did. One paused is taken up again with it.
    ///
    /// # Errors
    ///
    /// Returns [`RuntimeError::Refused`] saying why it was not told.
    async fn person_tells_program(
        &self,
        _by: PrincipalId,
        _task: oath_core::ids::ProgramTaskId,
        _words: &str,
    ) -> RuntimeResult<Reached> {
        Err(RuntimeError::Refused(NO_PROGRAMS.to_owned()))
    }

    /// Have an agent program's task go on, with whatever more it needs, as its
    /// session's person.
    ///
    /// # Errors
    ///
    /// Returns [`RuntimeError::Refused`] saying why it does not.
    async fn person_resumes_program(
        &self,
        _by: PrincipalId,
        _task: oath_core::ids::ProgramTaskId,
        _with: &GoingOn,
    ) -> RuntimeResult<Reached> {
        Err(RuntimeError::Refused(NO_PROGRAMS.to_owned()))
    }

    /// The programs its agents keep running, for the people they run for; none where it keeps none.
    fn kept_programs(&self) -> Option<crate::kept::KeptPrograms> {
        None
    }

    /// Its agents' browsers, for a person who watches one or takes it over; none where it runs none.
    fn browsers(&self) -> Option<crate::browsers::Browsers> {
        None
    }

    /// End an agent program's task as its session's person, what it changed so
    /// far kept as a change set.
    ///
    /// # Errors
    ///
    /// Returns [`RuntimeError::Refused`] saying why it does not.
    async fn person_ends_program(
        &self,
        _by: PrincipalId,
        _task: oath_core::ids::ProgramTaskId,
    ) -> RuntimeResult<oath_core::agent::AgentResultStatus> {
        Err(RuntimeError::Refused(NO_PROGRAMS.to_owned()))
    }

    /// Have each agent program whose task goes on by itself when its plan
    /// returns wait for that here: what a daemon does when it starts.
    ///
    /// # Errors
    ///
    /// Returns [`RuntimeError::Store`] if the store fails.
    async fn await_program_plans(&self) -> RuntimeResult<()> {
        Ok(())
    }
}

/// What a host that runs no agent programs says of one.
const NO_PROGRAMS: &str = "this host runs no agent programs";

/// What a person's archive did.
#[derive(Debug, Clone, PartialEq)]
pub struct Archived {
    /// The status the session was archived from, which an unarchive
    /// restores.
    pub archived_from: SessionStatus,
    /// What consolidating it did, for a session archived without being
    /// closed, if it did anything.
    pub consolidation: Option<crate::memory::Consolidation>,
}

/// A person's answer to a question a session's root put to them, recorded. It
/// grants nothing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AnsweredQuestion {
    /// The session whose turn waits on it, to be resumed.
    pub session_id: SessionId,
    /// The question.
    pub question_id: oath_core::ids::PersonQuestionId,
    /// Its `session.question.answered`.
    pub event_id: oath_core::ids::EventId,
}

/// What became of a person's publish.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ChangesetPublication {
    /// Every file was written; it is `PUBLISHED`.
    Published,
    /// The workspace moved under it at these paths; it is `CONFLICTED`.
    Conflicted(Vec<String>),
}

/// What became of a person's request to cancel a child agent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AgentCancellation {
    /// It ended now, with this result.
    Cancelled(oath_core::agent::AgentResultStatus),
    /// It was running here and has been asked to stop; its result is
    /// recorded when its turn ends.
    Cancelling,
    /// It had already ended, so.
    AlreadyEnded(oath_core::agent::AgentResultStatus),
}

/// A session runtime hosted in this process.
///
/// Holds no session identity of its own. Every call resolves the principal, the
/// root agent, and the workspace from the records the session already has, so a
/// runtime rebuilt after a restart works the same session rather than a new one
/// that happens to share a database.
///
/// A handle: a copy is the same host, over the same stores, supervisor and
/// running work, so what a turn's tools hold of it is no second one.
#[derive(Debug, Clone)]
pub struct InProcessSessionRuntime {
    db: Arc<Database>,
    writer: Arc<EventWriter>,
    events: SqliteEventStore,
    artifacts: Arc<dyn ArtifactStore>,
    clock: Arc<dyn Clock>,
    /// What the host routes to, for every agent and its own calls.
    models: crate::models::Models,
    /// The folders its sessions work in: the host's own, and each an editor
    /// opened a session on.
    roots: Arc<crate::roots::WorkspaceRoots>,
    supervisor: Arc<ProcessSupervisor>,
    /// What reads a file from outside, in a sandbox of its own, where the host names
    /// the program that does.
    files: Option<Arc<crate::files::Files>>,
    /// Who searches the web for its agents.
    searcher: crate::searching::Searcher,
    /// The loopback and the `/tmp` each agent's processes share.
    loopbacks: Arc<crate::loopbacks::Loopbacks>,
    browsers: crate::browsers::Browsers,
    /// What writes down what is said in a recording, where a deployment is named for it.
    transcriber: crate::hearing::Transcriber,
    /// The files given to each session, for its person's next message.
    given: Arc<crate::given::Held>,
    /// Each session's Python kernel, when the host runs Python.
    python: Option<Arc<crate::kernels::PythonHost>>,
    /// Native memory's host side.
    memory: crate::memory::MemoryHost,
    /// Its curator's passes, where the host lives on.
    passes: Arc<crate::passes::Passes>,
    /// Where a child's snapshot view is made, when the host makes views.
    workspaces: Option<Arc<oath_execution::isolation::WorkspaceService>>,
    /// The host's restore points, where it keeps undo: a configuration
    /// that asks for it (`RuntimeConfig::undo`) and a state directory to
    /// keep the restore store. Held even with `[undo] enabled = false`, so a
    /// host's start still closes the points an earlier host left open.
    undo: Option<Arc<crate::restore_points::RestorePoints>>,
    config: Arc<RuntimeConfig>,
    policy_warnings: Vec<String>,
    /// When the runtime was built, its host's start: what a daemon measures
    /// an interrupted task's time down.
    started_at: oath_core::time::Timestamp,
    /// Why no session may work in the host's own folder, when none may: what a
    /// host started there says.
    default_refusal: Option<String>,
    /// The host's skills and integrations, when it reads any, as a session in
    /// the host's own root meets them.
    extensions: Option<crate::extensions::ExtensionHost>,
    /// What finding them refused or warned about, for the person running the
    /// host.
    extension_notices: Vec<String>,
    /// The children running in this process, each with what a person's
    /// `agent.cancel` raises to stop it alone.
    running_children: RunningChildren,
    /// The host's model slots: every model invocation, of every agent of
    /// every session this runtime hosts and of its curator, waits for one.
    model_slots: Arc<tokio::sync::Semaphore>,
    /// Told of every message an agent sends, so a continuation running
    /// children hears of one that may wake their parent.
    messages_sent: Arc<tokio::sync::watch::Sender<u64>>,
    /// Told of every pause, so a continuation running children or following
    /// remote tasks stops scheduling them.
    pauses: Arc<tokio::sync::watch::Sender<u64>>,
    /// What resolves a live deployment's credential, kept for a probe, which
    /// builds an adapter of its own.
    resolver: Arc<dyn oath_inference::credential::CredentialResolver>,
    /// How a call from an execution's code waits inside its execution, and
    /// who hears of each question it waits on.
    waits: Arc<crate::waits::ExecutionWaits>,
    /// The sign-ins its clients started that are in flight, one per
    /// integration.
    client_sign_ins: crate::client_sign_in::ClientSignIns,
    /// The folders a person's restore is being made in by this host: no prompt
    /// of a session working in one starts while it writes.
    restoring: Arc<restore::Restoring>,
    /// The agent programs at work on tasks here.
    programs: Arc<crate::program_worker::AtWork>,
    /// Held while its person's files are taken up, one time after another.
    taking: Arc<std::sync::Mutex<()>>,
    /// Held while a change an agent proposed is applied or undone.
    proposing: Arc<std::sync::Mutex<()>>,
}

/// A person's message, about to be recorded.
struct Received {
    message: oath_core::event::UserMessageReceived,
    /// What its prompt's answer carries into the task, in the message's commit.
    taints: Vec<(NewEvent, Vec<StateMutation>)>,
    /// The prompt it invoked, and the host that got it.
    invoked: Option<(
        crate::extensions::ExtensionHost,
        crate::integration_prompts::Invoked,
    )>,
}

/// The children a host is running now, by agent.
type RunningChildren = Arc<std::sync::Mutex<std::collections::HashMap<AgentId, Cancellation>>>;

/// A child entered in [`InProcessSessionRuntime::running_children`] for as
/// long as its turn runs, however that turn ends.
struct RunningChild {
    registry: RunningChildren,
    agent_id: AgentId,
    /// Raised when a person asks for this child alone to stop.
    asked: Cancellation,
}

impl Drop for RunningChild {
    fn drop(&mut self) {
        self.registry
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(&self.agent_id);
    }
}

impl InProcessSessionRuntime {
    /// A prompt, with what the person's editor attached to it, reading it
    /// for "remember" only when `from_person`.
    #[allow(clippy::too_many_arguments)]
    async fn prompt_reading(
        &self,
        session_id: SessionId,
        instruction: &str,
        attachments: Vec<crate::editor::Attachment>,
        cancellation: Cancellation,
        from_person: bool,
        invoked: Option<crate::integration_prompts::PromptRequest>,
        intent: Declared,
    ) -> RuntimeResult<TurnOutcome> {
        // An MCP prompt is the person's to invoke, refused before anything is
        // read or recorded for anyone else.
        if invoked.is_some() && !from_person {
            return Err(RuntimeError::Refused(
                "an MCP prompt is invoked by the session's person alone".to_owned(),
            ));
        }
        // Loaded from the store, never carried between calls. A restarted
        // process reaches exactly this code path.
        let identity = self.identity(session_id)?;
        // No prompt starts while the session's folder is restored, or while
        // a restore of it awaits settling, an answer to a waiting turn's
        // question among them.
        self.refuse_while_restoring(session_id)?;
        // A turn waiting on its person's answer takes their next prompt as
        // the answer rather than starting a new turn, so a shell or an
        // editor needs nothing new to answer it. Before the pause's refusal: a
        // paused session's question may be answered, and its turn goes on once
        // the session is resumed.
        if let Some((turn, question)) = self.pending_question(session_id)? {
            if !from_person {
                return Err(RuntimeError::Refused(format!(
                    "the session's turn waits on its person to answer question {}; only they \
                     answer it",
                    question.id
                )));
            }
            if invoked.is_some() {
                return Err(RuntimeError::Refused(format!(
                    "the session's turn waits on its person to answer question {}, and an MCP \
                     prompt is no answer; answer it, then invoke the prompt in the next one",
                    question.id
                )));
            }
            self.answer_question_giving(
                identity.principal_id,
                question.id,
                instruction,
                attachments,
            )?;
            let task_status = || -> RuntimeResult<TaskStatus> {
                Ok(task_repo::get_state(&self.db.reader()?, question.task_id)?
                    .map_or(TaskStatus::Running, |state| state.status))
            };
            if self.session_status(session_id)? == SessionStatus::Paused {
                return Ok(paused_outcome(&turn, task_status()?));
            }
            // The answer is recorded; the turn goes on once everything it
            // waits for has come. One that also waits on an approval, a
            // process or a child, from the same response, is still waiting,
            // which is what the prompt reports, not a refusal of an answer
            // that was taken.
            return match SessionRuntime::resume(self, session_id, cancellation).await {
                Err(RuntimeError::Refused(why)) => match self.waiting_turn(session_id)? {
                    Some(still) if still.id == turn.id => match self.last_wait(&still)? {
                        Some(mut wait) => {
                            // What it still waits for: the approvals still
                            // pending, and the processes still running.
                            let reader = self.db.reader()?;
                            let pending: Vec<_> =
                                oath_store::repository::approval::list_pending_for_session(
                                    &reader, session_id,
                                )?
                                .into_iter()
                                .map(|request| request.id)
                                .collect();
                            wait.approval_ids.retain(|id| pending.contains(id));
                            let mut running = Vec::new();
                            for process_id in wait.process_ids {
                                if oath_store::repository::process::get(&reader, process_id)?
                                    .is_some_and(|process| !process.status.is_terminal())
                                {
                                    running.push(process_id);
                                }
                            }
                            wait.process_ids = running;
                            drop(reader);
                            Ok(still_waiting_outcome(&still, &wait, task_status()?))
                        }
                        None => Err(RuntimeError::Refused(why)),
                    },
                    _ => Err(RuntimeError::Refused(why)),
                },
                other => other,
            };
        }
        // A paused session takes no prompt, which would start a model call,
        // and an archived one none at all: said before anything about a turn it
        // may be waiting in.
        self.refuse_unless_scheduled(session_id, "takes no prompt")?;
        // One continuation at a time, and a waiting turn is one: its question
        // is answered, or withdrawn, before anything new starts.
        if let Some(waiting) = self.waiting_turn(session_id)? {
            let pending: Vec<String> = oath_store::repository::approval::list_pending_for_session(
                &self.db.reader()?,
                session_id,
            )?
            .iter()
            .map(|request| request.id.to_string())
            .collect();
            // A turn waiting on processes says which: it goes on once one ends.
            let processes: Vec<String> = self
                .last_wait(&waiting)?
                .map(|wait| wait.process_ids.iter().map(ToString::to_string).collect())
                .unwrap_or_default();
            return Err(RuntimeError::Refused(if !pending.is_empty() {
                format!(
                    "the session is waiting on approval {}; answer it first",
                    pending.join(", ")
                )
            } else if !processes.is_empty() {
                format!(
                    "the session's turn is waiting on process {} to end; it goes on once one \
                     does, or cancel it",
                    processes.join(", ")
                )
            } else {
                "the session's turn is waiting to resume; resume it first".to_owned()
            }));
        }
        let snapshot = self.snapshot(session_id).await?;
        // A closed session, or one ended any other way, takes no further
        // turns.
        if snapshot.session.status != oath_core::session::SessionStatus::Active {
            return Err(RuntimeError::Refused(format!(
                "the session is {:?}; only an active session takes a turn",
                snapshot.session.status
            )));
        }
        let task = snapshot
            .task
            .ok_or(RuntimeError::NoCurrentTask(session_id))?;
        let state = snapshot.state.ok_or(RuntimeError::TaskNotFound(task.id))?;
        // Checked and stored before the message is recorded, so a refused
        // one records nothing of it.
        let message_id = self.writer.ids().next();
        let received = self
            .received(
                &identity,
                task.id,
                instruction,
                attachments,
                invoked,
                message_id,
            )
            .await?;

        // A checkpoint at the session's present, immediately before the
        // message that triggers the root turn, so undoing the turn has its
        // conversation's point to go back.
        let checkpoint = self.checkpoint_before_turn(session_id);
        // A continuation is triggered by a durable event. The user's message is
        // committed before the turn starts, so a crash between the two leaves a
        // session with an unanswered message rather than a turn with no cause.
        let mut message = vec![(
            NewEvent::builder(
                StreamRef::session(session_id),
                self.clock.now(),
                DomainEvent::UserMessageReceived(received.message.clone()),
            )
            .id(message_id)
            .principal(identity.principal_id)
            .session(session_id)
            .task(task.id)
            .agent(identity.agent_id)
            .build(),
            Vec::new(),
        )];
        message.extend(received.taints.iter().cloned());
        let trigger = self.writer.commit_all(message)?.remove(0);
        if from_person {
            self.taken(&identity, task.id, &received);
            self.remember_what_was_asked(&identity, task.id, trigger.id, instruction)?;
        } else {
            self.given.taken(session_id, &received.message.files);
        }
        self.name_by_its_first_prompt(&identity, task.id, trigger.id);

        // What the turn is asked: the person's words, or, for a prompt
        // invoked with none, the host's line naming what they invoked, as a
        // resumed turn reads it again.
        let instruction = crate::integration_prompts::instruction(
            instruction,
            received.message.integration_prompt.as_ref(),
        );
        // A person's message admits a new allocation, for the intent its
        // request declared.
        let answered = cancellation.clone();
        let outcome = self
            .run_root_turn(
                &identity,
                task,
                state,
                &instruction,
                trigger.id,
                checkpoint,
                cancellation,
                Admission::fresh(intent, self.config.limits_for(intent.intent)),
            )
            .await?;
        // What was said to it as it worked and is unanswered is what the next answers.
        Box::pin(self.answer_what_was_left(session_id, outcome, &answered, Some(intent))).await
    }

    /// What a person's message is recorded as, everything it carries checked and stored first,
    /// and the taints a private integration's prompt carries into `task_id`, caused by it.
    async fn received(
        &self,
        identity: &SessionIdentity,
        task_id: TaskId,
        words: &str,
        attachments: Vec<crate::editor::Attachment>,
        invoked: Option<crate::integration_prompts::PromptRequest>,
        message_id: oath_core::ids::EventId,
    ) -> RuntimeResult<Received> {
        let (attachments, files) = self.attach(identity, task_id, attachments)?;
        // The MCP prompt the person invoked with it, got and its answer
        // stored before the message is recorded, so a refused one records
        // nothing of it.
        let invoked = match invoked {
            Some(request) => Some(self.invoke_prompt(identity, task_id, &request).await?),
            None => None,
        };
        // A private integration's prompt taints the task its answer enters,
        // in the commit of the message that carries it, caused by that message:
        // no operation stands for an invocation.
        let taints = match &invoked {
            Some((_, invoked)) => crate::taint::record(
                &self.db,
                task_id,
                &invoked.taints,
                self.clock.now(),
                |builder| {
                    builder
                        .principal(identity.principal_id)
                        .session(identity.session_id)
                        .task(task_id)
                        .agent(identity.agent_id)
                        .caused_by(message_id)
                },
            )?,
            None => Vec::new(),
        };
        Ok(Received {
            message: oath_core::event::UserMessageReceived {
                files,
                // The person's invocation, their words, and the server's
                // answer apart from them.
                integration_prompt: invoked
                    .as_ref()
                    .map(|(_, invoked)| invoked.invocation.clone()),
                integration_prompt_answer: invoked
                    .as_ref()
                    .map(|(_, invoked)| invoked.answer.clone()),
                content: crate::turn::externalize(
                    &self.artifacts,
                    words,
                    oath_core::artifact::ArtifactKind::Blob,
                )?,
                attachments,
            },
            taints,
            invoked,
        })
    }

    /// Call a session nobody has called anything how its first prompt begins, so that it is found
    /// in a list before its agent has said what the work is. One whose first prompt came before
    /// titles were is called by that one, not by the one that came now. Never a reason to refuse
    /// a prompt.
    fn name_by_its_first_prompt(
        &self,
        identity: &SessionIdentity,
        task_id: TaskId,
        message_id: oath_core::ids::EventId,
    ) {
        use oath_store::EventStore as _;
        let named = || -> RuntimeResult<()> {
            let session_id = identity.session_id;
            let session = session_repo::get(&self.db.reader()?, session_id)?;
            if session.is_none_or(|session| session.title.is_some()) {
                return Ok(());
            }
            let first = self.events.read(&oath_store::EventQuery {
                event_type: oath_core::event::EventType::new("session.user_message.received").ok(),
                limit: Some(1),
                ..oath_store::EventQuery::for_session(session_id)
            })?;
            let Some(DomainEvent::UserMessageReceived(first)) =
                first.first().map(|event| &event.payload)
            else {
                return Ok(());
            };
            let words = match &first.content {
                oath_core::event::ContentRef::Inline { text, .. } => text.as_str(),
                oath_core::event::ContentRef::Artifact { digest_text, .. } => digest_text
                    .split_once(", beginning: ")
                    .map_or(digest_text.as_str(), |(_, words)| words),
            };
            let Some(title) = oath_core::session::title_of_prompt(words) else {
                return Ok(());
            };
            crate::titles::give(
                &self.writer,
                session_id,
                oath_core::session::TitleGiver::Prompt,
                Some(&title),
                self.clock.now(),
                |builder| {
                    builder
                        .principal(identity.principal_id)
                        .task(task_id)
                        .agent(identity.agent_id)
                        .caused_by(message_id)
                },
            )?;
            Ok(())
        };
        if let Err(error) = named() {
            tracing::warn!(session_id = %identity.session_id, %error,
                "a session could not be called by its first prompt");
        }
    }

    /// What follows once a person's message is recorded: its files are taken, and the links its
    /// prompt's answer gave reach the task from its server.
    fn taken(&self, identity: &SessionIdentity, task_id: TaskId, received: &Received) {
        self.given
            .taken(identity.session_id, &received.message.files);
        if let Some((host, invoked)) = &received.invoked {
            host.reached(task_id, invoked.invocation.integration_id, &invoked.links);
        }
    }

    /// What a person's prompt, the event `message_id`, asks to have remembered is proposed, cited to
    /// it.
    fn remember_what_was_asked(
        &self,
        identity: &SessionIdentity,
        task_id: TaskId,
        message_id: oath_core::ids::EventId,
        words: &str,
    ) -> RuntimeResult<()> {
        if self.memory_in_effect().is_some() {
            self.memory.remember_in_message(
                &crate::memory::Origin {
                    principal_id: identity.principal_id,
                    project: Some(identity.workspace_id),
                    session_id: Some(identity.session_id),
                    task_id: Some(task_id),
                    agent_id: Some(identity.agent_id),
                },
                words,
                message_id,
            )?;
        }
        Ok(())
    }

    /// Run the root's turn of `identity`'s session over `task`, triggered by
    /// `trigger`: a person's message, or the recovery that interrupted the
    /// task's last turn. Then its children, if it stopped to join them, and the
    /// curation after it. `checkpoint` is the runtime checkpoint before the
    /// turn, which its first restore point names.
    #[allow(clippy::too_many_arguments)]
    async fn run_root_turn(
        &self,
        identity: &SessionIdentity,
        task: Task,
        state: TaskState,
        instruction: &str,
        trigger: oath_core::ids::EventId,
        checkpoint: Option<oath_core::ids::CheckpointId>,
        cancellation: Cancellation,
        admission: Admission,
    ) -> RuntimeResult<TurnOutcome> {
        let session_id = identity.session_id;
        let handle = SessionHandle {
            session_id,
            principal_id: identity.principal_id,
            agent_id: identity.agent_id,
            root_agent_id: identity.agent_id,
            workspace_id: identity.workspace_id,
            trigger_event: trigger,
        };

        let routed = self.models.now();
        let estimator = Self::estimator(&routed.router);
        let catalog = self.catalog_for(identity)?;
        let approvals = self.approval_desk();
        // What runs its children while its execution waits in a join.
        let children = ExecutionChildren {
            runtime: self,
            identity: *identity,
            lent: None,
        };
        // The pass after the turn stops when the turn's work is cancelled.
        let after = cancellation.clone();
        let runner = TurnRunner {
            writer: &self.writer,
            events: &self.events,
            artifacts: &self.artifacts,
            router: &routed.router,
            catalog: &catalog,
            clock: self.clock.as_ref(),
            estimator: &estimator,
            system_policy: &self.config.system_policy,
            limits: admission.limits,
            limits_from_settings: self.config.held.now().limits_from_settings,
            can_wait: self.config.can_wait,
            admitting: Some(admission.admitting),
            intent: Some(admission.admitting.intent),
            watched: self.config.held.now().limits,
            default_reasoning: self.config.held.now().reasoning,
            cancellation,
            approvals: &approvals,
            python: self.python.as_deref(),
            memory: self.memory_in_effect(),
            baseline_compiler: !self.config.runs(Subsystem::ContextCompiler),
            harness: self.config.held.now().harness,
            starts_agent: false,
            model_slots: &self.model_slots,
            retry_timing: self.config.held.now().retry_timing,
            pause: None,
            waits: &self.waits,
            children: Some(&children),
            instruction_names: &self.config.held.now().instruction_names,
            disk_floor: &self.config.disk_floor,
            restore: self.turn_points(checkpoint),
            commands: crate::let_go::Commands::default(),
        };
        let outcome = runner
            .run(&handle, task, state, instruction, trigger)
            .await?;
        // A turn that stopped to join its children: run them, then resume it.
        // What the person sees is the root's last word. And one whose wait on
        // processes was over before it was written: a process that ended
        // between the wait's check and the turn's `turn.waiting` was told of to
        // no one waiting yet, and a listener that missed the telling looked
        // before the wait was written, so the turn is resumed now rather than
        // left waiting on an end that has come (found by its sweep). And one
        // whose wait on a sign-in was over before it was written: a sign-in
        // committed after its call was held and before its `turn.waiting` found
        // no turn waiting to wake.
        let outcome = if outcome.waiting_on_agents.is_empty()
            && outcome.waiting_on_remote.is_empty()
            && outcome.waiting_on_programs.is_empty()
            && !self.process_wait_is_over(&outcome)?
            && !self.sign_in_wait_is_over(&outcome)?
            && !self.question_is_answered(&outcome)?
            && !self.was_spoken_to(&outcome)?
        {
            outcome
        } else {
            self.advance(session_id, after.clone())
                .await?
                .0
                .unwrap_or(outcome)
        };
        // A turn that ended, rather than waiting, takes the remote tasks it
        // still followed with it, and the agent programs at work for it.
        self.end_remote_of_ended_turns(session_id).await?;
        Box::pin(self.end_programs_of_ended_turns(session_id)).await?;
        if let Err(error) = self.let_go_of_old_programs() {
            tracing::warn!(%error, "what ended programs left could not be let go of");
        }
        self.curate_after_turn(session_id, &after).await;
        // What its processes still running created in their writable
        // workspaces, now the person may act on the folder.
        self.check_protected_paths(session_id).await;
        // A root turn's end, waiting or ended, is a quiescent point once
        // nothing of the session runs.
        self.checkpoint_quiescent(session_id);
        Ok(outcome)
    }

    /// What a root turn's runner takes its restore points with, where this
    /// host takes them: `[undo] enabled`. `checkpoint` is the checkpoint before
    /// the turn, which its first span names.
    fn turn_points(
        &self,
        checkpoint: Option<oath_core::ids::CheckpointId>,
    ) -> Option<crate::restore_points::TurnPoints> {
        self.restore_points()
            .filter(|points| points.enabled())
            .map(|points| crate::restore_points::TurnPoints {
                points,
                checkpoint_id: checkpoint,
            })
    }

    /// The host's restore points, where it keeps undo, by the settings held now:
    /// a turn's as it begins, and what its start's step 8 closes.
    pub(crate) fn restore_points(&self) -> Option<Arc<crate::restore_points::RestorePoints>> {
        let points = self.undo.as_ref()?;
        Some(match &self.config.held.now().undo {
            Some(settings) => points.by(settings),
            None => Arc::clone(points),
        })
    }

    /// Whether `outcome` waits on processes alone, and one of them has
    /// ended by now: a wait the turn wrote after the end it waits for, which
    /// nothing else would resume. A turn paused, or waiting on an approval or
    /// its person besides, is not resumed here.
    fn process_wait_is_over(&self, outcome: &TurnOutcome) -> RuntimeResult<bool> {
        if outcome.status != TurnStatus::Waiting
            || outcome.waiting_on_processes.is_empty()
            || outcome.paused
            || self.waits_on_a_pending_approval(outcome)?
            || outcome.waiting_on_question.is_some()
        {
            return Ok(false);
        }
        let reader = self.db.reader()?;
        for process_id in &outcome.waiting_on_processes {
            if oath_store::repository::process::get(&reader, *process_id)?
                .is_none_or(|process| process.status.is_terminal())
            {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Whether `outcome` waits for an answer its person gave before the wait was written.
    fn question_is_answered(&self, outcome: &TurnOutcome) -> RuntimeResult<bool> {
        let Some(question) = outcome.waiting_on_question.filter(|_| !outcome.paused) else {
            return Ok(false);
        };
        Ok(
            oath_store::repository::person_question::get(&self.db.reader()?, question)?
                .is_some_and(|question| {
                    question.status != oath_core::session::PersonQuestionStatus::Pending
                }),
        )
    }

    /// Whether `outcome` waits on what its person's words end the wait for, and they said some
    /// before the wait was written.
    fn was_spoken_to(&self, outcome: &TurnOutcome) -> RuntimeResult<bool> {
        Ok(outcome.status == TurnStatus::Waiting
            && !outcome.paused
            && outcome.waiting_on_question.is_none()
            && !self.waits_on_a_pending_approval(outcome)?
            && session_repo::unheard(&self.db.reader()?, outcome.turn_id)? > 0)
    }

    /// Whether `outcome` waits on an approval still unanswered: a wait names
    /// too the answered ones of calls its resumption did not reach, which
    /// the next resumption decides.
    fn waits_on_a_pending_approval(&self, outcome: &TurnOutcome) -> RuntimeResult<bool> {
        if outcome.waiting_on.is_empty() {
            return Ok(false);
        }
        let reader = self.db.reader()?;
        for approval_id in &outcome.waiting_on {
            if oath_store::repository::approval::get(&reader, *approval_id)?.is_none_or(|request| {
                request.status == oath_core::capability::ApprovalStatus::Pending
            }) {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Whether `outcome` waits on a sign-in that is over by now: one that
    /// committed after its call was held and before the turn's
    /// `turn.waiting`, which nothing else would wake. A turn paused is not
    /// resumed here; one waiting on more besides is refused by its resumption,
    /// and stays waiting.
    fn sign_in_wait_is_over(&self, outcome: &TurnOutcome) -> RuntimeResult<bool> {
        if outcome.status != TurnStatus::Waiting
            || outcome.waiting_on_sign_in.is_none()
            || outcome.paused
        {
            return Ok(false);
        }
        let Some(turn) = session_repo::get_turn(&self.db.reader()?, outcome.turn_id)? else {
            return Ok(false);
        };
        if turn.status != TurnStatus::Waiting {
            return Ok(false);
        }
        let events = self.events_for_turn(&turn)?;
        Ok(self
            .sign_in_wait(&turn, &events)?
            .is_some_and(|wait| wait.over))
    }

    /// The interruption a session's task waits to be continued from, if its
    /// latest turn was ended `INTERRUPTED` by a host's recovery and nothing
    /// since has moved it: the session active, its task not ended, and no turn
    /// of it running or waiting.
    ///
    /// # Errors
    ///
    /// Returns the store's error.
    pub fn interruption(&self, session_id: SessionId) -> RuntimeResult<Option<Interruption>> {
        let reader = self.db.reader()?;
        let Some(session) = session_repo::get(&reader, session_id)? else {
            return Ok(None);
        };
        if session.status != oath_core::session::SessionStatus::Active {
            return Ok(None);
        }
        let Some(task_id) = session.current_task_id else {
            return Ok(None);
        };
        if task_repo::get_state(&reader, task_id)?.is_none_or(|state| state.status.is_terminal()) {
            return Ok(None);
        }
        if session_repo::list_turns(&reader, session_id)?
            .iter()
            .any(|turn| matches!(turn.status, TurnStatus::Running | TurnStatus::Waiting))
        {
            return Ok(None);
        }
        drop(reader);
        use oath_store::EventStore as _;
        let events = self
            .events
            .read(&oath_store::EventQuery::for_session(session_id))?;
        let run = crate::interruption::interrupted_run(&events, task_id);
        let Some(last) = run.last() else {
            return Ok(None);
        };
        let DomainEvent::TurnCompleted(ended) = &last.payload else {
            return Ok(None);
        };
        // What the interrupted turns were answering: the person's latest
        // message, or the task's objective if none was ever sent.
        let instruction = match self.asked_of(&events, &run)? {
            Some(asked) => asked,
            None => {
                task_repo::get(&self.db.reader()?, task_id)?
                    .ok_or(RuntimeError::TaskNotFound(task_id))?
                    .objective
            }
        };
        // Whether its latest turn began before the store was restored from
        // a backup, by the ledger's order.
        let restored_from = crate::interruption::restored_before(
            &events,
            ended.turn_id,
            crate::interruption::latest_restore(&self.events)?,
        );
        Ok(Some(Interruption {
            task_id,
            turn_id: ended.turn_id,
            in_a_row: u32::try_from(run.len()).unwrap_or(u32::MAX),
            trigger: crate::interruption::trigger(&self.events, last)?,
            ended_by: last.id,
            host_last_alive_at: ended
                .ending
                .as_ref()
                .and_then(|ending| ending.host_last_alive_at),
            restored_from,
            instruction,
        }))
    }

    /// Record that a daemon starting holds `session_id`'s interrupted task
    /// for its person, and why: `task.continuation.held` on the session's
    /// stream, caused by the interruption's own `turn.completed`, once for each
    /// interrupted turn and reason however many daemons start while the task
    /// waits, and again where a restore gives it a new one
    /// ([`crate::interruption::already_held`]). The host's act, so no person is
    /// its principal, as no person is recovery's.
    fn hold(
        &self,
        session_id: SessionId,
        held: oath_core::event::TaskContinuationHeld,
        ended_by: EventId,
    ) -> RuntimeResult<()> {
        if crate::interruption::already_held(&self.events, session_id, &held)? {
            return Ok(());
        }
        let (task_id, reason, down_seconds, in_a_row) =
            (held.task_id, held.reason, held.down_seconds, held.in_a_row);
        self.writer.commit(
            NewEvent::builder(
                StreamRef::session(session_id),
                self.clock.now(),
                DomainEvent::TaskContinuationHeld(held),
            )
            .session(session_id)
            .task(task_id)
            .caused_by(ended_by)
            .build(),
            Vec::new(),
        )?;
        tracing::info!(%session_id, ?reason, ?down_seconds, in_a_row,
            "an interrupted task waits for its person");
        Ok(())
    }

    /// The root turns a restored store holds waiting that a daemon would
    /// otherwise go on with by itself, which a start's recovery ends
    /// `INTERRUPTED` so their tasks wait for their person, held `RESTORED`:
    /// each the latest root turn of an active session, waiting, last set going
    /// before the latest `store.restored` by the ledger's order
    /// ([`crate::interruption::restored_before`]), whose wait is over and whose
    /// session holds no approval pending, what
    /// [`SessionRuntime::resumable_sessions`] resumes. A wait still for its
    /// person, a question pending, an approval pending within its lifetime or a
    /// sign-in neither given nor declined, is left: its answer is the person's
    /// act, and resumes it. A wait written after the restore follows the
    /// ordinary rule. None where no restore was recorded.
    ///
    /// # Errors
    ///
    /// Returns the store's error.
    pub(crate) fn restored_waits(&self) -> RuntimeResult<Vec<oath_core::session::Turn>> {
        use oath_store::EventStore as _;
        let Some(restore) = crate::interruption::latest_restore(&self.events)? else {
            return Ok(Vec::new());
        };
        let reader = self.db.reader()?;
        let mut out: Vec<oath_core::session::Turn> = Vec::new();
        for turn in session_repo::list_turns_with_status(&reader, TurnStatus::Waiting)? {
            if out.iter().any(|root| root.session_id == turn.session_id) {
                continue;
            }
            // As `resumable_sessions` judges a root's waiting turn.
            if session_repo::get(&reader, turn.session_id)?
                .is_none_or(|session| session.status != SessionStatus::Active)
            {
                continue;
            }
            let Some(root) = self.waiting_turn(turn.session_id)? else {
                continue;
            };
            if self.waits_for_what_has_not_come(&root)?
                || !oath_store::repository::approval::list_pending_for_session(
                    &reader,
                    turn.session_id,
                )?
                .is_empty()
            {
                continue;
            }
            let events = self
                .events
                .read(&oath_store::EventQuery::for_session(turn.session_id))?;
            if crate::interruption::restored_before(&events, root.id, Some(restore)).is_some() {
                out.push(root);
            }
        }
        Ok(out)
    }

    /// Continue a task its host's death interrupted, in a new turn of the
    /// root's triggered by the recovery that interrupted it, told what
    /// stopped.
    async fn continue_interrupted(
        &self,
        session_id: SessionId,
        interruption: Interruption,
        cancellation: Cancellation,
        by_person: Option<Declared>,
    ) -> RuntimeResult<TurnOutcome> {
        let identity = self.identity(session_id)?;
        // As a prompt is refused.
        self.refuse_while_restoring(session_id)?;
        let reader = self.db.reader()?;
        let session = session_repo::get(&reader, session_id)?
            .ok_or(RuntimeError::SessionNotFound(session_id))?;
        let task_id = session
            .current_task_id
            .ok_or(RuntimeError::NoCurrentTask(session_id))?;
        let task = task_repo::get(&reader, task_id)?.ok_or(RuntimeError::TaskNotFound(task_id))?;
        let state =
            task_repo::get_state(&reader, task_id)?.ok_or(RuntimeError::TaskNotFound(task_id))?;
        drop(reader);
        // Before the continuation, as before a person's message.
        let checkpoint = self.checkpoint_before_turn(session_id);
        let admission = self.continuing(&interruption, by_person)?;
        // What its agent programs were at work on goes on with it.
        Box::pin(self.take_up_programs(session_id)).await?;
        self.run_root_turn(
            &identity,
            task,
            state,
            &interruption.instruction,
            interruption.trigger,
            checkpoint,
            cancellation,
            admission,
        )
        .await
    }

    /// What the turn continuing `interruption`'s task is admitted with: a
    /// person's resume admits a new allocation for the intent it declared; the
    /// host's own continuation keeps its predecessor's intent, or the runtime's
    /// for a predecessor recorded before intents were.
    fn continuing(
        &self,
        interruption: &Interruption,
        by_person: Option<Declared>,
    ) -> RuntimeResult<Admission> {
        if let Some(intent) = by_person {
            return Ok(Admission::fresh(
                intent,
                self.config.limits_for(intent.intent),
            ));
        }
        let reader = self.db.reader()?;
        let before = session_repo::get_turn(&reader, interruption.turn_id)?;
        let allocation = match before.as_ref().and_then(|turn| turn.budget_id) {
            Some(id) => oath_store::repository::budget::get(&reader, id)?,
            None => None,
        };
        drop(reader);
        let intent = before
            .as_ref()
            .and_then(|turn| turn.intent)
            .unwrap_or(self.config.intent);
        // A predecessor recorded before allocations were is continued as
        // before, within the host's limits now.
        let (Some(before), Some(allocation)) = (before, allocation) else {
            return Ok(Admission::fresh(
                Declared::said(intent),
                self.config.limits_for(intent),
            ));
        };
        // What it and its children spent, and how long it ran until its host
        // was last alive, come out of what it was given (Q4).
        use oath_store::EventStore as _;
        let all = self
            .events
            .read(&oath_store::EventQuery::for_session(before.session_id))?;
        let spent = crate::agents::turn_spend(&self.db, &all, before.root_agent_id, before.id)?;
        let ran = crate::agents::root_running_ms(all.iter(), before.id, self.clock.now());
        Ok(Admission {
            limits: crate::budget::TurnLimits::of_turn_budget(&allocation).left_after(&spent, ran),
            admitting: crate::turn::Admitting {
                intent,
                declared: true,
                parent_budget_id: Some(allocation.id),
            },
        })
    }

    /// A person's `session.resume`, as `by`: a paused session resumed first,
    /// as their act, and a task its host's death interrupted continued in a
    /// turn admitted as `intent` declares, with a new allocation. `None` when
    /// it resumed a paused session and nothing then waited to go on.
    async fn resume_by(
        &self,
        by: PrincipalId,
        session_id: SessionId,
        intent: Declared,
        cancellation: Cancellation,
    ) -> RuntimeResult<Option<TurnOutcome>> {
        let unpaused = self.resume_paused(by, session_id)?;
        if unpaused {
            Box::pin(self.resume_programs(session_id)).await?;
        }
        let answering = cancellation.clone();
        match self
            .resume_with(session_id, cancellation, Some(intent))
            .await
        {
            // Resumed with nothing waiting: the resume was the whole act.
            // What was said to a turn that ended meanwhile is answered now.
            Err(RuntimeError::Refused(_)) if unpaused => {
                Box::pin(self.answer_left(session_id, &answering, Some(intent))).await
            }
            resumed => resumed.map(Some),
        }
    }

    /// Resume the session's waiting turn, or continue a task its host's
    /// death interrupted: in a turn admitted as `by_person` declares, a
    /// person's resume, or, the host's own, continuing its predecessor's
    /// intent.
    async fn resume_with(
        &self,
        session_id: SessionId,
        cancellation: Cancellation,
        by_person: Option<Declared>,
    ) -> RuntimeResult<TurnOutcome> {
        // A paused session is resumed by its person, through
        // [`SessionRuntime::resume_as`], never by a host's own resumes, at
        // start or after an answer; an archived one by nobody until it is
        // unarchived.
        self.refuse_unless_scheduled(session_id, "is not resumed by its host")?;
        // No turn of a folder being restored, or whose restore awaits
        // settling, is resumed.
        self.refuse_while_restoring(session_id)?;
        // A question past its time is expired before a turn is judged
        // resumable: an expiry is an end, and resumes the turn.
        self.expire_lapsed_approvals()?;
        let after = cancellation.clone();
        // Every agent's waiting turn whose wait is over moves, children
        // before the parent that waits on them.
        let (outcome, refusal) = self.advance(session_id, cancellation.clone()).await?;
        if outcome.is_none()
            && let Some(interruption) = self.interruption(session_id)?
        {
            // A task its host's death interrupted continues in a new turn,
            // at a person's asking however often it was interrupted.
            return self
                .continue_interrupted(session_id, interruption, cancellation, by_person)
                .await;
        }
        self.curate_after_turn(session_id, &after).await;
        match outcome {
            Some(outcome) => {
                // Its processes' protected paths, at the root turn's end.
                self.check_protected_paths(session_id).await;
                // The root's turn moved and stopped again: a quiescent point
                // once nothing of the session runs.
                self.checkpoint_quiescent(session_id);
                Box::pin(self.answer_what_was_left(session_id, outcome, &after, by_person)).await
            }
            None => {
                Err(RuntimeError::Refused(refusal.unwrap_or_else(|| {
                    "no turn of this session is waiting".to_owned()
                })))
            }
        }
    }

    /// The limits a root turn runs within: its own allocation, for a turn
    /// admitted with one, and the host's now for a turn recorded before
    /// allocations were.
    fn turn_limits(
        &self,
        turn: &oath_core::session::Turn,
    ) -> RuntimeResult<crate::budget::TurnLimits> {
        let Some(id) = turn.budget_id else {
            return Ok(self.config.held.now().limits);
        };
        let allocation =
            oath_store::repository::budget::get(&self.db.reader()?, id)?.ok_or_else(|| {
                RuntimeError::Refused(format!(
                    "turn {} names budget {id}, which is not recorded",
                    turn.id
                ))
            })?;
        Ok(crate::budget::TurnLimits::of_turn_budget(&allocation))
    }

    /// The catalogue an agent's tools run in, rooted at `root`: the session's
    /// workspace for the root, a child's snapshot view for a child, which may
    /// not delegate in turn and runs no Python.
    fn catalog_rooted(
        &self,
        root: WorkspaceRoot,
        delegates: bool,
        shared: Shares,
        extensions: Option<&crate::extensions::ExtensionHost>,
        classified: oath_execution::protected::ClassifiedPaths,
    ) -> ToolCatalog {
        self.catalog_with(root, delegates, None, shared, extensions, classified)
    }

    /// A catalogue rooted at `root`, over `view` when it is a child's, its
    /// processes seeing the skills `extensions` activated for a root.
    fn catalog_with(
        &self,
        root: WorkspaceRoot,
        delegates: bool,
        view: Option<&oath_core::workspace::Workspace>,
        shared: Shares,
        extensions: Option<&crate::extensions::ExtensionHost>,
        classified: oath_execution::protected::ClassifiedPaths,
    ) -> ToolCatalog {
        let ephemeral =
            view.is_some_and(|v| v.mode == oath_core::workspace::WorkspaceMode::Ephemeral);
        let folder = root.path().to_path_buf();
        let broker = Arc::new(crate::required_checks::policy_broker(
            &self.db,
            &self.writer,
            &self.clock,
            &self.config.held.checks(),
        ));
        // The paths its root's policy files classify as protected, which its
        // file tools write only under `workspace.protected_path_write` and
        // its processes' sandboxes bind read-only.
        let mut filesystem =
            LocalFilesystem::new(root.clone(), broker.clone(), Arc::clone(&self.artifacts))
                .with_classified(classified.clone());
        // An agent's processes name secret references, resolved from the
        // bindings a person declared for processes through the resolver every
        // live deployment uses: a root's, and a child's through stand-ins
        // alone, each asked about.
        let mut process = LocalProcess::new(root, broker.clone(), Arc::clone(&self.supervisor))
            .with_classified(classified)
            .with_secrets(Arc::new(
                oath_execution::process_secrets::StoredProcessSecrets::new(
                    Arc::clone(&self.db),
                    Arc::clone(&self.writer),
                    Arc::clone(&self.clock),
                    Arc::clone(&self.resolver),
                ),
            ));
        if let Some(view) = view {
            filesystem = filesystem.in_view(view.id);
            process = process.in_view(view.id, ephemeral);
            if let Some(extensions) = extensions {
                // A child's processes see the skills its delegation handed
                // it, activated for its task.
                process = process.with_mounts(Arc::new(extensions.clone()));
            }
        } else {
            if let Some(extensions) = extensions {
                // The root alone activates skills, and its processes see the
                // ones it activated.
                process = process.with_mounts(Arc::new(extensions.clone()));
            }
        }
        let loopback = match &shared {
            Shares::Programs(shared) => crate::browsers::Loopback::Program(shared.clone()),
            Shares::Agents(own) => crate::browsers::Loopback::Agent(own.clone()),
        };
        process = match shared {
            Shares::Programs(shared) => process.sharing(shared),
            Shares::Agents(Some(own)) => process.sharing_its_own(own),
            Shares::Agents(None) => process,
        };
        let mut catalog = ToolCatalog::new(
            Arc::new(filesystem),
            Arc::new(process),
            Arc::new(oath_execution::capability::artifact::LocalArtifacts::new(
                Arc::clone(&self.db),
                Arc::clone(&self.artifacts),
                broker.clone(),
            )),
        )
        .with_output_store(Arc::clone(&self.artifacts))
        .with_files(self.files.clone())
        .with_web(
            Arc::new(oath_execution::capability::web::BrokeredWeb::new(
                broker.clone(),
            )),
            self.searcher.clone(),
        )
        .with_browser(
            Arc::new(oath_execution::capability::browser::BrokeredBrowser::new(
                broker.clone(),
                Arc::clone(&self.db),
                SqliteEventStore::from_writer(&self.writer),
                Arc::clone(&self.supervisor),
            )),
            self.browsers.clone(),
            loopback,
            folder,
            view.is_none_or(|v| v.mode != oath_core::workspace::WorkspaceMode::SnapshotRo),
        )
        .with_history(
            Arc::new(oath_execution::capability::history::BrokeredHistory::new(
                broker.clone(),
            )),
            crate::history_tools::History::new(Arc::new(SqliteEventStore::from_writer(
                &self.writer,
            ))),
        )
        .with_notes(
            Arc::new(oath_execution::capability::memory::BrokeredMemory::new(
                broker.clone(),
            )),
            self.working_memory(),
        );
        // A session's own agent answers what its person asks of oath, on a
        // host that reads their configuration.
        if view.is_none() && self.config.own_files.is_some() {
            catalog = catalog.with_about(
                Arc::new(oath_execution::capability::settings::BrokeredSettings::new(
                    broker.clone(),
                )),
                crate::about_oath::AboutOath {
                    files: self.config.own_files.clone(),
                    db: Arc::clone(&self.db),
                    events: Arc::new(SqliteEventStore::from_writer(&self.writer)),
                    directories: self.config.extension_directories.clone(),
                    held: self.config.held.clone(),
                    proposals: self.proposals(),
                },
            );
        }
        // `history.mine`, in the host's mining lab alone.
        if let Some(source) = &self.config.mining {
            catalog = catalog.with_mining(
                Arc::new(oath_execution::capability::history::BrokeredHistory::new(
                    broker.clone(),
                )),
                Arc::clone(source),
            );
        }
        // Native memory's tools, unless a lab switched memory off: then a call
        // to one is refused as a tool this host lacks.
        let catalog = match self.memory_in_effect() {
            Some(memory) => catalog.with_memory(
                Arc::new(oath_execution::capability::memory::BrokeredMemory::new(
                    broker.clone(),
                )),
                memory.clone(),
            ),
            None => catalog,
        };
        // Its delegations hand children items of the session's extensions.
        let host = self
            .agent_host()
            .filter(|_| delegates)
            .map(|host| match extensions {
                Some(extensions) => host.with_extensions(extensions.clone()),
                None => host,
            });
        // A child messages its parent; a root that may have children
        // messages them. A root with no children to have is offered nothing to
        // send.
        let catalog = if view.is_some() || host.is_some() {
            catalog.with_messages(
                Arc::new(oath_execution::capability::agents::BrokeredAgents::new(
                    broker.clone(),
                )),
                crate::messages::Messages::new(
                    Arc::clone(&self.db),
                    Arc::clone(&self.writer),
                    Arc::new(SqliteEventStore::from_writer(&self.writer)),
                    Arc::clone(&self.clock),
                )
                .signalling(Arc::clone(&self.messages_sent)),
            )
        } else {
            catalog
        };
        match host {
            Some(host) => catalog.with_agents(
                Arc::new(oath_execution::capability::agents::BrokeredAgents::new(
                    broker,
                )),
                host,
            ),
            None => catalog,
        }
    }

    /// A child's catalogue, or an agent program's: rooted at its view's
    /// directory, with file and process authority asked over the view, and an
    /// `EPHEMERAL` view mounted read-write. It delegates nothing. Its processes
    /// share what `shared` says a program's do.
    fn catalog_in_view(
        &self,
        root: WorkspaceRoot,
        view: &oath_core::workspace::Workspace,
        shared: Shares,
        extensions: Option<&crate::extensions::ExtensionHost>,
        classified: oath_execution::protected::ClassifiedPaths,
    ) -> ToolCatalog {
        let catalog = self.catalog_with(root, false, Some(view), shared, extensions, classified);
        // The session's extensions, of which a child uses only what its
        // delegation handed it: no catalog and no discovery tool.
        match extensions {
            Some(extensions) => catalog.with_extensions(
                Arc::new(
                    oath_execution::capability::integration::BrokeredIntegration::new(Arc::new(
                        crate::required_checks::policy_broker(
                            &self.db,
                            &self.writer,
                            &self.clock,
                            &self.config.held.checks(),
                        ),
                    )),
                ),
                extensions.clone(),
            ),
            None => catalog,
        }
    }

    /// Native memory, unless a lab switched it off. Working memory is not
    /// native memory and stays: it is the agent's own scratch for one task,
    /// never recalled and never durable.
    fn memory_in_effect(&self) -> Option<&crate::memory::MemoryHost> {
        self.config.runs(Subsystem::Memory).then_some(&self.memory)
    }

    /// Working memory's host side.
    fn working_memory(&self) -> crate::working_memory::WorkingMemory {
        crate::working_memory::WorkingMemory::new(
            Arc::clone(&self.db),
            Arc::clone(&self.writer),
            Arc::clone(&self.artifacts),
            Arc::clone(&self.clock),
        )
    }

    /// The host that admits and ends children, where this host makes views.
    fn agent_host(&self) -> Option<crate::agents::AgentHost> {
        // A lab's run with child agents switched off has none to admit,
        // local or remote.
        if !self.config.runs(Subsystem::Subagents) {
            return None;
        }
        let workspaces = self.workspaces.as_ref()?;
        let routed = self.models.now();
        Some(
            crate::agents::AgentHost::new(
                Arc::clone(&self.db),
                Arc::clone(&self.writer),
                Arc::new(SqliteEventStore::from_writer(&self.writer)),
                Arc::clone(&self.artifacts),
                Arc::clone(&self.clock),
                Arc::clone(workspaces),
                routed
                    .router
                    .registry()
                    .deployments()
                    .iter()
                    .map(|entry| Arc::clone(&entry.adapter))
                    .collect(),
                self.config.held.now().limits.root_budget(),
            )
            .with_profiles({
                let roots = Arc::clone(&self.roots);
                Arc::new(move |workspace_id| roots.profiles(workspace_id))
            })
            .routing(routed),
        )
    }

    /// What a child's turn runs with: its handle, its catalogue rooted at its
    /// view, its budget's limits, its task, and its contract as its intent.
    fn child_scope(
        &self,
        identity: &SessionIdentity,
        child: &AgentInstance,
        trigger_event: EventId,
    ) -> RuntimeResult<ChildScope> {
        let reader = self.db.reader()?;
        let task = task_repo::get(&reader, child.task_id)?
            .ok_or(RuntimeError::TaskNotFound(child.task_id))?;
        let state = task_repo::get_state(&reader, child.task_id)?
            .ok_or(RuntimeError::TaskNotFound(child.task_id))?;
        let allocated = match child.budget_id {
            Some(id) => oath_store::repository::budget::get(&reader, id)?.map(|b| b.limits),
            None => None,
        }
        .unwrap_or_default();
        // Capped at what its parent's turn has left now.
        let limits = match self.agent_host() {
            Some(host) => host.cap_at_start(child, allocated)?,
            None => allocated,
        };
        let workspaces = self.workspaces.as_ref().ok_or_else(|| {
            RuntimeError::Configuration("this host makes no views, so runs no children".to_owned())
        })?;
        let view = child
            .workspace_id
            .and_then(|id| {
                oath_store::repository::workspace::get(&reader, id)
                    .ok()
                    .flatten()
            })
            .ok_or_else(|| {
                RuntimeError::Configuration(format!("child {} has no view", child.id))
            })?;
        let root = WorkspaceRoot::open(workspaces.directory(&view))?;
        // The session's extensions, as its root meets them, of which the child
        // uses what it was handed.
        let extensions = self
            .roots
            .get(identity.workspace_id)?
            .extensions
            .as_ref()
            .map(|extensions| extensions.for_session(identity.session_id));
        Ok(ChildScope {
            handle: SessionHandle {
                session_id: identity.session_id,
                principal_id: child.principal_id,
                agent_id: child.id,
                root_agent_id: child.lineage.root_agent_id,
                // The session's workspace, which its grants are scoped to;
                // its tools are rooted at its view.
                workspace_id: identity.workspace_id,
                trigger_event,
            },
            catalog: {
                let catalog = self
                    .catalog_in_view(
                        root,
                        &view,
                        Shares::Agents(self.loopbacks.of(identity.session_id, child.id)),
                        extensions.as_ref(),
                        self.roots.directories().classified(identity.workspace_id),
                    )
                    .for_child(view.mode);
                if view.mode == oath_core::workspace::WorkspaceMode::OverlayRw {
                    catalog.with_overlay(Arc::clone(workspaces), view.id)
                } else {
                    catalog
                }
            },
            limits: crate::budget::TurnLimits {
                resources: limits,
                max_tool_calls: limits.max_tool_calls,
                ..self.config.held.now().limits
            },
            wall_time: limits
                .max_wall_time_ms
                .map(std::time::Duration::from_millis),
            instruction: crate::agents::render_contract(&task, &self.required_of_contract(&task)),
            task,
            state,
        })
    }

    /// Run a session's children: at most the root's running slots at once, each
    /// slot as it frees taken first by a child whose wait for an approval or an
    /// answer is over, then by the next admitted in admission order, read
    /// afresh so a child its parent delegated meanwhile is run too. Every child
    /// is driven to the end of its turn even when another fails, so none is
    /// left with a turn marked running; the first failure is returned after.
    ///
    /// When a child's `QUESTION` or `BLOCKED` wakes its parent's join, the
    /// running children pause at their next step boundary, the parent's
    /// turn runs, and they go on when it waits again; a parent's turn that
    /// ends instead takes its children with it. Returns whether any child
    /// moved and the root's outcome, if it was woken.
    ///
    /// While the root's execution waits in a join from its code
    /// ([`Parent::Executing`]), they run the same way until what the join waits
    /// for has come or the execution is ending; then no child starts or
    /// resumes, no remote task is followed further, and each child running
    /// finishes its turn, so none is left in the middle of one when the code
    /// goes on. Where the root's turn runs because a child's message woke it,
    /// the children that wake paused are lent to the join ([`LentChildren`]):
    /// they go on while it waits, counted against the root's running slots, and
    /// pause again at their next step once it has what it waits for, as they
    /// were before it.
    async fn run_children(
        &self,
        identity: &SessionIdentity,
        cancellation: &Cancellation,
        parent: Parent<'_>,
    ) -> RuntimeResult<(bool, Option<TurnOutcome>)> {
        use futures_util::stream::{FuturesUnordered, StreamExt as _};
        type Running<'r> = std::pin::Pin<
            Box<dyn std::future::Future<Output = (AgentId, RuntimeResult<()>)> + Send + 'r>,
        >;
        let reader = self.db.reader()?;
        let slots = agent_repo::get_agent(&reader, identity.agent_id)?
            .and_then(|root| root.budget_id)
            .map(|id| oath_store::repository::budget::get(&reader, id))
            .transpose()?
            .flatten()
            .and_then(|budget| budget.limits.max_concurrency)
            .unwrap_or(crate::budget::ROOT_MAX_RUNNING_CHILDREN)
            .max(1) as usize;
        drop(reader);
        let gate = crate::pause::PauseGate::new();
        let gate = &gate;
        let mut sent = listening(&self.messages_sent);
        // Told of every pause, so a loop following only remote tasks hears
        // that its session was paused.
        let mut pauses = self.pauses.subscribe();
        pauses.mark_unchanged();
        // Where the parent is: its turn waiting, or its execution's code
        // waiting in a join, which says when it has what it waits for.
        let (mut stop, done, lent) = match parent {
            Parent::Waiting => (None, None, None),
            Parent::Executing { stop, done, lent } => (Some(stop), Some(done), lent),
        };
        // The children a wake paused, lent to this join: heard of as each
        // ends or parks, and paused again however the loop ends, so the
        // parent's code goes on with them paused, as its turn found them.
        let mut lent_moves = lent.map(|lent| (lent.active.subscribe(), lent.gate.watch()));
        let _repause = lent.map(|lent| Repause(lent.gate));
        let mut active: Vec<AgentId> = Vec::new();
        let mut running: FuturesUnordered<Running<'_>> = FuturesUnordered::new();
        let mut moved = false;
        let mut root_outcome = None;
        let mut first_failure = None;
        // The messages that have woken the parent: each wakes it once, so a
        // join that waited again with one still unread is not woken for it
        // again and again.
        let mut woke_for: Vec<oath_core::ids::AgentMessageId> = Vec::new();
        // A child whose run failed even to record its failure is not taken
        // again: retried, it would fail the same way at once, and the loop
        // would never yield.
        let mut gave_up: Vec<AgentId> = Vec::new();
        // The remote tasks followed, beside the children, each on its own
        // future and holding no child's slot; a question one records is heard
        // as a child's message is.
        type Following<'r> = std::pin::Pin<
            Box<
                dyn std::future::Future<Output = (oath_core::ids::RemoteTaskId, RuntimeResult<()>)>
                    + Send
                    + 'r,
            >,
        >;
        let asked = || {
            self.messages_sent
                .send_modify(|sent| *sent = sent.wrapping_add(1))
        };
        let asked = &asked;
        let unanswerable =
            |remote: &oath_core::remote_agent::RemoteTask| self.question_unanswerable(remote);
        let unanswerable = &unanswerable;
        let executing = done.is_some();
        // Cancelled as this waits on agent programs, which hold no future here
        // to hear it.
        let mut cancelled = cancellation.watch();
        cancelled.mark_unchanged();
        let mut following: FuturesUnordered<Following<'_>> = FuturesUnordered::new();
        let mut followed: Vec<oath_core::ids::RemoteTaskId> = Vec::new();
        let mut stopped_following: Vec<oath_core::ids::RemoteTaskId> = Vec::new();
        let finished = |done: (AgentId, RuntimeResult<()>),
                        active: &mut Vec<AgentId>,
                        gave_up: &mut Vec<AgentId>,
                        first_failure: &mut Option<RuntimeError>| {
            let (agent, result) = done;
            active.retain(|a| *a != agent);
            if let Err(error) = result {
                gave_up.push(agent);
                first_failure.get_or_insert(error);
            }
        };
        loop {
            // A paused session starts no child and resumes none: those running
            // park at their next model call, and the loop ends once none runs,
            // leaving the remote tasks it follows to be followed again when the
            // session is resumed.
            let paused = self.session_status(identity.session_id)? == SessionStatus::Paused;
            // The execution's join has what it waits for, or the execution
            // is ending: what runs finishes its turn, and nothing more
            // starts.
            let draining = done.is_some_and(|done| done());
            if draining {
                following.clear();
                followed.clear();
            }
            // The lent children go on while the join waits, and park at
            // their next step once it has what it waits for.
            let lent_active = lent.map(LentChildren::active).unwrap_or_default();
            if let Some(lent) = lent {
                lent.gate.set_paused(draining);
            }
            while !paused && !draining && running.len() + lent_active.len() < slots {
                let taken: Vec<AgentId> = active
                    .iter()
                    .chain(&gave_up)
                    .chain(&lent_active)
                    .copied()
                    .collect();
                let Some(next) = self.next_child(identity, &taken)? else {
                    break;
                };
                moved = true;
                let future: Running<'_> = match next {
                    NextChild::Resume(turn) => {
                        let agent = turn.agent_id.unwrap_or(identity.agent_id);
                        active.push(agent);
                        Box::pin(async move {
                            let resumed = self
                                .resume_turn(identity, &turn, cancellation, Some(gate), None)
                                .await
                                .map(|_| ());
                            self.let_go_of_its_loopback(identity.session_id, agent);
                            (agent, resumed)
                        })
                    }
                    NextChild::Start(child) => {
                        active.push(child.id);
                        Box::pin(async move {
                            let ran = self.run_child(identity, &child, cancellation, gate).await;
                            self.let_go_of_its_loopback(identity.session_id, child.id);
                            (child.id, ran)
                        })
                    }
                };
                running.push(future);
            }
            if let Some(extensions) = self.extensions.as_ref().filter(|_| !paused && !draining) {
                for remote in extensions.open_remote_tasks(identity.session_id)? {
                    if followed.contains(&remote.id) || stopped_following.contains(&remote.id) {
                        continue;
                    }
                    moved = true;
                    followed.push(remote.id);
                    let cancel = cancellation.watch();
                    following.push(Box::pin(async move {
                        let done = extensions
                            .follow_remote(remote.id, cancel, unanswerable, asked)
                            .await;
                        (remote.id, done)
                    }));
                }
            }
            // The agent programs waited for work by themselves, beside this:
            // each that stopped for something now over is set to work again,
            // and this waits while one is at work.
            let programs = !paused
                && !draining
                && !cancellation.is_interrupted()
                && Box::pin(self.programs_at_work(identity, executing, cancellation)).await?;
            // A lent child is waited for until it ends, or, once the join
            // has what it waits for, until it parks.
            let lent_settled = lent.is_none_or(|lent| {
                lent_active.is_empty() || (draining && lent.gate.parked() >= lent_active.len())
            });
            if running.is_empty()
                && lent_settled
                && !programs
                && (following.is_empty() || paused || draining)
            {
                break;
            }
            // A message is heard before another step is taken.
            tokio::select! {
                biased;
                Ok(()) = sent.changed() => {}
                Ok(()) = pauses.changed() => {}
                Ok(()) = cancelled.changed() => {}
                // The execution whose join this serves is ending.
                Some(()) = stop_changed(&mut stop) => {}
                // A lent child ended or parked.
                Some(()) = lent_moved(&mut lent_moves) => {}
                // Its person spoke to the turn that waits for these, from
                // another process.
                () = self.a_waiting_turn_is_spoken_to(identity), if done.is_none() => {}
                Some(done) = running.next(), if !running.is_empty() => {
                    finished(done, &mut active, &mut gave_up, &mut first_failure);
                }
                Some((remote, done)) = following.next(), if !following.is_empty() => {
                    followed.retain(|id| *id != remote);
                    // One whose following failed even to record its failure
                    // is not followed again here, as a child's run is not.
                    if let Err(error) = done {
                        stopped_following.push(remote);
                        first_failure.get_or_insert(error);
                    }
                }
            }
            // An execution's join hears a wake by `done`, and nothing here
            // resumes its turn, which is running.
            if done.is_some() {
                continue;
            }
            // A child's question or block wakes its parent's join: the children
            // pause, each once its step is done, and the parent works. Its
            // person's words wake it too, and they are not kept waiting for a
            // step to be done: each child finishes the one it is in beside
            // the parent, and pauses then.
            let Some((parent, wake, spoken)) = self.woken_parent(identity, &woke_for)? else {
                continue;
            };
            woke_for.extend(wake);
            gate.pause();
            let mut parked = gate.watch();
            while !spoken && gate.parked() < running.len() {
                tokio::select! {
                    Some(done) = running.next() => finished(done, &mut active, &mut gave_up, &mut first_failure),
                    _ = parked.changed() => {}
                }
            }
            // Their futures are still driven while the parent works: parked
            // at the gate, they wait there, and a join from the parent's
            // code may let them go on.
            let lent = LentChildren {
                gate,
                active: tokio::sync::watch::Sender::new(active.clone()),
            };
            let mut resumed =
                Box::pin(self.resume_turn(identity, &parent, cancellation, None, Some(&lent)));
            let resumed = loop {
                tokio::select! {
                    resumed = &mut resumed => break resumed,
                    Some(done) = running.next(), if !running.is_empty() => {
                        finished(done, &mut active, &mut gave_up, &mut first_failure);
                        lent.active.send_replace(active.clone());
                    }
                }
            };
            match resumed {
                Ok(outcome) => {
                    // A parent's turn that ends, rather than waiting again,
                    // takes its children with it, and its remote tasks.
                    if outcome.outcome != LoopOutcome::Waiting {
                        self.stop_children(identity, &active)?;
                        self.end_remote_of_ended_turns(identity.session_id).await?;
                        Box::pin(self.end_programs_of_ended_turns(identity.session_id)).await?;
                    }
                    root_outcome = Some(outcome);
                }
                Err(RuntimeError::Refused(_)) => {}
                Err(error) => {
                    first_failure.get_or_insert(error);
                    self.stop_children(identity, &active)?;
                }
            }
            // And again: what was sent as the turn stopped to wait was sent to
            // nobody who listened.
            sent.mark_changed();
            gate.resume();
        }
        first_failure.map_or(Ok((moved, root_outcome)), Err)
    }

    /// Let go of what `child`'s commands shared, where it has ended and not only stopped to
    /// wait.
    fn let_go_of_its_loopback(&self, session: SessionId, child: AgentId) {
        let ended = self
            .db
            .reader()
            .and_then(|reader| agent_repo::get_agent(&reader, child))
            .is_ok_and(|agent| agent.is_none_or(|agent| agent.status.is_terminal()));
        if ended {
            let browsers = self.browsers.clone();
            tokio::spawn(async move { browsers.end(session, child, None).await });
            self.loopbacks.end(session, child);
        }
    }

    /// The next child a free running slot takes: one whose wait is over, ahead
    /// of one not yet started, then the first admitted.
    fn next_child(
        &self,
        identity: &SessionIdentity,
        active: &[AgentId],
    ) -> RuntimeResult<Option<NextChild>> {
        let reader = self.db.reader()?;
        let waiting: Vec<oath_core::session::Turn> =
            session_repo::list_turns(&reader, identity.session_id)?
                .into_iter()
                .filter(|turn| {
                    turn.status == TurnStatus::Waiting
                        && turn
                            .agent_id
                            .is_some_and(|a| a != identity.agent_id && !active.contains(&a))
                })
                .collect();
        let mut admitted: Vec<AgentInstance> =
            agent_repo::list_for_session(&reader, identity.session_id)?
                .into_iter()
                .filter(|agent| {
                    agent.lineage.depth > 0
                        && agent.status == AgentStatus::Admitted
                        && !active.contains(&agent.id)
                })
                .collect();
        drop(reader);
        for turn in waiting {
            if self.wait_over(identity, &turn)? {
                return Ok(Some(NextChild::Resume(turn)));
            }
        }
        admitted.sort_by_key(|agent| agent.created_at);
        Ok(admitted.into_iter().next().map(NextChild::Start))
    }

    /// Whether a waiting turn can resume now: its question withdrawn, or
    /// what it waits for given.
    fn wait_over(
        &self,
        identity: &SessionIdentity,
        turn: &oath_core::session::Turn,
    ) -> RuntimeResult<bool> {
        if self.withdrew_a_question(turn)? {
            return Ok(true);
        }
        let reader = self.db.reader()?;
        let Some(task_id) = turn.task_id else {
            return Ok(false);
        };
        let (Some(task), Some(state)) = (
            task_repo::get(&reader, task_id)?,
            task_repo::get_state(&reader, task_id)?,
        ) else {
            return Ok(false);
        };
        drop(reader);
        match self.resumption(identity.session_id, turn, task, state) {
            Ok(_) => Ok(true),
            Err(RuntimeError::Refused(_)) => Ok(false),
            Err(error) => Err(error),
        }
    }

    /// The root's turn, when a child's unread `QUESTION` or `BLOCKED` ends
    /// the model's join it waits on, or its person's words end any, with the
    /// messages that woke it and whether its person spoke: only when
    /// the turn could then resume, which the host's own join at a turn's end
    /// cannot while its children run, and only for a message that has not woken
    /// it before.
    fn woken_parent(
        &self,
        identity: &SessionIdentity,
        woke_for: &[oath_core::ids::AgentMessageId],
    ) -> RuntimeResult<
        Option<(
            oath_core::session::Turn,
            Vec<oath_core::ids::AgentMessageId>,
            bool,
        )>,
    > {
        use oath_store::EventStore as _;
        let Some(turn) = session_repo::list_turns(&self.db.reader()?, identity.session_id)?
            .into_iter()
            .rfind(|turn| turn.agent_id.is_none_or(|a| a == identity.agent_id))
            .filter(|turn| turn.status == TurnStatus::Waiting)
        else {
            return Ok(None);
        };
        let all = self
            .events
            .read(&oath_store::EventQuery::for_session(identity.session_id))?;
        let waited_for = crate::messages::waited_for_of(&all, turn.id);
        let wake: Vec<oath_core::ids::AgentMessageId> =
            crate::messages::wake_messages(&self.db, identity.agent_id, &waited_for)?
                .into_iter()
                .map(|message| message.id)
                .collect();
        let spoken = session_repo::unheard(&self.db.reader()?, turn.id)? > 0;
        if !spoken && wake.iter().all(|id| woke_for.contains(id)) {
            return Ok(None);
        }
        // A turn waiting in the host's own join, at its end, could not
        // resume while its children run, so is never woken.
        if !self.wait_over(identity, &turn)? {
            return Ok(None);
        }
        Ok(Some((turn, wake, spoken)))
    }

    /// Stop `running` children, which their parent's turn ended without
    /// waiting for, and every other child of the session still waiting or
    /// not yet run: a turn that ends takes its children with it.
    fn stop_children(&self, identity: &SessionIdentity, running: &[AgentId]) -> RuntimeResult<()> {
        {
            let registry = self
                .running_children
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            for agent in running {
                if let Some(asked) = registry.get(agent) {
                    asked.cancel();
                }
            }
        }
        self.cancel_children(identity)?;
        Ok(())
    }

    /// Run a child's first turn, ending it unless it waits, passing `pause` at
    /// each step boundary. A child that cannot start, or whose turn fails on
    /// the host's side, is ended `FAILED` saying why, so its parent's join is
    /// never left waiting for it.
    async fn run_child(
        &self,
        identity: &SessionIdentity,
        child: &AgentInstance,
        parent: &Cancellation,
        pause: &crate::pause::PauseGate,
    ) -> RuntimeResult<()> {
        match self.run_child_turn(identity, child, parent, pause).await {
            Ok(()) => Ok(()),
            Err(error) => self.fail_child(identity, child.id, &error).map(|_| ()),
        }
    }

    /// End a child its host failed, if it has not ended: its turns still
    /// marked running are ended `FAILED`, and it is ended `FAILED` with the
    /// error as its reason. Only a failure to record that is the caller's.
    fn fail_child(
        &self,
        identity: &SessionIdentity,
        child_id: AgentId,
        error: &RuntimeError,
    ) -> RuntimeResult<TurnOutcome> {
        tracing::error!(child = %child_id, %error, "a child's host failed; the child is ended");
        let outcome = self
            .end_running_turns(
                identity,
                child_id,
                TurnStatus::Failed,
                LoopOutcome::Failed,
                None,
            )?
            .unwrap_or_else(|| TurnOutcome {
                turn_id: oath_core::ids::TurnId::generate(),
                outcome: LoopOutcome::Failed,
                status: TurnStatus::Failed,
                assistant_message: None,
                failure: None,
                answer_failure: None,
                model_calls: 0,
                tool_calls: 0,
                task_status: TaskStatus::Failed,
                waiting_on: Vec::new(),
                waiting_on_agents: Vec::new(),
                waiting_on_remote: Vec::new(),
                waiting_on_programs: Vec::new(),
                paused: false,
                waiting_on_processes: Vec::new(),
                waiting_on_question: None,
                waiting_on_sign_in: None,
            });
        let ended = agent_repo::get_agent(&self.db.reader()?, child_id)?
            .is_none_or(|agent| agent.status.is_terminal());
        if !ended {
            let host = self.agent_host().ok_or_else(|| {
                RuntimeError::Configuration(
                    "this host makes no views, so runs no children".to_owned(),
                )
            })?;
            let why: String = format!("its host failed: {error}")
                .chars()
                .take(MAX_RECORDED_REASON_CHARS)
                .collect();
            host.end_child(child_id, crate::agents::ChildEnd::Ran, Some(&why))?;
        }
        Ok(TurnOutcome {
            failure: Some(error.to_string()),
            ..outcome
        })
    }

    async fn run_child_turn(
        &self,
        identity: &SessionIdentity,
        child: &AgentInstance,
        parent: &Cancellation,
        pause: &crate::pause::PauseGate,
    ) -> RuntimeResult<()> {
        use oath_store::EventStore as _;
        // Entered as running before anything else, then read again: a
        // person's `agent.cancel` either finds it entered and asks it to
        // stop, or ended it first, and then it does not run.
        let running = self.running_child(child.id);
        let current = agent_repo::get_agent(&self.db.reader()?, child.id)?;
        if current.is_none_or(|agent| agent.status != AgentStatus::Admitted) {
            return Ok(());
        }
        let admitted = self
            .events
            .read(&oath_store::EventQuery::for_session(identity.session_id))?
            .into_iter()
            .find(|event| {
                matches!(&event.payload,
                    oath_core::event::DomainEvent::AgentAdmitted(a) if a.agent_id == child.id)
            })
            .map(|event| event.id)
            .ok_or_else(|| {
                RuntimeError::Refused(format!("child {} was never admitted", child.id))
            })?;
        let scope = self.child_scope(identity, child, admitted)?;
        // Capped at start at what its parent's turn has left, its running
        // siblings' allocations held: one left no model call does not start,
        // and ends saying why.
        if scope.limits.resources.max_calls == Some(0) {
            let host = self.agent_host().ok_or_else(|| {
                RuntimeError::Configuration(
                    "this host makes no views, so runs no children".to_owned(),
                )
            })?;
            host.end_child(
                child.id,
                crate::agents::ChildEnd::Ran,
                Some("its budget was exhausted before it began: its siblings hold the rest"),
            )?;
            return Ok(());
        }
        // Stopped by its parent's cancellation, or by a person's for it alone.
        let parent = &either(parent, &running.asked);
        let _unlink = Unlink(parent.clone());
        let (cancellation, out_of_time) = child_cancellation(parent, scope.wall_time);
        let timer = cancellation.clone();
        let routed = self.models.now();
        let estimator = Self::estimator(&routed.router);
        let approvals = self.approval_desk();
        let runner = TurnRunner {
            writer: &self.writer,
            events: &self.events,
            artifacts: &self.artifacts,
            router: &routed.router,
            catalog: &scope.catalog,
            clock: self.clock.as_ref(),
            estimator: &estimator,
            system_policy: &self.config.system_policy,
            limits: scope.limits,
            limits_from_settings: false,
            can_wait: self.config.can_wait,
            admitting: None,
            intent: None,
            watched: self.config.held.now().limits,
            default_reasoning: self.config.held.now().reasoning,
            cancellation,
            approvals: &approvals,
            python: None,
            memory: self.memory_in_effect(),
            baseline_compiler: !self.config.runs(Subsystem::ContextCompiler),
            harness: self.config.held.now().harness,
            starts_agent: true,
            model_slots: &self.model_slots,
            retry_timing: self.config.held.now().retry_timing,
            pause: Some(pause),
            waits: &self.waits,
            children: None,
            instruction_names: &self.config.held.now().instruction_names,
            disk_floor: &self.config.disk_floor,
            // A child works in its view and takes no restore point: its
            // runner's spans pass it by (`TurnRunner::open_span`).
            restore: self.turn_points(None),
            commands: crate::let_go::Commands::default(),
        };
        let outcome = within_grace(
            Box::pin(runner.run(
                &scope.handle,
                scope.task,
                scope.state,
                &scope.instruction,
                admitted,
            )),
            &timer,
            CHILD_STOP_GRACE,
        )
        .await;
        // Its turn is over: the wall-time timer has nothing left to stop.
        timer.cancel();
        let Some(outcome) = outcome else {
            return self
                .abandon_child(identity, child.id, &out_of_time, parent)
                .map(|_| ());
        };
        let outcome = outcome?;
        self.end_child_after(child.id, &outcome, &out_of_time, parent)
    }

    /// End a child whose turn did not stop to wait, recording its result.
    fn end_child_after(
        &self,
        child_id: AgentId,
        outcome: &TurnOutcome,
        out_of_time: &std::sync::atomic::AtomicBool,
        parent: &Cancellation,
    ) -> RuntimeResult<()> {
        if outcome.outcome == LoopOutcome::Waiting {
            return Ok(());
        }
        let host = self.agent_host().ok_or_else(|| {
            RuntimeError::Configuration("this host makes no views, so runs no children".to_owned())
        })?;
        let timed_out = out_of_time.load(std::sync::atomic::Ordering::SeqCst);
        let how =
            if outcome.outcome == LoopOutcome::Cancelled && !timed_out && parent.is_cancelled() {
                crate::agents::ChildEnd::Cancelled
            } else {
                crate::agents::ChildEnd::Ran
            };
        let failure = if timed_out {
            Some("its wall time ran out".to_owned())
        } else {
            outcome.failure.clone()
        };
        host.end_child(child_id, how, failure.as_deref())?;
        Ok(())
    }

    /// Enter `agent_id` as running here until the returned guard drops.
    fn running_child(&self, agent_id: AgentId) -> RunningChild {
        let asked = Cancellation::new();
        self.running_children
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(agent_id, asked.clone());
        RunningChild {
            registry: Arc::clone(&self.running_children),
            agent_id,
            asked,
        }
    }

    /// End a child whose turn did not stop within [`CHILD_STOP_GRACE`] of
    /// being asked: its turn is ended `CANCELLED` and the child with it, as
    /// cancelled, or as failed when its wall time ran out.
    fn abandon_child(
        &self,
        identity: &SessionIdentity,
        child_id: AgentId,
        out_of_time: &std::sync::atomic::AtomicBool,
        parent: &Cancellation,
    ) -> RuntimeResult<TurnOutcome> {
        tracing::warn!(child = %child_id, "a child did not stop when asked; the host ended it");
        let outcome = self
            .end_running_turns(
                identity,
                child_id,
                TurnStatus::Cancelled,
                LoopOutcome::Cancelled,
                None,
            )?
            .unwrap_or_else(|| TurnOutcome {
                turn_id: oath_core::ids::TurnId::generate(),
                outcome: LoopOutcome::Cancelled,
                status: TurnStatus::Cancelled,
                assistant_message: None,
                failure: None,
                answer_failure: None,
                model_calls: 0,
                tool_calls: 0,
                task_status: TaskStatus::Cancelled,
                waiting_on: Vec::new(),
                waiting_on_agents: Vec::new(),
                waiting_on_remote: Vec::new(),
                waiting_on_programs: Vec::new(),
                paused: false,
                waiting_on_processes: Vec::new(),
                waiting_on_question: None,
                waiting_on_sign_in: None,
            });
        let host = self.agent_host().ok_or_else(|| {
            RuntimeError::Configuration("this host makes no views, so runs no children".to_owned())
        })?;
        let timed_out = out_of_time.load(std::sync::atomic::Ordering::SeqCst);
        if parent.is_cancelled() && !timed_out {
            host.end_child(child_id, crate::agents::ChildEnd::Cancelled, None)?;
        } else {
            host.end_child(
                child_id,
                crate::agents::ChildEnd::Ran,
                Some("its wall time ran out, and it did not stop when asked"),
            )?;
        }
        Ok(outcome)
    }

    /// End every turn of `agent` still marked running, with `status` and
    /// `outcome`: a turn whose loop is gone, abandoned or lost with its host.
    /// Returns the last one ended.
    fn end_running_turns(
        &self,
        identity: &SessionIdentity,
        agent: AgentId,
        status: TurnStatus,
        outcome: LoopOutcome,
        caused_by: Option<oath_core::ids::EventId>,
    ) -> RuntimeResult<Option<TurnOutcome>> {
        let reader = self.db.reader()?;
        let running: Vec<oath_core::session::Turn> =
            session_repo::list_turns(&reader, identity.session_id)?
                .into_iter()
                .filter(|turn| turn.agent_id == Some(agent) && turn.status == TurnStatus::Running)
                .collect();
        drop(reader);
        let mut last = None;
        // Why, in the person's words, and what each used.
        let detail = match outcome {
            LoopOutcome::Failed => Some("the host running it failed"),
            LoopOutcome::Interrupted => Some("its host stopped running it"),
            LoopOutcome::Cancelled => Some(crate::turn::CANCELLED_DETAIL),
            _ => None,
        };
        for turn in running {
            let mut completed = oath_core::event::TurnCompleted {
                turn_id: turn.id,
                status,
                outcome,
                ending: detail.map(oath_core::session::TurnEnding::new),
                usage: crate::usage::of_turn_in(&self.db, turn.id),
            };
            if completed.validate().is_err() {
                tracing::warn!(turn = %turn.id, "a turn's ending or usage broke its rules and is left out");
                completed.ending = None;
                completed.usage = None;
            }
            let mut event = NewEvent::builder(
                StreamRef::turn(turn.id),
                self.clock.now(),
                DomainEvent::TurnCompleted(completed),
            )
            .principal(identity.principal_id)
            .session(identity.session_id)
            .agent(agent);
            if let Some(task_id) = turn.task_id {
                event = event.task(task_id);
            }
            if let Some(cause) = caused_by {
                event = event.caused_by(cause);
            }
            self.writer.commit(
                event.build(),
                vec![StateMutation::CompleteTurn {
                    turn_id: turn.id,
                    status,
                }],
            )?;
            let task_status = match turn.task_id {
                Some(task_id) => task_repo::get_state(&self.db.reader()?, task_id)?
                    .map_or(TaskStatus::Created, |state| state.status),
                None => TaskStatus::Created,
            };
            last = Some(TurnOutcome {
                turn_id: turn.id,
                outcome,
                status,
                assistant_message: None,
                failure: None,
                answer_failure: None,
                model_calls: 0,
                tool_calls: 0,
                task_status,
                waiting_on: Vec::new(),
                waiting_on_agents: Vec::new(),
                waiting_on_remote: Vec::new(),
                waiting_on_programs: Vec::new(),
                paused: false,
                waiting_on_processes: Vec::new(),
                waiting_on_question: None,
                waiting_on_sign_in: None,
            });
        }
        Ok(last)
    }

    /// End a child as cancelled, recording its result.
    fn end_child_cancelled(&self, child_id: AgentId) -> RuntimeResult<()> {
        let host = self.agent_host().ok_or_else(|| {
            RuntimeError::Configuration("this host makes no views, so runs no children".to_owned())
        })?;
        host.end_child(child_id, crate::agents::ChildEnd::Cancelled, None)?;
        Ok(())
    }

    /// Cancel every child of a session that is not running here: a child
    /// waiting on an approval has its turn ended as a root's would be, its
    /// questions withdrawn; one admitted and not yet run just ends. Each ends
    /// `CANCELLED`, with its result. A child running in this process is reached
    /// through its cancellation instead, which is linked to its parent's.
    fn cancel_children(&self, identity: &SessionIdentity) -> RuntimeResult<Vec<AgentId>> {
        let reader = self.db.reader()?;
        let mut children: Vec<AgentInstance> =
            agent_repo::list_for_session(&reader, identity.session_id)?
                .into_iter()
                .filter(|agent| agent.lineage.depth > 0 && !agent.status.is_terminal())
                .collect();
        // The deepest first, so no agent ends before what it waits on.
        children.sort_by_key(|agent| std::cmp::Reverse(agent.lineage.depth));
        let turns = session_repo::list_turns(&reader, identity.session_id)?;
        drop(reader);
        let mut cancelled = Vec::new();
        for child in children {
            let waiting = turns.iter().rfind(|turn| {
                turn.agent_id == Some(child.id) && turn.status == TurnStatus::Waiting
            });
            match waiting {
                Some(turn) => {
                    self.end_waiting_turn(identity, turn)?;
                }
                None if child.status == AgentStatus::Admitted => {}
                None => continue,
            }
            self.end_child_cancelled(child.id)?;
            cancelled.push(child.id);
        }
        Ok(cancelled)
    }

    /// At host start: every child its predecessor left in flight, or admitted
    /// and never begun, is `LOST`, its turn ended `INTERRUPTED` and its result
    /// recorded, so a parent waiting on it resumes with a structured failure. A
    /// child waiting on an approval or on its parent's answer is not lost: its
    /// wait is in the records, and it resumes as a root turn does. And an ended
    /// child whose view its host stopped before discarding has it discarded
    /// now. Each change is caused by `cause`, the host's recovery.
    ///
    /// Run before any session does, as the other recoveries are; a host
    /// running a session's children is the only one that may.
    ///
    /// # Errors
    ///
    /// Returns [`RuntimeError::Store`] if the store fails.
    pub fn recover_children(&self, cause: &DeferredCause) -> RuntimeResult<Vec<AgentId>> {
        let Some(host) = self.agent_host() else {
            return Ok(Vec::new());
        };
        let children = agent_repo::list_all_children(&self.db.reader()?)?;
        let mut lost = Vec::new();
        for child in children {
            if child.status.is_terminal() {
                // Only a child its host left part ended is recovery's change.
                let caused_by = if host.left_unfinished(&child)? {
                    cause.id()?
                } else {
                    None
                };
                host.expire_notes(&child, caused_by)?;
                host.discard_view(&child, caused_by);
                continue;
            }
            let identity = self.identity(child.session_id)?;
            let turns: Vec<oath_core::session::Turn> =
                session_repo::list_turns(&self.db.reader()?, child.session_id)?
                    .into_iter()
                    .filter(|turn| turn.agent_id == Some(child.id))
                    .collect();
            if turns.iter().any(|turn| turn.status == TurnStatus::Waiting) {
                continue;
            }
            // Its turns all ended, and its host stopped before recording its
            // result: nothing was in flight, so it is not lost, and its
            // result is what its task says.
            if !turns.is_empty()
                && turns.iter().all(|turn| {
                    matches!(
                        turn.status,
                        TurnStatus::Completed | TurnStatus::Failed | TurnStatus::Cancelled
                    )
                })
            {
                host.end_child_caused(child.id, crate::agents::ChildEnd::Ran, None, cause.id()?)?;
                continue;
            }
            // Its task already ended, as an implementer's does when its
            // completion commits with its change set: the work is done and
            // recorded, and only the turn that was saying so was in flight.
            // It is ended by what its task says, not lost.
            let task_ended = task_repo::get_state(&self.db.reader()?, child.task_id)?
                .is_some_and(|state| state.status.is_terminal());
            let caused_by = cause.id()?;
            self.end_running_turns(
                &identity,
                child.id,
                TurnStatus::Failed,
                LoopOutcome::Interrupted,
                caused_by,
            )?;
            if task_ended {
                host.end_child_caused(child.id, crate::agents::ChildEnd::Ran, None, caused_by)?;
                continue;
            }
            host.end_child_caused(child.id, crate::agents::ChildEnd::Lost, None, caused_by)?;
            tracing::warn!(child = %child.id, "a child its host stopped running is LOST");
            lost.push(child.id);
        }
        Ok(lost)
    }

    /// Resume one waiting turn of any agent, if its wait is over: its
    /// approvals answered, or its children's results recorded. `pause` is a
    /// child's gate; `lent`, for the root's turn a child's message woke, the
    /// children that wake paused, which a join from its code may drive.
    async fn resume_turn(
        &self,
        identity: &SessionIdentity,
        turn: &oath_core::session::Turn,
        cancellation: &Cancellation,
        pause: Option<&crate::pause::PauseGate>,
        lent: Option<&LentChildren<'_>>,
    ) -> RuntimeResult<TurnOutcome> {
        let agent = turn.agent_id.unwrap_or(identity.agent_id);
        let is_root = agent == identity.agent_id;
        if self.withdrew_a_question(turn)? {
            let outcome = self.end_waiting_turn(identity, turn)?;
            if !is_root {
                self.end_child_cancelled(agent)?;
            }
            return Ok(outcome);
        }
        let reader = self.db.reader()?;
        let task_id = turn
            .task_id
            .ok_or(RuntimeError::NoCurrentTask(identity.session_id))?;
        let task = task_repo::get(&reader, task_id)?.ok_or(RuntimeError::TaskNotFound(task_id))?;
        let state =
            task_repo::get_state(&reader, task_id)?.ok_or(RuntimeError::TaskNotFound(task_id))?;
        let resumption = self.resumption(identity.session_id, turn, task, state)?;
        let routed = self.models.now();
        let estimator = Self::estimator(&routed.router);
        let approvals = self.approval_desk();
        if is_root {
            let handle = SessionHandle {
                session_id: identity.session_id,
                principal_id: identity.principal_id,
                agent_id: identity.agent_id,
                root_agent_id: identity.agent_id,
                workspace_id: identity.workspace_id,
                trigger_event: turn.trigger_event_id,
            };
            let catalog = self.catalog_for(identity)?;
            let children = ExecutionChildren {
                runtime: self,
                identity: *identity,
                lent,
            };
            let runner = TurnRunner {
                writer: &self.writer,
                events: &self.events,
                artifacts: &self.artifacts,
                router: &routed.router,
                catalog: &catalog,
                clock: self.clock.as_ref(),
                estimator: &estimator,
                system_policy: &self.config.system_policy,
                limits: self.turn_limits(turn)?,
                limits_from_settings: self.config.held.now().limits_from_settings,
                can_wait: self.config.can_wait,
                admitting: None,
                intent: turn.intent,
                watched: self.config.held.now().limits,
                default_reasoning: self.config.held.now().reasoning,
                cancellation: cancellation.clone(),
                approvals: &approvals,
                python: self.python.as_deref(),
                memory: self.memory_in_effect(),
                baseline_compiler: !self.config.runs(Subsystem::ContextCompiler),
                harness: self.config.held.now().harness,
                starts_agent: false,
                model_slots: &self.model_slots,
                retry_timing: self.config.held.now().retry_timing,
                pause: None,
                waits: &self.waits,
                children: Some(&children),
                instruction_names: &self.config.held.now().instruction_names,
                disk_floor: &self.config.disk_floor,
                restore: self.turn_points(None),
                commands: crate::let_go::Commands::default(),
            };
            return runner.resume(&handle, resumption).await;
        }
        let child = agent_repo::get_agent(&reader, agent)?
            .ok_or_else(|| RuntimeError::Refused(format!("no agent {agent}")))?;
        let mut scope = self.child_scope(identity, &child, turn.trigger_event_id)?;
        // What its wall time has left: the time its turns already ran is
        // spent, and a resumption does not restart it.
        if let Some(limit) = scope.wall_time {
            use oath_store::EventStore as _;
            let ran = crate::agents::running_ms(
                self.events
                    .read(&oath_store::EventQuery::for_session(identity.session_id))?
                    .iter()
                    .filter(|e| e.agent_id == Some(child.id)),
                self.clock.now(),
            );
            scope.wall_time = Some(limit.saturating_sub(std::time::Duration::from_millis(ran)));
        }
        let running = self.running_child(child.id);
        let cancellation = &either(cancellation, &running.asked);
        let _unlink = Unlink(cancellation.clone());
        let (child_cancel, out_of_time) = child_cancellation(cancellation, scope.wall_time);
        let timer = child_cancel.clone();
        let runner = TurnRunner {
            writer: &self.writer,
            events: &self.events,
            artifacts: &self.artifacts,
            router: &routed.router,
            catalog: &scope.catalog,
            clock: self.clock.as_ref(),
            estimator: &estimator,
            system_policy: &self.config.system_policy,
            limits: scope.limits,
            limits_from_settings: false,
            can_wait: self.config.can_wait,
            admitting: None,
            intent: None,
            watched: self.config.held.now().limits,
            default_reasoning: self.config.held.now().reasoning,
            cancellation: child_cancel,
            approvals: &approvals,
            python: None,
            memory: self.memory_in_effect(),
            baseline_compiler: !self.config.runs(Subsystem::ContextCompiler),
            harness: self.config.held.now().harness,
            starts_agent: false,
            model_slots: &self.model_slots,
            retry_timing: self.config.held.now().retry_timing,
            pause,
            waits: &self.waits,
            children: None,
            instruction_names: &self.config.held.now().instruction_names,
            disk_floor: &self.config.disk_floor,
            // A child works in its view and takes no restore point: its
            // runner's spans pass it by (`TurnRunner::open_span`).
            restore: self.turn_points(None),
            commands: crate::let_go::Commands::default(),
        };
        let outcome = within_grace(
            Box::pin(runner.resume(&scope.handle, resumption)),
            &timer,
            CHILD_STOP_GRACE,
        )
        .await;
        timer.cancel();
        let Some(outcome) = outcome else {
            return self.abandon_child(identity, child.id, &out_of_time, cancellation);
        };
        let outcome = match outcome {
            Ok(outcome) => outcome,
            Err(error) => return self.fail_child(identity, child.id, &error),
        };
        self.end_child_after(child.id, &outcome, &out_of_time, cancellation)?;
        Ok(outcome)
    }

    /// Move a session's agents as far as they can go: run the admitted
    /// children, and resume each waiting turn whose wait is over, until nothing
    /// more can move.
    ///
    /// A session runs one continuation at a time, and its children run while
    /// their parent waits: concurrently, up to the parent's running slots, the
    /// next in admission order starting as one ends or stops to wait. They are
    /// polled together on this continuation's task, so each one's start, which
    /// reads what its running siblings hold to cap it, runs before the next
    /// begins. Returns the root's last outcome, if it moved, and why the last
    /// turn that could not move could not.
    async fn advance(
        &self,
        session_id: SessionId,
        cancellation: Cancellation,
    ) -> RuntimeResult<(Option<TurnOutcome>, Option<String>)> {
        let identity = self.identity(session_id)?;
        let mut root_outcome = None;
        let mut refusal = None;
        // A cancelled continuation still moves each turn once: a waiting
        // turn resumed under a cancellation ends cancelled, and so does a
        // child run under one, so the loop ends when nothing is left waiting.
        loop {
            let (mut moved, woken) = self
                .run_children(&identity, &cancellation, Parent::Waiting)
                .await?;
            if let Some(outcome) = woken {
                root_outcome = Some(outcome);
                refusal = None;
                moved = true;
            }
            let waiting: Vec<oath_core::session::Turn> =
                session_repo::list_turns(&self.db.reader()?, session_id)?
                    .into_iter()
                    .filter(|turn| turn.status == TurnStatus::Waiting)
                    .collect();
            for turn in &waiting {
                match self
                    .resume_turn(&identity, turn, &cancellation, None, None)
                    .await
                {
                    Ok(outcome) => {
                        if turn.agent_id.is_none_or(|agent| agent == identity.agent_id) {
                            root_outcome = Some(outcome);
                        }
                        moved = true;
                        refusal = None;
                        break;
                    }
                    Err(RuntimeError::Refused(why)) => refusal = Some(why),
                    Err(other) => return Err(other),
                }
            }
            if !moved {
                break;
            }
        }
        self.end_remote_of_ended_turns(session_id).await?;
        Box::pin(self.end_programs_of_ended_turns(session_id)).await?;
        Ok((root_outcome, refusal))
    }

    /// Ask the remote agents to cancel every remote task `session_id` still
    /// follows, each recorded as an operation and ended `CANCELLED`: a session
    /// cancelled or closed takes them with it.
    async fn cancel_remote_tasks(&self, session_id: SessionId) -> RuntimeResult<()> {
        let Some(extensions) = &self.extensions else {
            return Ok(());
        };
        for remote in extensions.open_remote_tasks(session_id)? {
            extensions
                .cancel_remote(
                    &remote,
                    oath_core::remote_agent::RemoteTaskEnding::Cancelled,
                )
                .await?;
        }
        Ok(())
    }

    /// End each remote task `session_id` still follows whose delegating
    /// agent's turn has ended without waiting for it: cancelled, or
    /// `UNANSWERED` for one whose question it left unanswered. A turn that
    /// waits, or runs, keeps its remote tasks.
    async fn end_remote_of_ended_turns(&self, session_id: SessionId) -> RuntimeResult<()> {
        let Some(extensions) = &self.extensions else {
            return Ok(());
        };
        for remote in extensions.open_remote_tasks(session_id)? {
            let latest = session_repo::list_turns(&self.db.reader()?, session_id)?
                .into_iter()
                .rfind(|turn| {
                    turn.agent_id.unwrap_or(turn.root_agent_id) == remote.requested_by_agent_id
                });
            let ended = latest.is_none_or(|turn| {
                !matches!(turn.status, TurnStatus::Running | TurnStatus::Waiting)
            });
            if ended {
                let ending = if remote.state
                    == Some(oath_core::remote_agent::RemoteTaskState::InputRequired)
                {
                    oath_core::remote_agent::RemoteTaskEnding::Unanswered
                } else {
                    oath_core::remote_agent::RemoteTaskEnding::Cancelled
                };
                extensions.cancel_remote(&remote, ending).await?;
            }
        }
        Ok(())
    }

    /// Whether a remote task's question can no longer be answered: its
    /// delegating agent's turn waits only in the host's own join at its end,
    /// which a question never ends, or no longer runs at all.
    fn question_unanswerable(&self, remote: &oath_core::remote_agent::RemoteTask) -> bool {
        let Ok(reader) = self.db.reader() else {
            return false;
        };
        let Some(turn) = session_repo::list_turns(&reader, remote.session_id)
            .ok()
            .and_then(|turns| {
                turns.into_iter().rfind(|turn| {
                    turn.agent_id.unwrap_or(turn.root_agent_id) == remote.requested_by_agent_id
                })
            })
        else {
            return true;
        };
        match turn.status {
            TurnStatus::Running => false,
            TurnStatus::Waiting => {
                // Waiting in a model's join, which a question ends, it can
                // answer; waiting only in the host's own, it cannot.
                use oath_store::EventStore as _;
                let Ok(events) = self
                    .events
                    .read(&oath_store::EventQuery::for_session(remote.session_id))
                else {
                    return false;
                };
                let joins: Vec<bool> = events
                    .iter()
                    .filter(|event| event.turn_id == Some(turn.id))
                    .filter_map(|event| match &event.payload {
                        DomainEvent::ToolCallRequested(requested)
                            if requested.tool_name == "agents.join" =>
                        {
                            let held = oath_store::repository::operation::get(
                                &reader,
                                requested.operation_id,
                            )
                            .ok()
                            .flatten()
                            .is_some_and(|op| {
                                op.status == oath_core::operation::OperationStatus::Requested
                            });
                            held.then(|| crate::messages::join_of(&requested.arguments).1)
                        }
                        _ => None,
                    })
                    .collect();
                !joins.is_empty() && joins.iter().all(|at_turn_end| *at_turn_end)
            }
            _ => true,
        }
    }
}

/// What a free running slot takes next.
enum NextChild {
    /// A child's turn whose wait is over.
    Resume(oath_core::session::Turn),
    /// A child admitted and not yet run.
    Start(AgentInstance),
}

/// Where a session's root is while its children run
/// ([`InProcessSessionRuntime::run_children`]).
enum Parent<'w> {
    /// Its turn waits, durably, for them: a message that wakes its join
    /// resumes it.
    Waiting,
    /// Its execution's code waits in a join from its code: they run until
    /// `done` says the join has what it waits for, which counts `stop`, raised
    /// as the execution ends, among it.
    Executing {
        stop: tokio::sync::watch::Receiver<bool>,
        done: &'w (dyn Fn() -> bool + Send + Sync),
        /// The children a wake paused while this root's turn runs, when it
        /// runs because one woke it.
        lent: Option<&'w LentChildren<'w>>,
    },
}

/// The children an outer [`InProcessSessionRuntime::run_children`] paused
/// when a child's message woke their parent, lent to a join from the
/// parent's code while its turn runs: their turns are the outer loop's, which
/// still drives them, parked at its gate, so a join from code that names one,
/// or counts every child, opens the gate while it waits and closes it again
/// once it has what it waits for. Without them, such a join would start a loop
/// of its own that could never move a child parked on another's gate, and would
/// wait for the execution's time to run out, where the same join made by the
/// model would have held its turn and let them finish.
pub(crate) struct LentChildren<'g> {
    /// The outer loop's gate.
    gate: &'g crate::pause::PauseGate,
    /// The children whose turns the outer loop drives, parked or not, told
    /// afresh as each ends.
    active: tokio::sync::watch::Sender<Vec<AgentId>>,
}

impl LentChildren<'_> {
    /// The children still lent: their turns not yet ended.
    fn active(&self) -> Vec<AgentId> {
        self.active.borrow().clone()
    }
}

/// Closes a lent gate when the join that opened it is done, however it ends.
struct Repause<'g>(&'g crate::pause::PauseGate);

impl Drop for Repause<'_> {
    fn drop(&mut self) {
        self.0.set_paused(true);
    }
}

/// A lent child's end or its parking, or never without lent children.
async fn lent_moved(
    moves: &mut Option<(
        tokio::sync::watch::Receiver<Vec<AgentId>>,
        tokio::sync::watch::Receiver<u64>,
    )>,
) -> Option<()> {
    match moves {
        Some((ended, parked)) => tokio::select! {
            changed = ended.changed() => changed.ok(),
            changed = parked.changed() => changed.ok(),
        },
        None => std::future::pending().await,
    }
}

/// `stop`'s next change, or never without one.
async fn stop_changed(stop: &mut Option<tokio::sync::watch::Receiver<bool>>) -> Option<()> {
    match stop {
        Some(stop) => stop.changed().await.ok(),
        None => std::future::pending().await,
    }
}

/// What runs a session's children while its root's execution waits in a
/// join: the runtime's own [`InProcessSessionRuntime::run_children`], for the
/// root's turn alone.
struct ExecutionChildren<'r> {
    runtime: &'r InProcessSessionRuntime,
    identity: SessionIdentity,
    /// The children a wake paused, when the root's turn runs because one
    /// woke it.
    lent: Option<&'r LentChildren<'r>>,
}

#[async_trait::async_trait]
impl crate::turn::SessionChildren for ExecutionChildren<'_> {
    async fn run_while_joined(
        &self,
        cancellation: &Cancellation,
        stop: tokio::sync::watch::Receiver<bool>,
        done: &(dyn Fn() -> bool + Send + Sync),
    ) -> RuntimeResult<()> {
        self.runtime
            .run_children(
                &self.identity,
                cancellation,
                Parent::Executing {
                    stop,
                    done,
                    lent: self.lent,
                },
            )
            .await
            .map(|_| ())
    }
}

/// What a root turn is admitted with: the limits it runs within, and what
/// its start records of them.
#[derive(Debug, Clone, Copy)]
struct Admission {
    limits: crate::budget::TurnLimits,
    admitting: crate::turn::Admitting,
}

impl Admission {
    /// A new allocation of `limits`, carved from nothing, for what `intent`
    /// declared: a person's act admits one.
    const fn fresh(intent: Declared, limits: crate::budget::TurnLimits) -> Self {
        Self {
            limits,
            admitting: crate::turn::Admitting {
                intent: intent.intent,
                declared: intent.declared,
                parent_budget_id: None,
            },
        }
    }
}

/// What the act admitting a root turn declared of whether a person watches
/// it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Declared {
    intent: TurnIntent,
    /// False for a request that said nothing, admitted unattended: a stop at
    /// one of its limits says so.
    declared: bool,
}

impl Declared {
    /// What an act said.
    const fn said(intent: TurnIntent) -> Self {
        Self {
            intent,
            declared: true,
        }
    }

    /// What a request said, unattended where it said nothing.
    const fn of(intent: Option<TurnIntent>) -> Self {
        match intent {
            Some(intent) => Self::said(intent),
            None => Self {
                intent: TurnIntent::Unattended,
                declared: false,
            },
        }
    }
}

/// What a child's turn runs.
struct ChildScope {
    handle: SessionHandle,
    catalog: ToolCatalog,
    limits: crate::budget::TurnLimits,
    wall_time: Option<std::time::Duration>,
    instruction: String,
    task: Task,
    state: TaskState,
}

/// The most of a reason or an error a person's act or a child's failure
/// records, in characters. **Provisional**: enough to say what went wrong,
/// short enough that a record is not a log.
const MAX_RECORDED_REASON_CHARS: usize = 512;

/// How long a child is given to stop once asked, before its host ends it.
/// **Provisional**: enough to finish a write to the ledger, short enough that a
/// person is not left waiting.
pub const CHILD_STOP_GRACE: std::time::Duration = std::time::Duration::from_secs(5);

/// Run `work` to its end, unless `cancellation` is raised and `work` then
/// takes longer than `grace` to stop: `None` when it was given up on. A child's
/// whole turn is such work, and runs below its parent's on one stack, so it is
/// held apart from both.
async fn within_grace<T>(
    mut work: std::pin::Pin<Box<impl std::future::Future<Output = T>>>,
    cancellation: &Cancellation,
    grace: std::time::Duration,
) -> Option<T> {
    tokio::select! {
        out = &mut work => return Some(out),
        () = cancellation.cancelled() => {}
    }
    tokio::time::timeout(grace, work).await.ok()
}

/// Raises a linked cancellation when dropped, which ends the task that links
/// it: for a cancellation whose work is over, after its ending was read.
struct Unlink(Cancellation);

impl Drop for Unlink {
    fn drop(&mut self) {
        self.0.cancel();
    }
}

/// A cancellation raised when either `a` or `b` is.
fn either(a: &Cancellation, b: &Cancellation) -> Cancellation {
    let both = Cancellation::new();
    if a.is_cancelled() || b.is_cancelled() {
        both.cancel();
        return both;
    }
    let (a, b, linked) = (a.clone(), b.clone(), both.clone());
    tokio::spawn(async move {
        tokio::select! {
            () = a.cancelled() => {}
            () = b.cancelled() => {}
            () = linked.cancelled() => return,
        }
        linked.cancel();
    });
    both
}

/// A child's cancellation: cancelled with its parent's, or when its wall
/// time runs out, which the returned flag records.
fn child_cancellation(
    parent: &Cancellation,
    wall_time: Option<std::time::Duration>,
) -> (Cancellation, Arc<std::sync::atomic::AtomicBool>) {
    let child = Cancellation::new();
    let out_of_time = Arc::new(std::sync::atomic::AtomicBool::new(false));
    // A parent already cancelled cancels the child before it starts, rather
    // than when the task that links them is first scheduled, which may be
    // after the child's turn has run.
    if parent.is_cancelled() {
        child.cancel();
        return (child, out_of_time);
    }
    let (linked, parent, flag) = (child.clone(), parent.clone(), Arc::clone(&out_of_time));
    tokio::spawn(async move {
        match wall_time {
            Some(limit) => {
                tokio::select! {
                    () = parent.cancelled() => {}
                    () = tokio::time::sleep(limit) => {
                        flag.store(true, std::sync::atomic::Ordering::SeqCst);
                    }
                    () = linked.cancelled() => return,
                }
            }
            None => {
                tokio::select! {
                    () = parent.cancelled() => {}
                    () = linked.cancelled() => return,
                }
            }
        }
        linked.cancel();
    });
    (child, out_of_time)
}

/// The embedding source a configuration names. A configured one that cannot be
/// used refuses to build the runtime: the person asked for it, and a host that
/// silently ran without it would recall less than they think.
pub(crate) fn build_embedder(
    source: &crate::config::EmbeddingConfig,
    resolver: Arc<dyn oath_inference::credential::CredentialResolver>,
) -> RuntimeResult<Arc<dyn oath_inference::embedding::Embedder>> {
    use oath_inference::embedding::{EndpointEmbedder, LocalEmbedder};
    let unusable =
        |e: oath_inference::embedding::EmbedError| RuntimeError::Configuration(e.to_string());
    Ok(match source {
        crate::config::EmbeddingConfig::Endpoint {
            url,
            model,
            dimensions,
            credential,
            local_network,
        } => {
            let credential = credential.clone().map(|binding| (binding, resolver));
            Arc::new(
                if *local_network {
                    EndpointEmbedder::on_this_network(url, model, *dimensions, credential)
                } else {
                    EndpointEmbedder::new(url, model, *dimensions, credential)
                }
                .map_err(unusable)?,
            )
        }
        crate::config::EmbeddingConfig::Local { dir } => {
            Arc::new(LocalEmbedder::load(dir).map_err(unusable)?)
        }
    })
}

/// What the host makes of Landlock's restriction on named sockets, asked
/// of the kernel once, at the host's start, unless a test says: applied through
/// the configured step where the kernel offers it, and said to be unavailable,
/// in the log as in every spec, where it does not, the residual.
pub(crate) fn landlock_at_start(
    config: &RuntimeConfig,
) -> oath_execution::sandbox::landlock::Landlock {
    use oath_execution::sandbox::landlock::{Landlock, Probe, SOCKET_RESTRICTION_ABI, probe};
    let probed = config.landlock_probe.unwrap_or_else(probe);
    match (probed, &config.landlock_step) {
        (Probe::Unavailable, _) => tracing::warn!(
            abi = SOCKET_RESTRICTION_ABI,
            "the running kernel offers no Landlock restriction on connecting to a named socket \
             (Landlock ABI 9, Linux 7.1): a socket a program outside a sandbox makes in its \
             folder after its launch is reachable from it until it ends, and each sandbox's \
             spec says so"
        ),
        (Probe::Offered, None) => tracing::info!(
            "the running kernel offers Landlock's restriction on named sockets, and this host \
             names no step to apply it with"
        ),
        (Probe::Offered, Some(_)) => {}
    }
    Landlock::new(probed, config.landlock_step.clone())
}

/// What reads a file from outside for a host, under the sandbox `supervisor` runs its
/// commands in: nothing where the host names no program to read one with, or has no
/// folder of its own to copy one into.
fn reader_over(
    supervisor: &ProcessSupervisor,
    config: &RuntimeConfig,
    transcriber: crate::hearing::Transcriber,
) -> Option<Arc<crate::files::Files>> {
    let (executable, room) = config.file_reader.clone()?;
    let reader = oath_execution::sandbox::reader::FileReader::new(
        Arc::clone(supervisor.backend()),
        executable,
        supervisor.landlock()?.clone(),
        room,
    );
    Some(Arc::new(crate::files::Files::new(
        Arc::new(reader),
        transcriber,
    )))
}

/// The host's process supervisor over `backend`: refusing a workspace
/// binding that is or holds a reserved directory, quarantining the
/// protected paths a process creates in the host's data directory, or, for
/// a runtime that keeps none, renaming each in place, and running each
/// network process's egress gateway.
fn supervisor_over(
    backend: Arc<dyn SandboxBackend>,
    writer: &Arc<EventWriter>,
    clock: &Arc<dyn Clock>,
    artifacts: &Arc<dyn ArtifactStore>,
    config: &RuntimeConfig,
    reserved: &oath_execution::reserved::ReservedDirectories,
) -> ProcessSupervisor {
    let quarantine = config
        .python_data_dir
        .as_ref()
        .or(config.state_dir.as_ref())
        .map_or_else(oath_execution::protected::Quarantine::none, |dir| {
            oath_execution::protected::Quarantine::in_data_dir(dir)
        });
    let supervisor = ProcessSupervisor::new(
        backend,
        Arc::clone(writer),
        Arc::clone(clock),
        Arc::clone(artifacts),
    )
    .with_reserved(reserved.clone())
    .with_quarantine(quarantine)
    .with_landlock(landlock_at_start(config));
    // The person's toolchain, judged once, at the host's start, and bound
    // into each sandbox that runs a command or a kernel; or judged already, by
    // an evaluation lab for every run it makes.
    let supervisor = match (&config.judged_toolchain, &config.toolchain) {
        (Some(judged), _) => supervisor.with_toolchain(Arc::clone(judged)),
        (None, Some(toolchain)) => supervisor.with_toolchain(Arc::new(toolchain.judge(reserved))),
        (None, None) => supervisor,
    };
    // An egress gateway for each process granted `network.connect`, its
    // socket in the host's runtime directory, when the host names a
    // forwarder and the platform a runtime directory; otherwise none, and
    // such a process is refused its sandbox. Its certificate authority, for a
    // process holding a stand-in, in the host's state directory when the host
    // names one.
    match egress_host(config) {
        Some(host) => supervisor.with_egress(Arc::new(host)),
        None => supervisor,
    }
}

/// The gateways of a host configured as `config`; `None` for one that names no
/// forwarder, or on a platform with no runtime directory.
pub(crate) fn egress_host(config: &RuntimeConfig) -> Option<oath_execution::egress::EgressHost> {
    let forwarder = config.egress_forwarder.clone()?;
    let root = config
        .egress_root
        .clone()
        .or_else(oath_execution::egress::default_root)?;
    #[cfg(feature = "egress-test-seam")]
    let host = match &config.egress_seam {
        Some((resolver, connector)) => oath_execution::egress::EgressHost::with_seam(
            root,
            forwarder,
            std::sync::Arc::clone(resolver),
            std::sync::Arc::clone(connector),
            oath_execution::egress::LIMITS,
        ),
        None => oath_execution::egress::EgressHost::new(root, forwarder),
    };
    #[cfg(not(feature = "egress-test-seam"))]
    let host = oath_execution::egress::EgressHost::new(root, forwarder);
    Some(match &config.egress_authority {
        Some(state) => host.with_authority(
            oath_execution::egress::authority::HostAuthority::in_state_directory(state),
        ),
        None => host,
    })
}

impl InProcessSessionRuntime {
    /// Build a runtime over an open database and artifact store.
    ///
    /// # Errors
    ///
    /// Returns [`RuntimeError::Capability`] if the workspace root cannot be
    /// opened, and [`RuntimeError::Configuration`] if the model source cannot be
    /// turned into an adapter.
    pub fn new(
        db: Arc<Database>,
        writer: Arc<EventWriter>,
        artifacts: Arc<dyn ArtifactStore>,
        clock: Arc<dyn Clock>,
        config: RuntimeConfig,
    ) -> RuntimeResult<Self> {
        Self::with_credential_resolver(
            db,
            writer,
            artifacts,
            clock,
            config,
            Arc::new(oath_execution::credential::HostCredentialResolver::system()),
        )
    }

    /// Build a runtime whose live deployments resolve credentials through
    /// `resolver` rather than the host's keyring and environment.
    ///
    /// For a host with another credential store, and for tests, which cannot
    /// safely change a running process's environment.
    ///
    /// # Errors
    ///
    /// As [`InProcessSessionRuntime::new`].
    pub fn with_credential_resolver(
        db: Arc<Database>,
        writer: Arc<EventWriter>,
        artifacts: Arc<dyn ArtifactStore>,
        clock: Arc<dyn Clock>,
        config: RuntimeConfig,
        resolver: Arc<dyn oath_inference::credential::CredentialResolver>,
    ) -> RuntimeResult<Self> {
        let config = crate::models::with_host_credentials(config);
        // The host's own root must be a directory before anything is built
        // over it.
        WorkspaceRoot::open(&config.workspace_root)?;
        // Policy files are read before any session runs, so the first request
        // is already decided under them. A broken one refuses to build the
        // runtime, and so the host refuses to start.
        let reads_policy =
            config.policy_directories != crate::policy_files::PolicyDirectories::none();
        let reads_extensions =
            config.extension_directories != oath_extensions::ExtensionDirectories::none();
        let mut extensions = None;
        if reads_extensions {
            // The gateway reaches remote servers over HTTPS through the
            // host's own client, and resolves their credentials with the
            // resolver every live deployment uses. A host whose certificate
            // store cannot be read reaches none.
            let http = match oath_extensions::http::HyperClient::new() {
                Ok(client) => Some(Arc::new(client) as Arc<dyn oath_extensions::http::HttpClient>),
                Err(error) => {
                    tracing::warn!(%error, "no remote MCP server can be reached");
                    None
                }
            };
            // An integration whose binding is `OAUTH` is reached with the
            // person's sessions, the gateway and the listing sharing them.
            let sessions = crate::mcp_sign_in::slot(config.mcp_sessions.clone());
            let gateway = Arc::new(
                crate::gateway::McpGateway::new(
                    Arc::clone(&db),
                    Arc::clone(&writer),
                    Arc::clone(&clock),
                    Arc::clone(&artifacts),
                    Arc::clone(&resolver),
                    http.clone(),
                    &config.held.checks(),
                )
                .with_sessions(Arc::clone(&sessions)),
            );
            let mut host = crate::extensions::ExtensionHost::unloaded(
                Arc::clone(&db),
                Arc::clone(&writer),
                Arc::clone(&clock),
                config.extension_directories.clone(),
            )
            .with_gateway(gateway)
            .with_mcp_sessions(sessions)
            .with_tool_policy(config.held.now().harness.tools)
            // Its brokers hold the checks a person requires of a folder's
            // pass, as every broker the runtime builds does.
            .with_required_checks(config.held.checks())
            .with_state(config.state_dir.clone());
            // A remote agent's card is read through the same client.
            if let Some(http) = http {
                host = host.with_remote_agents(Arc::clone(&artifacts), http);
            }
            extensions = Some(host);
        }
        // No folder, the host's own included, may be or hold the home or the
        // host's own directories, or lie within one of the host's.
        let reserved = crate::roots::reserved_for(&config);
        // A lab's variant's profiles are checked before anything is built,
        // so a variant that cannot be honoured refuses the runtime.
        crate::profiles::Profiles::builtins()
            .with_overrides(&config.profile_overrides)
            .map_err(|why| RuntimeError::Configuration(format!("a variant's profile: {why}")))?;
        let roots = Arc::new(
            crate::roots::WorkspaceRoots::new(
                Arc::clone(&db),
                Arc::clone(&writer),
                Arc::clone(&clock),
                config.policy_directories.clone(),
                extensions.clone(),
                config.workspace_root.clone(),
                reserved,
            )
            .with_profiles(
                config.profile_directories.clone(),
                config.profile_overrides.clone(),
            ),
        );
        // Extensions are found and recorded before policy files are read, so
        // a rule naming an integration resolves to the one found now; opening a
        // root does both.
        let mut policy_warnings = Vec::new();
        let mut extension_notices = Vec::new();
        // A host started in a folder no session may work in still runs its
        // commands: it opens no root there, and a session asked for there is
        // refused, saying where to start one.
        let default_refusal = roots.refusal(&config.workspace_root);
        if let Some(refusal) = &default_refusal {
            tracing::warn!("{refusal}");
        }
        if (reads_policy || reads_extensions) && default_refusal.is_none() {
            let (root, notices) = roots.open(&config.workspace_root, None)?;
            policy_warnings = notices.policy;
            extension_notices = notices.extensions;
            extensions = root.extensions.clone();
        }
        let embedder = config
            .embedding
            .as_ref()
            .filter(|_| config.runs(Subsystem::SemanticRetrieval))
            .map(|source| build_embedder(source, Arc::clone(&resolver)))
            .transpose()?;
        // A lab routing to a person's deployments records their credential
        // bindings, and reads nothing else of their configuration.
        if let ModelSource::Declared(declared) = &config.model {
            oath_extensions::sync(
                &db,
                &writer,
                clock.as_ref(),
                &oath_extensions::discover_credentials(&declared.directories),
                oath_core::principal::LOCAL_USER,
            )?;
        }
        // Every deployment declared is recorded before any session runs, so
        // a route decision names a record, and one router routes every workload
        // among them, reading the host's observations of each.
        let loaded = crate::models::load(&db, &writer, clock.as_ref(), &config, &resolver)?;
        let model_slots = Arc::new(tokio::sync::Semaphore::new(crate::budget::HOST_MODEL_SLOTS));
        let waiting_slots = Arc::new(tokio::sync::Semaphore::new(crate::budget::WAITING_SLOTS));
        let models = crate::models::Models::new(loaded);
        let asking = |workloads: &'static [WorkloadClass]| crate::asking::HostModel {
            models: models.clone(),
            workloads,
            writer: Arc::clone(&writer),
            clock: Arc::clone(&clock),
            slots: Arc::clone(&model_slots),
            waiting: Arc::clone(&waiting_slots),
            held: config.held.clone(),
        };
        // Each is there whether or not a deployment is held that it could ask, since one may be
        // taken up while the host runs.
        let curator = config.model_curator.then(|| {
            Arc::new(crate::curator::ModelCurator::new(
                asking(&[
                    WorkloadClass::MemoryExtraction,
                    WorkloadClass::MemoryConsolidation,
                ]),
                Arc::new(SqliteEventStore::from_writer(&writer)),
            ))
        });
        let transcriber = crate::hearing::Transcriber::new(asking(&[WorkloadClass::Transcription]));
        let events = SqliteEventStore::from_writer(&writer);
        let searcher = crate::searching::Searcher::new(crate::searching::Parts {
            held: config.held.clone(),
            model: asking(&[WorkloadClass::WebSearch, WorkloadClass::AgentForeground]),
            db: Arc::clone(&db),
            events: Arc::new(SqliteEventStore::from_writer(&writer)),
            clock: Arc::clone(&clock),
            resolver: Arc::clone(&resolver),
            transport: match oath_inference::http::HyperTransport::new() {
                Ok(transport) => Some(Arc::new(transport)),
                Err(error) => {
                    tracing::warn!(%error, "no service can be asked to search the web");
                    None
                }
            },
            artifacts: Arc::clone(&artifacts) as Arc<dyn oath_store::artifact::ArtifactStore>,
        });
        // Bubblewrap, found in a system directory. A host without it still
        // builds a runtime; every process it is asked to run is then refused
        // as `sandbox.denied` rather than run unconfined.
        let supervisor = Arc::new(supervisor_over(
            Arc::new(BubblewrapBackend::locate()),
            &writer,
            &clock,
            &artifacts,
            &config,
            &roots.reserved(),
        ));
        let loopbacks = Arc::new(crate::loopbacks::Loopbacks::new(
            config.state_dir.as_deref(),
            supervisor.backend().launcher(),
        ));
        let browsers = crate::browsers::Browsers::new(
            Arc::clone(&supervisor),
            Arc::clone(&writer),
            Arc::clone(&clock),
            Arc::clone(&artifacts) as Arc<dyn oath_store::artifact::ArtifactStore>,
            &config,
            // A page's words go no further than this network for being looked through.
            embedder.clone().filter(|_| {
                config
                    .embedding
                    .as_ref()
                    .is_some_and(crate::config::EmbeddingConfig::stays_near)
            }),
        );
        let mut memory = crate::memory::MemoryHost::new(
            Arc::clone(&db),
            Arc::clone(&writer),
            Arc::clone(&artifacts),
            Arc::clone(&clock),
        )
        .with_harness(&config.held.now().harness);
        if let Some(embedder) = embedder {
            memory = memory.with_embedder(embedder);
        }
        if let Some(curator) = curator {
            memory = memory.with_curator(curator);
        }
        // The restore store, in the data directory a host gives as its
        // state directory, where it keeps undo.
        let restore_store = match (&config.held.now().undo, &config.state_dir) {
            (Some(_), Some(dir)) => Some(Arc::new(oath_store::restore::RestoreStore::open(
                oath_store::paths::restore_root(dir),
                Arc::clone(&db),
                Arc::clone(&clock),
            )?)),
            _ => None,
        };
        let workspaces = config
            .state_dir
            .as_ref()
            .map(|dir| {
                // Every publish's write holds the checks a person requires
                // of its folder.
                crate::required_checks::workspace_service(
                    &db,
                    &writer,
                    &artifacts,
                    &clock,
                    dir,
                    &config.held.checks(),
                )
                // No change set publishes a path its root classifies as
                // protected.
                .map(|service| service.with_classifications(Arc::new(roots.directories())))
                .map(|service| match &restore_store {
                    Some(store) => service.with_restore_store(Arc::clone(store)),
                    None => service,
                })
                .map(Arc::new)
                .map_err(oath_execution::isolation::WorkspaceError::from)
            })
            .transpose()?;
        let restore = match (&config.held.now().undo, &workspaces, restore_store) {
            (Some(settings), Some(workspaces), Some(store)) => {
                Some(Arc::new(crate::restore_points::RestorePoints::new(
                    Arc::clone(&db),
                    Arc::clone(&writer),
                    Arc::clone(workspaces),
                    store,
                    Arc::clone(&clock),
                    settings.clone(),
                )?))
            }
            _ => None,
        };
        let config_asks_a_person = config.asks_a_person;
        let started_at = clock.now();
        let mut built = Self {
            started_at,
            db,
            writer,
            events,
            artifacts,
            clock,
            models,
            roots,
            files: reader_over(&supervisor, &config, transcriber.clone()),
            searcher,
            loopbacks,
            browsers,
            transcriber,
            given: Arc::default(),
            supervisor,
            python: None,
            memory,
            passes: Arc::default(),
            workspaces,
            undo: restore,
            config: Arc::new(config),
            policy_warnings,
            default_refusal,
            extensions,
            extension_notices,
            running_children: RunningChildren::default(),
            model_slots,
            messages_sent: Arc::new(tokio::sync::watch::Sender::new(0)),
            pauses: Arc::new(tokio::sync::watch::Sender::new(0)),
            resolver,
            waits: Arc::new(crate::waits::ExecutionWaits::new(config_asks_a_person)),
            client_sign_ins: crate::client_sign_in::ClientSignIns::default(),
            restoring: Arc::default(),
            programs: Arc::default(),
            taking: Arc::default(),
            proposing: Arc::default(),
        };
        built.python = built.python_host().map(Arc::new);
        built.launch_local_servers();
        Ok(built)
    }

    /// Run the provider contract suite against the deployment `models.toml`
    /// names `name`, as `by`, and record on it what the run found. What it
    /// records is read when a host next starts.
    ///
    /// # Errors
    ///
    /// As [`crate::probe::probe`].
    pub async fn probe(
        &self,
        by: oath_core::ids::PrincipalId,
        name: &str,
    ) -> RuntimeResult<crate::probe::Probed> {
        crate::probe::probe(
            &self.db,
            &self.writer,
            self.clock.as_ref(),
            &self.config,
            &self.resolver,
            by,
            name,
        )
        .await
    }

    /// Walk again the writable workspace of each of the session's processes
    /// still running, quarantining what each created without authority and
    /// recording it: a root turn of the session has ended, the first point
    /// at which its person may act on the folder (**Provisional**). A held
    /// process's report tells its agent, and the session's next root turn
    /// begins with a notice of all of them.
    async fn check_protected_paths(&self, session_id: SessionId) {
        for (process_id, found) in self.supervisor.check_protected_paths(session_id).await {
            tracing::info!(%session_id, %process_id, count = found.len(),
                "a running process's protected paths were set aside");
        }
    }

    /// After a turn, let the model curator decide what the turn proposed,
    /// where one is configured: beside what the session does next where the
    /// host lives on, and else before this returns. A failure is logged, not
    /// the turn's: the proposals wait for the next pass, or a consolidation.
    async fn curate_after_turn(&self, session_id: SessionId, cancellation: &Cancellation) {
        if self.memory_in_effect().is_none() {
            return;
        }
        if let Err(error) = self.remember_what_was_said(session_id) {
            tracing::warn!(%error, %session_id, "what was said was not read for what to remember");
        }
        // The curator's call is a model call, which a paused session does
        // not start: its proposals wait for the next pass after it is resumed.
        if self
            .session_status(session_id)
            .is_ok_and(|status| status == SessionStatus::Paused)
        {
            return;
        }
        if self.config.lives_on {
            // Not after a turn that was stopped, its host's stop among what stops one.
            if !cancellation.is_cancelled() {
                self.passes.begin(session_id, &self.memory);
            }
            return;
        }
        if let Err(error) = self
            .memory
            .curate_with_model(session_id, cancellation)
            .await
        {
            tracing::warn!(%error, %session_id, "the model curator could not run");
        }
    }

    /// Close a session as `by`: withdraw its pending scope questions, end
    /// its kernel and its long-running processes, consolidate it, and end it
    /// `COMPLETED`. Returns what consolidation did, if it did anything.
    ///
    /// # Errors
    ///
    /// Returns [`RuntimeError::SessionNotFound`] for an unknown session, and
    /// [`RuntimeError::Refused`] for one that is not `by`'s, not active, or
    /// with a turn running or waiting.
    pub async fn close_session(
        &self,
        by: PrincipalId,
        session_id: SessionId,
        cancellation: &Cancellation,
    ) -> RuntimeResult<Option<crate::memory::Consolidation>> {
        let reader = self.db.reader()?;
        let session = session_repo::get(&reader, session_id)?
            .ok_or(RuntimeError::SessionNotFound(session_id))?;
        if session.principal_id != by {
            return Err(RuntimeError::Refused(
                "the session is another principal's to close".to_owned(),
            ));
        }
        if session.status != oath_core::session::SessionStatus::Active {
            return Err(RuntimeError::Refused(format!(
                "the session is {:?}; only an active session is closed",
                session.status
            )));
        }
        if session_repo::list_turns(&reader, session_id)?
            .iter()
            .any(|t| matches!(t.status, TurnStatus::Running | TurnStatus::Waiting))
        {
            return Err(RuntimeError::Refused(
                "a turn of the session is running or waiting; cancel it first".to_owned(),
            ));
        }
        drop(reader);
        // What it holds ends, and its work is consolidated, as an archive
        // ends them.
        let consolidation = self
            .end_held(by, &session, true, None, cancellation)
            .await?;
        // The root agent ends with its session, caused by its close: its
        // children have all ended, cancelled above if need be.
        let closed: oath_core::ids::EventId = self.writer.ids().next();
        let mut batch = vec![(
            NewEvent::builder(
                StreamRef::session(session_id),
                self.clock.now(),
                DomainEvent::SessionClosed(oath_core::event::SessionClosed { session_id }),
            )
            .id(closed)
            .principal(by)
            .session(session_id)
            .build(),
            vec![StateMutation::CloseSession { session_id }],
        )];
        if let Some(root) = session.root_agent_id {
            let running = agent_repo::get_agent(&self.db.reader()?, root)?
                .is_some_and(|agent| !agent.status.is_terminal());
            if running {
                batch.push((
                    NewEvent::builder(
                        StreamRef::agent(root),
                        self.clock.now(),
                        DomainEvent::AgentEnded(oath_core::event::AgentEnded {
                            agent_id: root,
                            status: oath_core::agent::AgentResultStatus::Completed,
                        }),
                    )
                    .principal(by)
                    .session(session_id)
                    .agent(root)
                    .caused_by(closed)
                    .build(),
                    vec![StateMutation::SetAgentStatus {
                        agent_id: root,
                        status: AgentStatus::Completed,
                    }],
                ));
            }
        }
        self.writer.commit_all(batch)?;
        // The grants the session bounded end with it, not at the next
        // start.
        crate::grant_sweep::sweep_session(
            &self.db,
            &self.writer,
            self.clock.as_ref(),
            session_id,
            Some(closed),
        )?;
        self.read_after(session_id);
        Ok(consolidation)
    }

    /// A kernel host over this runtime's supervisor, when the configuration
    /// gives Python a data directory.
    fn python_host(&self) -> Option<crate::kernels::PythonHost> {
        if !self.config.runs(Subsystem::Python) {
            return None;
        }
        self.config.python_data_dir.as_ref().map(|data_dir| {
            crate::kernels::PythonHost::new(
                Arc::clone(&self.db),
                Arc::clone(&self.writer),
                Arc::clone(&self.artifacts),
                Arc::clone(&self.clock),
                Arc::clone(&self.supervisor),
                self.roots.directories(),
                Some(data_dir.clone()),
                self.config.held.clone(),
                Arc::clone(&self.loopbacks),
            )
        })
    }

    /// What reading the policy files warned about: unknown keys, each naming
    /// its file and line. A host shows them to the person running it; they are
    /// also in the host's log.
    #[must_use]
    pub fn policy_warnings(&self) -> &[String] {
        &self.policy_warnings
    }

    /// Why no session may work in the folder this host was started in, if
    /// none may: it is or holds the home or one of the host's own
    /// directories, or lies within one of the host's. Such a host still runs
    /// its commands; a host serving a person says this, and where to start a
    /// session, when it starts.
    #[must_use]
    pub fn default_folder_refusal(&self) -> Option<&str> {
        self.default_refusal.as_deref()
    }

    /// A host for runtime plugins, launching through this runtime's
    /// supervisor from what is installed in its data directory, when it has
    /// one. Only the daemon builds one and runs it: an embedded command does
    /// not stay running, and a plugin's delivery catches up when a daemon next
    /// runs.
    #[must_use]
    pub fn plugin_host(&self) -> Option<Arc<crate::plugins::PluginHost>> {
        let data_dir = self.config.python_data_dir.clone()?;
        // Destinations are reached over HTTPS through the host's own
        // client, and their credentials resolved by the resolver every
        // deployment uses. A host whose certificate store cannot be read sends
        // nothing.
        let http = match oath_extensions::http::HyperClient::new() {
            Ok(client) => Some(Arc::new(client) as Arc<dyn oath_extensions::http::HttpClient>),
            Err(error) => {
                tracing::warn!(%error, "no telemetry destination can be reached");
                None
            }
        };
        Some(crate::plugins::PluginHost::new(
            Arc::clone(&self.db),
            Arc::clone(&self.writer),
            Arc::clone(&self.clock),
            Arc::clone(&self.supervisor),
            data_dir,
            Some(crate::plugin_delivery::Delivery {
                directories: self.config.extension_directories.clone(),
                resolver: Arc::clone(&self.resolver),
                http,
            }),
        ))
    }

    /// Hear of each event this host commits from now on, as it does.
    #[must_use]
    pub fn committed(&self) -> tokio::sync::broadcast::Receiver<oath_store::CommittedEvent> {
        self.writer.subscribe()
    }

    /// How a call from an execution's code waits inside its execution, and
    /// where a host whose person reads its terminal hears of each question
    /// one waits on: an embedded command prints it, with the `oath approval
    /// resolve` line that answers it from another terminal.
    #[must_use]
    pub fn execution_waits(&self) -> &crate::waits::ExecutionWaits {
        &self.waits
    }

    /// The host's extensions, when it reads any: shared, so finding them
    /// again on a trust change reaches every catalogue built after.
    #[must_use]
    pub fn extensions(&self) -> Option<&crate::extensions::ExtensionHost> {
        self.extensions.as_ref()
    }

    /// The folders this host's sessions work in, for a person's trust
    /// change to read again.
    #[must_use]
    pub fn roots(&self) -> Arc<crate::roots::WorkspaceRoots> {
        Arc::clone(&self.roots)
    }

    /// As [`SessionRuntime::offer_editor_servers`].
    fn offer_servers(
        &self,
        by: PrincipalId,
        session_id: SessionId,
        servers: Vec<oath_extensions::editor::Server>,
    ) -> RuntimeResult<Vec<crate::extensions::OfferedServer>> {
        let session = session_repo::get(&self.db.reader()?, session_id)?
            .ok_or(RuntimeError::SessionNotFound(session_id))?;
        if session.principal_id != by {
            return Err(RuntimeError::Refused(
                "the session is another person's".to_owned(),
            ));
        }
        if session.status != SessionStatus::Active {
            return Err(RuntimeError::Refused(format!(
                "the session is {:?}; only an active session is offered servers",
                session.status
            )));
        }
        let identity = self.identity(session_id)?;
        let root = self.roots.get(identity.workspace_id)?;
        let extensions = root
            .extensions
            .as_ref()
            .ok_or_else(|| RuntimeError::Refused("this host reads no extensions".to_owned()))?;
        extensions.offer_editor_servers(session_id, servers)
    }

    /// What finding the host's extensions refused or warned about, for the
    /// person running it: each names the extension and why, never quoting
    /// what it says.
    #[must_use]
    pub fn extension_notices(&self) -> &[String] {
        &self.extension_notices
    }

    /// This runtime, launching processes through `backend` instead.
    ///
    /// This runtime, admitting the turns its own `prompt` and `resume`
    /// start as `intent` declares: a headless command, which no person is known
    /// to watch, says [`TurnIntent::Unattended`].
    #[must_use]
    pub fn admitting_as(mut self, intent: TurnIntent) -> Self {
        Arc::make_mut(&mut self.config).intent = intent;
        self
    }

    /// For a host with a different confinement mechanism, and for tests that
    /// need to see what happens when the sandbox cannot be built.
    #[must_use]
    pub fn with_sandbox_backend(mut self, backend: Arc<dyn SandboxBackend>) -> Self {
        self.supervisor = Arc::new(supervisor_over(
            backend,
            &self.writer,
            &self.clock,
            &self.artifacts,
            &self.config,
            &self.roots.reserved(),
        ));
        // Built before any session ran, so no kernel or server is lost by
        // this.
        self.python = self.python_host().map(Arc::new);
        self.files = reader_over(&self.supervisor, &self.config, self.transcriber.clone());
        self.launch_local_servers();
        self
    }

    /// The same runtime, its files from outside read by `reader`: for a test that has no
    /// installed binary to read them with.
    #[must_use]
    pub fn with_files_read_by(
        mut self,
        reader: Arc<dyn oath_execution::sandbox::reader::ReadsFiles>,
    ) -> Self {
        self.files = Some(Arc::new(crate::files::Files::new(
            reader,
            self.transcriber.clone(),
        )));
        self
    }

    /// Start local MCP servers, and run executable skills where the host
    /// has a data directory to install them in, through this runtime's
    /// supervisor, over its workspace.
    fn launch_local_servers(&self) {
        if let Some(extensions) = &self.extensions {
            // A declaration's references read where a root's processes'
            // are.
            extensions.launch_with(
                crate::gateway::LocalLauncher::new(
                    Arc::clone(&self.supervisor),
                    self.roots.directories(),
                )
                .with_secrets(self.process_secrets()),
            );
            if let Some(data_dir) = &self.config.python_data_dir {
                extensions.run_skills_with(
                    crate::skills::SkillLauncher::new(
                        Arc::clone(&self.supervisor),
                        self.roots.directories(),
                        data_dir.clone(),
                        Arc::clone(&self.artifacts),
                    )
                    .with_secrets(self.process_secrets()),
                );
            }
        }
    }

    /// Where a root agent's processes' secret references, and a local
    /// server's or a skill's declared ones, are resolved: the bindings a
    /// person declared for processes, through the resolver every live
    /// deployment uses.
    fn process_secrets(&self) -> Arc<dyn oath_execution::process_secrets::ProcessSecrets> {
        Arc::new(oath_execution::process_secrets::StoredProcessSecrets::new(
            Arc::clone(&self.db),
            Arc::clone(&self.writer),
            Arc::clone(&self.clock),
            Arc::clone(&self.resolver),
        ))
    }

    /// The artifact store this runtime writes tool output to.
    #[must_use]
    pub fn artifacts(&self) -> &Arc<dyn ArtifactStore> {
        &self.artifacts
    }

    /// The grants a session's root agent holds, brought into line with the
    /// host's configuration first.
    ///
    /// Stored (amending that kept them in memory), because a child derives its
    /// authority from them. Stored policy still governs them: a denying rule
    /// overrides one at use time, in the broker.
    ///
    /// # Errors
    ///
    /// Returns [`RuntimeError::SessionNotFound`] if there is no such session,
    /// and the store's error otherwise.
    pub fn grants_for(&self, session_id: SessionId) -> RuntimeResult<Vec<CapabilityGrant>> {
        let identity = self.identity(session_id)?;
        self.root_grants(&identity)
    }

    /// Start a browser as an agent of this host's is given one, and end it: for a
    /// person who asks whether one would work, in a host made for that.
    ///
    /// # Errors
    ///
    /// Why it would not, in their words.
    pub async fn try_browser(&self) -> Result<(), String> {
        let said = |error: RuntimeError| error.to_string();
        let session_id = self
            .create_session("whether a browser starts here")
            .await
            .map_err(said)?;
        let identity = self.identity(session_id).map_err(said)?;
        let task_id = self
            .db
            .reader()
            .and_then(|reader| oath_store::repository::session::get(&reader, session_id))
            .map_err(|error| error.to_string())?
            .and_then(|session| session.current_task_id)
            .ok_or_else(|| "its host made it no task".to_owned())?;
        let context = oath_execution::CapabilityContext {
            principal_id: identity.principal_id,
            agent_id: identity.agent_id,
            task_id,
            session_id,
            workspace_id: identity.workspace_id,
            operation: None,
        };
        self.browsers.tried(&context).await
    }

    /// Get the MCP prompt `request` names for `identity`'s session, as its
    /// person's act for the root agent's `task`, and the session's extensions
    /// it was got through.
    async fn invoke_prompt(
        &self,
        identity: &SessionIdentity,
        task: TaskId,
        request: &crate::integration_prompts::PromptRequest,
    ) -> RuntimeResult<(
        crate::extensions::ExtensionHost,
        crate::integration_prompts::Invoked,
    )> {
        let root = self.roots.get(identity.workspace_id)?;
        let host = root
            .extensions
            .as_ref()
            .map(|extensions| extensions.for_session(identity.session_id))
            .ok_or_else(|| RuntimeError::Refused("this host reads no extensions".to_owned()))?;
        let context = oath_execution::CapabilityContext {
            principal_id: identity.principal_id,
            agent_id: identity.agent_id,
            task_id: task,
            session_id: identity.session_id,
            workspace_id: identity.workspace_id,
            operation: None,
        };
        let invoked = host
            .invoke_prompt(&context, request, &self.artifacts)
            .await?;
        Ok((host, invoked))
    }

    /// What a person's editor attached to a prompt to `identity`'s session,
    /// checked and stored: each a file inside the session's folder, its
    /// contents free of credentials, read under the root agent's grants as its
    /// own file read is, then stored whole. The first that may not be taken
    /// refuses them all, before any is stored.
    fn attach(
        &self,
        identity: &SessionIdentity,
        task_id: TaskId,
        attachments: Vec<crate::editor::Attachment>,
    ) -> RuntimeResult<(
        Vec<oath_core::event::EditorAttachment>,
        Vec<oath_core::event::GivenFile>,
    )> {
        if attachments.is_empty() {
            return Ok((Vec::new(), Vec::new()));
        }
        if attachments.len() > crate::editor::MAX_ATTACHMENTS {
            return Err(RuntimeError::Refused(format!(
                "a prompt carries at most {} attachments; this one carries {}",
                crate::editor::MAX_ATTACHMENTS,
                attachments.len()
            )));
        }
        // What was given to the session before it, by its artifact.
        let (given, attachments): (Vec<_>, Vec<_>) = attachments
            .into_iter()
            .partition(|attachment| attachment.uri.starts_with(crate::given::GIVEN));
        let files = given
            .iter()
            .map(|given| {
                given.uri[crate::given::GIVEN.len()..]
                    .parse()
                    .ok()
                    .and_then(|artifact| self.given.of(identity.session_id, artifact))
                    .ok_or_else(|| {
                        RuntimeError::Refused(
                            "a file given with this message is not held any more: give it again"
                                .to_owned(),
                        )
                    })
            })
            .collect::<RuntimeResult<Vec<oath_core::event::GivenFile>>>()?;
        // One named twice is given once.
        let mut once = std::collections::BTreeSet::new();
        let files: Vec<_> = files
            .into_iter()
            .filter(|file| once.insert(file.artifact_id))
            .collect();
        if attachments.is_empty() {
            return Ok((Vec::new(), files));
        }
        let root = self.roots.get(identity.workspace_id)?;
        let refused =
            |uri: &str, why: &str| RuntimeError::Refused(format!("{uri} was not attached: {why}"));
        for attachment in &attachments {
            let path = crate::editor::file_path(&attachment.uri).map_err(RuntimeError::Refused)?;
            if crate::editor::inside(&root.root, &path).is_none() {
                return Err(refused(
                    &attachment.uri,
                    "it is outside the session's folder",
                ));
            }
            if let Some(media_type) = &attachment.media_type
                && !oath_extensions::plugin_rpc::is_media_type(media_type)
            {
                return Err(refused(&attachment.uri, "its media type is not one"));
            }
            if let Err(found) = oath_cognition::memory::secret::screen(&attachment.text) {
                return Err(refused(
                    &attachment.uri,
                    &format!("it holds {}", found.reason),
                ));
            }
        }
        // One read of the folder covers every file in it: a read is decided
        // for the workspace, as the agent's own is. A read the agent would
        // have to ask for is refused rather than asked here, where no turn
        // waits on the answer; the agent may read the file itself, asking.
        self.root_grants(identity)?;
        let broker = Arc::new(crate::required_checks::policy_broker(
            &self.db,
            &self.writer,
            &self.clock,
            &self.config.held.checks(),
        ));
        let context = oath_execution::CapabilityContext {
            principal_id: identity.principal_id,
            agent_id: identity.agent_id,
            task_id,
            session_id: identity.session_id,
            workspace_id: identity.workspace_id,
            operation: None,
        };
        let filesystem =
            LocalFilesystem::new(root.root.clone(), broker, Arc::clone(&self.artifacts));
        match oath_execution::capability::filesystem::FilesystemCapability::authorize_read(
            &filesystem,
            &context,
        ) {
            Ok(_) => {}
            Err(oath_execution::CapabilityError::ApprovalRequired { .. }) => {
                return Err(RuntimeError::Refused(
                    "reading the session's folder needs a person's approval, so nothing was \
                     attached; the agent may read the files itself, asking"
                        .to_owned(),
                ));
            }
            Err(error) => {
                return Err(RuntimeError::Refused(format!(
                    "nothing was attached: {error}"
                )));
            }
        }
        let shown = attachments
            .into_iter()
            .map(|attachment| {
                let media_type = attachment
                    .media_type
                    .unwrap_or_else(|| crate::editor::DEFAULT_MEDIA_TYPE.to_owned());
                let stored = self.artifacts.put(
                    attachment.text.as_bytes(),
                    oath_store::artifact::PutRequest::new(
                        oath_core::artifact::ArtifactKind::Blob,
                        media_type.clone(),
                    ),
                )?;
                Ok(oath_core::event::EditorAttachment {
                    artifact_id: stored.id,
                    uri: attachment.uri,
                    media_type,
                })
            })
            .collect::<RuntimeResult<Vec<_>>>()?;
        Ok((shown, files))
    }

    /// Store, revoke or keep the root's host grants so they match this host's
    /// configuration, and return them (`crate::grants`).
    fn root_grants(&self, identity: &SessionIdentity) -> RuntimeResult<Vec<CapabilityGrant>> {
        crate::grants::reconcile(
            &self.db,
            &self.writer,
            crate::grants::RootIdentity {
                session_id: identity.session_id,
                principal_id: identity.principal_id,
                agent_id: identity.agent_id,
                workspace_id: identity.workspace_id,
            },
            &self.config.held.now().granted,
            self.clock.now(),
        )
    }

    /// Resolve a session's durable identities.
    /// The session's, and its person's: a change set one of `session_id`'s
    /// agents made, asked about by the principal whose session it is.
    fn persons_changeset(
        &self,
        by: PrincipalId,
        session_id: SessionId,
        changeset_id: oath_core::ids::ChangeSetId,
    ) -> RuntimeResult<()> {
        let session = session_repo::get(&self.db.reader()?, session_id)?
            .ok_or(RuntimeError::SessionNotFound(session_id))?;
        if session.principal_id != by {
            return Err(RuntimeError::Refused(
                "the session is another principal's".to_owned(),
            ));
        }
        let artifacts: &dyn ArtifactStore = self.artifacts.as_ref();
        if crate::inspect::changeset(&self.db, artifacts, session_id, changeset_id)?.is_none() {
            return Err(RuntimeError::Refused(format!(
                "no change set {changeset_id} in this session"
            )));
        }
        Ok(())
    }

    /// Whether a person's publish of `changeset_id` would wait now for its
    /// folder: a scan of a turn's span holds the folder's publish lock as long
    /// as it walks, at most its bound, as a restore and another publish do, so
    /// a client says so before the publish waits behind it. Only what a person
    /// is told; the publish waits on the lock itself whatever this says.
    /// `false` for a change set that is not the person's in the session, which
    /// the publish refuses with its reason.
    ///
    /// # Errors
    ///
    /// The store's error, and the lock's file that cannot be opened.
    pub fn publish_would_wait(
        &self,
        by: PrincipalId,
        session_id: SessionId,
        changeset_id: oath_core::ids::ChangeSetId,
    ) -> RuntimeResult<bool> {
        let Some(workspaces) = self.workspaces.as_ref() else {
            return Ok(false);
        };
        if self
            .persons_changeset(by, session_id, changeset_id)
            .is_err()
        {
            return Ok(false);
        }
        let Ok(changeset) = workspaces.changeset(changeset_id) else {
            return Ok(false);
        };
        workspaces
            .target_held(changeset.target_workspace_id)
            .map_err(|error| RuntimeError::Refused(error.to_string()))
    }

    /// A person's publish.
    ///
    /// The person's act is recorded the way an approval is: a question about
    /// the publish, raised over the session's root, answered once by the
    /// person, whose answer mints the one-use grant the publish spends, so it
    /// is journaled through the broker like an agent's. A policy `DENY` is
    /// read first and refuses before anything is recorded; a standing grant
    /// that answers instead leaves the person's grant unspent, and it is
    /// revoked. The checks that the change set is verified for the workspace
    /// as it is now run before anything is asked and again at the write.
    fn publish_as_person(
        &self,
        by: PrincipalId,
        session_id: SessionId,
        changeset_id: oath_core::ids::ChangeSetId,
    ) -> RuntimeResult<ChangesetPublication> {
        use oath_core::capability::{ApprovalResolution, ApprovalRisk, ResourceScope};
        use oath_core::operation::{Operation, OperationStatus, RecoveryStrategy};
        use oath_execution::isolation::{PublishOutcome, WorkspaceError};
        self.persons_changeset(by, session_id, changeset_id)?;
        let workspaces = self.workspaces.as_ref().ok_or_else(|| {
            RuntimeError::Configuration("this host makes no change sets".to_owned())
        })?;
        let refused = |error: WorkspaceError| match error {
            WorkspaceError::Refused { reason } => RuntimeError::Refused(reason),
            other => RuntimeError::Refused(other.to_string()),
        };
        workspaces.check_verified(changeset_id).map_err(refused)?;
        let identity = self.identity(session_id)?;
        let target = workspaces
            .changeset(changeset_id)
            .map_err(refused)?
            .target_workspace_id;
        if target != identity.workspace_id {
            return Err(RuntimeError::Refused(format!(
                "change set {changeset_id} is for another workspace than this session's"
            )));
        }
        let task_id = session_repo::get(&self.db.reader()?, session_id)?
            .and_then(|session| session.current_task_id)
            .ok_or(RuntimeError::SessionNotFound(session_id))?;
        let broker = crate::required_checks::policy_broker(
            &self.db,
            &self.writer,
            &self.clock,
            &self.config.held.checks(),
        );
        let capability: oath_core::capability::Capability = "workspace.publish"
            .parse()
            .expect("workspace.publish is a valid capability");
        let mut request = oath_execution::CapabilityRequest {
            principal_id: by,
            agent_id: identity.agent_id,
            task_id,
            session_id: Some(session_id),
            workspace_id: Some(target),
            capability: capability.clone(),
            resource_scope: ResourceScope::Workspace {
                workspace_id: target,
            },
            operation: None,
            process: None,
            launching: None,
            // The person's own act, which answers the evidence rule itself.
            publishing: Some(oath_execution::Publication::by_person(changeset_id)),
        };
        if let oath_execution::PolicyVerdict::Deny { rule_id } = broker.policy_verdict(&request)? {
            return Err(RuntimeError::Refused(format!(
                "publishing into this workspace is denied by policy rule {rule_id}"
            )));
        }

        // The person's act, recorded as an answered question.
        let desk = oath_execution::ApprovalDesk::new(
            Arc::clone(&self.db),
            Arc::clone(&self.writer),
            Arc::clone(&self.clock),
        )
        .with_artifacts(Arc::clone(&self.artifacts))
        .with_required_checks(self.config.held.checks().shared());
        let asked = desk
            .raise(
                &request,
                None,
                format!("the person publishes change set {changeset_id} from a client"),
                ApprovalRisk::Unknown,
            )
            .map_err(|e| RuntimeError::Refused(e.to_string()))?;
        let oath_execution::ApprovalOutcome::Granted { grant } = desk
            .resolve(asked.id, ApprovalResolution::AllowedOnce, by)
            .map_err(|e| RuntimeError::Refused(e.to_string()))?
        else {
            return Err(RuntimeError::Refused(
                "the person's answer minted no grant".to_owned(),
            ));
        };
        let answered = oath_store::EventStore::read(
            &self.events,
            &oath_store::EventQuery::for_stream(StreamRef::task(task_id)),
        )?
        .into_iter()
        .rev()
        .find(|e| {
            matches!(&e.payload,
                DomainEvent::ApprovalGranted(g) if g.approval_id == asked.id)
        })
        .map(|e| e.id)
        .ok_or_else(|| RuntimeError::Refused("the person's answer was not recorded".to_owned()))?;

        let operation_id: oath_core::ids::OperationId = self.writer.ids().next();
        let binding = oath_execution::OperationBinding {
            operation_id,
            requested_by: answered,
        };
        request.operation = Some(binding);
        let context = oath_execution::CapabilityContext {
            principal_id: by,
            agent_id: identity.agent_id,
            task_id,
            session_id,
            workspace_id: target,
            operation: Some(binding),
        };
        let authorization = match workspaces.authorize_publication(
            &broker,
            &context,
            oath_execution::Publication::by_person(changeset_id),
        ) {
            Ok(authorization) => authorization,
            Err(error) => {
                self.revoke_unspent(&grant, &request)?;
                return Err(RuntimeError::Refused(error.to_string()));
            }
        };
        if !authorization.grant_ids().contains(&grant.id) {
            self.revoke_unspent(&grant, &request)?;
        }
        let now = self.clock.now();
        let attributed = |payload: DomainEvent, cause: oath_core::ids::EventId| {
            NewEvent::builder(
                StreamRef::operation(operation_id),
                self.clock.now(),
                payload,
            )
            .principal(by)
            .session(session_id)
            .task(task_id)
            .agent(identity.agent_id)
            .workspace(target)
            .caused_by(cause)
            .build()
        };
        let authorized = self
            .writer
            .commit(
                attributed(
                    DomainEvent::OperationAuthorized(oath_core::event::OperationAuthorized {
                        operation_id,
                        capabilities: authorization.capabilities(),
                        grant_ids: authorization.grant_ids(),
                    }),
                    answered,
                ),
                vec![StateMutation::InsertOperation(Box::new(Operation {
                    id: operation_id,
                    kind: "changeset.publish".to_owned(),
                    principal_id: by,
                    agent_id: Some(identity.agent_id),
                    task_id: Some(task_id),
                    status: OperationStatus::Authorized,
                    idempotency_key: None,
                    recovery_strategy: RecoveryStrategy::JournalReconcile,
                    input_ref: None,
                    output_ref: None,
                    requested_at: now,
                    started_at: None,
                    finished_at: None,
                    error: None,
                    dispatched_at: None,
                    resolution: None,
                    resolved_by: None,
                    resolved_at: None,
                }))],
            )?
            .id;
        // Started, then dispatched in a commit of its own before its journal
        // opens, so a host that stops before then leaves it `CANCELLED` and
        // one that stops after leaves the journal to settle it.
        let started = self
            .writer
            .commit(
                attributed(
                    DomainEvent::OperationStarted(oath_core::event::OperationStarted {
                        operation_id,
                        kind: "changeset.publish".to_owned(),
                        recovery_strategy: RecoveryStrategy::JournalReconcile,
                    }),
                    authorized,
                ),
                vec![StateMutation::SetOperationStatus {
                    operation_id,
                    status: OperationStatus::Started,
                    error: None,
                }],
            )?
            .id;
        // The person's answer, held for this operation, is spent with its
        // dispatch.
        let dispatched = crate::grants::commit_with_held(
            &self.writer,
            attributed(
                DomainEvent::OperationDispatched(oath_core::event::OperationDispatched {
                    operation_id,
                    files: Vec::new(),
                }),
                started,
            ),
            vec![StateMutation::DispatchOperation { operation_id }],
            operation_id,
            crate::grants::Held::Spent,
            self.clock.now(),
            |builder| {
                builder
                    .principal(by)
                    .session(session_id)
                    .task(task_id)
                    .agent(identity.agent_id)
                    .workspace(target)
            },
        )?
        .id;
        let outcome = workspaces.publish_verified(
            authorization,
            changeset_id,
            dispatched,
            oath_execution::Publication::by_person(changeset_id),
        );
        let (ended, publication) = match outcome {
            Ok(PublishOutcome::Published) => (
                DomainEvent::OperationCompleted(oath_core::event::OperationCompleted {
                    operation_id,
                    observation: oath_core::event::ContentRef::inline(format!(
                        "published change set {changeset_id}"
                    ))
                    .map_err(|e| RuntimeError::Refused(e.to_string()))?,
                    sources: Vec::new(),
                    evidence_authority: None,
                }),
                Ok(ChangesetPublication::Published),
            ),
            Ok(PublishOutcome::Conflicted { paths }) => (
                DomainEvent::OperationCompleted(oath_core::event::OperationCompleted {
                    operation_id,
                    observation: oath_core::event::ContentRef::inline(format!(
                        "change set {changeset_id} conflicted at {} path(s)",
                        paths.len()
                    ))
                    .map_err(|e| RuntimeError::Refused(e.to_string()))?,
                    sources: Vec::new(),
                    evidence_authority: None,
                }),
                Ok(ChangesetPublication::Conflicted(paths)),
            ),
            Ok(PublishOutcome::Interrupted) => (
                DomainEvent::OperationUnknown(oath_core::event::OperationUnknown {
                    operation_id,
                    reason: "the publish was interrupted".to_owned(),
                }),
                Err(RuntimeError::Refused(
                    "the publish was interrupted".to_owned(),
                )),
            ),
            Err(error) => {
                let said = match &error {
                    WorkspaceError::Refused { reason } => reason.clone(),
                    other => other.to_string(),
                };
                (
                    DomainEvent::OperationFailed(oath_core::event::OperationFailed {
                        operation_id,
                        status: OperationStatus::Failed,
                        error: said.chars().take(MAX_RECORDED_REASON_CHARS).collect(),
                    }),
                    Err(RuntimeError::Refused(said)),
                )
            }
        };
        let status = match &ended {
            DomainEvent::OperationCompleted(_) => OperationStatus::Completed,
            DomainEvent::OperationUnknown(_) => OperationStatus::Unknown,
            DomainEvent::OperationFailed(failed) => failed.status,
            _ => OperationStatus::Failed,
        };
        let error = match &ended {
            DomainEvent::OperationFailed(failed) => Some(failed.error.clone()),
            DomainEvent::OperationUnknown(unknown) => Some(unknown.reason.clone()),
            _ => None,
        };
        self.writer.commit(
            attributed(ended, dispatched),
            vec![StateMutation::SetOperationStatus {
                operation_id,
                status,
                error,
            }],
        )?;
        publication
    }

    /// Revoke the grant a person's answer minted when nothing spent it, so
    /// no one-use grant to publish is left behind for the root to find.
    fn revoke_unspent(
        &self,
        grant: &oath_core::capability::CapabilityGrant,
        request: &oath_execution::CapabilityRequest,
    ) -> RuntimeResult<()> {
        let stored = oath_store::repository::grant::get(&self.db.reader()?, grant.id)?;
        if stored.is_some_and(|g| g.status == oath_core::capability::GrantStatus::Active) {
            self.writer.commit(
                NewEvent::builder(
                    StreamRef::capability(grant.id),
                    self.clock.now(),
                    DomainEvent::CapabilityGrantRevoked(oath_core::event::CapabilityGrantRevoked {
                        grant_id: grant.id,
                        reason: "the person's publish was answered another way".to_owned(),
                    }),
                )
                .principal(request.principal_id)
                .agent(request.agent_id)
                .task(request.task_id)
                .build(),
                vec![StateMutation::RevokeCapabilityGrant { grant_id: grant.id }],
            )?;
        }
        Ok(())
    }

    fn identity(&self, session_id: SessionId) -> RuntimeResult<SessionIdentity> {
        let reader = self.db.reader()?;
        let session = session_repo::get(&reader, session_id)?
            .ok_or(RuntimeError::SessionNotFound(session_id))?;
        let agent_id = session
            .root_agent_id
            .ok_or(RuntimeError::SessionNotFound(session_id))?;
        let agent = agent_repo::get_agent(&reader, agent_id)?
            .ok_or(RuntimeError::SessionNotFound(session_id))?;
        Ok(SessionIdentity {
            session_id,
            principal_id: agent.principal_id,
            agent_id,
            // The directory's root, recorded on the agent when the session was
            // made. Sessions made before roots existed name a workspace minted
            // for them alone, which is kept as it was.
            workspace_id: agent.workspace_id.ok_or_else(|| {
                RuntimeError::Configuration(format!("agent {agent_id} has no workspace"))
            })?,
        })
    }

    /// The tool catalogue one session's agent may use.
    ///
    /// Its grants are stored, and brought into line with the host's
    /// configuration here, as each turn starts; the broker reads them from the
    /// store, so it is given none to hold.
    fn catalog_for(&self, identity: &SessionIdentity) -> RuntimeResult<ToolCatalog> {
        self.root_grants(identity)?;
        // The folder the session works in, opened in this process if it was
        // not yet.
        let root = self.roots.get(identity.workspace_id)?;
        // Its root's extensions, and the servers its own editor offered,
        // which no other session meets.
        let extensions = root
            .extensions
            .as_ref()
            .map(|extensions| extensions.for_session(identity.session_id));
        let catalog = self.catalog_rooted(
            root.root.clone(),
            true,
            Shares::Agents(self.loopbacks.of(identity.session_id, identity.agent_id)),
            extensions.as_ref(),
            root.classified.clone(),
        );
        // The root alone gives tasks to agent programs, where this host runs
        // them.
        let catalog = if self.runs_programs() {
            catalog.with_programs(
                Arc::new(
                    oath_execution::capability::integration::BrokeredIntegration::new(Arc::new(
                        crate::required_checks::policy_broker(
                            &self.db,
                            &self.writer,
                            &self.clock,
                            &self.config.held.checks(),
                        ),
                    )),
                ),
                self.clone(),
            )
        } else {
            catalog
        };
        // The root agent meets the host's extensions whole; a child, only what
        // its delegation hands it. The root alone authorizes a local server's
        // or a skill's declared network and secrets at its launch.
        Ok(match &extensions {
            Some(extensions) => catalog.with_extensions(
                Arc::new(
                    oath_execution::capability::integration::BrokeredIntegration::new(Arc::new(
                        crate::required_checks::policy_broker(
                            &self.db,
                            &self.writer,
                            &self.clock,
                            &self.config.held.checks(),
                        ),
                    ))
                    .with_launches(self.process_secrets(), Arc::clone(&self.supervisor)),
                ),
                extensions.clone(),
            ),
            None => catalog,
        })
    }

    /// The ledger reader this runtime uses.
    #[must_use]
    pub const fn events(&self) -> &SqliteEventStore {
        &self.events
    }

    /// The estimator a demand is planned with, before a route exists: the
    /// most conservative of the deployments that serve an agent's turn, a
    /// verifier's included.
    /// Final compilation estimates with the selected deployment's own.
    fn estimator(router: &Router) -> ConservativeEstimator {
        ConservativeEstimator::serving(
            router,
            &[
                WorkloadClass::AgentForeground,
                WorkloadClass::AgentSubtask,
                WorkloadClass::Verification,
            ],
        )
    }
}

#[async_trait::async_trait]
impl SessionRuntime for InProcessSessionRuntime {
    async fn say(
        &self,
        by: PrincipalId,
        session_id: SessionId,
        words: &str,
        attachments: Vec<crate::editor::Attachment>,
        invoked: Option<crate::integration_prompts::PromptRequest>,
        now: bool,
    ) -> RuntimeResult<Said> {
        self.said(by, session_id, words, attachments, invoked, now)
            .await
    }

    fn take_back(
        &self,
        by: PrincipalId,
        session_id: SessionId,
        at: oath_core::event::GlobalSeq,
    ) -> RuntimeResult<Option<oath_core::ids::TurnId>> {
        self.taken_back(by, session_id, at)
    }

    async fn answer_the_rest(
        &self,
        session_id: SessionId,
        cancellation: Cancellation,
    ) -> RuntimeResult<Option<TurnOutcome>> {
        self.answer_left(session_id, &cancellation, None).await
    }

    async fn give_file(
        &self,
        by: PrincipalId,
        session_id: Option<SessionId>,
        giving: crate::given::Giving,
    ) -> RuntimeResult<crate::given::Given> {
        let Some(session_id) = session_id else {
            return crate::given::look(self.files.as_deref(), None, giving)
                .await
                .map(|seen| match seen {
                    Ok(seen) => seen.unheld(),
                    Err(needs) => needs,
                });
        };
        let identity = self.identity(session_id)?;
        if identity.principal_id != by {
            return Err(RuntimeError::Refused(
                "a file is given by the session's person alone".to_owned(),
            ));
        }
        let root = self.roots.get(identity.workspace_id)?;
        let rules = self
            .roots
            .directories()
            .classified(identity.workspace_id)
            .secrets()
            .rules();
        let mut given = crate::given::take(
            self.files.as_deref(),
            crate::given::Keeps {
                artifacts: &self.artifacts,
                floor: &self.config.disk_floor,
                database: self.writer.database().path(),
            },
            Some((root.root.path(), &rules)),
            giving,
        )
        .await?;
        if let crate::given::Given::Held { file, digest, .. } = &mut given {
            *file = self.given.hold(session_id, file.clone(), digest);
        }
        Ok(given)
    }

    async fn create_session_in(
        &self,
        principal_id: Option<PrincipalId>,
        task: InitialTask,
        workspace: Option<std::path::PathBuf>,
    ) -> RuntimeResult<SessionId> {
        // A schema that is not usable Draft 2020-12 is the caller's fault, and
        // is refused here rather than discovered at the first answer, where it
        // would look like the model's.
        if let Some(schema) = &task.result_schema {
            JsonSchemaValidator::new()
                .check_schema(schema)
                .map_err(|error| RuntimeError::Configuration(error.to_string()))?;
        }
        // The reusable records this reads — the local principal and the root
        // profile — are resolved on a reader and inserted by the writer, so two
        // creations racing on a fresh database can both decide to insert one.
        // The commit is atomic, so the loser wrote nothing at all and its retry
        // finds what the winner made. Retrying is what keeps this correct across
        // *processes* too, where a lock in this one would not (the embedded
        // path).
        let workspace = workspace.as_deref();
        match self
            .try_create_session(principal_id, &task, workspace)
            .await
        {
            Err(RuntimeError::Store(oath_store::StoreError::AlreadyExists { .. })) => {
                self.try_create_session(principal_id, &task, workspace)
                    .await
            }
            outcome => outcome,
        }
    }
    async fn prompt(
        &self,
        session_id: SessionId,
        instruction: &str,
        cancellation: Cancellation,
    ) -> RuntimeResult<TurnOutcome> {
        // In process, the message is the person's: the host is their process.
        self.prompt_reading(
            session_id,
            instruction,
            Vec::new(),
            cancellation,
            true,
            None,
            Declared::said(self.config.intent),
        )
        .await
    }

    async fn prompt_from(
        &self,
        session_id: SessionId,
        instruction: &str,
        attachments: Vec<crate::editor::Attachment>,
        cancellation: Cancellation,
        sender: Option<PrincipalId>,
    ) -> RuntimeResult<TurnOutcome> {
        let from_person = sender.is_some_and(|by| {
            self.identity(session_id)
                .is_ok_and(|i| i.principal_id == by)
        });
        self.prompt_reading(
            session_id,
            instruction,
            attachments,
            cancellation,
            from_person,
            None,
            Declared::said(self.config.intent),
        )
        .await
    }

    async fn prompt_invoking(
        &self,
        session_id: SessionId,
        instruction: &str,
        invoked: crate::integration_prompts::PromptRequest,
        cancellation: Cancellation,
        sender: Option<PrincipalId>,
    ) -> RuntimeResult<TurnOutcome> {
        let from_person = sender.is_some_and(|by| {
            self.identity(session_id)
                .is_ok_and(|i| i.principal_id == by)
        });
        self.prompt_reading(
            session_id,
            instruction,
            Vec::new(),
            cancellation,
            from_person,
            Some(invoked),
            Declared::said(self.config.intent),
        )
        .await
    }

    async fn prompt_declaring(
        &self,
        session_id: SessionId,
        instruction: &str,
        attachments: Vec<crate::editor::Attachment>,
        invoked: Option<crate::integration_prompts::PromptRequest>,
        intent: Option<TurnIntent>,
        cancellation: Cancellation,
        sender: Option<PrincipalId>,
    ) -> RuntimeResult<TurnOutcome> {
        let from_person = sender.is_some_and(|by| {
            self.identity(session_id)
                .is_ok_and(|i| i.principal_id == by)
        });
        if invoked.is_some() && !attachments.is_empty() {
            return Err(RuntimeError::Refused(
                "a prompt that invokes an MCP prompt carries no attachment".to_owned(),
            ));
        }
        self.prompt_reading(
            session_id,
            instruction,
            attachments,
            cancellation,
            from_person,
            invoked,
            Declared::of(intent),
        )
        .await
    }

    async fn resume_declaring(
        &self,
        by: Option<PrincipalId>,
        session_id: SessionId,
        intent: Option<TurnIntent>,
        cancellation: Cancellation,
    ) -> RuntimeResult<Option<TurnOutcome>> {
        match by {
            Some(by) => {
                self.resume_by(by, session_id, Declared::of(intent), cancellation)
                    .await
            }
            None => self
                .resume_with(session_id, cancellation, None)
                .await
                .map(Some),
        }
    }

    async fn resume(
        &self,
        session_id: SessionId,
        cancellation: Cancellation,
    ) -> RuntimeResult<TurnOutcome> {
        self.resume_with(session_id, cancellation, None).await
    }

    async fn resume_as(
        &self,
        by: PrincipalId,
        session_id: SessionId,
        cancellation: Cancellation,
    ) -> RuntimeResult<Option<TurnOutcome>> {
        self.resume_by(
            by,
            session_id,
            Declared::said(self.config.intent),
            cancellation,
        )
        .await
    }

    fn pause(&self, by: PrincipalId, session_id: SessionId) -> RuntimeResult<()> {
        self.pause_session(by, session_id)
    }

    async fn restart_kernel(
        &self,
        by: PrincipalId,
        session_id: SessionId,
        clean: bool,
    ) -> RuntimeResult<crate::kernels::KernelRestarted> {
        Self::restart_kernel(self, by, session_id, clean).await
    }

    async fn end_idle_kernels(&self) -> usize {
        match &self.python {
            Some(python) => python.end_idle().await,
            None => 0,
        }
    }

    fn held(&self) -> &crate::held::Held {
        &self.config.held
    }

    fn take_files(&self) -> RuntimeResult<Vec<String>> {
        self.take_up_files()
    }

    fn let_go_of_made(&self) -> RuntimeResult<()> {
        self.proposals()
            .map_or(Ok(()), |proposals| proposals.let_go_of_made())
    }

    fn setting_proposals(
        &self,
        session: Option<SessionId>,
        waiting: bool,
    ) -> RuntimeResult<Vec<oath_core::setting::SettingProposal>> {
        self.own_proposals()?.list(session, waiting)
    }

    fn look_at_proposal(
        &self,
        by: PrincipalId,
        number: u32,
    ) -> RuntimeResult<crate::proposals::Looked> {
        self.own_proposals()?.look(by, number)
    }

    fn apply_proposal(
        &self,
        by: PrincipalId,
        number: u32,
        shown: &str,
        act: oath_core::setting::SettingAct,
        via: Option<String>,
    ) -> RuntimeResult<proposals::Settled> {
        self.apply_proposed(by, number, shown, act, via)
    }

    fn refuse_proposal(&self, number: u32) -> RuntimeResult<()> {
        self.refuse_proposed(number)
    }

    fn look_at_undoing(&self, number: u32) -> RuntimeResult<proposals::Undoing> {
        self.undoing_of(number)
    }

    async fn check_proposal(
        &self,
        by: PrincipalId,
        number: u32,
    ) -> RuntimeResult<Vec<proposals::Checked>> {
        self.check_proposed(by, number).await
    }

    fn undo_proposal(
        &self,
        by: PrincipalId,
        number: u32,
        shown: &str,
        via: Option<String>,
    ) -> RuntimeResult<proposals::Settled> {
        self.undo_proposed(by, number, shown, via)
    }

    fn idle_kernel_look(&self) -> Option<std::time::Duration> {
        self.python
            .as_ref()
            .map(|python| python.bounds().look_every())
    }

    async fn archive(
        &self,
        by: PrincipalId,
        session_id: SessionId,
        cancellation: Cancellation,
    ) -> RuntimeResult<Archived> {
        self.archive_session(by, session_id, &cancellation).await
    }

    fn unarchive(&self, by: PrincipalId, session_id: SessionId) -> RuntimeResult<SessionStatus> {
        self.unarchive_session(by, session_id)
    }

    fn fork(&self, by: PrincipalId, session_id: SessionId) -> RuntimeResult<Forked> {
        self.fork_session(by, session_id)
    }

    async fn delete(
        &self,
        by: PrincipalId,
        session_id: SessionId,
        confirmed: bool,
        cancellation: Cancellation,
    ) -> RuntimeResult<Deleted> {
        self.delete_session(by, session_id, confirmed, &cancellation)
            .await
    }

    fn restore_listing(
        &self,
        by: PrincipalId,
        session_id: SessionId,
    ) -> RuntimeResult<RestoreListing> {
        Self::restore_listing(self, by, session_id)
    }

    fn plan_restore(
        &self,
        by: PrincipalId,
        session_id: SessionId,
        ask: &RestoreAsk,
    ) -> RuntimeResult<oath_core::restore::RestorePlan> {
        Self::plan_restore(self, by, session_id, ask)
    }

    fn root_turn_ended(&self, by: PrincipalId, session_id: SessionId) -> bool {
        self.ended_root_turn(by, session_id).is_some()
    }

    async fn restore(
        &self,
        by: PrincipalId,
        session_id: SessionId,
        ask: &RestoreAsk,
        plan_digest: &oath_core::artifact::ContentDigest,
    ) -> RuntimeResult<RestoreMade> {
        Self::restore(self, by, session_id, ask, plan_digest).await
    }

    fn publish_would_wait(
        &self,
        by: PrincipalId,
        session_id: SessionId,
        changeset_id: oath_core::ids::ChangeSetId,
    ) -> RuntimeResult<bool> {
        Self::publish_would_wait(self, by, session_id, changeset_id)
    }

    fn answer_question(
        &self,
        by: PrincipalId,
        question_id: oath_core::ids::PersonQuestionId,
        answer: &str,
    ) -> RuntimeResult<AnsweredQuestion> {
        Self::answer_question(self, by, question_id, answer)
    }

    fn answer_question_giving(
        &self,
        by: PrincipalId,
        question_id: oath_core::ids::PersonQuestionId,
        answer: &str,
        attachments: Vec<crate::editor::Attachment>,
    ) -> RuntimeResult<AnsweredQuestion> {
        Self::answer_question_giving(self, by, question_id, answer, attachments)
    }

    fn decline_question(
        &self,
        by: PrincipalId,
        question_id: oath_core::ids::PersonQuestionId,
    ) -> RuntimeResult<AnsweredQuestion> {
        Self::decline_question(self, by, question_id)
    }

    fn process_endings(
        &self,
    ) -> Option<tokio::sync::broadcast::Receiver<oath_execution::background::ProcessEnding>> {
        Some(Self::process_endings(self))
    }

    fn default_reasoning(&self) -> Option<oath_core::inference::ReasoningIntensity> {
        self.config.held.now().reasoning
    }

    fn models_take(&self) -> Vec<crate::models::ModelTakes> {
        crate::models::takes(&self.models.now().router)
    }

    fn agents_access(&self, again: bool) -> crate::models::AgentsAccess {
        let models = self.models.now();
        if again {
            models.router.health().signed_in_again();
        }
        crate::models::agents_access(&models.router, self.clock.now())
    }

    fn pending_sign_ins(&self, session_id: SessionId) -> RuntimeResult<Vec<PendingSignIn>> {
        Self::pending_sign_ins(self, session_id)
    }

    fn untrusted_instructions(&self, session_id: SessionId) -> RuntimeResult<Vec<String>> {
        let Some(root) =
            oath_store::repository::workspace::of_session(&self.db.reader()?, session_id)?
        else {
            return Ok(Vec::new());
        };
        crate::instructions::untrusted_at_root(
            &self.db,
            self.clock.as_ref(),
            &root,
            &self.config.held.now().instruction_names,
        )
    }

    fn signed_in_sessions(
        &self,
        integration_id: Option<oath_core::ids::ExtensionId>,
    ) -> RuntimeResult<Vec<SessionId>> {
        Self::signed_in_sessions(self, integration_id)
    }

    fn decline_sign_in(
        &self,
        by: PrincipalId,
        integration_id: oath_core::ids::ExtensionId,
        session_id: Option<SessionId>,
    ) -> RuntimeResult<DeclinedSignIn> {
        Self::decline_sign_in(self, by, integration_id, session_id)
    }

    async fn start_sign_in(
        &self,
        by: PrincipalId,
        integration_id: oath_core::ids::ExtensionId,
    ) -> RuntimeResult<crate::client_sign_in::StartedSignIn> {
        let host = self
            .extensions
            .as_ref()
            .ok_or_else(|| RuntimeError::Refused("this host reads no integrations".to_owned()))?;
        self.client_sign_ins
            .start(host, Arc::clone(&self.clock), by, integration_id)
            .await
    }

    fn waits_on_process(
        &self,
        session_id: SessionId,
        process_id: oath_core::ids::ProcessId,
    ) -> RuntimeResult<bool> {
        let Some(turn) = self.waiting_turn(session_id)? else {
            return Ok(false);
        };
        Ok(self
            .last_wait(&turn)?
            .is_some_and(|wait| wait.process_ids.contains(&process_id)))
    }

    async fn cancel_waiting(&self, session_id: SessionId) -> RuntimeResult<Option<TurnOutcome>> {
        let identity = self.identity(session_id)?;
        // Its children first, so the turn that waits on them ends last: each
        // ends `CANCELLED`, with its result; and so do the remote tasks it
        // follows, each asked to cancel.
        self.cancel_children(&identity)?;
        self.cancel_remote_tasks(session_id).await?;
        self.stop_programs_at_work(session_id, "its delegator's turn was cancelled")
            .await?;
        let Some(turn) = self.waiting_turn(session_id)? else {
            return Ok(None);
        };
        let ended = self.end_waiting_turn(&identity, &turn)?;
        self.check_protected_paths(session_id).await;
        // The root's turn has ended.
        self.checkpoint_quiescent(session_id);
        Ok(Some(ended))
    }

    fn expire_lapsed_approvals(&self) -> RuntimeResult<Vec<oath_core::ids::ApprovalRequestId>> {
        self.approval_desk()
            .expire_lapsed(&DeferredCause::none())
            .map_err(|error| match error {
                oath_execution::ApprovalError::Store(error) => RuntimeError::Store(error),
                other => RuntimeError::Refused(other.to_string()),
            })
    }

    async fn publish_changeset(
        &self,
        by: PrincipalId,
        session_id: SessionId,
        changeset_id: oath_core::ids::ChangeSetId,
    ) -> RuntimeResult<ChangesetPublication> {
        self.publish_as_person(by, session_id, changeset_id)
    }

    async fn reject_changeset(
        &self,
        by: PrincipalId,
        session_id: SessionId,
        changeset_id: oath_core::ids::ChangeSetId,
        reason: &str,
    ) -> RuntimeResult<()> {
        self.persons_changeset(by, session_id, changeset_id)?;
        let workspaces = self.workspaces.as_ref().ok_or_else(|| {
            RuntimeError::Configuration("this host makes no change sets".to_owned())
        })?;
        let changeset = workspaces
            .changeset(changeset_id)
            .map_err(|e| RuntimeError::Refused(e.to_string()))?;
        if !matches!(
            changeset.status,
            oath_core::workspace::ChangeSetStatus::Created
                | oath_core::workspace::ChangeSetStatus::Reviewed
        ) {
            return Err(RuntimeError::Refused(
                "only a change set that is CREATED or REVIEWED is rejected".to_owned(),
            ));
        }
        let by_attribution = oath_execution::isolation::Attribution {
            principal_id: by,
            session_id: Some(session_id),
            task_id: None,
            agent_id: None,
        };
        let reason: String = reason.chars().take(MAX_RECORDED_REASON_CHARS).collect();
        workspaces
            .reject(changeset_id, &reason, &by_attribution)
            .map_err(|e| RuntimeError::Refused(e.to_string()))
    }

    async fn cancel_agent(
        &self,
        by: PrincipalId,
        session_id: SessionId,
        agent_id: AgentId,
    ) -> RuntimeResult<AgentCancellation> {
        let reader = self.db.reader()?;
        let session = session_repo::get(&reader, session_id)?
            .ok_or(RuntimeError::SessionNotFound(session_id))?;
        if session.principal_id != by {
            return Err(RuntimeError::Refused(
                "the session is another principal's".to_owned(),
            ));
        }
        let agent = agent_repo::get_agent(&reader, agent_id)?
            .filter(|agent| agent.session_id == session_id)
            .ok_or_else(|| RuntimeError::Refused(format!("no agent {agent_id} in this session")))?;
        if agent.lineage.depth == 0 {
            return Err(RuntimeError::Refused(
                "the root agent ends with its session: cancel the session's turn, or close it"
                    .to_owned(),
            ));
        }
        if let Some(result) = agent_repo::result_for_agent(&reader, agent_id)? {
            return Ok(AgentCancellation::AlreadyEnded(result.status));
        }
        let waiting = session_repo::list_turns(&reader, session_id)?
            .into_iter()
            .rfind(|turn| turn.agent_id == Some(agent_id) && turn.status == TurnStatus::Waiting);
        drop(reader);
        // Held while it is ended, so a child that `advance` is about to run
        // is either entered here, and asked to stop, or ended first, and
        // then not run (`run_child` reads it again once entered).
        let registry = self
            .running_children
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(asked) = registry.get(&agent_id) {
            asked.cancel();
            return Ok(AgentCancellation::Cancelling);
        }
        let agent = agent_repo::get_agent(&self.db.reader()?, agent_id)?
            .ok_or_else(|| RuntimeError::Refused(format!("no agent {agent_id} in this session")))?;
        if let Some(result) = agent_repo::result_for_agent(&self.db.reader()?, agent_id)? {
            return Ok(AgentCancellation::AlreadyEnded(result.status));
        }
        match waiting {
            Some(turn) => {
                let identity = self.identity(session_id)?;
                self.end_waiting_turn(&identity, &turn)?;
            }
            None if agent.status == AgentStatus::Admitted => {}
            None => {
                return Err(RuntimeError::Refused(format!(
                    "agent {agent_id} is running in another host, which alone can stop it"
                )));
            }
        }
        let host = self.agent_host().ok_or_else(|| {
            RuntimeError::Configuration("this host makes no views, so runs no children".to_owned())
        })?;
        let result = host.end_child(agent_id, crate::agents::ChildEnd::Cancelled, None)?;
        Ok(AgentCancellation::Cancelled(result.status))
    }

    fn continuable_sessions(&self) -> RuntimeResult<Vec<SessionId>> {
        let reader = self.db.reader()?;
        let mut sessions: Vec<SessionId> =
            session_repo::list_turns_with_status(&reader, TurnStatus::Failed)?
                .into_iter()
                .map(|turn| turn.session_id)
                .collect();
        drop(reader);
        sessions.sort();
        sessions.dedup();
        let mut out = Vec::new();
        for session_id in sessions {
            let Some(interruption) = self.interruption(session_id)? else {
                continue;
            };
            match interruption.continuation(self.started_at) {
                crate::interruption::Continuation::ByItself => out.push(session_id),
                crate::interruption::Continuation::Held {
                    reason,
                    down_seconds,
                } => self.hold(
                    session_id,
                    interruption.held(reason, down_seconds),
                    interruption.ended_by,
                )?,
            }
        }
        Ok(out)
    }

    fn resumable_sessions(&self) -> RuntimeResult<Vec<SessionId>> {
        let reader = self.db.reader()?;
        let mut out = Vec::new();
        for turn in session_repo::list_turns_with_status(&reader, TurnStatus::Waiting)? {
            if out.contains(&turn.session_id) {
                continue;
            }
            // A paused or archived session is never resumed by its host.
            if session_repo::get(&reader, turn.session_id)?
                .is_none_or(|session| session.status != SessionStatus::Active)
            {
                continue;
            }
            // A session waits through its root's latest turn; a child's
            // waiting turn is reached through it, since resuming a session
            // moves every turn whose wait is over.
            if self.waiting_turn(turn.session_id)?.is_none()
                && !self.child_waits_on_an_interrupted_root(turn.session_id)?
            {
                continue;
            }
            // Nor one whose root's turn waits for its person's answer or for
            // processes none of which has ended: what it waits for has not
            // come. One whose process ended, or was recorded `LOST` by this
            // host's recovery, is resumed.
            if let Some(root_turn) = self.waiting_turn(turn.session_id)?
                && self.waits_for_what_has_not_come(&root_turn)?
            {
                continue;
            }
            let waiting = oath_store::repository::approval::list_pending_for_session(
                &reader,
                turn.session_id,
            )?;
            // Nor one that waits for an agent program its host's stop left
            // paused, where a task its host's death interrupted would not be
            // gone on with: that program's work is its person's plan spent.
            if waiting.is_empty() && !self.holds_for_programs(turn.session_id)? {
                out.push(turn.session_id);
            }
        }
        Ok(out)
    }

    async fn person_tells_program(
        &self,
        by: PrincipalId,
        task: oath_core::ids::ProgramTaskId,
        words: &str,
    ) -> RuntimeResult<Reached> {
        self.tell_program_as(by, task, words).await
    }

    async fn person_resumes_program(
        &self,
        by: PrincipalId,
        task: oath_core::ids::ProgramTaskId,
        with: &GoingOn,
    ) -> RuntimeResult<Reached> {
        self.go_on_with_program_as(by, task, with).await
    }

    fn kept_programs(&self) -> Option<crate::kept::KeptPrograms> {
        Some(crate::kept::KeptPrograms::new(
            self.db.clone(),
            Arc::clone(&self.supervisor),
            Arc::clone(&self.artifacts),
        ))
    }

    fn browsers(&self) -> Option<crate::browsers::Browsers> {
        Some(self.browsers.clone())
    }

    async fn person_ends_program(
        &self,
        by: PrincipalId,
        task: oath_core::ids::ProgramTaskId,
    ) -> RuntimeResult<oath_core::agent::AgentResultStatus> {
        self.end_program_as(by, task).await
    }

    async fn await_program_plans(&self) -> RuntimeResult<()> {
        self.wait_for_plans().await
    }

    async fn close(
        &self,
        by: PrincipalId,
        session_id: SessionId,
        cancellation: Cancellation,
    ) -> RuntimeResult<Option<crate::memory::Consolidation>> {
        self.close_session(by, session_id, &cancellation).await
    }

    async fn consolidate(
        &self,
        session_id: SessionId,
        cancellation: Cancellation,
        awaited: bool,
    ) -> RuntimeResult<Option<crate::memory::Consolidation>> {
        // Consolidating calls the curator's model, which a paused session
        // does not start.
        if self.session_status(session_id)? == SessionStatus::Paused {
            return Err(RuntimeError::Refused(
                "the session is paused and is not consolidated; resume it first".to_owned(),
            ));
        }
        if session_repo::list_turns(&self.db.reader()?, session_id)?
            .iter()
            .any(|t| matches!(t.status, TurnStatus::Running | TurnStatus::Waiting))
        {
            return Err(RuntimeError::Refused(
                "a turn of the session is running or waiting; consolidate it once it ends"
                    .to_owned(),
            ));
        }
        self.passes.end(session_id).await;
        let can_wait = (!awaited).then_some(crate::curator::CURATOR_WAITS);
        let memory = &self.memory;
        memory
            .extract_waiting(session_id, &cancellation, can_wait)
            .await?;
        memory
            .curate_waiting(session_id, &cancellation, can_wait)
            .await?;
        if cancellation.is_cancelled() {
            // Consolidated later, whole, rather than now in part.
            return Ok(None);
        }
        self.memory.consolidate(session_id)
    }

    fn memory(&self) -> Option<&crate::memory::MemoryHost> {
        Some(&self.memory)
    }

    fn extensions(&self) -> Option<&crate::extensions::ExtensionHost> {
        self.extensions.as_ref()
    }

    fn state_dir(&self) -> Option<&std::path::Path> {
        self.config.state_dir.as_deref()
    }

    fn offer_editor_servers(
        &self,
        by: PrincipalId,
        session_id: SessionId,
        servers: Vec<crate::extensions::EditorServer>,
    ) -> RuntimeResult<Vec<crate::extensions::OfferedServer>> {
        self.offer_servers(by, session_id, servers)
    }

    async fn shutdown(&self) {
        // What was being decided to remember waits for the next pass.
        self.passes.end_all().await;
        // The agent programs at work first, each asked to stop and its task
        // paused where it is, while everything it may still call is here.
        self.programs
            .tell_all(
                |_, _| true,
                || {
                    crate::program_worker::Told::Pause(
                        oath_core::program_agent::ProgramPauseReason::HostStopped,
                    )
                },
                programs::STOPPING,
            )
            .await;
        // Then kernels: each is a process the supervisor holds, and each is
        // asked to end, and recorded `SHUTDOWN`, before processes are stopped.
        if let Some(python) = &self.python {
            python.shutdown().await;
        }
        // Local MCP servers, likewise: channelled processes the supervisor
        // does not hold among the process tools'.
        if let Some(extensions) = &self.extensions {
            extensions.shutdown().await;
        }
        self.browsers
            .end_all(None, oath_core::browser::BrowserEndReason::Shutdown)
            .await;
        self.supervisor.shutdown().await;
    }

    async fn snapshot(&self, session_id: SessionId) -> RuntimeResult<SessionRecords> {
        let reader = self.db.reader()?;
        let session = session_repo::get(&reader, session_id)?
            .ok_or(RuntimeError::SessionNotFound(session_id))?;
        let (task, state) = match session.current_task_id {
            Some(task_id) => (
                task_repo::get(&reader, task_id)?,
                task_repo::get_state(&reader, task_id)?,
            ),
            None => (None, None),
        };
        Ok(SessionRecords {
            session,
            task,
            state,
        })
    }
}

impl InProcessSessionRuntime {
    /// Withdraw a waiting turn's questions, cancel the calls they held, and
    /// end it `CANCELLED`, each in its own commit and in that order: a crash
    /// part way leaves a waiting turn with fewer questions, which a second
    /// cancellation finishes, and never an ended turn with a question still
    /// open.
    fn end_waiting_turn(
        &self,
        identity: &SessionIdentity,
        turn: &oath_core::session::Turn,
    ) -> RuntimeResult<TurnOutcome> {
        use oath_core::event::DomainEvent as E;
        use oath_store::EventStore as _;

        let events: Vec<_> = self
            .events
            .read(&oath_store::EventQuery::for_session(identity.session_id))?
            .into_iter()
            .filter(|event| event.turn_id == Some(turn.id))
            .collect();
        let mut last = events
            .last()
            .map(|event| event.id)
            .ok_or_else(|| RuntimeError::Refused("the waiting turn has no events".to_owned()))?;
        let task_id = turn.task_id;
        // The agent whose turn it is: a child's, or the root's.
        let agent_id = turn.agent_id.unwrap_or(identity.agent_id);
        let requested: Vec<OperationId> = events
            .iter()
            .filter_map(|event| match &event.payload {
                E::ToolCallRequested(requested) => Some(requested.operation_id),
                _ => None,
            })
            .collect();
        // The joins and the waits for processes it held, each with why it
        // ends.
        let joins: Vec<(OperationId, &str)> = events
            .iter()
            .filter_map(|event| match &event.payload {
                E::ToolCallRequested(requested) if requested.tool_name == "agents.join" => Some((
                    requested.operation_id,
                    "the turn was cancelled while it waited for its children",
                )),
                E::ToolCallRequested(requested) if requested.tool_name == "process.wait" => Some((
                    requested.operation_id,
                    "the turn was cancelled while it waited for a process to end",
                )),
                _ => None,
            })
            .collect();
        // The question it asked its person, if it waits on one.
        let asked = self
            .events
            .read(&oath_store::EventQuery::for_session(identity.session_id))?
            .into_iter()
            .rev()
            .find_map(|event| match event.payload {
                E::TurnWaiting(waiting) if waiting.turn_id == turn.id => Some(waiting.question_id),
                _ => None,
            })
            .flatten();
        let model_calls = events
            .iter()
            .filter(|event| matches!(event.payload, E::InferenceInvocationStarted(_)))
            .count() as u64;
        // The calls it held for their person's sign-in end unsent with it, each
        // with why: an approval answered before it was held is not what it
        // waited on.
        let mut joins = joins;
        let held_for_sign_in: Vec<OperationId> = self
            .held_sign_in_calls(turn, &self.events_for_turn(turn)?)?
            .into_iter()
            .map(|held| held.operation_id)
            .collect();
        for operation_id in &held_for_sign_in {
            joins.push((
                *operation_id,
                "the turn was cancelled while the call waited for its person to sign in",
            ));
        }

        let desk = self.approval_desk();
        let reader = self.db.reader()?;
        let pending: Vec<_> = match task_id {
            Some(task_id) => oath_store::repository::approval::list_for_task(&reader, task_id)?
                .into_iter()
                .filter(|a| {
                    // Pending ones are withdrawn now; ones a cancellation that
                    // stopped part way withdrew already still need their call
                    // recorded cancelled; and one answered whose turn is
                    // cancelled before it resumed leaves its call to end
                    // here too, with the answer held for it, rather than
                    // unsettled for the next start to mistake for a host's
                    // death.
                    let call_waits = a.operation_id.is_some_and(|op| {
                        requested.contains(&op)
                            && !held_for_sign_in.contains(&op)
                            && oath_store::repository::operation::get(&reader, op)
                                .ok()
                                .flatten()
                                .is_some_and(|op| op.status == OperationStatus::Requested)
                    });
                    call_waits
                        && matches!(
                            a.status,
                            oath_core::capability::ApprovalStatus::Pending
                                | oath_core::capability::ApprovalStatus::Cancelled
                                | oath_core::capability::ApprovalStatus::Resolved
                        )
                })
                .collect(),
            None => Vec::new(),
        };
        drop(reader);
        let why = "the session was cancelled while the call waited for its approval";
        for request in pending {
            match desk.cancel(request.id) {
                Ok(()) | Err(oath_execution::ApprovalError::NotPending { .. }) => {}
                Err(oath_execution::ApprovalError::Store(error)) => return Err(error.into()),
                Err(other) => return Err(RuntimeError::Refused(other.to_string())),
            }
            let Some(operation_id) = request.operation_id else {
                continue;
            };
            let still_requested =
                oath_store::repository::operation::get(&self.db.reader()?, operation_id)?
                    .is_some_and(|op| op.status == OperationStatus::Requested);
            if !still_requested {
                continue;
            }
            let mut event = NewEvent::builder(
                StreamRef::operation(operation_id),
                self.clock.now(),
                DomainEvent::OperationCancelled(oath_core::event::OperationCancelled {
                    operation_id,
                    reason: why.to_owned(),
                }),
            )
            .principal(identity.principal_id)
            .session(identity.session_id)
            .turn(turn.id)
            .agent(agent_id)
            .workspace(identity.workspace_id)
            .caused_by(last);
            if let Some(task_id) = task_id {
                event = event.task(task_id);
            }
            // An answer held for the call ends with it.
            last = crate::grants::commit_with_held(
                &self.writer,
                event.build(),
                vec![StateMutation::SetOperationStatus {
                    operation_id,
                    status: OperationStatus::Cancelled,
                    error: Some(why.to_owned()),
                }],
                operation_id,
                crate::grants::Held::EndedUnsent,
                self.clock.now(),
                |builder| {
                    let builder = builder
                        .principal(identity.principal_id)
                        .session(identity.session_id)
                        .turn(turn.id)
                        .agent(agent_id)
                        .workspace(identity.workspace_id);
                    match task_id {
                        Some(task_id) => builder.task(task_id),
                        None => builder,
                    }
                },
            )?
            .id;
        }
        // A join it held for children ends with it: the children were cancelled
        // first, and their results wait unread. A wait for processes ends with
        // it too, the processes still running.
        for (operation_id, why) in joins {
            let still_requested =
                oath_store::repository::operation::get(&self.db.reader()?, operation_id)?
                    .is_some_and(|op| op.status == OperationStatus::Requested);
            if !still_requested {
                continue;
            }
            let mut event = NewEvent::builder(
                StreamRef::operation(operation_id),
                self.clock.now(),
                DomainEvent::OperationCancelled(oath_core::event::OperationCancelled {
                    operation_id,
                    reason: why.to_owned(),
                }),
            )
            .principal(identity.principal_id)
            .session(identity.session_id)
            .turn(turn.id)
            .agent(agent_id)
            .workspace(identity.workspace_id)
            .caused_by(last);
            if let Some(task_id) = task_id {
                event = event.task(task_id);
            }
            // An answer held for the call ends with it.
            last = crate::grants::commit_with_held(
                &self.writer,
                event.build(),
                vec![StateMutation::SetOperationStatus {
                    operation_id,
                    status: OperationStatus::Cancelled,
                    error: Some(why.to_owned()),
                }],
                operation_id,
                crate::grants::Held::EndedUnsent,
                self.clock.now(),
                |builder| {
                    let builder = builder
                        .principal(identity.principal_id)
                        .session(identity.session_id)
                        .turn(turn.id)
                        .agent(agent_id)
                        .workspace(identity.workspace_id);
                    match task_id {
                        Some(task_id) => builder.task(task_id),
                        None => builder,
                    }
                },
            )?
            .id;
        }

        // Its question to its person is withdrawn before the turn ends, so a
        // crash between leaves a waiting turn whose question is gone, which a
        // second cancellation ends, and never an ended turn with a question
        // still pending.
        if let Some(question_id) = asked
            && let Some(withdrawn) = crate::questions::withdraw(
                &self.writer,
                self.clock.as_ref(),
                identity.principal_id,
                question_id,
                Some(last),
            )?
        {
            last = withdrawn;
        }
        let mut event = NewEvent::builder(
            StreamRef::turn(turn.id),
            self.clock.now(),
            DomainEvent::TurnCompleted(oath_core::event::TurnCompleted {
                turn_id: turn.id,
                status: TurnStatus::Cancelled,
                outcome: LoopOutcome::Cancelled,
                // Why, in the person's words, and what it used before.
                ending: Some(oath_core::session::TurnEnding::new(
                    crate::turn::CANCELLED_DETAIL,
                )),
                usage: crate::usage::of_turn_in(&self.db, turn.id)
                    .filter(|usage| usage.validate().is_ok()),
            }),
        )
        .principal(identity.principal_id)
        .session(identity.session_id)
        .agent(agent_id)
        .caused_by(last);
        if let Some(task_id) = task_id {
            event = event.task(task_id);
        }
        self.writer.commit(
            event.build(),
            vec![StateMutation::CompleteTurn {
                turn_id: turn.id,
                status: TurnStatus::Cancelled,
            }],
        )?;
        let task_status = match task_id {
            Some(task_id) => task_repo::get_state(&self.db.reader()?, task_id)?
                .map_or(TaskStatus::Created, |state| state.status),
            None => TaskStatus::Created,
        };
        Ok(TurnOutcome {
            turn_id: turn.id,
            outcome: LoopOutcome::Cancelled,
            status: TurnStatus::Cancelled,
            assistant_message: None,
            failure: None,
            answer_failure: None,
            model_calls,
            tool_calls: requested.len() as u64,
            task_status,
            waiting_on: Vec::new(),
            waiting_on_agents: Vec::new(),
            waiting_on_remote: Vec::new(),
            waiting_on_programs: Vec::new(),
            paused: false,
            waiting_on_processes: Vec::new(),
            waiting_on_question: None,
            waiting_on_sign_in: None,
        })
    }

    /// Whether a call `turn` still holds waited on a question that was
    /// withdrawn: a cancellation reached it, and the turn is to end.
    fn withdrew_a_question(&self, turn: &oath_core::session::Turn) -> RuntimeResult<bool> {
        let Some(task_id) = turn.task_id else {
            return Ok(false);
        };
        let reader = self.db.reader()?;
        for request in oath_store::repository::approval::list_for_task(&reader, task_id)? {
            let Some(operation_id) = request.operation_id else {
                continue;
            };
            if request.status != oath_core::capability::ApprovalStatus::Cancelled {
                continue;
            }
            let held = oath_store::repository::operation::get(&reader, operation_id)?
                .is_some_and(|op| op.status == OperationStatus::Requested);
            if held {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// The checks the person's configuration requires of the folder a
    /// verifier's change set is published into, which its contract names: none
    /// for any other child. Where they cannot be read the contract names none
    /// and the log says so; the publish still holds them, refusing where it
    /// cannot read them.
    fn required_of_contract(&self, task: &oath_core::task::Task) -> Vec<String> {
        if task.workspace_spec.mode != oath_core::workspace::WorkspaceMode::Ephemeral {
            return Vec::new();
        }
        let required = self.config.held.checks().shared();
        let mut out: Vec<String> = Vec::new();
        for changeset in task.context_spec.changesets() {
            match oath_execution::publication::required_of(
                &self.db,
                changeset,
                Some(required.as_ref()),
            ) {
                Ok(checks) => {
                    for check in checks {
                        if !out.contains(&check) {
                            out.push(check);
                        }
                    }
                }
                Err(error) => tracing::warn!(
                    %error,
                    %changeset,
                    "the checks a folder requires could not be read for its verifier's contract"
                ),
            }
        }
        out
    }

    pub(crate) fn approval_desk(&self) -> oath_execution::ApprovalDesk {
        // A publish's question quotes the verifier's checks and names the
        // checks the person requires of its folder, with what the host found of
        // each.
        oath_execution::ApprovalDesk::new(
            Arc::clone(&self.db),
            Arc::clone(&self.writer),
            Arc::clone(&self.clock),
        )
        .with_artifacts(Arc::clone(&self.artifacts))
        .with_required_checks(self.config.held.checks().shared())
    }

    /// The session's latest turn, if it is waiting.
    /// Whether a child's turn waits in a session whose root's latest turn a
    /// host's recovery interrupted, below the run a daemon continues by
    /// itself. A child that asked its parent waits on the parent's turn, which
    /// recovery ended, so its wait is over; resuming the session moves it, and
    /// then continues the task. A daemon resumes such a session as it resumes a
    /// root's waiting turn, or the task would wait for a person although
    /// nothing waits on one.
    fn child_waits_on_an_interrupted_root(&self, session_id: SessionId) -> RuntimeResult<bool> {
        let reader = self.db.reader()?;
        let Some(task_id) =
            session_repo::get(&reader, session_id)?.and_then(|session| session.current_task_id)
        else {
            return Ok(false);
        };
        let turns = session_repo::list_turns(&reader, session_id)?;
        drop(reader);
        let root_latest = turns.iter().rfind(|turn| {
            turn.agent_id
                .is_none_or(|agent| agent == turn.root_agent_id)
        });
        if root_latest.is_none_or(|turn| turn.status != TurnStatus::Failed) {
            return Ok(false);
        }
        use oath_store::EventStore as _;
        let events = self
            .events
            .read(&oath_store::EventQuery::for_session(session_id))?;
        let run = crate::interruption::interrupted_run(&events, task_id);
        if run.is_empty() {
            return Ok(false);
        }
        // By the rule a daemon continues the root's task: a task it holds for
        // its person is not moved here either, and is recorded held, as a
        // root's is, so its person is told.
        let restored_from = match run.last().map(|last| &last.payload) {
            Some(DomainEvent::TurnCompleted(ended)) => crate::interruption::restored_before(
                &events,
                ended.turn_id,
                crate::interruption::latest_restore(&self.events)?,
            ),
            _ => None,
        };
        match crate::interruption::continuation_of(&run, self.started_at, restored_from.is_some()) {
            crate::interruption::Continuation::ByItself => Ok(true),
            crate::interruption::Continuation::Held {
                reason,
                down_seconds,
            } => {
                let Some(last) = run.last() else {
                    return Ok(false);
                };
                let DomainEvent::TurnCompleted(ended) = &last.payload else {
                    return Ok(false);
                };
                self.hold(
                    session_id,
                    oath_core::event::TaskContinuationHeld {
                        task_id,
                        turn_id: ended.turn_id,
                        reason,
                        down_seconds,
                        in_a_row: u32::try_from(run.len()).unwrap_or(u32::MAX),
                        backup_taken_at: restored_from.filter(|_| {
                            reason == oath_core::session::ContinuationHeldReason::Restored
                        }),
                    },
                    last.id,
                )?;
                Ok(false)
            }
        }
    }

    fn waiting_turn(
        &self,
        session_id: SessionId,
    ) -> RuntimeResult<Option<oath_core::session::Turn>> {
        // The root's turns only: a child's turns are the child's, and a
        // session waits on its root.
        let turns = session_repo::list_turns(&self.db.reader()?, session_id)?;
        Ok(turns
            .into_iter()
            .rfind(|turn| {
                turn.agent_id
                    .is_none_or(|agent| agent == turn.root_agent_id)
            })
            .filter(|turn| turn.status == oath_core::session::TurnStatus::Waiting))
    }

    /// What a waiting turn needs to resume, read from the ledger, or the
    /// refusal that says what it still waits on.
    fn resumption(
        &self,
        session_id: SessionId,
        turn: &oath_core::session::Turn,
        task: Task,
        state: TaskState,
    ) -> RuntimeResult<crate::turn::Resumption> {
        use oath_core::capability::{ApprovalResolution, ApprovalStatus};
        use oath_core::event::DomainEvent as E;
        use oath_store::EventStore as _;

        // Whatever it waits for, a turn of a paused session does not go on
        // until a person resumes the session, and one of an archived session
        // not at all.
        self.refuse_unless_scheduled(session_id, "continues no turn")?;
        // From the latest checkpoint before the turn began, not the whole
        // session: what it reads was all recorded since.
        let all = self.events_for_turn(turn)?;
        // Whether its last wait was on its session's pause: over once the
        // session is active again, as it is here.
        let paused_wait = all.iter().rev().find_map(|event| match &event.payload {
            E::TurnWaiting(waiting) if waiting.turn_id == turn.id => Some(waiting.paused),
            _ => None,
        }) == Some(true);
        // The children its last wait named: what a held join runs against.
        // Read by the payload's turn, since `turn.waiting` is written on the
        // turn's stream rather than tagged with it.
        let waited_for = crate::messages::waited_for_of(&all, turn.id);
        let events: Vec<_> = all
            .iter()
            .filter(|event| event.turn_id == Some(turn.id))
            .cloned()
            .collect();
        let agent = turn.agent_id.unwrap_or(turn.root_agent_id);
        // The question its last wait waits to have answered.
        let awaiting = all.iter().rev().find_map(|event| match &event.payload {
            E::TurnWaiting(waiting) if waiting.turn_id == turn.id => Some(waiting.message_id),
            _ => None,
        });
        // The question its last wait asked its person to answer.
        let asked = all
            .iter()
            .rev()
            .find_map(|event| match &event.payload {
                E::TurnWaiting(waiting) if waiting.turn_id == turn.id => Some(waiting.question_id),
                _ => None,
            })
            .flatten();
        let reader = self.db.reader()?;
        let approvals = oath_store::repository::approval::list_for_task(&reader, task.id)?;
        // What ends a model's join early, its workers' unread questions and
        // blocks, and what ends the host's own.
        let wake = crate::messages::waking(&self.db, agent, &waited_for, false)?;
        let wakes_hosts = !crate::messages::waking(&self.db, agent, &waited_for, true)?.is_empty();
        // Its person's words end every wait on children or processes.
        let spoken = session_repo::unheard(&reader, turn.id)? > 0;

        let mut history = crate::turn::TurnHistory::default();
        let mut names = std::collections::HashMap::<_, String>::new();
        // Each call as the model made it, and which of the turn's model
        // calls asked for it, counted as the live turn counts them: its
        // result is sent with it as their provider's own pair. A call whose
        // arguments cannot be read back has none, and its result goes as
        // before.
        let mut asked_by = std::collections::HashMap::new();
        // Which of the turn's model calls asked each question to its
        // person, counted alike: its answer is sent with that call.
        let mut question_asked_by = std::collections::HashMap::new();
        // What each of the turn's calls was admitted, by its start.
        let mut admitted = std::collections::HashMap::new();
        // The turn's executions and skills running as each call is requested: a
        // call requested while one runs is its code's, never the model's, whose
        // calls beside it wait for it, and the live turn never shows it as the
        // model's. Another operation running makes no calls: the model's own
        // may run beside it.
        let mut running = std::collections::HashSet::new();
        // The artifact each `artifact.view` named.
        let mut viewing = std::collections::HashMap::new();
        // The host's own looks at what the person gave: one its host died in is made again.
        let mut given_looks = std::collections::HashMap::<_, crate::given::At>::new();
        let mut held = Vec::new();
        let mut held_joins = Vec::new();
        let mut held_waits = Vec::new();
        let mut answers = Vec::new();
        // Its wait on a sign-in, and the calls held for one: not resumed until
        // the person signs in or declines.
        let sign_in_wait = self.sign_in_wait(turn, &all)?;
        if let Some(wait) = &sign_in_wait
            && !wait.over
        {
            let name = self
                .extensions
                .as_ref()
                .and_then(|host| host.integration_name(wait.integration_id))
                .unwrap_or_else(|| wait.integration_id.to_string());
            return Err(RuntimeError::Refused(format!(
                "the turn is still waiting for its person to sign in to integration {name}; \
                 sign in with `oath extension login {name}` or from the shell or an editor, \
                 or decline with `oath extension login {name} --decline`"
            )));
        }
        let held_for_sign_in = self.held_sign_in_calls(turn, &all)?;
        let held_sign_ins: Vec<_> = held_for_sign_in
            .iter()
            .cloned()
            .map(|call| {
                Ok((
                    call.operation_id,
                    oath_inference::contract::ToolCall {
                        call_id: call.operation_id.to_string(),
                        name: call.tool,
                        arguments: self.content_text(&call.arguments)?,
                    },
                    call.integration_id,
                ))
            })
            .collect::<RuntimeResult<_>>()?;
        for event in &events {
            match &event.payload {
                E::OperationStarted(started) => {
                    if names
                        .get(&started.operation_id)
                        .is_some_and(|tool| makes_calls(tool))
                    {
                        running.insert(started.operation_id);
                    }
                }
                E::OperationCompleted(completed) => {
                    running.remove(&completed.operation_id);
                    history
                        .given_seen
                        .extend(given_looks.remove(&completed.operation_id));
                }
                payload => {
                    if let Some((operation_id, _, _)) = payload.operation_ending() {
                        running.remove(&operation_id);
                        history.given_seen.extend(given_looks.remove(&operation_id));
                    }
                }
            }
            match &event.payload {
                E::ToolCallRequested(requested) => {
                    names.insert(requested.operation_id, requested.tool_name.clone());
                    // The host's own join at the turn's end is not a call the
                    // model made, as a call its code made while an operation
                    // ran is not.
                    let hosts_join = requested.tool_name == "agents.join"
                        && crate::messages::join_of(&requested.arguments).1;
                    // Nor is its look at a file the agent was given, which alone says what
                    // the file is called, and which its limit on calls does not count.
                    let hosts_look = requested.tool_name == "artifact.view"
                        && self
                            .content_text(&requested.arguments)
                            .ok()
                            .and_then(|said| crate::given::ToLook::looked_at(&said))
                            .inspect(|at| {
                                given_looks.insert(requested.operation_id, at.clone());
                            })
                            .is_some();
                    if running.is_empty()
                        && !hosts_join
                        && !hosts_look
                        && let Ok(arguments) = self.content_text(&requested.arguments)
                    {
                        asked_by.insert(
                            requested.operation_id,
                            crate::observation::Asked {
                                arguments,
                                response: u32::try_from(
                                    history.spend.model_calls.saturating_sub(1),
                                )
                                .unwrap_or(u32::MAX),
                                place: requested.place,
                            },
                        );
                    }
                    history
                        .placed
                        .extend(requested.place.map(|place| (requested.operation_id, place)));
                    history.spend.tool_calls += u64::from(!hosts_look);
                    if requested.tool_name == "artifact.view"
                        && let Ok(asked) = serde_json::from_str::<crate::files::ViewRequest>(
                            &self.content_text(&requested.arguments)?,
                        )
                    {
                        viewing.insert(requested.operation_id, asked);
                    }
                    let operation =
                        oath_store::repository::operation::get(&reader, requested.operation_id)?;
                    let still_requested = operation.is_some_and(|op| {
                        op.status == oath_core::operation::OperationStatus::Requested
                    });
                    // A wait held for processes, and not for an approval:
                    // resumable once any one of them has ended, by the store's
                    // record, a host's recovery recording it `LOST` included.
                    // One the store does not know is not waited for: the call
                    // runs, and says it is not found.
                    if requested.tool_name == "process.wait"
                        && still_requested
                        && !approvals
                            .iter()
                            .any(|a| a.operation_id == Some(requested.operation_id))
                    {
                        let arguments = self.content_text(&requested.arguments)?;
                        let process_ids = waited_processes(&arguments);
                        let mut ended = spoken || process_ids.is_empty();
                        for process_id in &process_ids {
                            ended |= oath_store::repository::process::get(&reader, *process_id)?
                                .is_none_or(|process| process.status.is_terminal());
                        }
                        if !ended {
                            let named: Vec<String> =
                                process_ids.iter().map(ToString::to_string).collect();
                            return Err(RuntimeError::Refused(format!(
                                "the turn is still waiting on process {}",
                                named.join(", ")
                            )));
                        }
                        held_waits.push((
                            requested.operation_id,
                            oath_inference::contract::ToolCall {
                                call_id: requested.operation_id.to_string(),
                                name: requested.tool_name.clone(),
                                arguments,
                            },
                        ));
                        continue;
                    }
                    // A join held for children: resumable once each has a
                    // recorded result, and run against exactly those.
                    if requested.tool_name == "agents.join" && still_requested {
                        // The host's own join, at a turn's end, returns early
                        // for an agent program's question alone.
                        let (_, at_turn_end) = crate::messages::join_of(&requested.arguments);
                        let woken = spoken
                            || if at_turn_end {
                                wakes_hosts
                            } else {
                                !wake.is_empty()
                            };
                        if !woken {
                            for agent in &waited_for.agents {
                                if agent_repo::result_for_agent(&reader, *agent)?.is_none() {
                                    return Err(RuntimeError::Refused(format!(
                                        "the turn is still waiting on child agent {agent}"
                                    )));
                                }
                            }
                            // A remote task is waited for until it ends,
                            // with a result or none.
                            for remote in &waited_for.remote {
                                if oath_store::repository::remote_task::get(&reader, *remote)?
                                    .is_some_and(|task| task.ended_at.is_none())
                                {
                                    return Err(RuntimeError::Refused(format!(
                                        "the turn is still waiting on remote task {remote}"
                                    )));
                                }
                            }
                            // An agent program's task until it ends, or stops
                            // for something to be decided about it.
                            for program in &waited_for.programs {
                                if oath_store::repository::program_task::get(&reader, *program)?
                                    .is_some_and(|task| crate::agents::is_waited_for(&task))
                                {
                                    return Err(RuntimeError::Refused(format!(
                                        "the turn is still waiting on agent program's task \
                                         {program}"
                                    )));
                                }
                            }
                        }
                        held_joins.push((
                            requested.operation_id,
                            oath_inference::contract::ToolCall {
                                call_id: requested.operation_id.to_string(),
                                name: requested.tool_name.clone(),
                                arguments: serde_json::to_string(&crate::agents::JoinRequest {
                                    agent_ids: waited_for.agents.clone(),
                                    remote_task_ids: waited_for.remote.clone(),
                                    program_task_ids: waited_for.programs.clone(),
                                    at_turn_end: false,
                                })
                                .map_err(|e| RuntimeError::Refused(e.to_string()))?,
                            },
                            // The host's own, as it recorded the join it made.
                            at_turn_end,
                        ));
                        continue;
                    }
                    // Held for a sign-in, an earlier approval of it spent
                    // on its authorization: it runs with the calls held
                    // for one, never twice.
                    if held_for_sign_in
                        .iter()
                        .any(|call| call.operation_id == requested.operation_id)
                    {
                        continue;
                    }
                    let Some(approval) = approvals
                        .iter()
                        .filter(|a| a.operation_id == Some(requested.operation_id))
                        .max_by_key(|a| a.created_at)
                    else {
                        continue;
                    };
                    if !still_requested {
                        continue;
                    }
                    if approval.status == ApprovalStatus::Pending {
                        return Err(RuntimeError::Refused(format!(
                            "the turn is still waiting on approval {}",
                            approval.id
                        )));
                    }
                    answers.push(approval.id);
                    held.push(crate::turn::HeldCall {
                        operation_id: requested.operation_id,
                        approval_id: approval.id,
                        call: oath_inference::contract::ToolCall {
                            call_id: requested.operation_id.to_string(),
                            name: requested.tool_name.clone(),
                            arguments: self.content_text(&requested.arguments)?,
                        },
                        answer: match (approval.status, approval.resolution) {
                            (ApprovalStatus::Resolved, Some(ApprovalResolution::Denied)) => {
                                crate::turn::HeldAnswer::Denied
                            }
                            (ApprovalStatus::Resolved, Some(_)) => crate::turn::HeldAnswer::Granted,
                            _ => crate::turn::HeldAnswer::Unanswered,
                        },
                    });
                }
                E::OperationCompleted(completed) => {
                    let name = names
                        .get(&completed.operation_id)
                        .cloned()
                        .unwrap_or_default();
                    let text = self.content_text(&completed.observation)?;
                    history.observations.push(crate::observation::Observation {
                        tool: name,
                        operation_id: completed.operation_id,
                        text,
                        artifacts: event.artifact_refs.iter().map(|r| r.artifact_id).collect(),
                        shown: shown_by(&event.artifact_refs),
                        sources: completed.sources.clone(),
                        failed: false,
                        evidence: completed.evidence_authority,
                        image: None,
                        carried: false,
                        notes: Vec::new(),
                        asked: asked_by.get(&completed.operation_id).cloned(),
                        after: None,
                    });
                }
                E::OperationFailed(_) | E::OperationCancelled(_) | E::OperationUnknown(_) => {
                    let (operation_id, _, error) = event
                        .payload
                        .operation_ending()
                        .expect("an operation's ending names it");
                    let name = names.get(&operation_id).cloned().unwrap_or_default();
                    history.observations.push(crate::observation::Observation {
                        tool: name,
                        operation_id,
                        text: error.to_owned(),
                        artifacts: event.artifact_refs.iter().map(|r| r.artifact_id).collect(),
                        shown: Vec::new(),
                        sources: Vec::new(),
                        failed: true,
                        evidence: None,
                        image: None,
                        carried: false,
                        notes: Vec::new(),
                        asked: asked_by.get(&operation_id).cloned(),
                        after: None,
                    });
                }
                // A send to a remote agent this turn already made, before it
                // waited: a resumed turn counts it.
                E::OperationStarted(started) if crate::agents::is_external_send(started) => {
                    history.spend.external_calls += 1;
                }
                // An asked question was charged a tool call, as every call the
                // model makes is, and a resumed turn counts it so.
                E::PersonQuestionAsked(asked) => {
                    history.spend.tool_calls += 1;
                    question_asked_by.insert(
                        asked.question_id,
                        (
                            u32::try_from(history.spend.model_calls.saturating_sub(1))
                                .unwrap_or(u32::MAX),
                            asked.place,
                        ),
                    );
                }
                E::InferenceInvocationStarted(started) => {
                    history.spend.model_calls += 1;
                    if let Some(bound) = started.admitted {
                        admitted.insert(started.invocation_id, bound);
                    }
                }
                E::InferenceInvocationCompleted(completed) => {
                    for observation in &mut history.observations {
                        observation.carried = true;
                    }
                    // As the turn's budget charged it: the most it was
                    // admitted, where it may have been billed more than it
                    // reported.
                    let charged = oath_core::inference::charged(
                        &completed.usage,
                        completed.billing,
                        admitted.get(&completed.invocation_id),
                    );
                    // Every token sent.
                    history.spend.input_tokens += charged.sent_input_tokens();
                    history.spend.output_tokens += charged.output_tokens;
                    history.spend.cost_micros += charged.cost_micros.unwrap_or(0);
                }
                E::TaskDeliverableProduced(_) => history.delivered = true,
                _ => {}
            }
        }
        // What other models its looks asked were paid is the turn's, as it was while it ran.
        let looked: std::collections::HashSet<EventId> = events
            .iter()
            .filter(|event| {
                matches!(&event.payload, E::ToolCallRequested(requested)
                    if matches!(requested.tool_name.as_str(), "artifact.view" | crate::searching::TOOL))
            })
            .map(|event| event.id)
            .collect();
        for usage in crate::asking::charged_for(&all, &looked) {
            history.spend.input_tokens += usage.sent_input_tokens();
            history.spend.output_tokens += usage.output_tokens;
            history.spend.cost_micros += usage.cost_micros.unwrap_or(0);
        }
        crate::looks::restore(&mut history.observations, &viewing, |id| {
            crate::looks::again(&self.db, self.artifacts.as_ref(), id)
        });
        // A child waiting for its parent's answer goes on once it is given,
        // or once its parent will not give it.
        let mut answer = None;
        let mut answered_by = None;
        if let Some(Some(question)) = awaiting {
            match crate::messages::answer_wait(&self.db, &all, question)? {
                crate::messages::AnswerWait::Waiting => {
                    return Err(RuntimeError::Refused(format!(
                        "the turn is still waiting for an answer to {question}"
                    )));
                }
                crate::messages::AnswerWait::Answered(reply) => {
                    answered_by = all
                        .iter()
                        .find(|e| {
                            matches!(&e.payload,
                                E::AgentMessageSent(m) if m.message_id == reply.id)
                        })
                        .map(|e| e.id);
                    answer = Some(crate::turn::AwaitedAnswer {
                        text: format!(
                            "your parent, {}, answered your question {question} \
                             (message {}): {}",
                            crate::agents::sender_of(&reply),
                            reply.id,
                            reply.body
                        ),
                        read: Some(reply.id),
                    });
                }
                crate::messages::AnswerWait::Unanswered(why) => {
                    answer = Some(crate::turn::AwaitedAnswer {
                        text: format!("your question {question} was not answered: {why}; go on"),
                        read: None,
                    });
                }
            }
        }
        // A root's question to its person goes on once they answer it: their
        // answer is the call's result. A paused session's question may be
        // answered, and its turn does not go on until the session is resumed,
        // which the gate above keeps.
        let mut answered_now = false;
        let mut person_answered_by = None;
        if let Some(question_id) = asked {
            let question = oath_store::repository::person_question::get(&reader, question_id)?;
            match question {
                Some(question)
                    if question.status == oath_core::session::PersonQuestionStatus::Pending =>
                {
                    return Err(RuntimeError::Refused(format!(
                        "the turn is still waiting for its person to answer question \
                         {question_id}; answer it with `oath session answer`, or by prompting \
                         the session"
                    )));
                }
                Some(question)
                    if question.status == oath_core::session::PersonQuestionStatus::Answered =>
                {
                    answered_now = true;
                    person_answered_by = all
                        .iter()
                        .rev()
                        .find(|e| {
                            matches!(&e.payload,
                                E::PersonQuestionAnswered(a) if a.question_id == question_id)
                        })
                        .map(|e| e.id);
                }
                _ => {}
            }
        }
        // Every answer to a question this turn asked, in the order asked: a
        // resumed turn is told each as the result of the call that asked it,
        // since none is an operation whose result the turn's history holds.
        let mut person_answers = Vec::new();
        // And the files its person gave with what they said to it.
        let given_since: std::collections::HashSet<_> = said::heard_in(&events);
        for (id, message) in said::said_to(&all, turn.id) {
            if given_since.contains(&id) {
                history.answered_files.extend_from_slice(&message.files);
            }
        }
        for event in &events {
            if let E::PersonQuestionAsked(question) = &event.payload
                && let Some(question) =
                    oath_store::repository::person_question::get(&reader, question.question_id)?
                && question.status == oath_core::session::PersonQuestionStatus::Answered
            {
                let (files, declined) = all
                    .iter()
                    .find_map(|event| match &event.payload {
                        E::PersonQuestionAnswered(a) if a.question_id == question.id => {
                            Some((a.files.as_slice(), a.declined))
                        }
                        _ => None,
                    })
                    .unwrap_or_default();
                history.answered_files.extend_from_slice(files);
                person_answers.push(crate::turn::PersonAnswer {
                    text: format!(
                        "{}{}",
                        crate::questions::answered(&question, declined),
                        crate::questions::answered_with(files, &|artifact| {
                            String::from_utf8(self.artifacts.get(artifact).ok()?).ok()
                        })
                    ),
                    call: question_asked_by
                        .get(&question.id)
                        .map(|(response, place)| {
                            crate::observation::loop_call(
                                crate::observation::question_call_id(question.id),
                                crate::questions::TOOL,
                                &crate::questions::asked_arguments(&question),
                                *response,
                                *place,
                                false,
                            )
                        }),
                });
            }
        }
        if held.is_empty()
            && held_joins.is_empty()
            && held_waits.is_empty()
            && held_sign_ins.is_empty()
            && sign_in_wait.as_ref().is_none_or(|wait| !wait.over)
            && answer.is_none()
            && !answered_now
            && !paused_wait
        {
            return Err(RuntimeError::Refused(
                "the waiting turn holds no call to resume".to_owned(),
            ));
        }
        // Woken by a process's end, it is caused by the last of the ends it
        // waited for that the session's ledger names: an end a host's recovery
        // recorded names no session, and the turn's own last event stands for
        // it.
        let process_ended_by = if held_waits.is_empty() {
            None
        } else {
            let waited: Vec<oath_core::ids::ProcessId> = held_waits
                .iter()
                .flat_map(|(_, call)| waited_processes(&call.arguments))
                .collect();
            all.iter()
                .filter(|e| {
                    matches!(&e.payload,
                        E::ProcessEnded(ended) if waited.contains(&ended.process_id))
                })
                .map(|e| e.id)
                .next_back()
        };
        // Resumed from a pause, it is caused by the person's resume.
        let resumed_by = all
            .iter()
            .rev()
            .find(|event| paused_wait && matches!(event.payload, E::SessionResumed(_)))
            .map(|event| event.id);
        // Woken early by a child's message, the turn is caused by the last of
        // them.
        let woke_by = all
            .iter()
            .filter(|event| {
                matches!(&event.payload,
                    E::AgentMessageSent(m) if wake.iter().any(|w| w.id == m.message_id))
            })
            .map(|event| event.id)
            .next_back();

        // Caused by the last answer to its questions.
        let caused_by = self
            .events
            .read(&oath_store::EventQuery {
                task_id: Some(task.id),
                ..oath_store::EventQuery::default()
            })?
            .into_iter()
            .filter(|event| match &event.payload {
                E::ApprovalGranted(answer) => answers.contains(&answer.approval_id),
                E::ApprovalDenied(answer) => answers.contains(&answer.approval_id),
                E::ApprovalExpired(answer) => answers.contains(&answer.approval_id),
                E::ApprovalCancelled(answer) => answers.contains(&answer.approval_id),
                _ => false,
            })
            .map(|event| event.id)
            .next_back()
            .or(answered_by)
            .or(person_answered_by)
            // Signed in: caused by the integration's `integration.signed_in`.
            .or(sign_in_wait.as_ref().and_then(|wait| wait.signed_in))
            .or(process_ended_by)
            .or(woke_by)
            .or(resumed_by)
            // Or by the last awaited child's recorded result.
            .or_else(|| {
                self.events_for_turn(turn)
                    .ok()?
                    .into_iter()
                    .filter(|event| match &event.payload {
                        E::AgentResultRecorded(r) => {
                            r.agent_id.is_some_and(|a| waited_for.agents.contains(&a))
                                || r.remote_task_id
                                    .is_some_and(|t| waited_for.remote.contains(&t))
                        }
                        E::RemoteTaskEnded(ended) => {
                            waited_for.remote.contains(&ended.remote_task_id)
                        }
                        _ => false,
                    })
                    .map(|event| event.id)
                    .next_back()
            })
            .or_else(|| events.last().map(|event| event.id))
            .ok_or_else(|| RuntimeError::Refused("the waiting turn has no events".to_owned()))?;

        let trigger = self.events.read_one(turn.trigger_event_id)?;
        let instruction = match trigger.map(|event| event.payload) {
            Some(
                E::UserMessageReceived(message)
                | E::TurnMessageReceived(oath_core::event::TurnMessageReceived { message, .. }),
            ) => crate::integration_prompts::instruction(
                &self.content_text(&message.content)?,
                message.integration_prompt.as_ref(),
            ),
            // A child's intent is its contract.
            _ if turn
                .agent_id
                .is_some_and(|agent| agent != turn.root_agent_id) =>
            {
                crate::agents::render_contract(&task, &self.required_of_contract(&task))
            }
            _ => String::new(),
        };
        // How long it ran before, for a root turn's wall-time limit.
        history.ran_ms = crate::agents::root_running_ms(all.iter(), turn.id, self.clock.now());
        Ok(crate::turn::Resumption {
            turn_id: turn.id,
            task,
            state,
            instruction,
            history,
            held,
            held_joins,
            answer,
            held_waits,
            held_sign_ins,
            person_answers,
            caused_by,
        })
    }

    /// The text a content reference holds, inline or in the artifact store.
    fn content_text(&self, content: &oath_core::event::ContentRef) -> RuntimeResult<String> {
        Ok(match content {
            oath_core::event::ContentRef::Inline { text, .. } => text.clone(),
            oath_core::event::ContentRef::Artifact { artifact_id, .. } => {
                String::from_utf8_lossy(&self.artifacts.get(*artifact_id)?).into_owned()
            }
        })
    }

    /// One attempt at creating a session and the records it needs.
    ///
    /// Separate from the trait method so that method can retry it: the
    /// reusable records are resolved on a reader and written by the writer,
    /// and a concurrent creation can win the gap between the two.
    async fn try_create_session(
        &self,
        principal_id: Option<PrincipalId>,
        initial: &InitialTask,
        workspace: Option<&std::path::Path>,
    ) -> RuntimeResult<SessionId> {
        // Resolved before anything is generated: a named principal that does not
        // exist is a refusal, not a row to create.
        let existing = {
            let reader = self.db.reader()?;
            match principal_id {
                Some(id) => Some(
                    oath_store::repository::principal::get(&reader, id)?
                        .ok_or(RuntimeError::PrincipalNotFound(id))?,
                ),
                // Looked up by identity, not searched for by label: the local
                // user has a fixed id (`oath_core::principal::LOCAL_USER`), so
                // this is a primary-key read and the singleton is enforced by
                // the same key rather than by a constraint on presentation data.
                None => oath_store::repository::principal::get(
                    &reader,
                    oath_core::principal::LOCAL_USER,
                )?,
            }
        };
        let ids = self.writer.ids();
        let session_id: SessionId = ids.next();
        let task_id: TaskId = ids.next();
        // The fixed identity when this call is minting the local user, so a
        // concurrent creation collides on the primary key and the retry above
        // resolves it. A generated id would let both inserts succeed and leave
        // one person with two identities.
        let principal_id = existing
            .as_ref()
            .map_or(oath_core::principal::LOCAL_USER, |p| p.id);
        let agent_id: AgentId = ids.next();
        // One root per directory, reused by every session on it, so a rule or a
        // trust record about the directory binds this session too. It is
        // recorded before the session, naming the principal only when one
        // already exists: the first session also creates the store's first
        // principal, in the commit below. The folder an editor named, or the
        // host's own, its project's extensions found and its policy files read
        // before the session's first request is decided.
        let (root, notices) = self.roots.open(
            workspace.unwrap_or(&self.config.workspace_root),
            existing
                .as_ref()
                .map(|principal| oath_execution::isolation::Attribution {
                    principal_id: principal.id,
                    session_id: None,
                    task_id: None,
                    agent_id: None,
                })
                .as_ref(),
        )?;
        for notice in notices.policy.iter().chain(&notices.extensions) {
            tracing::warn!(%notice, "a workspace's configuration was not wholly read");
        }
        let workspace_id: WorkspaceId = root.workspace.id;
        let now = self.clock.now();
        // The root's profile: the version in effect for its folder, built
        // in or a file's. A profile is a reusable versioned definition, and
        // `(name, version)` its second identity: one recorded is reused, never
        // recorded again.
        let root_definition = self
            .roots
            .profiles(workspace_id)?
            .get(&self.config.root_profile)
            .map(|loaded| loaded.definition.clone())
            .ok_or_else(|| {
                RuntimeError::Configuration("no root profile is in effect".to_owned())
            })?;
        let (profile, new_profile) = crate::profiles::record(
            &self.db,
            self.artifacts.as_ref(),
            &root_definition,
            AgentProfileId::generate(),
            now,
        )?;
        let profile_id = profile.id;

        let principal = Principal {
            id: principal_id,
            kind: PrincipalKind::User,
            display_name: Some(LOCAL_PRINCIPAL.to_owned()),
            tenant_scope: None,
            status: PrincipalStatus::Active,
            created_at: now,
        };
        let new_principal = existing.is_none();
        let session = Session {
            archived_from: None,
            id: session_id,
            principal_id,
            root_agent_id: Some(agent_id),
            status: SessionStatus::Active,
            lifecycle: SessionLifecycle::HostOwned,
            parent_session_id: None,
            fork_cursor: None,
            current_task_id: Some(task_id),
            active_worker_id: None,
            created_at: now,
            updated_at: now,
            version: 1,
            route_pin: None,
            reasoning: None,
            speed: None,
            title: None,
        };
        // The root's budget: the per-turn limits this host configures and the
        // bounds on its children. Its instance and its task name the same
        // record.
        let budget = oath_core::budget::Budget {
            id: self.writer.ids().next(),
            owner: oath_core::budget::BudgetOwner::Agent(agent_id),
            parent_budget_id: None,
            limits: self.config.held.now().limits.root_budget(),
            max_no_progress_iterations: None,
            created_at: now,
        };
        let task = Task {
            forked_from_task_id: None,
            continues_task_id: None,
            capability_request: Vec::new(),
            context_spec: Default::default(),
            workspace_spec: Default::default(),
            id: task_id,
            session_id,
            parent_task_id: None,
            assigned_agent_id: Some(agent_id),
            objective: initial.objective.clone(),
            deliverable: initial.deliverable.clone(),
            success_criteria: initial.success_criteria.clone(),
            // The person's terms, given when the task was created, by the
            // embedding API or an evaluation case's setup: `PERSON`, set
            // here at the act that wrote them and never read from their
            // words.
            initial_constraints: initial
                .initial_constraints
                .iter()
                .map(|words| ContractConstraint::new(words.clone(), ConstraintOrigin::Person))
                .collect(),
            budget_id: Some(budget.id),
            result_schema: initial.result_schema.clone(),
            contract_version: 1,
            created_at: now,
            amended_at: None,
        };
        let agent = AgentInstance {
            restart_of: None,
            id: agent_id,
            profile_id,
            principal_id,
            session_id,
            task_id,
            // The root agent is an ordinary instance. It differs by lineage and
            // grant scope, not by implementation.
            lineage: AgentLineage::root(agent_id),
            status: AgentStatus::Running,
            budget_id: Some(budget.id),
            // The root of the directory this session works in.
            workspace_id: Some(workspace_id),
            created_at: now,
            completed_at: None,
        };

        self.writer.commit(
            NewEvent::builder(
                StreamRef::session(session_id),
                now,
                DomainEvent::SessionCreated(oath_core::event::SessionCreated {
                    session_id,
                    principal_id,
                    parent_session_id: None,
                    fork_cursor: None,
                }),
            )
            .principal(principal_id)
            .session(session_id)
            .task(task_id)
            .agent(agent_id)
            .workspace(workspace_id)
            .build(),
            vec![
                // Only for a principal this call is minting. Reinserting an
                // existing one would fail the transaction and take the session
                // with it.
                StateMutation::InsertPrincipal(Box::new(principal)),
            ]
            .into_iter()
            .take(usize::from(new_principal))
            .chain(
                // Likewise: the root profile is written once and reused by every
                // session after the first.
                [StateMutation::InsertAgentProfile(Box::new(profile))]
                    .into_iter()
                    .take(usize::from(new_profile)),
            )
            .chain([
                StateMutation::InsertSession(Box::new(session)),
                StateMutation::InsertBudget(Box::new(budget)),
                StateMutation::InsertTask(Box::new(task)),
                StateMutation::InsertTaskState(Box::new(TaskState::initial(task_id, now))),
                StateMutation::InsertAgent(Box::new(agent)),
            ])
            .collect(),
        )?;

        // The root's grants are records from the session's start, issued by the
        // host's configuration, as each turn will bring them into line with it.
        self.root_grants(&SessionIdentity {
            session_id,
            principal_id,
            agent_id,
            workspace_id,
        })?;

        Ok(session_id)
    }
}

/// Those of `refs`, a completed look's, it showed the model.
pub(crate) fn shown_by(
    refs: &[oath_core::artifact::ArtifactRef],
) -> Vec<oath_core::ids::ArtifactId> {
    refs.iter()
        .filter(|one| one.role == oath_core::artifact::ArtifactRole::Output)
        .map(|one| one.artifact_id)
        .collect()
}

/// A session's durable identities, resolved from its records.
#[derive(Debug, Clone, Copy)]
struct SessionIdentity {
    session_id: SessionId,
    principal_id: PrincipalId,
    agent_id: AgentId,
    workspace_id: WorkspaceId,
}

/// A [`TokenEstimator`](oath_cognition::context::TokenEstimator) backed by a
/// provider adapter.
///
/// The seam for: the compiler prices fragments with the tokenizer of the model
/// it is compiling for, rather than with a shared guess.
#[derive(Debug)]
pub(crate) struct AdapterEstimator {
    adapter: Arc<dyn ProviderAdapter>,
    /// What an overflow showed the adapter undercounts by, as a count over
    /// an estimate.
    scale: Option<(u64, u64)>,
}

impl AdapterEstimator {
    /// The estimator of one deployment's adapter, the selected route's.
    pub(crate) fn new(adapter: Arc<dyn ProviderAdapter>) -> Self {
        Self {
            adapter,
            scale: None,
        }
    }

    /// The same, its every estimate of text scaled by what its deployment's
    /// calls showed: a count over an estimate, nothing where none showed any.
    pub(crate) const fn scaled(mut self, scale: Option<(u64, u64)>) -> Self {
        self.scale = scale;
        self
    }
}

/// The most conservative of several deployments' estimators: for any text,
/// the most tokens any of them counts. What a demand is planned with before a
/// route exists, for more headroom when estimation is uncertain, and before
/// routing it is uncertain which estimator applies.
#[derive(Debug)]
pub(crate) struct ConservativeEstimator {
    /// Each corrected by what its deployment's calls showed.
    each: Vec<AdapterEstimator>,
}

impl ConservativeEstimator {
    /// Over the deployments `router` holds that serve any of `workloads`:
    /// a route for one of them is never another's.
    pub(crate) fn serving(router: &Router, workloads: &[WorkloadClass]) -> Self {
        Self {
            each: router
                .registry()
                .deployments()
                .iter()
                .filter(|entry| workloads.iter().any(|w| entry.deployment.serves(*w)))
                .map(|entry| {
                    AdapterEstimator::new(Arc::clone(&entry.adapter))
                        .scaled(router.health().estimate_scale(entry.id()))
                })
                .collect(),
        }
    }
}

impl oath_cognition::context::TokenEstimator for ConservativeEstimator {
    fn estimate(&self, text: &str) -> u64 {
        self.each
            .iter()
            .map(|one| one.estimate(text))
            .max()
            .unwrap_or(text.len() as u64)
    }

    /// The most any of them prices an image at.
    fn estimate_attachment(&self, attachment: &oath_core::context::Attachment) -> u64 {
        self.each
            .iter()
            .map(|one| one.estimate_attachment(attachment))
            .max()
            .unwrap_or(oath_core::image::ESTIMATED_IMAGE_TOKENS)
    }
}

impl oath_cognition::context::TokenEstimator for AdapterEstimator {
    fn estimate(&self, text: &str) -> u64 {
        oath_inference::health::scaled(self.adapter.estimate_text_tokens(text), self.scale)
    }

    /// As the route's adapter counts an image, by its own rule, which nothing
    /// its text's count shows corrects.
    fn estimate_attachment(&self, attachment: &oath_core::context::Attachment) -> u64 {
        self.adapter.estimate_attachment_tokens(attachment)
    }
}

/// What a turn's last wait waited for: the children and remote tasks its
/// `turn.waiting` named, read by the payload's turn, since `turn.waiting` is
/// written on the turn's stream rather than tagged with it.
/// What a prompt that answered a paused session's question returns: its turn
/// still waits, on the pause now, until its person resumes the session.
fn paused_outcome(turn: &oath_core::session::Turn, task_status: TaskStatus) -> TurnOutcome {
    TurnOutcome {
        turn_id: turn.id,
        outcome: LoopOutcome::Waiting,
        status: TurnStatus::Waiting,
        assistant_message: None,
        failure: None,
        answer_failure: None,
        model_calls: 0,
        tool_calls: 0,
        task_status,
        waiting_on: Vec::new(),
        waiting_on_agents: Vec::new(),
        waiting_on_remote: Vec::new(),
        waiting_on_programs: Vec::new(),
        paused: true,
        waiting_on_processes: Vec::new(),
        waiting_on_question: None,
        waiting_on_sign_in: None,
    }
}

/// A waiting turn as a prompt that answered its question reports it while
/// it still waits on something else its last wait names: the answered question
/// no longer among it.
fn still_waiting_outcome(
    turn: &oath_core::session::Turn,
    wait: &oath_core::event::TurnWaiting,
    task_status: TaskStatus,
) -> TurnOutcome {
    TurnOutcome {
        waiting_on: wait.approval_ids.clone(),
        waiting_on_agents: wait.agent_ids.clone(),
        waiting_on_remote: wait.remote_task_ids.clone(),
        waiting_on_programs: wait.program_task_ids.clone(),
        waiting_on_processes: wait.process_ids.clone(),
        paused: false,
        ..paused_outcome(turn, task_status)
    }
}

/// The processes a `process.wait` call's arguments name, none for
/// arguments that do not parse.
fn waited_processes(arguments: &str) -> Vec<oath_core::ids::ProcessId> {
    serde_json::from_str::<serde_json::Value>(arguments)
        .ok()
        .and_then(|value| serde_json::from_value(value["process_ids"].clone()).ok())
        .unwrap_or_default()
}

/// Whether `tool` runs code that calls the host's tools itself.
fn makes_calls(tool: &str) -> bool {
    tool == "python.execute" || tool.starts_with("skill.")
}

/// What an agent's processes share a loopback and a `/tmp` by.
enum Shares {
    /// An agent program's, made as it was set to work.
    Programs(oath_execution::sandbox::shared::Shared),
    /// An agent's of this host's, made when one needs it; none where this host makes none, and
    /// each process has its own.
    Agents(Option<Arc<oath_execution::sandbox::shared::Own>>),
}

/// One that hears of what `told` tells, and is told at once: whatever was told before it
/// listened is looked for first. An agent program works beside the turn that gave it its task,
/// and may have asked its question after that turn stopped to wait and before anybody listened.
fn listening<T>(told: &tokio::sync::watch::Sender<T>) -> tokio::sync::watch::Receiver<T> {
    let mut hears = told.subscribe();
    hears.mark_changed();
    hears
}

#[cfg(test)]
mod tests {
    use super::*;
    use oath_cognition::context::TokenEstimator as _;
    use oath_inference::scripted::ScriptedModel;

    // A child that does not stop once asked is given up on after its grace,
    // rather than holding its parent's turn forever.
    #[tokio::test]
    async fn work_that_ignores_its_cancellation_is_given_up_on_after_its_grace() {
        let cancellation = Cancellation::new();
        cancellation.cancel();
        let given_up = within_grace(
            Box::pin(std::future::pending::<()>()),
            &cancellation,
            std::time::Duration::from_millis(20),
        )
        .await;
        assert_eq!(given_up, None);
    }

    // A child stops for its parent's cancellation or for a person's request for
    // it alone, whichever comes, and a cause already raised is seen at once
    // rather than when a linking task first runs.
    #[tokio::test]
    async fn a_childs_cause_is_raised_by_its_parent_or_by_a_request_for_it_alone() {
        let (parent, asked) = (Cancellation::new(), Cancellation::new());
        let cause = either(&parent, &asked);
        assert!(!cause.is_cancelled());
        asked.cancel();
        tokio::time::timeout(std::time::Duration::from_secs(5), cause.cancelled())
            .await
            .expect("a request for the child alone reaches it");
        assert!(!parent.is_cancelled(), "and leaves its parent running");

        let parent = Cancellation::new();
        parent.cancel();
        assert!(
            either(&parent, &Cancellation::new()).is_cancelled(),
            "a parent already cancelled is seen synchronously"
        );
    }

    // A child is listed as running here for exactly as long as its run, however
    // the run ends, so a person's `agent.cancel` reaches only a child that is
    // running.
    #[test]
    fn a_running_child_is_listed_only_while_it_runs() {
        let registry = RunningChildren::default();
        let agent_id = AgentId::generate();
        let asked = Cancellation::new();
        registry.lock().unwrap().insert(agent_id, asked.clone());
        {
            let _running = RunningChild {
                registry: Arc::clone(&registry),
                agent_id,
                asked,
            };
            assert!(registry.lock().unwrap().contains_key(&agent_id));
        }
        assert!(!registry.lock().unwrap().contains_key(&agent_id));
    }

    // And work that stops when asked is waited for, not abandoned; work never
    // asked to stop is never bounded by the grace at all.
    #[tokio::test]
    async fn work_that_stops_when_asked_or_is_never_asked_runs_to_its_end() {
        let cancellation = Cancellation::new();
        let watched = cancellation.clone();
        let stops = async move {
            watched.cancelled().await;
            "stopped"
        };
        cancellation.cancel();
        assert_eq!(
            within_grace(
                Box::pin(stops),
                &cancellation,
                std::time::Duration::from_secs(5)
            )
            .await,
            Some("stopped")
        );

        let untouched = Cancellation::new();
        let slow = async {
            tokio::time::sleep(std::time::Duration::from_millis(40)).await;
            "done"
        };
        assert_eq!(
            within_grace(
                Box::pin(slow),
                &untouched,
                std::time::Duration::from_millis(1)
            )
            .await,
            Some("done")
        );
    }

    // Before a route exists a demand is planned with the estimator that counts
    // the most, and a route compiles with its own.
    // Nothing told before anybody listened is waited for as though it had not been: the first
    // wait ends at once, and only the next is for what comes.
    #[tokio::test]
    async fn one_that_begins_to_listen_looks_at_once_for_what_it_missed() {
        let told = tokio::sync::watch::Sender::new(0);
        told.send_modify(|told| *told += 1);
        let mut hears = super::listening(&told);
        let soon = std::time::Duration::from_millis(50);
        assert!(tokio::time::timeout(soon, hears.changed()).await.is_ok());
        assert!(tokio::time::timeout(soon, hears.changed()).await.is_err());
        told.send_modify(|told| *told += 1);
        assert!(tokio::time::timeout(soon, hears.changed()).await.is_ok());
    }

    #[test]
    fn a_demand_estimates_with_the_most_conservative_deployment() {
        let coarse: Arc<dyn ProviderAdapter> =
            Arc::new(ScriptedModel::new(Vec::new()).with_chars_per_token(8));
        let fine: Arc<dyn ProviderAdapter> =
            Arc::new(ScriptedModel::new(Vec::new()).with_chars_per_token(2));
        let conservative = ConservativeEstimator {
            each: vec![
                AdapterEstimator::new(Arc::clone(&coarse)),
                AdapterEstimator::new(Arc::clone(&fine)),
            ],
        };
        let text = "x".repeat(80);
        assert_eq!(conservative.estimate(&text), 40);
        // Each by what its own calls showed.
        let shown = ConservativeEstimator {
            each: vec![
                AdapterEstimator::new(Arc::clone(&coarse)).scaled(Some((3, 1))),
                AdapterEstimator::new(Arc::clone(&fine)).scaled(Some((1, 2))),
            ],
        };
        assert_eq!(shown.estimate(&text), 30);
        assert_eq!(AdapterEstimator::new(coarse).estimate(&text), 10);
        assert_eq!(AdapterEstimator::new(fine).estimate(&text), 40);
    }

    // A route whose provider counted more than the host estimated is estimated
    // by that ratio after, rounded up, since an estimate is a ceiling.
    #[test]
    fn a_corrected_route_estimates_by_what_its_overflow_showed() {
        let adapter: Arc<dyn ProviderAdapter> =
            Arc::new(ScriptedModel::new(Vec::new()).with_chars_per_token(4));
        let text = "x".repeat(40);
        assert_eq!(
            AdapterEstimator::new(Arc::clone(&adapter)).estimate(&text),
            10
        );
        assert_eq!(
            AdapterEstimator::new(Arc::clone(&adapter))
                .scaled(Some((3, 2)))
                .estimate(&text),
            15
        );
        assert_eq!(
            AdapterEstimator::new(adapter)
                .scaled(Some((4, 3)))
                .estimate(&text),
            14,
            "thirteen and a third, rounded up"
        );
    }
}

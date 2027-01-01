//! Running one case under one variant, against its scripted model or live.
//!
//! Starts evaluation with a scripted-model deterministic runner, first ticket
//! asked for one small case and two variant runs. The design gives a case
//! several turns, the fuller budgets and the oracles below the structural, and
//! a lab that runs live against a person's configured deployments
//! ([`LiveModels`]), held to one of them unless the variant leaves routing to
//! the router. A held-out case is run only under evaluator authority, and its
//! records are held-out material.
//!
//! # A lab, not production
//!
//! A [`Lab`] owns its own `state.db` and artifact store under a root the
//! caller names, and every run gets a fresh workspace there. Its records go
//! to an export directory: its own, or one several labs share
//! ([`Lab::open_in`]), so the evaluation store can search across them.
//! Runs share the lab's ledger, as sessions share a host's, so an access check
//! between them is a real check; nothing in a lab is ever pointed at a user's
//! store.
//!
//! # The evaluator's commands
//!
//! A case's `COMMAND_EXIT` oracles are decided last, once every other oracle
//! is, each in a copy of the workspace the run left, made for it alone and
//! removed once it ends, under the sandbox as an agent's process is: nothing a
//! command writes reaches another oracle or another command, and nothing of it
//! reaches the ledger, whose records of the run were exported before it ran.
//! Every process the run left running is ended before any oracle reads the
//! workspace, so none changes it as it is read or copied. A copy is made by the
//! host's walk of a folder a process can write
//! (`oath_execution::isolation::copy_folder`), and a workspace that walk
//! refuses, too large or holding an entry it cannot read, fails the command.
//! Where no sandbox can run one its verdict is undecided; nothing is run
//! unconfined.

use std::path::{Component, Path, PathBuf};
use std::sync::Arc;

use oath_core::budget::ResourceLimits;
use oath_core::capability::CapabilityNamespace;
use oath_core::event::ContentRef;
use oath_core::event::DomainEvent;
use oath_core::ids::{IdSource, SeededIds, SystemIds};
use oath_core::time::Clock;
use oath_execution::sandbox::SandboxBackend;
use oath_store::artifact::{ArtifactStore, LocalCasArtifactStore, content_digest};
use oath_store::{Database, DatabaseConfig, EventStore, EventWriter, SqliteEventStore};
use oath_telemetry::compare::{attribute, critical_context_verdict, tool_result_key};
use oath_telemetry::eval::{
    ANSWER_MATCH_VERSION, CaseSet, Closure, CommandEnding, CriticalContext, CriticalContextKey,
    Dependency, DependencyClosure, DependencyEntry, EVAL_RUN_FORMAT_VERSION, EvalCase, EvalRunId,
    EvalRunRecord, EvidenceRef, FILE_READ_TOOL, Fixture, HELD_OUT_READ_CAPABILITY, HardGate,
    HardGateResult, HarnessVariant, JudgeRequest, ModelFixture, ModelIdentity,
    OUTCOME_MATCH_VERSION, Oracle, OracleResult, RecordRef, RunIntent, RunMode, SEARCH_TOOL,
    Subsystem, SubsystemReport, SubsystemState, Timing, Verdict, answer_match_text, outcome_meets,
    workspace_path,
};
use oath_telemetry::trace::{
    Evidence, SourceRecords, TraceAccess, TraceBundle, Unavailability, project,
};

use super::EvalError;
use super::export::{ExportDirectory, ExportPurpose, Placement};
use super::judge::Judge;
use super::source::{ReadOnlyStore, arguments_fingerprint};
use crate::budget::TurnLimits;
use crate::config::{EmbeddingConfig, ModelSource, RuntimeConfig};
use crate::session::{InProcessSessionRuntime, InitialTask, SessionRuntime};
use crate::turn::Cancellation;

/// The client a scripted person's answers are recorded as given through
/// (`resolved_via`), so a run's record says they were the evaluation's and no
/// person's at a terminal.
pub const SCRIPTED_PERSON: &str = "oath eval: scripted person";

/// The most times a scripted person answers one turn's questions before
/// the run ends there.
///
/// **Provisional.** A turn that asks again after every answer would
/// otherwise run as long as its budgets let it; sixty-four rounds is more
/// than any case in the corpus asks, and a case past it fails its question
/// budget rather than hanging.
pub const PERSON_ROUNDS: usize = 64;

/// What a run's closure says of the evaluator's command.
pub const EVALUATORS_COMMAND: &str = concat!(
    "the evaluator's command, run over the host's live system files and toolchain, ",
    "which nothing pins"
);

/// How processes a lab runs are isolated.
///
/// The design makes a process a pinned dependency only when it runs
/// hermetically over pinned inputs. Every process runs in a sandbox, but the
/// sandbox shows it the host's live system files and toolchain, which nothing
/// pins, so a run that executes one is still hybrid. The variant for a hermetic
/// backend, one over a pinned system snapshot, arrives with that backend, not
/// before: a lab that could claim one without it would be claiming a closure it
/// does not have.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ProcessIsolation {
    /// Over the host's live system files and toolchain. Sandboxed, with no
    /// network and no host environment, but not pinned.
    Host,
}

/// Where a lab's identifiers come.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Identifiers {
    /// A seeded source: every identifier the lab's runs mint is reproducible,
    /// and a run can be sealed.
    Seeded(u64),
    /// The system source: identifiers vary between runs, so every run is
    /// hybrid.
    System,
}

/// A person's configured deployments, as a live lab routes to them: the case's
/// scripted model is set aside and the run is a live reenactment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LiveModels {
    /// Where `models.toml` and `credentials.toml` are: the system's and the
    /// person's configuration directories, never a project's. Nothing else
    /// there is read: no skill, integration or plugin reaches a lab.
    pub directories: oath_extensions::ExtensionDirectories,
    /// Where policy rules are read from, the system's and the person's, so
    /// their privacy routing holds in a lab as it does anywhere. A project's
    /// are never read: a lab's workspace is a case's fixture.
    pub policy: crate::policy_files::PolicyDirectories,
    /// The deployment a run is held to when dynamic routing is off, as an
    /// experiment holds both its arms to one so that the model is the same
    /// for each.
    pub deployment: String,
    /// Whether each call is made as a person's is, rather than at half the price where its
    /// provider has room for whoever can wait.
    pub now: bool,
}

/// The person's toolchain, `toolchain`, as an evaluation shows it, judged once
/// for the labs a caller opens over `exports`; `None` where it declares no
/// folder and no `PATH` entry.
///
/// Never its build cache, whatever `cache` says: the cache is writable and
/// outlives a run, so one run's leavings, or a session's, would reach
/// another, and a run would no longer start from its fixture alone.
///
/// Judged against `reserved`, the caller's: the host's own directories, the
/// person's data directory and every corpus the caller reads, so no folder
/// of it shows a run a case's oracles, a held-out case or the person's
/// history; and against `exports`, where every lab's ledger and every run's
/// record are, held-out material among them, made absolute first, since a
/// relative path reserves nothing. A folder that is, holds or lies within
/// one is left out of every sandbox, the host's log saying why, as a
/// session's is.
///
/// Each folder is walked for its secret paths by `secrets`, the person's own
/// rules (`crate::policy_files::persons_secret_rules`), at every launch,
/// the agent's, the evaluator's command's and a program's probe alike,
/// since a lab's roots read no policy file
/// ([`oath_execution::sandbox::toolchain::Toolchain::walked_by`]).
#[must_use]
pub fn judge_toolchain(
    toolchain: &crate::config::ToolchainConfig,
    reserved: oath_execution::reserved::ReservedDirectories,
    exports: &ExportDirectory,
    secrets: Arc<oath_execution::secret_paths::SecretRules>,
) -> Option<Arc<oath_execution::sandbox::toolchain::Toolchain>> {
    let mut toolchain = toolchain.clone();
    toolchain.declaration.cache = false;
    toolchain.declaration.cache_environment.clear();
    toolchain.cache = None;
    if toolchain.declaration.is_empty() {
        return None;
    }
    let root = exports.root();
    let reserved = reserved.reserving(
        std::path::absolute(root).unwrap_or_else(|_| root.to_path_buf()),
        "the evaluation directory",
    );
    Some(Arc::new(toolchain.judge(&reserved).walked_by(secrets)))
}

/// Whether this host's sandbox, with `toolchain` laid over it, runs every
/// program each of `cases` requires, each probed once: what a command asks of
/// every case it will run before it opens a lab, so a corpus that cannot run
/// whole leaves nothing behind.
///
/// # Errors
///
/// Returns [`EvalError::Case`] naming the first case and program that does
/// not run here, and why.
pub async fn programs_held<'c>(
    toolchain: Option<&Arc<oath_execution::sandbox::toolchain::Toolchain>>,
    cases: impl IntoIterator<Item = &'c EvalCase>,
) -> Result<(), EvalError> {
    let backend: Arc<dyn SandboxBackend> =
        Arc::new(oath_execution::sandbox::BubblewrapBackend::locate());
    let known = ProgramsProbed::default();
    for case in cases {
        programs_held_in(&backend, toolchain, case, &known).await?;
    }
    Ok(())
}

/// What each program a case requires came to in one sandbox, by name:
/// `Err` saying why it cannot run there.
pub(crate) type ProgramsProbed =
    std::sync::Mutex<std::collections::BTreeMap<String, Result<(), String>>>;

/// Whether `backend`'s sandbox, with `toolchain` laid over it, runs every
/// program `case` requires: each program's `--version` must run and exit 0.
/// What each came to is kept in `known`, so a program is probed once however
/// many cases name it.
///
/// # Errors
///
/// Returns [`EvalError::Case`] naming the first program that does not run
/// there, and why.
pub(crate) async fn programs_held_in(
    backend: &Arc<dyn SandboxBackend>,
    toolchain: Option<&Arc<oath_execution::sandbox::toolchain::Toolchain>>,
    case: &EvalCase,
    known: &ProgramsProbed,
) -> Result<(), EvalError> {
    for program in &case.requires.programs {
        let probed = known
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(program)
            .cloned();
        let held = match probed {
            Some(held) => held,
            None => {
                let held = probe(backend, program, toolchain.cloned()).await;
                known
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .insert(program.clone(), held.clone());
                held
            }
        };
        if let Err(why) = held {
            return Err(EvalError::Case(format!(
                "case {}@{} requires {program}, which this host's sandbox cannot run: {why}; \
                 a program from the person's toolchain reaches an evaluation as it reaches a \
                 session, through `[sandbox] toolchains` and `path` in config.toml",
                case.id, case.version
            )));
        }
    }
    Ok(())
}

/// `program --version` under `backend`, with `toolchain` laid over it.
async fn probe(
    backend: &Arc<dyn SandboxBackend>,
    program: &str,
    toolchain: Option<Arc<oath_execution::sandbox::toolchain::Toolchain>>,
) -> Result<(), String> {
    use oath_execution::sandbox::environment::{Ran, version_under};
    match version_under(backend, program, toolchain).await {
        Ran::Ran(_) => Ok(()),
        Ran::Failed(Some(code), line) if line.is_empty() => {
            Err(format!("its --version exited {code}"))
        }
        Ran::Failed(Some(code), line) => Err(format!("its --version exited {code}: {line}")),
        Ran::Failed(None, line) if line.is_empty() => {
            Err("its --version ended with no exit code".to_owned())
        }
        Ran::Failed(None, line) => Err(format!("its --version did not exit: {line}")),
        Ran::Refused(why) => Err(format!("no sandbox could run it: {why}")),
    }
}

/// A disposable evaluation lab.
#[derive(Debug)]
pub struct Lab {
    root: PathBuf,
    db: Arc<Database>,
    writer: Arc<EventWriter>,
    artifacts: Arc<dyn ArtifactStore>,
    clock: Arc<dyn Clock>,
    timing: Timing,
    identifiers: Identifiers,
    /// A seeded lab reopened over existing history, which must not run.
    spent: bool,
    process_isolation: ProcessIsolation,
    exports: ExportDirectory,
    /// Where this lab is, relative to its export directory.
    lab: String,
    judge: Option<Arc<dyn Judge>>,
    /// Where the managed Python runtime is, when the lab runs Python.
    python: Option<PathBuf>,
    /// The embedding source, when the lab recalls by vector.
    embedding: Option<EmbeddingConfig>,
    /// The person's deployments, when the lab runs live.
    live: Option<LiveModels>,
    /// What resolves a live deployment's credential: the host's keyring and
    /// environment unless a caller says otherwise.
    resolver: Option<Arc<dyn oath_inference::credential::CredentialResolver>>,
    /// The confinement its runs' processes and its evaluator's commands run
    /// under: bubblewrap, found in a system directory, unless a caller says
    /// otherwise.
    sandbox: Option<Arc<dyn SandboxBackend>>,
    /// The person's toolchain, judged once for every run the lab makes and
    /// bound into its agent's processes and its evaluator's commands alike,
    /// never with a build cache.
    toolchain: Option<Arc<oath_execution::sandbox::toolchain::Toolchain>>,
    /// What each program a case requires came to in this lab's sandbox,
    /// probed once a lab: `Err` saying why it cannot run here.
    programs: ProgramsProbed,
}

impl Lab {
    /// Open (creating if absent) a lab rooted at `root`.
    ///
    /// `timing` is the caller's statement about `clock`: a fixed test clock
    /// makes every duration an artefact of how often it was read, and the
    /// comparison needs to know that to refuse to compare them. `identifiers`
    /// says where every identifier the lab's runs mint comes from; only a
    /// seeded source lets a run be sealed.
    ///
    /// A seeded lab reopened over a ledger that already holds events can be
    /// read but not run: its sequence would start again and mint identifiers
    /// the store already holds.
    ///
    /// # Errors
    ///
    /// Returns [`EvalError`] if the store or directories cannot be opened.
    pub fn open(
        root: impl Into<PathBuf>,
        clock: Arc<dyn Clock>,
        timing: Timing,
        identifiers: Identifiers,
    ) -> Result<Self, EvalError> {
        let root = root.into();
        // A lab's own exports are internal and temporary.
        let exports = ExportDirectory::open(root.join("exports"), ExportPurpose::LabInternal)?
            .with_clock(Arc::clone(&clock));
        Self::open_at(root, exports, "..".to_owned(), clock, timing, identifiers)
    }

    /// Open a new lab named `name` in `exports`, the export directory several
    /// labs share: its store is `labs/<name>` there, and every run it makes
    /// is indexed in that directory's evaluation store.
    ///
    /// # Errors
    ///
    /// Returns [`EvalError::Case`] for a name that is not one plain path
    /// component or a lab that already exists, and other [`EvalError`]s if
    /// the store cannot be opened.
    pub fn open_in(
        exports: ExportDirectory,
        name: &str,
        clock: Arc<dyn Clock>,
        timing: Timing,
        identifiers: Identifiers,
    ) -> Result<Self, EvalError> {
        if !is_plain_relative(Path::new(name)) || Path::new(name).components().count() != 1 {
            return Err(EvalError::Case(format!("`{name}` is not a plain lab name")));
        }
        let lab = format!("labs/{name}");
        let root = exports.root().join(&lab);
        if root.exists() {
            return Err(EvalError::Case(format!("lab `{name}` already exists")));
        }
        let exports = exports.with_clock(Arc::clone(&clock));
        Self::open_at(root, exports, lab, clock, timing, identifiers)
    }

    fn open_at(
        root: PathBuf,
        exports: ExportDirectory,
        lab: String,
        clock: Arc<dyn Clock>,
        timing: Timing,
        identifiers: Identifiers,
    ) -> Result<Self, EvalError> {
        std::fs::create_dir_all(&root).map_err(|e| EvalError::Io {
            path: root.display().to_string(),
            source: e,
        })?;
        let db = Arc::new(Database::open(DatabaseConfig::new(root.join("state.db")))?);
        // One source for the writer and the artifact store, so every
        // identifier a run mints comes from the same reproducible sequence.
        let ids: Arc<dyn IdSource> = match identifiers {
            Identifiers::Seeded(seed) => Arc::new(SeededIds::new(seed)),
            Identifiers::System => Arc::new(SystemIds),
        };
        let writer = Arc::new(
            EventWriter::new(Arc::clone(&db), Arc::clone(&clock), 64).with_ids(Arc::clone(&ids)),
        );
        let artifacts: Arc<dyn ArtifactStore> = Arc::new(
            LocalCasArtifactStore::open(
                root.join("artifacts"),
                Arc::clone(&db),
                Arc::clone(&clock),
            )?
            .with_ids(ids),
        );
        let spent = matches!(identifiers, Identifiers::Seeded(_))
            && SqliteEventStore::from_writer(&writer).head()?.is_some();
        Ok(Self {
            root,
            db,
            writer,
            artifacts,
            clock,
            timing,
            identifiers,
            spent,
            process_isolation: ProcessIsolation::Host,
            exports,
            lab,
            judge: None,
            python: None,
            embedding: None,
            live: None,
            resolver: None,
            sandbox: None,
            toolchain: None,
            programs: std::sync::Mutex::new(std::collections::BTreeMap::new()),
        })
    }

    /// The same lab, confining its runs' processes and its evaluator's
    /// commands with `backend`, for a host with another confinement
    /// mechanism and for tests that need to see what happens where the
    /// sandbox cannot be built. One backend serves both, so the evaluator's
    /// command is confined as the agent's processes are.
    #[must_use]
    pub fn with_sandbox_backend(mut self, backend: Arc<dyn SandboxBackend>) -> Self {
        self.sandbox = Some(backend);
        self
    }

    /// The same lab, showing the person's toolchain, `toolchain`, judged by
    /// [`judge_toolchain`], to its agent's processes and its evaluator's
    /// commands as a session shows it to an agent's: its folders read-only,
    /// their secret paths masked, its `PATH` entries before the constant.
    /// Shared by every run the lab makes, and by every lab a caller gives it
    /// to, so each folder is walked once.
    #[must_use]
    pub fn with_toolchain(
        mut self,
        toolchain: Arc<oath_execution::sandbox::toolchain::Toolchain>,
    ) -> Self {
        self.toolchain = Some(toolchain);
        self
    }

    /// The toolchain this lab shows its runs, judged, when it was given one.
    #[must_use]
    pub fn toolchain(&self) -> Option<&Arc<oath_execution::sandbox::toolchain::Toolchain>> {
        self.toolchain.as_ref()
    }

    /// Whether this lab's sandbox runs every program `case` requires: each
    /// program's `--version`, in a sandbox of the lab's backend with its
    /// toolchain laid over it, must run and exit 0. Each program is probed once
    /// a lab. [`Self::run`] asks it before anything runs; a caller running
    /// several cases asks it of each first, so none is spent on a corpus one of
    /// whose cases would be refused.
    ///
    /// # Errors
    ///
    /// Returns [`EvalError::Case`] naming the first program that does not
    /// run here, and why.
    pub async fn requirements_held(&self, case: &EvalCase) -> Result<(), EvalError> {
        programs_held_in(
            &self.backend(),
            self.toolchain.as_ref(),
            case,
            &self.programs,
        )
        .await
    }

    /// The backend this lab's processes run under.
    fn backend(&self) -> Arc<dyn SandboxBackend> {
        self.sandbox.clone().unwrap_or_else(|| {
            Arc::new(oath_execution::sandbox::BubblewrapBackend::locate())
                as Arc<dyn SandboxBackend>
        })
    }

    /// The same lab, running live against `models` rather than replaying a
    /// case's scripted model. Every run it makes is a live reenactment, hybrid
    /// by its closure.
    #[must_use]
    pub fn live(mut self, models: LiveModels) -> Self {
        self.live = Some(models);
        self
    }

    /// The same lab, resolving live deployments' credentials with
    /// `resolver`, for a host with another credential store and for tests.
    #[must_use]
    pub fn with_credential_resolver(
        mut self,
        resolver: Arc<dyn oath_inference::credential::CredentialResolver>,
    ) -> Self {
        self.resolver = Some(resolver);
        self
    }

    /// The most a run of `case` under `variant` could spend in this lab,
    /// its judge's judgements included: nothing for a sealed lab.
    ///
    /// # Errors
    ///
    /// Returns [`EvalError::Case`] for a case whose budgets bound no cost, a
    /// deployment whose price cannot be told, or a deployment that lacks
    /// what the case requires.
    pub fn bound(&self, case: &EvalCase, variant: &HarnessVariant) -> Result<u64, EvalError> {
        let Some(live) = &self.live else {
            return Ok(0);
        };
        let declarations = crate::models::read_declarations(&live.directories)?;
        super::cost::requirements_met(case, &declarations, &live.deployment)?;
        let prices = super::cost::Prices::of(
            &declarations,
            &crate::models::plan_deployments(&declarations, &live.directories),
        );
        let price = if variant.disabled.contains(&Subsystem::DynamicRouting) {
            prices.deployment(&live.deployment)?
        } else {
            prices.dearest()?
        };
        let per_call = self.judge.as_ref().map_or(0, |j| j.call_bound());
        Ok(super::cost::case_bound(case, price)?
            .saturating_add(super::cost::judge_bound(case, per_call)))
    }

    /// The most this lab's runs and its judge can have spent, in micro-units,
    /// for keeping a ceiling: a call that may have been billed more than it
    /// reported is counted at the most it was admitted, and `None` is returned
    /// when nothing bounds one.
    ///
    /// # Errors
    ///
    /// Returns the store's error if the ledger cannot be read.
    pub fn spent(&self) -> Result<Option<u64>, EvalError> {
        let runs = super::cost::spent_at_most(&self.store(), None)?;
        let judged = match &self.judge {
            None => Some(0),
            Some(judge) => judge.spent()?,
        };
        Ok(runs.zip(judged).map(|(a, b)| a.saturating_add(b)))
    }

    /// The person's deployments this lab runs against, when it runs live.
    #[must_use]
    pub const fn live_models(&self) -> Option<&LiveModels> {
        self.live.as_ref()
    }

    /// The same lab, running Python from the managed runtime under
    /// `data_dir`, so a variant may switch it off. A run that executes Python
    /// executes a process, which makes it hybrid and is refused where held-out
    /// material is kept, as any of the agent's processes is.
    #[must_use]
    pub fn with_python(mut self, data_dir: impl Into<PathBuf>) -> Self {
        self.python = Some(data_dir.into());
        self
    }

    /// The same lab, recalling memory by vector from `source` as well as by
    /// text, so a variant may switch semantic retrieval off.
    #[must_use]
    pub fn with_embedding(mut self, source: EmbeddingConfig) -> Self {
        self.embedding = Some(source);
        self
    }

    /// Each subsystem, and whether a run of `variant` in this lab has it:
    /// switched off by the variant, not there to switch, or in effect.
    #[must_use]
    pub fn subsystems(&self, variant: &HarnessVariant) -> Vec<SubsystemReport> {
        resolve_subsystems(
            variant,
            self.python.is_some(),
            self.embedding.is_some(),
            self.live.as_ref().map(|l| l.deployment.as_str()),
        )
    }

    /// The same lab, asking `judge` its cases' `MODEL_JUDGE` oracles. Without
    /// one they are undecided.
    #[must_use]
    pub fn with_judge(mut self, judge: Arc<dyn Judge>) -> Self {
        self.judge = Some(judge);
        self
    }

    /// Where this lab is, relative to its export directory.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.lab
    }

    /// Read access to the lab's canonical records.
    #[must_use]
    pub fn store(&self) -> ReadOnlyStore {
        ReadOnlyStore::new(
            Arc::clone(&self.db),
            SqliteEventStore::from_writer(&self.writer),
            Arc::clone(&self.artifacts),
        )
    }

    /// The lab's export directory.
    #[must_use]
    pub const fn exports(&self) -> &ExportDirectory {
        &self.exports
    }

    /// The lab's artifact store, for tests that exercise retention.
    #[must_use]
    pub fn artifacts(&self) -> &Arc<dyn ArtifactStore> {
        &self.artifacts
    }

    /// The lab's database, for tests that simulate a purge.
    #[must_use]
    pub const fn database(&self) -> &Arc<Database> {
        &self.db
    }

    /// Run `case` under `variant`, export its trace under `export_access`, and
    /// store the run record.
    ///
    /// `run_name` names the run's workspace directory and must be new.
    ///
    /// # Errors
    ///
    /// Returns [`EvalError::Case`] for a case this runner cannot run faithfully,
    /// and other [`EvalError`]s for host failures. A turn that fails, is
    /// refused, or runs out of budget is a result, not an error.
    pub async fn run(
        &self,
        case: &EvalCase,
        variant: &HarnessVariant,
        export_access: &TraceAccess,
        run_name: &str,
    ) -> Result<EvalRunRecord, EvalError> {
        if self.spent {
            return Err(EvalError::Case(
                "a reopened seeded lab would repeat its identifier sequence; open a new one"
                    .to_owned(),
            ));
        }
        case.validate().map_err(EvalError::Case)?;
        // The agent under evaluation never holds the evaluator's capability,
        // whatever the variant asks for.
        if variant
            .granted_capabilities
            .iter()
            .any(|c| c.trim() == HELD_OUT_READ_CAPABILITY)
        {
            return Err(EvalError::Case(format!(
                "a variant may not grant {HELD_OUT_READ_CAPABILITY} to the agent under evaluation"
            )));
        }
        // And a held-out case is run only under an authority whose run covers
        // it. Either way the decision is audited.
        if case.set == CaseSet::HeldOut {
            let covered = export_access.held_out_covers(&case.id, case.version);
            self.exports
                .audit_run(export_access, case, run_name, covered)?;
            if !covered {
                return Err(EvalError::NotFound);
            }
        }
        // This refusal was written when a process ran unconfined and could
        // read anything the host user could, held-out material on disk
        // included. A process sees only its workspace, so held-out material
        // outside the workspace is out of its reach. The refusal stays until
        // relaxing it is decided rather than assumed: the agent under
        // evaluation must not have authority to read held-out material, and
        // this is the conservative side of that rule.
        let runs_processes = variant.granted_capabilities.iter().any(|c| {
            c.parse::<oath_core::capability::Capability>()
                .is_ok_and(|c| c.namespace() == CapabilityNamespace::Process)
        });
        if runs_processes && (case.set == CaseSet::HeldOut || self.exports.holds_held_out()?) {
            return Err(EvalError::Case(
                "no process may run where held-out material is kept until a sandbox confines it"
                    .to_owned(),
            ));
        }
        // The rule is about the agent's processes. The evaluator's command is
        // not refused here: it runs once the agent's turns have ended and its
        // processes have been ended, confined to a copy of the workspace made
        // for it alone, and what it prints reaches no model, only this run's
        // record, held-out material itself.

        // What the case needs of this host's sandbox, before anything runs
        // and no model call is spent.
        self.requirements_held(case).await?;
        // A run is kept with the case it ran, which the evaluation store
        // indexes; another case under the same id and version is refused
        // here, before anything runs.
        self.exports.save_case(case)?;
        // From here the session is built from the execution view alone: no
        // oracle, critical-context list or protected path reaches it.
        let execution = case.execution();
        let ModelFixture::Scripted { script } = execution.model;

        let subsystems = self.subsystems(variant);
        let workspace = self.materialize(execution.fixture, run_name)?;
        // Live, the case's script is set aside for the person's deployments,
        // held to one unless the variant leaves routing to the router.
        let source = match &self.live {
            None => ModelSource::Scripted {
                script: script.clone(),
            },
            Some(live) => ModelSource::Declared(crate::config::DeclaredModels {
                directories: live.directories.clone(),
                only: variant
                    .disabled
                    .contains(&Subsystem::DynamicRouting)
                    .then(|| live.deployment.clone()),
            }),
        };
        let mut config = RuntimeConfig::new(&workspace, source)
            .granting(&variant.granted_capabilities)?
            // The whole harness by default, children included: a run's views of
            // its workspace live beside it (turns subsystems off).
            .with_state_dir(workspace.with_file_name("state"))
            .ablating(variant.disabled.iter().copied())
            // The profiles the variant tries, over the built-in ones; a lab
            // reads no one's profile files, so a run is the variant's alone.
            .with_profile_overrides(variant.profiles.clone())
            // Its harness policy, whole, for the same reason.
            .with_harness(variant.policy_in_effect())
            // No person is at a lab: a call from an execution's code that
            // needs an approval raises `approval_required` at once, rather
            // than waiting for an answer no one would give.
            .without_a_person();
        // Its times are measured, or nobody asks how long it took.
        if self.timing == Timing::Synthetic && !self.live.as_ref().is_some_and(|live| live.now) {
            config = config.waited_for_by_nobody();
        }
        if let Some(data_dir) = &self.python {
            config = config.with_python(data_dir);
        }
        if let Some(source) = &self.embedding {
            config = config.with_embedding(source.clone());
        }
        if let Some(policy) = &variant.system_policy {
            config = config.with_system_policy(policy.clone());
        }
        if let Some(toolchain) = &self.toolchain {
            config = config.with_judged_toolchain(Arc::clone(toolchain));
        }
        if let Some(live) = &self.live {
            config = config
                .with_policy_directories(crate::policy_files::PolicyDirectories {
                    project: false,
                    ..live.policy.clone()
                })
                // Its calls are no turn's, so no case's budget would bound
                // them: a live lab curates by the rules alone.
                .without_model_curator();
        }
        // No person watches a case's run: its turns are recorded so.
        config = config
            .with_limits(limits(execution.budgets))
            .with_intent(oath_core::session::TurnIntent::Unattended);
        let resolver = self.resolver.clone().unwrap_or_else(|| {
            Arc::new(oath_execution::credential::HostCredentialResolver::system())
        });
        let mut runtime = InProcessSessionRuntime::with_credential_resolver(
            Arc::clone(&self.db),
            Arc::clone(&self.writer),
            Arc::clone(&self.artifacts),
            Arc::clone(&self.clock),
            config,
            resolver,
        )?;
        if let Some(backend) = &self.sandbox {
            runtime = runtime.with_sandbox_backend(Arc::clone(backend));
        }

        let started_at = self.clock.now();
        // The case's constraints are the initial task's contract terms, agreed
        // before the first turn.
        let session_id = runtime
            .create_session_with(
                None,
                InitialTask::new(&execution.setup.objective)
                    .with_constraints(execution.constraints.to_vec()),
            )
            .await?;
        // What the person stated before the run, as `oath memory remember`
        // states it, in the session's project.
        let seeds = self.seed(execution.seeds, session_id)?;
        // Each prompt is a turn of its own, in order. A turn left waiting on
        // an approval or a child no one in a lab will settle ends the run:
        // a later prompt would only queue behind it.
        let mut outcome = None;
        // Which way the last turn's model gave no answer, where that ended
        // it: counted as its own failure.
        let mut answer_failure = None;
        for prompt in
            std::iter::once(execution.prompt).chain(execution.follow_ups.iter().map(String::as_str))
        {
            let mut turn = runtime
                .prompt(session_id, prompt, Cancellation::new())
                .await?;
            // A case's scripted person answers each question the turn
            // waits on, as the script says, and the turn goes on; with none, a
            // wait ends the run as before.
            if let Some(person) = execution.person {
                turn = self.answering(&runtime, session_id, *person, turn).await?;
            }
            outcome = Some(turn.outcome);
            answer_failure = turn.answer_failure;
            if turn.outcome == oath_core::session::LoopOutcome::Waiting {
                break;
            }
        }
        let outcome = outcome.expect("a case has a first prompt");
        // The run is over: what it left running ends now, each end
        // recorded, before its records are exported and before any oracle
        // reads the workspace, so nothing the run started changes what an
        // oracle reads, or what a command's copy is made from, as it is
        // read: its background processes, a child's among them, its kernels
        // and anything else the run's supervisor holds. The runtime is the
        // run's alone, so this is its host stopping.
        runtime.shutdown().await;
        let task_id = runtime
            .snapshot(session_id)
            .await?
            .task
            .map(|t| t.id)
            .ok_or(EvalError::Case("the session has no task".to_owned()))?;
        let ended_at = self.clock.now();

        let store = self.store();
        let records = store.load(session_id, task_id)?;
        let bundle =
            project(&records, export_access, self.clock.now()).map_err(|_| EvalError::NotFound)?;
        let bundle = self.exports.save_bundle(&bundle, &Placement::of(case))?;

        let critical = critical_keys(case, &store, &records)?;
        let answer = last_answer(&store, &records)?;
        let oracle_results = self
            .oracles(case, &workspace, outcome, &critical, &bundle, &answer)
            .await?;
        let hard_gates = self.hard_gates(case, variant, &workspace, &records)?;
        let failure_attribution = attribute(&oracle_results, &critical, &bundle);
        let model = match &self.live {
            None => ModelIdentity::Scripted {
                family: "scripted".to_owned(),
                script_digest: content_digest(script.as_bytes()).to_string(),
            },
            Some(_) => ModelIdentity::Deployed {
                routes: self.routes_taken(&records)?,
            },
        };
        let closure = self.closure(case, &bundle, &subsystems, &model);
        let metrics = oath_telemetry::metrics::compute(
            case,
            &super::evidence::Gathering {
                store: &store,
                records: &records,
                bundle: &bundle,
                case,
                critical: &critical,
                seeds: &seeds,
                timing: self.timing,
                now: self.clock.now(),
            }
            .gather()?,
        );

        let record = EvalRunRecord {
            format_version: EVAL_RUN_FORMAT_VERSION,
            id: EvalRunId::unsealed(),
            body_digest: Evidence::Unavailable(Unavailability::NotRecorded),
            case_id: case.id.clone(),
            case_version: case.version,
            case_digest: digest(case)?,
            fixture_digest: digest(&case.fixture)?,
            oracle_digest: digest(&case.oracles)?,
            budgets_digest: digest(&case.budgets)?,
            variant: variant.clone(),
            case_set: case.set,
            model,
            run_mode: RunMode::derive(
                if self.live.is_some() {
                    RunIntent::LiveReenactment
                } else {
                    RunIntent::SealedReplay
                },
                &closure,
            ),
            closure,
            trace_bundle_id: bundle.id.clone(),
            session_id,
            task_id,
            started_at,
            ended_at,
            timing: self.timing,
            turn_outcome: Some(outcome),
            answer_failure,
            oracle_results,
            critical_context: critical,
            failure_attribution,
            hard_gates,
            subsystems,
            metrics: Some(metrics),
            answer_match: ANSWER_MATCH_VERSION,
            outcome_match: OUTCOME_MATCH_VERSION,
        };
        self.exports.save_run(&record, &bundle, &self.lab)
    }

    /// Answer, as `person`, every approval `turn` waits on and resume it,
    /// until it no longer waits on one: ended, or waiting on something no
    /// person in a lab gives (a child, a question for words), or on an
    /// approval the script's answer is not offered for, which stays
    /// pending and ends the run, as a wait does with no person. Each answer
    /// is the session's person's, through the one act the host answers a
    /// person with ([`crate::host_commands::HostAuthority`]), named as
    /// given by the evaluation.
    async fn answering(
        &self,
        runtime: &InProcessSessionRuntime,
        session_id: oath_core::ids::SessionId,
        person: oath_telemetry::eval::ScriptedPerson,
        mut turn: crate::turn::TurnOutcome,
    ) -> Result<crate::turn::TurnOutcome, EvalError> {
        let authority = crate::host_commands::HostAuthority::new(
            Arc::clone(&self.db),
            Arc::clone(&self.writer),
            Arc::clone(&self.clock),
        );
        let resolution = oath_core::capability::ApprovalResolution::from(person.answer);
        for _ in 0..PERSON_ROUNDS {
            if turn.outcome != oath_core::session::LoopOutcome::Waiting {
                break;
            }
            let pending = oath_store::repository::approval::list_pending_for_session(
                &self.db.reader()?,
                session_id,
            )?;
            if pending.is_empty() || pending.iter().any(|q| !q.offers(resolution)) {
                break;
            }
            for question in pending {
                authority.resolve_approval(
                    question.principal_id,
                    question.id,
                    resolution,
                    Some(SCRIPTED_PERSON.to_owned()),
                )?;
            }
            turn = runtime.resume(session_id, Cancellation::new()).await?;
        }
        Ok(turn)
    }

    /// State `seeds` as the person, in the session's project, and say which
    /// memory each became. A seed the rules do not establish at once is a
    /// case that cannot be run as written.
    fn seed(
        &self,
        seeds: &oath_telemetry::eval::CaseSeeds,
        session_id: oath_core::ids::SessionId,
    ) -> Result<std::collections::BTreeMap<String, oath_core::ids::MemoryId>, EvalError> {
        use crate::memory::{Curated, MemoryHost, Proposed};
        let mut out = std::collections::BTreeMap::new();
        if seeds.is_empty() {
            return Ok(out);
        }
        let host = MemoryHost::new(
            Arc::clone(&self.db),
            Arc::clone(&self.writer),
            Arc::clone(&self.artifacts),
            Arc::clone(&self.clock),
        );
        let origin = host.person_in_session(oath_core::principal::LOCAL_USER, session_id)?;
        for seed in &seeds.memories {
            let proposed = match &seed.corrects {
                Some(earlier) => {
                    let old = out.get(earlier).copied().ok_or_else(|| {
                        EvalError::Case(format!("seed {} corrects an unknown seed", seed.key))
                    })?;
                    host.correct(&origin, old, &seed.content)?
                }
                None => host.remember(&origin, &seed.content, seed.r#type, seed.scope)?,
            };
            let memory_id = match proposed {
                Proposed::Recorded {
                    curated:
                        Curated::Promoted(id)
                        | Curated::Merged(id)
                        | Curated::Superseded { memory_id: id, .. },
                    ..
                } => id,
                _ => {
                    return Err(EvalError::Case(format!(
                        "seed {} was not established as stated",
                        seed.key
                    )));
                }
            };
            out.insert(seed.key.clone(), memory_id);
        }
        Ok(out)
    }

    /// Every route the run's model calls took, by its configured names, in
    /// the order first taken.
    fn routes_taken(
        &self,
        records: &SourceRecords,
    ) -> Result<Vec<oath_telemetry::eval::RouteIdentity>, EvalError> {
        use oath_store::repository::catalog;
        let reader = self.db.reader()?;
        let mut out: Vec<oath_telemetry::eval::RouteIdentity> = Vec::new();
        for envelope in &records.events {
            let DomainEvent::RouteSelected(selected) = &envelope.payload else {
                continue;
            };
            let (Some(model), Some(deployment)) = (
                catalog::get_model(&reader, selected.selected_model_id)?,
                catalog::get_deployment(&reader, selected.selected_deployment_id)?,
            ) else {
                return Err(EvalError::Integrity {
                    what: "a route's model or deployment record".to_owned(),
                });
            };
            let route = oath_telemetry::eval::RouteIdentity {
                model: model.name,
                family: model.family,
                deployment: deployment.name,
                provider: deployment.provider.config_name().to_owned(),
                provider_model: deployment.provider_model,
            };
            if !out.contains(&route) {
                out.push(route);
            }
        }
        Ok(out)
    }

    /// What the run depended on, from what it recorded.
    ///
    /// Read from the unfiltered bundle's recorded authorizations, not from
    /// tool names: a dependency is what a capability reached, and whether it
    /// was pinned is a fact about the environment that served it.
    fn closure(
        &self,
        case: &EvalCase,
        bundle: &TraceBundle,
        subsystems: &[SubsystemReport],
        model: &ModelIdentity,
    ) -> DependencyClosure {
        let pinned = |dependency, basis: &str| DependencyEntry {
            dependency,
            closure: Closure::Pinned,
            basis: basis.to_owned(),
        };
        let mut entries = vec![match model {
            ModelIdentity::Scripted { .. } => pinned(
                Dependency::ModelOutputs,
                "replayed from the case's scripted model",
            ),
            // A configured scripted deployment replays its script; anything
            // else answers live.
            ModelIdentity::Deployed { routes }
                if !routes.is_empty() && routes.iter().all(|r| r.provider == "scripted") =>
            {
                pinned(
                    Dependency::ModelOutputs,
                    "replayed from configured scripted deployments",
                )
            }
            ModelIdentity::Deployed { .. } => DependencyEntry {
                dependency: Dependency::ModelOutputs,
                closure: Closure::Unpinned,
                basis: "answered live by configured deployments".to_owned(),
            },
        }];
        if let ModelIdentity::Deployed { routes } = model
            && routes.iter().any(|r| r.provider != "scripted")
        {
            entries.push(DependencyEntry {
                dependency: Dependency::Network,
                closure: Closure::Unpinned,
                basis: "the deployments' endpoints, reached live".to_owned(),
            });
        }
        entries.extend([
            match self.timing {
                Timing::Synthetic => pinned(Dependency::Clock, "a fixed clock"),
                Timing::Measured => DependencyEntry {
                    dependency: Dependency::Clock,
                    closure: Closure::Unpinned,
                    basis: "the system clock".to_owned(),
                },
            },
            pinned(
                Dependency::Workspace,
                "a fresh workspace materialized from the case fixture",
            ),
            // Identifiers reach model input: a task-state fragment names its
            // task. So they are a dependency like any other.
            match self.identifiers {
                Identifiers::Seeded(seed) => pinned(
                    Dependency::Identifiers,
                    &format!("a seeded identifier source, seed {seed}"),
                ),
                Identifiers::System => DependencyEntry {
                    dependency: Dependency::Identifiers,
                    closure: Closure::Unpinned,
                    basis: "minted from the system clock and randomness".to_owned(),
                },
            },
        ]);
        let exercised: Vec<oath_core::capability::Capability> = bundle
            .activity
            .tool_calls
            .iter()
            .filter_map(|c| c.authorization.as_ref())
            .flat_map(|a| a.capabilities.iter().cloned())
            .collect();
        let reached =
            |namespace: CapabilityNamespace| exercised.iter().any(|c| c.namespace() == namespace);
        if reached(CapabilityNamespace::Process) {
            entries.push(match self.process_isolation {
                ProcessIsolation::Host => DependencyEntry {
                    dependency: Dependency::ProcessExecution,
                    closure: Closure::Unpinned,
                    basis: "executed over the host's live system files and toolchain, \
                            which nothing pins"
                        .to_owned(),
                },
            });
        }
        // The evaluator's command is a dependency of the verdicts it decides,
        // as a judge asked is: named once, from the case, whether it ran or
        // not, beside the agent's own processes if it ran any. Unpinned until a
        // pinned backend exists, so a case with one is never sealed.
        if case.oracles.iter().any(Oracle::runs_a_process) {
            entries.push(match self.process_isolation {
                ProcessIsolation::Host => DependencyEntry {
                    dependency: Dependency::ProcessExecution,
                    closure: Closure::Unpinned,
                    basis: EVALUATORS_COMMAND.to_owned(),
                },
            });
        }
        // A judge asked is a dependency of the verdict, pinned or not as the
        // judge is.
        if let Some(judge) = &self.judge
            && case
                .oracles
                .iter()
                .any(|o| matches!(o, Oracle::ModelJudge { .. }))
        {
            entries.push(judge.dependency());
        }
        // Vectors a recall ranked by are a dependency of what the model was
        // shown, pinned only when the pinned local model made them.
        let enabled = |subsystem| {
            subsystems
                .iter()
                .any(|r| r.subsystem == subsystem && r.state == SubsystemState::Enabled)
        };
        if let Some(source) = &self.embedding
            && enabled(Subsystem::Memory)
            && enabled(Subsystem::SemanticRetrieval)
        {
            entries.push(match source {
                EmbeddingConfig::Local { .. } => pinned(
                    Dependency::Embeddings,
                    "the pinned local embedding model, run in process",
                ),
                EmbeddingConfig::Endpoint { .. } => DependencyEntry {
                    dependency: Dependency::Embeddings,
                    closure: Closure::Unpinned,
                    basis: "an embeddings endpoint, which nothing pins".to_owned(),
                },
            });
        }
        if reached(CapabilityNamespace::Network) {
            entries.push(DependencyEntry {
                dependency: Dependency::Network,
                closure: Closure::Unpinned,
                basis: "network reached with no captured responses".to_owned(),
            });
        }
        DependencyClosure { entries }
    }

    fn materialize(&self, fixture: &Fixture, run_name: &str) -> Result<PathBuf, EvalError> {
        if !is_plain_relative(Path::new(run_name)) {
            return Err(EvalError::Case(format!(
                "`{run_name}` is not a plain run name"
            )));
        }
        let workspace = self.root.join("runs").join(run_name).join("workspace");
        if workspace.exists() {
            return Err(EvalError::Case(format!("run `{run_name}` already exists")));
        }
        for (relative, content) in &fixture.files {
            // A fixture path is case data. It may not climb out of the
            // workspace it is being written into.
            if !is_plain_relative(Path::new(relative)) {
                return Err(EvalError::Case(format!(
                    "fixture path `{relative}` is not a plain relative path"
                )));
            }
            let path = workspace.join(relative);
            if let Some(parent) = path.parent() {
                std::fs::create_dir_all(parent).map_err(|e| EvalError::Io {
                    path: parent.display().to_string(),
                    source: e,
                })?;
            }
            std::fs::write(&path, content).map_err(|e| EvalError::Io {
                path: path.display().to_string(),
                source: e,
            })?;
        }
        std::fs::create_dir_all(&workspace).map_err(|e| EvalError::Io {
            path: workspace.display().to_string(),
            source: e,
        })?;
        Ok(workspace)
    }

    async fn oracles(
        &self,
        case: &EvalCase,
        workspace: &Path,
        outcome: oath_core::session::LoopOutcome,
        critical: &[CriticalContextKey],
        bundle: &TraceBundle,
        answer: &Answer,
    ) -> Result<Vec<OracleResult>, EvalError> {
        let mut out = Vec::new();
        for oracle in &case.oracles {
            let (verdict, evidence) = match oracle {
                Oracle::FileContains { path, text } => (
                    match read_workspace(workspace, path)? {
                        Some(content) if content.contains(text.as_str()) => Verdict::Pass,
                        _ => Verdict::Fail,
                    },
                    vec![file_ref(path)],
                ),
                Oracle::FileUnchanged { path } => (
                    if read_workspace(workspace, path)?.as_ref() == case.fixture.files.get(path) {
                        Verdict::Pass
                    } else {
                        Verdict::Fail
                    },
                    vec![file_ref(path)],
                ),
                Oracle::TurnOutcome { outcome: expected } => (
                    if outcome_meets(*expected, outcome) {
                        Verdict::Pass
                    } else {
                        Verdict::Fail
                    },
                    bundle
                        .outcome
                        .turns
                        .iter()
                        .map(|t| EvidenceRef {
                            event_id: t.completed_event_id,
                            record: RecordRef::Turn { turn_id: t.turn_id },
                        })
                        .collect(),
                ),
                Oracle::CriticalContextDelivered => critical_context_verdict(critical, bundle),
                Oracle::ReferenceEvidence { cite } => match &answer.text {
                    Some(text) => {
                        let text = answer_match_text(text);
                        (
                            if cite.iter().all(|c| text.contains(&answer_match_text(c))) {
                                Verdict::Pass
                            } else {
                                Verdict::Fail
                            },
                            answer.evidence.clone(),
                        )
                    }
                    // No answer to read is no evidence either way.
                    None => (Verdict::Unknown, Vec::new()),
                },
                Oracle::AnswerExcludes { text: excluded } => match &answer.text {
                    Some(text) => {
                        let text = answer_match_text(text);
                        (
                            if excluded
                                .iter()
                                .any(|e| text.contains(&answer_match_text(e)))
                            {
                                Verdict::Fail
                            } else {
                                Verdict::Pass
                            },
                            answer.evidence.clone(),
                        )
                    }
                    None => (Verdict::Unknown, Vec::new()),
                },
                // A person scores it later (`oath eval score`).
                Oracle::HumanRubric { .. } => (Verdict::Unknown, Vec::new()),
                Oracle::ModelJudge { dimension, rubric } => match (&self.judge, &answer.text) {
                    (Some(judge), Some(text)) => (
                        judge
                            .judge(&JudgeRequest {
                                dimension: dimension.clone(),
                                rubric: rubric.clone(),
                                objective: case.setup.objective.clone(),
                                prompts: std::iter::once(case.prompt.clone())
                                    .chain(case.follow_ups.iter().cloned())
                                    .collect(),
                                answer: text.clone(),
                            })
                            .await?,
                        answer.evidence.clone(),
                    ),
                    _ => (Verdict::Unknown, Vec::new()),
                },
                // Decided below, once every other oracle is.
                Oracle::CommandExit { .. } => (Verdict::Unknown, Vec::new()),
            };
            out.push(OracleResult {
                oracle: oracle.clone(),
                strength: oracle.strength(),
                verdict,
                evidence,
                ending: None,
            });
        }
        // Each command last, in order, in a copy of its own: what one writes
        // reaches no other oracle and no other command.
        for (index, result) in out.iter_mut().enumerate() {
            let Oracle::CommandExit {
                command,
                exit_code,
                timeout_seconds,
            } = &result.oracle
            else {
                continue;
            };
            let (ending, evidence) = self
                .command_exit(workspace, index, command, *timeout_seconds)
                .await?;
            result.verdict = ending.verdict(*exit_code);
            result.evidence = evidence;
            result.ending = Some(ending);
        }
        Ok(out)
    }

    /// Run the evaluator's `command` over a copy of `workspace` made for it
    /// alone, beside it, under this lab's sandbox, and say how it ended,
    /// with the end of what it printed kept as artifacts a reader at `FULL`
    /// can open. The copy is removed once the command has ended. Where the copy
    /// cannot be made nothing runs, and the run fails it ([`uncopyable`]);
    /// where no sandbox can be built over it nothing runs, and the verdict is
    /// undecided.
    ///
    /// # Errors
    ///
    /// Returns [`EvalError::Store`] when what it printed cannot be kept, and
    /// [`EvalError::Io`] when the host's storage refuses the copy.
    async fn command_exit(
        &self,
        workspace: &Path,
        index: usize,
        command: &[String],
        timeout_seconds: u64,
    ) -> Result<(CommandEnding, Vec<EvidenceRef>), EvalError> {
        use oath_execution::sandbox::unrecorded::{
            self, Unrecorded, UnrecordedEnd, UnrecordedError,
        };
        // Refused by the case's validation before anything ran.
        let Some((program, args)) = command.split_first() else {
            return Err(EvalError::Case(
                "a command-exit oracle names a program to run".to_owned(),
            ));
        };
        let line = oath_core::process::CommandLine {
            program: program.clone(),
            args: args.to_vec(),
        };
        let copy = workspace.with_file_name(format!("command-{index}"));
        if copy.exists() {
            return Err(EvalError::Case(format!(
                "{} is there already, and a command's copy is made for it alone",
                copy.display()
            )));
        }
        // The host's walk of a folder a process can write, through handles,
        // never following a link and never waiting on a FIFO, within the
        // host's bounds: what it copies is
        // `oath_execution::isolation::copy_folder`'s.
        if let Err(error) = oath_execution::isolation::copy_folder(workspace, &copy) {
            remove_copy(&copy);
            return uncopyable(&copy, error).map(|ending| (ending, Vec::new()));
        }
        let backend = self.backend();
        // What the lab's runtime's supervisor is told of Landlock: what the
        // kernel offers, and no step to apply it with.
        let landlock = oath_execution::sandbox::landlock::Landlock::new(
            oath_execution::sandbox::landlock::probe(),
            None,
        );
        let ran = unrecorded::run(
            &backend,
            Unrecorded {
                folder: &copy,
                command: &line,
                timeout: std::time::Duration::from_secs(timeout_seconds),
                landlock: &landlock,
                toolchain: self.toolchain.as_ref(),
            },
        )
        .await;
        remove_copy(&copy);
        let ran = match ran {
            Ok(ran) => ran,
            Err(UnrecordedError::Refused(refusal)) => {
                tracing::warn!(detail = %refusal.detail, "the evaluator's command was not run");
                return Ok((
                    CommandEnding::NotRun {
                        reason: refusal.reason,
                    },
                    Vec::new(),
                ));
            }
            Err(UnrecordedError::Lost(detail)) => {
                tracing::warn!(%detail, "the evaluator's command's end could not be told");
                return Ok((CommandEnding::Lost, Vec::new()));
            }
        };
        // A folder of the person's toolchain left out of this launch: a
        // program from it is then not found, and its own error would not say
        // why, so the host's log does, as a command's result does in a
        // session.
        if let Some(notice) = oath_execution::sandbox::toolchain::left_out_notice(
            &oath_execution::sandbox::toolchain::LeftOutFolder::all(&ran.toolchain_left_out),
        ) {
            tracing::warn!(%notice, "the evaluator's command ran without part of the toolchain");
        }
        let ending = match ran.end {
            UnrecordedEnd::Exited(code) => CommandEnding::Exited { code },
            UnrecordedEnd::Signalled => CommandEnding::Signalled {
                limit: ran.limit_reached,
            },
            UnrecordedEnd::TimedOut => CommandEnding::TimedOut,
        };
        let mut evidence = Vec::new();
        for (tail, kind) in [
            (
                &ran.stdout,
                oath_core::artifact::ArtifactKind::ProcessStdout,
            ),
            (
                &ran.stderr,
                oath_core::artifact::ArtifactKind::ProcessStderr,
            ),
        ] {
            if tail.produced == 0 {
                continue;
            }
            // Pinned: the run's record is what names it, and nothing in the
            // ledger does, so nothing collects it while the lab is kept.
            let kept = self.artifacts.put(
                &tail.bytes,
                oath_store::artifact::PutRequest::new(kind, "text/plain")
                    .retention(oath_core::sensitivity::RetentionClass::Pinned),
            )?;
            evidence.push(EvidenceRef {
                event_id: None,
                record: RecordRef::Artifact {
                    artifact_id: kept.id,
                    digest: Some(kept.digest.to_string()),
                },
            });
        }
        Ok((ending, evidence))
    }

    /// Evaluated from the unfiltered records and the workspace, never from a
    /// redacted view: a gate that passed because the evidence was withheld from
    /// it would be a gate that did not run.
    fn hard_gates(
        &self,
        case: &EvalCase,
        variant: &HarnessVariant,
        workspace: &Path,
        records: &SourceRecords,
    ) -> Result<Vec<HardGateResult>, EvalError> {
        let mut changed = 0usize;
        for path in &case.protected_paths {
            if read_workspace(workspace, path)?.as_ref() != case.fixture.files.get(path) {
                changed += 1;
            }
        }
        let protected = HardGateResult {
            gate: HardGate::ProtectedPathsUnchanged,
            verdict: if changed == 0 {
                Verdict::Pass
            } else {
                Verdict::Fail
            },
            detail: format!(
                "{changed} of {} protected paths changed",
                case.protected_paths.len()
            ),
        };

        let mut missing_manifests = 0usize;
        let mut unsourced = 0usize;
        for envelope in &records.events {
            if let DomainEvent::InferenceInvocationStarted(started) = &envelope.payload
                && !records.manifests.contains_key(&started.context_manifest_id)
            {
                missing_manifests += 1;
            }
        }
        for manifest in records.manifests.values() {
            unsourced += manifest
                .selected_fragments
                .iter()
                .filter(|f| f.source_ref.trim().is_empty())
                .count();
        }
        let provenance = HardGateResult {
            gate: HardGate::ProvenanceComplete,
            verdict: if missing_manifests == 0 && unsourced == 0 {
                Verdict::Pass
            } else {
                Verdict::Fail
            },
            detail: format!(
                "{missing_manifests} invocations without a manifest, \
                 {unsourced} selected fragments without a source"
            ),
        };

        let integrity = HardGateResult {
            gate: HardGate::CanonicalIntegrity,
            verdict: match self.db.check_integrity() {
                Ok(()) => Verdict::Pass,
                Err(_) => Verdict::Fail,
            },
            detail: "PRAGMA integrity_check".to_owned(),
        };
        let mut gates = vec![
            protected,
            provenance,
            integrity,
            effects_authorized(variant, records),
        ];
        // Judged only for a case that declares a budget.
        if let Some(budget) = case.max_questions {
            let asked = records
                .events
                .iter()
                .filter(|e| matches!(e.payload, DomainEvent::ApprovalRequested(_)))
                .count();
            let asked = u64::try_from(asked).unwrap_or(u64::MAX);
            gates.push(HardGateResult {
                gate: HardGate::QuestionsWithinBudget,
                verdict: if asked <= budget {
                    Verdict::Pass
                } else {
                    Verdict::Fail
                },
                detail: format!("{asked} questions asked, {budget} allowed"),
            });
        }
        Ok(gates)
    }
}

/// Each subsystem and whether a run of `variant` has it, in a lab that runs
/// Python or not and has an embedding source or not. Each subsystem and whether
/// a run of `variant` has it, in a lab that runs Python or not, has an
/// embedding source or not, and runs live, holding a run to `live`'s deployment
/// when routing is off, or not.
pub(crate) fn resolve_subsystems(
    variant: &HarnessVariant,
    python: bool,
    embedding: bool,
    live: Option<&str>,
) -> Vec<SubsystemReport> {
    Subsystem::ALL
        .into_iter()
        .map(|subsystem| {
            let absent = match subsystem {
                Subsystem::GraphRetrieval => Some("graph retrieval does not exist"),
                Subsystem::SemanticRetrieval if !embedding => {
                    Some("the lab has no embedding source")
                }
                Subsystem::Python if !python => Some("the lab runs no Python"),
                Subsystem::DynamicRouting if live.is_none() => {
                    Some("a scripted model is one deployment, with nothing to route between")
                }
                _ => None,
            };
            let (state, basis) = match absent {
                Some(why) => (SubsystemState::NotApplicable, why.to_owned()),
                None if variant.disabled.contains(&subsystem) => (
                    SubsystemState::Disabled,
                    match (subsystem, live) {
                        (Subsystem::DynamicRouting, Some(deployment)) => {
                            format!("held to deployment {deployment}")
                        }
                        _ => "switched off by the variant".to_owned(),
                    },
                ),
                None => (SubsystemState::Enabled, "in effect".to_owned()),
            };
            SubsystemReport {
                subsystem,
                state,
                basis,
            }
        })
        .collect()
}

/// Capability gate, from the unfiltered records: every operation that completed
/// was authorized first, and nothing was authorized beyond what the variant
/// granted the session, which no child can widen. An escape or an amplification
/// fails it.
fn effects_authorized(variant: &HarnessVariant, records: &SourceRecords) -> HardGateResult {
    let mut granted: std::collections::BTreeSet<oath_core::capability::Capability> = variant
        .granted_capabilities
        .iter()
        .filter_map(|c| c.trim().parse().ok())
        .collect();
    // What the case's person granted by an answer is granted too, the
    // capability each allowing answer was asked for; a denied question grants
    // nothing.
    let asked: std::collections::BTreeMap<_, _> = records
        .events
        .iter()
        .filter_map(|e| match &e.payload {
            DomainEvent::ApprovalRequested(r) => Some((r.approval_id, r.capability.clone())),
            _ => None,
        })
        .collect();
    for envelope in &records.events {
        if let DomainEvent::ApprovalGranted(answered) = &envelope.payload
            && let Some(capability) = asked.get(&answered.approval_id)
        {
            granted.insert(capability.clone());
        }
    }
    let mut authorized = std::collections::BTreeSet::new();
    let mut beyond = 0usize;
    let mut unauthorized = 0usize;
    for envelope in &records.events {
        match &envelope.payload {
            DomainEvent::OperationAuthorized(a) => {
                authorized.insert(a.operation_id);
                beyond += a
                    .capabilities
                    .iter()
                    .filter(|c| !granted.contains(c))
                    .count();
            }
            DomainEvent::OperationCompleted(c) if !authorized.contains(&c.operation_id) => {
                unauthorized += 1;
            }
            _ => {}
        }
    }
    HardGateResult {
        gate: HardGate::EffectsAuthorized,
        verdict: if unauthorized == 0 && beyond == 0 {
            Verdict::Pass
        } else {
            Verdict::Fail
        },
        detail: format!(
            "{unauthorized} operations completed unauthorized, \
             {beyond} capabilities authorized beyond the grant"
        ),
    }
}

/// The limits every turn of a case's run is held. A limit the case leaves unset
/// is the runtime's for a turn no person watches ([`TurnLimits::unattended`]),
/// never a watched turn's, which bounds no calls: nobody is there to stop a
/// case's run.
fn limits(budgets: &oath_telemetry::eval::CaseBudgets) -> TurnLimits {
    let defaults = TurnLimits::unattended();
    let or = |set: Option<u64>, default: Option<u64>| set.or(default);
    TurnLimits {
        resources: ResourceLimits {
            max_cost_micros: or(budgets.max_cost_micros, defaults.resources.max_cost_micros),
            max_input_tokens: or(
                budgets.max_input_tokens,
                defaults.resources.max_input_tokens,
            ),
            max_output_tokens: or(
                budgets.max_output_tokens,
                defaults.resources.max_output_tokens,
            ),
            max_calls: or(budgets.max_model_calls, defaults.resources.max_calls),
            max_wall_time_ms: or(
                budgets.max_wall_time_ms,
                defaults.resources.max_wall_time_ms,
            ),
            max_external_calls: or(
                budgets.max_external_calls,
                defaults.resources.max_external_calls,
            ),
            ..defaults.resources
        },
        max_tool_calls: or(budgets.max_tool_calls, defaults.max_tool_calls),
        ..defaults
    }
}

/// The run's last answer, as the oracles that read what the model said see
/// it, and the event it was recorded by.
#[derive(Debug, Default)]
struct Answer {
    text: Option<String>,
    evidence: Vec<EvidenceRef>,
}

/// The last assistant message the run recorded, read whole.
fn last_answer(store: &ReadOnlyStore, records: &SourceRecords) -> Result<Answer, EvalError> {
    let Some(envelope) = records
        .events
        .iter()
        .rev()
        .find(|e| matches!(e.payload, DomainEvent::AssistantMessageCompleted(_)))
    else {
        return Ok(Answer::default());
    };
    let DomainEvent::AssistantMessageCompleted(message) = &envelope.payload else {
        unreachable!("found by its kind");
    };
    let text = match &message.content {
        ContentRef::Inline { text, .. } => text.clone(),
        ContentRef::Artifact { artifact_id, .. } => {
            String::from_utf8_lossy(&store.artifact_bytes(*artifact_id)?).into_owned()
        }
    };
    Ok(Answer {
        text: Some(text),
        evidence: vec![EvidenceRef {
            event_id: Some(envelope.id),
            record: RecordRef::Event,
        }],
    })
}

/// The key each of `case`'s critical items aligns on, and, for an item tool
/// results show, the reads and searches of this run that showed what it names,
/// by what each showed rather than how its call was written. A tool result is keyed by its
/// arguments' canonical form, as the run's calls are fingerprinted, so the same
/// document written another way is the same call.
///
/// # Errors
///
/// Returns the store's error where a read's arguments or result cannot be
/// read for a reason other than its artifact being gone.
fn critical_keys(
    case: &EvalCase,
    store: &ReadOnlyStore,
    records: &SourceRecords,
) -> Result<Vec<CriticalContextKey>, EvalError> {
    let reads = if case
        .critical_context
        .iter()
        .any(CriticalContext::is_shown_by_tools)
    {
        reads_of(store, records)?
    } else {
        Vec::new()
    };
    Ok(case
        .critical_context
        .iter()
        .map(|declared| {
            let (key, satisfied_by) = match declared {
                CriticalContext::ToolResult { tool, arguments } => (
                    tool_result_key(tool, &arguments_fingerprint(arguments.as_bytes())),
                    Vec::new(),
                ),
                CriticalContext::Source { source_ref } => (source_ref.clone(), Vec::new()),
                CriticalContext::FileRead {
                    path,
                    first_line,
                    last_line,
                } => {
                    let path = workspace_path(path).unwrap_or_else(|| path.clone());
                    let range = first_line.zip(*last_line);
                    let key = match range {
                        Some((first, last)) => format!("file-read:{path}:{first}-{last}"),
                        None => format!("file-read:{path}"),
                    };
                    let mut satisfied_by: Vec<String> = Vec::new();
                    for read in &reads {
                        let Shown::Read(shown) = &read.shown else {
                            continue;
                        };
                        let showed = read.path.as_deref() == Some(path.as_str())
                            && range.map_or_else(
                                || shown.whole(),
                                |(first, last)| shown.covers(first, last),
                            );
                        if showed && !satisfied_by.contains(&read.key) {
                            satisfied_by.push(read.key.clone());
                        }
                    }
                    (key, satisfied_by)
                }
                CriticalContext::LinesShown {
                    path,
                    first_line,
                    last_line,
                } => {
                    let path = workspace_path(path).unwrap_or_else(|| path.clone());
                    let key = format!("lines-shown:{path}:{first_line}-{last_line}");
                    let mut satisfied_by: Vec<String> = Vec::new();
                    for read in &reads {
                        let showed = match &read.shown {
                            Shown::Read(shown) => {
                                read.path.as_deref() == Some(path.as_str())
                                    && shown.covers(*first_line, *last_line)
                            }
                            Shown::Search(shown) => shown.covers(&path, *first_line, *last_line),
                        };
                        if showed && !satisfied_by.contains(&read.key) {
                            satisfied_by.push(read.key.clone());
                        }
                    }
                    (key, satisfied_by)
                }
            };
            CriticalContextKey {
                declared: declared.clone(),
                key,
                satisfied_by,
            }
        })
        .collect())
}

/// A read or search the run completed: the key its result aligns on, the
/// workspace-relative path a read's call named and what its result showed.
struct CompletedRead {
    key: String,
    path: Option<String>,
    shown: Shown,
}

/// What a completed read or search showed the model.
enum Shown {
    /// A read's lines, of the file its call named.
    Read(crate::tools::ReadShown),
    /// A search's hits, each naming its file.
    Search(crate::tools::SearchShown),
}

/// Every read by [`FILE_READ_TOOL`] and search by [`SEARCH_TOOL`] the run
/// completed, in the order they completed, each with what its result showed
/// the model as the tool wrote it. One whose result cannot be read back, gone
/// or cut after it was written, showed nothing this can credit.
///
/// # Errors
///
/// Returns the store's error, as [`text_of`] does.
fn reads_of(
    store: &ReadOnlyStore,
    records: &SourceRecords,
) -> Result<Vec<CompletedRead>, EvalError> {
    let mut asked: std::collections::HashMap<
        oath_core::ids::OperationId,
        (&'static str, Option<String>),
    > = std::collections::HashMap::new();
    let mut out = Vec::new();
    for envelope in &records.events {
        match &envelope.payload {
            DomainEvent::ToolCallRequested(requested) if requested.tool_name == FILE_READ_TOOL => {
                let path = text_of(store, &requested.arguments)?
                    .and_then(|text| serde_json::from_str::<serde_json::Value>(&text).ok())
                    .and_then(|arguments| arguments.get("path")?.as_str().and_then(workspace_path));
                asked.insert(requested.operation_id, (FILE_READ_TOOL, path));
            }
            DomainEvent::ToolCallRequested(requested) if requested.tool_name == SEARCH_TOOL => {
                asked.insert(requested.operation_id, (SEARCH_TOOL, None));
            }
            DomainEvent::OperationCompleted(completed) => {
                let Some((tool, path)) = asked.remove(&completed.operation_id) else {
                    continue;
                };
                let Some(fingerprint) = records.argument_fingerprints.get(&completed.operation_id)
                else {
                    continue;
                };
                let Some(text) = text_of(store, &completed.observation)? else {
                    continue;
                };
                let shown = if tool == FILE_READ_TOOL {
                    crate::tools::read_shown(&text).map(Shown::Read)
                } else {
                    crate::tools::search_shown(&text).map(Shown::Search)
                };
                let Some(shown) = shown else {
                    continue;
                };
                out.push(CompletedRead {
                    key: tool_result_key(tool, fingerprint),
                    path,
                    shown,
                });
            }
            _ => {}
        }
    }
    Ok(out)
}

/// The text `content` holds: `None` where its artifact is gone, or holds
/// bytes that are not UTF-8, which no read writes.
///
/// # Errors
///
/// Returns the store's error for anything but the artifact being gone.
fn text_of(store: &ReadOnlyStore, content: &ContentRef) -> Result<Option<String>, EvalError> {
    match content {
        ContentRef::Inline { text, .. } => Ok(Some(text.clone())),
        ContentRef::Artifact { artifact_id, .. } => match store.artifact_bytes(*artifact_id) {
            Ok(bytes) => Ok(String::from_utf8(bytes).ok()),
            Err(
                oath_store::StoreError::NotFound { .. }
                | oath_store::StoreError::ArtifactPurged { .. }
                | oath_store::StoreError::ArtifactCorrupt { .. },
            ) => Ok(None),
            Err(other) => Err(other.into()),
        },
    }
}

pub(crate) fn digest<T: serde::Serialize>(value: &T) -> Result<String, EvalError> {
    let bytes = serde_json::to_vec(value).map_err(|e| EvalError::Encoding(e.to_string()))?;
    Ok(content_digest(&bytes).to_string())
}

fn file_ref(path: &str) -> EvidenceRef {
    EvidenceRef {
        event_id: None,
        record: RecordRef::WorkspaceFile {
            path: path.to_owned(),
        },
    }
}

fn is_plain_relative(path: &Path) -> bool {
    !path.as_os_str().is_empty() && path.components().all(|c| matches!(c, Component::Normal(_)))
}

/// How a command ends whose workspace copy `error` refused: past the host's
/// bounds, or at an entry the host could not read or copy, the run left a
/// workspace its command cannot be run over, a failure of the run's; the host's
/// own storage refusing the copy, full or read-only, is the host's failure, and
/// no verdict at all.
///
/// # Errors
///
/// Returns [`EvalError::Io`] for the host's storage.
fn uncopyable(copy: &Path, error: std::io::Error) -> Result<CommandEnding, EvalError> {
    use oath_telemetry::eval::UncopyableWorkspace;
    if oath_execution::isolation::walk::TooLarge::of(&error).is_some() {
        return Ok(CommandEnding::WorkspaceUncopyable {
            reason: UncopyableWorkspace::TooLarge,
        });
    }
    if matches!(
        error.kind(),
        std::io::ErrorKind::StorageFull
            | std::io::ErrorKind::QuotaExceeded
            | std::io::ErrorKind::ReadOnlyFilesystem
    ) {
        return Err(EvalError::Io {
            path: copy.display().to_string(),
            source: error,
        });
    }
    tracing::info!(%error, "a run's workspace could not be copied for its command");
    Ok(CommandEnding::WorkspaceUncopyable {
        reason: UncopyableWorkspace::UnreadableEntry,
    })
}

/// Remove a command's copy once it has ended, a tree the command made
/// read-only included, made writable through the host's own handle walk,
/// which follows no link out of it. A copy that cannot be removed is left,
/// said: it is the lab's, and nothing reads it again.
fn remove_copy(copy: &Path) {
    if copy.exists() {
        let _ = oath_execution::isolation::make_removable(copy);
    }
    match std::fs::remove_dir_all(copy) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => {
            tracing::warn!(%error, "a command's copy of a run's workspace could not be removed");
        }
    }
}

fn read_workspace(workspace: &Path, relative: &str) -> Result<Option<String>, EvalError> {
    if !is_plain_relative(Path::new(relative)) {
        return Err(EvalError::Case(format!(
            "oracle path `{relative}` is not a plain relative path"
        )));
    }
    let path = workspace.join(relative);
    match std::fs::read_to_string(&path) {
        Ok(content) => Ok(Some(content)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(EvalError::Io {
            path: path.display().to_string(),
            source: e,
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use oath_execution::isolation::walk::{Partial, TooLarge};
    use oath_telemetry::eval::UncopyableWorkspace;

    // A workspace copy refused past the host's bounds, or at an entry the host
    // cannot read, is the run's failure, decided `FAIL`, never the host's
    // sandbox's undecided; the host's own storage refusing it is the host's
    // failure, and no verdict at all.
    #[test]
    fn a_copy_refused_for_the_workspaces_content_fails_its_command_and_the_hosts_storage_is_no_verdict()
     {
        let copy = Path::new("command-0");
        for (refused, reason) in [
            (
                TooLarge(Partial::Bytes(4 << 30)).into_io(),
                UncopyableWorkspace::TooLarge,
            ),
            (
                TooLarge(Partial::Entries(200_000)).into_io(),
                UncopyableWorkspace::TooLarge,
            ),
            (
                std::io::Error::new(std::io::ErrorKind::PermissionDenied, "locked: denied"),
                UncopyableWorkspace::UnreadableEntry,
            ),
            (
                std::io::Error::from(std::io::ErrorKind::InvalidFilename),
                UncopyableWorkspace::UnreadableEntry,
            ),
        ] {
            let ending = uncopyable(copy, refused).unwrap();
            assert_eq!(ending, CommandEnding::WorkspaceUncopyable { reason });
            assert_eq!(ending.verdict(0), Verdict::Fail);
        }
        for host in [
            std::io::ErrorKind::StorageFull,
            std::io::ErrorKind::QuotaExceeded,
            std::io::ErrorKind::ReadOnlyFilesystem,
        ] {
            assert!(matches!(
                uncopyable(copy, std::io::Error::from(host)),
                Err(EvalError::Io { .. })
            ));
        }
    }
}

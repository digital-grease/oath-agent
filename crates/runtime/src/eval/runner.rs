//! Running one case under one variant against the scripted model.
//!
//! Starts evaluation with a scripted-model deterministic runner, first ticket
//! asks for one small case and two variant runs. This is that runner and no
//! more: one turn, one fixture, one scripted model. A live reenactment runner
//! and repetitions are later tickets. A held-out case is run only under
//! evaluator authority, and its records are held-out material.
//!
//! # A lab, not production
//!
//! A [`Lab`] owns its own `state.db`, artifact store and export directory
//! under a root the caller names, and every run gets a fresh workspace there.
//! Runs share the lab's ledger, as sessions share a host's, so an access check
//! between them is a real check; nothing in a lab is ever pointed at a user's
//! store.

use std::path::{Component, Path, PathBuf};
use std::sync::Arc;

use oath_core::capability::CapabilityNamespace;
use oath_core::event::DomainEvent;
use oath_core::ids::{IdSource, SeededIds, SystemIds};
use oath_core::time::Clock;
use oath_store::artifact::{ArtifactStore, LocalCasArtifactStore, content_digest};
use oath_store::{Database, DatabaseConfig, EventStore, EventWriter, SqliteEventStore};
use oath_telemetry::compare::{attribute, critical_context_verdict, tool_result_key};
use oath_telemetry::eval::{
    CaseSet, Closure, CriticalContext, CriticalContextKey, Dependency, DependencyClosure,
    DependencyEntry, EVAL_CASE_FORMAT_VERSION, EVAL_RUN_FORMAT_VERSION, EvalCase, EvalRunId,
    EvalRunRecord, EvidenceRef, Fixture, HELD_OUT_READ_CAPABILITY, HardGate, HardGateResult,
    HarnessVariant, ModelFixture, ModelIdentity, Oracle, OracleResult, RecordRef, RunIntent,
    RunMode, Timing, Verdict,
};
use oath_telemetry::trace::{
    Evidence, SourceRecords, TraceAccess, TraceBundle, Unavailability, project,
};

use super::EvalError;
use super::export::{ExportDirectory, ExportPurpose, Placement};
use super::source::ReadOnlyStore;
use crate::budget::TurnLimits;
use crate::config::{ModelSource, RuntimeConfig};
use crate::session::{InProcessSessionRuntime, InitialTask, SessionRuntime};
use crate::turn::Cancellation;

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
        // A lab's exports are internal and temporary.
        let exports = ExportDirectory::open(root.join("exports"), ExportPurpose::LabInternal)?
            .with_clock(Arc::clone(&clock));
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
        })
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
        if case.format_version != EVAL_CASE_FORMAT_VERSION {
            return Err(EvalError::Case(format!(
                "case format {} is not {EVAL_CASE_FORMAT_VERSION}",
                case.format_version
            )));
        }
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
        // A run is kept with the case it ran, which the evaluation store
        // indexes; another case under the same id and version is refused
        // here, before anything runs.
        self.exports.save_case(case)?;
        // From here the session is built from the execution view alone: no
        // oracle, critical-context list or protected path reaches it.
        let execution = case.execution();
        let ModelFixture::Scripted { script } = execution.model;

        let workspace = self.materialize(execution.fixture, run_name)?;
        let mut config = RuntimeConfig::new(
            &workspace,
            ModelSource::Scripted {
                script: script.clone(),
            },
        )
        .granting(&variant.granted_capabilities)?;
        if let Some(policy) = &variant.system_policy {
            config = config.with_system_policy(policy.clone());
        }
        config = config.with_limits(TurnLimits {
            max_tool_calls: execution
                .budgets
                .max_tool_calls
                .or(TurnLimits::default().max_tool_calls),
            ..TurnLimits::default()
        });
        let runtime = InProcessSessionRuntime::new(
            Arc::clone(&self.db),
            Arc::clone(&self.writer),
            Arc::clone(&self.artifacts),
            Arc::clone(&self.clock),
            config,
        )?;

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
        let turn = runtime
            .prompt(session_id, execution.prompt, Cancellation::new())
            .await?;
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

        let critical = critical_keys(case);
        let oracle_results = self.oracles(case, &workspace, turn.outcome, &critical, &bundle)?;
        let hard_gates = self.hard_gates(case, &workspace, &records)?;
        let failure_attribution = attribute(&oracle_results, &critical, &bundle);
        let closure = self.closure(&bundle);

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
            model: ModelIdentity {
                family: "scripted".to_owned(),
                script_digest: content_digest(script.as_bytes()).to_string(),
            },
            run_mode: RunMode::derive(RunIntent::SealedReplay, &closure),
            closure,
            trace_bundle_id: bundle.id.clone(),
            session_id,
            task_id,
            started_at,
            ended_at,
            timing: self.timing,
            turn_outcome: Some(turn.outcome),
            oracle_results,
            critical_context: critical,
            failure_attribution,
            hard_gates,
        };
        self.exports.save_run(&record, &bundle)
    }

    /// What the run depended on, from what it recorded.
    ///
    /// Read from the unfiltered bundle's recorded authorizations, not from
    /// tool names: a dependency is what a capability reached, and whether it
    /// was pinned is a fact about the environment that served it.
    fn closure(&self, bundle: &TraceBundle) -> DependencyClosure {
        let pinned = |dependency, basis: &str| DependencyEntry {
            dependency,
            closure: Closure::Pinned,
            basis: basis.to_owned(),
        };
        let mut entries = vec![
            pinned(
                Dependency::ModelOutputs,
                "replayed from the case's scripted model",
            ),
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
        ];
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

    fn oracles(
        &self,
        case: &EvalCase,
        workspace: &Path,
        outcome: oath_core::session::LoopOutcome,
        critical: &[CriticalContextKey],
        bundle: &TraceBundle,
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
                    if *expected == outcome {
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
            };
            out.push(OracleResult {
                oracle: oracle.clone(),
                strength: oracle.strength(),
                verdict,
                evidence,
            });
        }
        Ok(out)
    }

    /// Evaluated from the unfiltered records and the workspace, never from a
    /// redacted view: a gate that passed because the evidence was withheld from
    /// it would be a gate that did not run.
    fn hard_gates(
        &self,
        case: &EvalCase,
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
        Ok(vec![protected, provenance, integrity])
    }
}

fn critical_keys(case: &EvalCase) -> Vec<CriticalContextKey> {
    case.critical_context
        .iter()
        .map(|declared| CriticalContextKey {
            key: match declared {
                CriticalContext::ToolResult { tool, arguments } => {
                    tool_result_key(tool, &content_digest(arguments.as_bytes()).to_string())
                }
                CriticalContext::Source { source_ref } => source_ref.clone(),
            },
            declared: declared.clone(),
        })
        .collect()
}

fn digest<T: serde::Serialize>(value: &T) -> Result<String, EvalError> {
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

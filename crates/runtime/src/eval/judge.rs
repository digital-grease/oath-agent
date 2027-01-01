//! The model judge a case's `MODEL_JUDGE` oracles ask.
//!
//! A judge is evaluation machinery, not the system under evaluation: its
//! call is not the run's, so it is not in the lab's ledger and does not count
//! against the case's budgets. What it answered is a dependency of the run all
//! the same, and the run's closure says whether it was pinned.
//!
//! It is blinded by construction. It is handed a [`JudgeRequest`], which has
//! no field for the model, the deployment, the variant, a confidence the run
//! reported or another oracle's score, so nothing it is shown can favour one
//! side of an experiment.

use std::collections::VecDeque;
use std::sync::Mutex;

use oath_store::artifact::content_digest;
use oath_telemetry::eval::{
    Closure, Dependency, DependencyEntry, JudgeRequest, Verdict, read_judge_answer,
};

use super::EvalError;

/// Something that judges one dimension of a run against a rubric.
#[async_trait::async_trait]
pub trait Judge: Send + Sync + std::fmt::Debug {
    /// How a run's closure records what this judge answered.
    fn dependency(&self) -> DependencyEntry;

    /// The judge's verdict. An answer it cannot read is `UNKNOWN`, never a
    /// pass.
    ///
    /// # Errors
    ///
    /// Returns [`EvalError`] when the judge could not be asked at all.
    async fn judge(&self, request: &JudgeRequest) -> Result<Verdict, EvalError>;

    /// The most one judgement can cost, in micro-units, for a live
    /// experiment's bound. Nothing, for a judge that calls no model.
    fn call_bound(&self) -> u64 {
        0
    }

    /// What every judgement so far cost, in micro-units, or `None` when
    /// that cannot be told.
    ///
    /// # Errors
    ///
    /// Returns [`EvalError`] when the judge's records cannot be read.
    fn spent(&self) -> Result<Option<u64>, EvalError> {
        Ok(Some(0))
    }
}

/// A judge asking a configured deployment, live.
///
/// It is one session in a store of its own, held to the deployment the
/// person named, with no tool, no memory, no child and its own policy,
/// `JUDGE_POLICY`: so its call is routed, priced and recorded like any
/// other, the person's privacy routing holds for it, and it is never the
/// lab's. Each judgement is held to [`super::cost::JUDGE_MAX_INPUT_TOKENS`]
/// in and [`super::cost::JUDGE_MAX_OUTPUT_TOKENS`] out, the bound a live
/// experiment counts it at.
pub struct LiveJudge {
    runtime: crate::session::InProcessSessionRuntime,
    store: super::source::ReadOnlyStore,
    deployment: String,
    scripted: bool,
    per_call: u64,
}

impl std::fmt::Debug for LiveJudge {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LiveJudge")
            .field("deployment", &self.deployment)
            .finish_non_exhaustive()
    }
}

impl LiveJudge {
    /// A judge keeping its store under `root`, asking `models`' deployment,
    /// its credential resolved by `resolver`, or the host's keyring and
    /// environment.
    ///
    /// # Errors
    ///
    /// Returns [`EvalError::Case`] for a deployment no `models.toml`
    /// declares, or one whose cost cannot be bounded, and other
    /// [`EvalError`]s if its store cannot be opened.
    pub fn open(
        root: &std::path::Path,
        models: &super::runner::LiveModels,
        resolver: Option<std::sync::Arc<dyn oath_inference::credential::CredentialResolver>>,
    ) -> Result<Self, EvalError> {
        let resolver = resolver.unwrap_or_else(|| {
            std::sync::Arc::new(oath_execution::credential::HostCredentialResolver::system())
        });
        use std::sync::Arc;

        use oath_core::eval::Subsystem;
        use oath_store::artifact::{ArtifactStore, LocalCasArtifactStore};
        use oath_store::{Database, DatabaseConfig, EventWriter, SqliteEventStore};

        let declarations = crate::models::read_declarations(&models.directories)?;
        let prices = super::cost::Prices::of(
            &declarations,
            &crate::models::plan_deployments(&declarations, &models.directories),
        );
        let price = prices.deployment(&models.deployment)?;
        let scripted = declarations.deployments.iter().any(|d| {
            d.name == models.deployment
                && d.provider == oath_core::inference::ProviderKind::Scripted
        });
        let workspace = root.join("workspace");
        std::fs::create_dir_all(&workspace).map_err(|e| EvalError::Io {
            path: workspace.display().to_string(),
            source: e,
        })?;
        let clock: Arc<dyn oath_core::time::Clock> = Arc::new(oath_core::time::SystemClock);
        let db = Arc::new(Database::open(DatabaseConfig::new(root.join("state.db")))?);
        let writer = Arc::new(EventWriter::new(Arc::clone(&db), Arc::clone(&clock), 64));
        let artifacts: Arc<dyn ArtifactStore> = Arc::new(LocalCasArtifactStore::open(
            root.join("artifacts"),
            Arc::clone(&db),
            Arc::clone(&clock),
        )?);
        let mut limits = crate::budget::TurnLimits::unattended();
        limits.resources.max_input_tokens = Some(super::cost::JUDGE_MAX_INPUT_TOKENS);
        limits.resources.max_output_tokens = Some(super::cost::JUDGE_MAX_OUTPUT_TOKENS);
        limits.max_tool_calls = Some(0);
        // One call, held before it is sent to its input and output (the
        // turn's admission of each call), so `per_call` bounds a judgement.
        limits.resources.max_calls = Some(1);
        let mut config = crate::config::RuntimeConfig::new(
            &workspace,
            crate::config::ModelSource::Declared(crate::config::DeclaredModels {
                directories: models.directories.clone(),
                only: Some(models.deployment.clone()),
            }),
        )
        .with_system_policy(oath_telemetry::eval::JUDGE_POLICY)
        .with_policy_directories(crate::policy_files::PolicyDirectories {
            project: false,
            ..models.policy.clone()
        })
        .with_limits(limits)
        // No person watches it.
        .with_intent(oath_core::session::TurnIntent::Unattended)
        .ablating([
            Subsystem::Memory,
            Subsystem::Subagents,
            Subsystem::Python,
            Subsystem::SemanticRetrieval,
        ]);
        if !models.now {
            config = config.waited_for_by_nobody();
        }
        let store = super::source::ReadOnlyStore::new(
            Arc::clone(&db),
            SqliteEventStore::from_writer(&writer),
            Arc::clone(&artifacts),
        );
        let runtime = crate::session::InProcessSessionRuntime::with_credential_resolver(
            db, writer, artifacts, clock, config, resolver,
        )?;
        Ok(Self {
            runtime,
            store,
            deployment: models.deployment.clone(),
            scripted,
            per_call: price_of_call(price),
        })
    }
}

fn price_of_call(price: super::cost::Price) -> u64 {
    super::cost::bound_tokens(
        price,
        super::cost::JUDGE_MAX_INPUT_TOKENS,
        super::cost::JUDGE_MAX_OUTPUT_TOKENS,
    )
}

#[async_trait::async_trait]
impl Judge for LiveJudge {
    fn dependency(&self) -> DependencyEntry {
        DependencyEntry {
            dependency: Dependency::JudgeOutputs,
            closure: if self.scripted {
                Closure::Pinned
            } else {
                Closure::Unpinned
            },
            basis: if self.scripted {
                format!(
                    "replayed by configured scripted deployment {}",
                    self.deployment
                )
            } else {
                format!("answered live by deployment {}", self.deployment)
            },
        }
    }

    async fn judge(&self, request: &JudgeRequest) -> Result<Verdict, EvalError> {
        use crate::session::SessionRuntime as _;
        let session = self
            .runtime
            .create_session(&format!("judge {}", request.dimension))
            .await?;
        let turn = self
            .runtime
            .prompt(session, &request.render(), crate::turn::Cancellation::new())
            .await?;
        Ok(turn
            .assistant_message
            .as_deref()
            .map_or(Verdict::Unknown, read_judge_answer))
    }

    fn call_bound(&self) -> u64 {
        self.per_call
    }

    fn spent(&self) -> Result<Option<u64>, EvalError> {
        super::cost::spent_at_most(&self.store, None)
    }
}

/// A judge whose answers were captured: each request is answered with the
/// next answer in order, and one asked past its last answers nothing it
/// could read. Pinned, so a run judged by it can be sealed.
#[derive(Debug)]
pub struct ScriptedJudge {
    digest: String,
    answers: Mutex<VecDeque<String>>,
    asked: Mutex<Vec<String>>,
}

impl ScriptedJudge {
    /// A judge answering `answers`, each the judge's whole reply.
    #[must_use]
    pub fn new(answers: Vec<String>) -> Self {
        let digest = content_digest(answers.join("\n\u{1e}\n").as_bytes()).to_string();
        Self {
            digest,
            answers: Mutex::new(answers.into()),
            asked: Mutex::new(Vec::new()),
        }
    }

    /// Every request it was given, as rendered for it, in order.
    #[must_use]
    pub fn asked(&self) -> Vec<String> {
        self.asked
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }
}

#[async_trait::async_trait]
impl Judge for ScriptedJudge {
    fn dependency(&self) -> DependencyEntry {
        DependencyEntry {
            dependency: Dependency::JudgeOutputs,
            closure: Closure::Pinned,
            basis: format!("replayed from captured judge answers, {}", self.digest),
        }
    }

    async fn judge(&self, request: &JudgeRequest) -> Result<Verdict, EvalError> {
        self.asked
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push(request.render());
        let answer = self
            .answers
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .pop_front();
        Ok(answer.map_or(Verdict::Unknown, |text| read_judge_answer(&text)))
    }
}

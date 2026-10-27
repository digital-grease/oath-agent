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

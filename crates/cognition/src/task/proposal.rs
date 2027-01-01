//! Model-produced task-state proposals, and the validation they must survive.
//!
//! A `TaskStateProposal` may change execution state and MUST NOT rewrite the
//! objective, the deliverable, or the success criteria. Those belong to the
//! `Task` contract, and changing one is a separately versioned, separately
//! evented, separately authorized amendment.
//!
//! The reason is stated and worth repeating where the code is: otherwise a model
//! that can report progress can also redefine the standard its progress is
//! measured against.
//!
//! # Two layers of defence, deliberately
//!
//! The first is structural: [`TaskStateProposal`] has no contract field, so a
//! *validated* proposal cannot express an amendment however it was built. That
//! is the same argument as [`oath_core::task::TaskState`] having none.
//!
//! The second is at the boundary: a model produces JSON, and JSON can contain
//! any key at all. [`TaskStateProposal::parse`] therefore inspects the raw
//! object before deserializing it, so an attempt to write `objective` is a named
//! rejection rather than a field serde quietly ignored. Lists four things
//! validation must reject and this is where three of them are caught.

use oath_core::ids::{EventId, TaskId};
use oath_core::task::{TaskPlanRef, TaskState, TaskStateField, TaskStatus};
use oath_core::time::Timestamp;
use serde::{Deserialize, Serialize};

/// Field names that belong to the `Task` contract.
///
/// A proposal naming any of them is rejected outright rather than having the
/// field dropped, because a model that asked to change the objective and was
/// silently ignored will believe it succeeded.
const CONTRACT_FIELDS: &[&str] = &[
    "objective",
    "deliverable",
    "success_criteria",
    "initial_constraints",
    "contract_version",
    "amended_at",
    "result_schema",
    "budget_id",
    "parent_task_id",
    "session_id",
    "assigned_agent_id",
];

/// Field names that name a plan body rather than a plan reference.
///
/// Second rejection rule, "a plan has one home": execution state references a
/// [`oath_core::task::TaskPlan`] version, it does not embed one.
const PLAN_BODY_FIELDS: &[&str] = &["steps", "plan", "plan_steps", "current_plan"];

/// A model's proposed change to execution state.
///
/// Every field is optional and absent means "leave it alone", so a proposal that
/// wants to add one unresolved question does not have to restate the whole
/// record and cannot clear the rest by omission.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TaskStateProposal {
    /// The task this proposes a change to.
    pub task_id: TaskId,
    /// The version the model believed the state was at.
    ///
    /// The design requires this: it is what stops late model output overwriting
    /// newer execution state. Independent of
    /// [`oath_core::task::Task::contract_version`], and a mismatch is a
    /// concurrency failure rather than a contract question.
    pub expected_task_state_version: u64,
    /// A new lifecycle status.
    pub status: Option<TaskStatus>,
    /// Work finished.
    pub completed: Option<Vec<String>>,
    /// Work in progress.
    pub current: Option<Vec<String>>,
    /// Work that cannot proceed.
    pub blocked: Option<Vec<String>>,
    /// Files the task is working against.
    pub active_files: Option<Vec<String>>,
    /// Symbols the task is working against.
    pub active_symbols: Option<Vec<String>>,
    /// Questions that affect the task and are not yet answered.
    pub unresolved: Option<Vec<String>>,
    /// The plan version now in force.
    ///
    /// Both permit a proposal to change the plan reference, fourth rejection
    /// rule exists *because* it is permitted: a proposal must not advance it to
    /// a version that does not exist. That rule is enforced in
    /// [`TaskStateProposal::validate`] against the plan versions the host says
    /// exist.
    pub current_plan_ref: Option<TaskPlanRef>,
    /// What the session is to be called, which is nothing of the task's state: the host gives it
    /// to the session, and only from its own agent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    // `active_constraint_ids` is absent and stays absent: a runtime constraint
    // is created by the host from a denial or a discovery, never proposed by a
    // model.
}

/// Why a proposal was refused.
///
/// A rejection is a validation outcome and never a contract amendment path.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum ProposalRejection {
    /// The proposal is not valid JSON, or not an object.
    #[error("a task-state proposal must be a JSON object: {detail}")]
    Malformed {
        /// What was wrong with it.
        detail: String,
    },

    /// The proposal named a field the `Task` contract owns.
    #[error(
        "`{field}` belongs to the task contract; changing it is an amendment, not a state update"
    )]
    ContractField {
        /// Which field.
        field: String,
    },

    /// The proposal embedded a plan instead of referencing one.
    #[error("`{field}` embeds a plan body; a plan has one home and is referenced by version")]
    EmbeddedPlan {
        /// Which field.
        field: String,
    },

    /// The proposal named a field that is not part of execution state.
    #[error("`{field}` is not a task-state field")]
    UnknownField {
        /// Which field.
        field: String,
    },

    /// The proposal points at a plan version that does not exist.
    ///
    /// Fourth rejection rule. Until a plan store exists no version does, so
    /// this is the answer to every plan reference — which is a more useful
    /// thing to tell a model than "unknown field".
    #[error("plan version {version} does not exist for this task")]
    UnknownPlanVersion {
        /// The version the proposal named.
        version: u64,
    },

    /// The proposal is for a different task than the one being executed.
    #[error("the proposal names task {proposed} but the agent is executing {actual}")]
    WrongTask {
        /// What the proposal named.
        proposed: TaskId,
        /// What the agent is actually executing.
        actual: TaskId,
    },

    /// Execution state moved after the model produced the proposal.
    #[error("execution state is at version {actual} but the proposal was built against {expected}")]
    StaleVersion {
        /// What the proposal expected.
        expected: u64,
        /// What the state is actually at.
        actual: u64,
    },

    /// The proposed lifecycle move is not one the runtime performs.
    #[error("{detail}")]
    InvalidTransition {
        /// Why the move is refused.
        detail: String,
    },
}

impl TaskStateProposal {
    /// An empty proposal against `task_id` at `version`, changing nothing.
    ///
    /// There is deliberately no `Default`: a proposal with no task and no
    /// expected version is not a meaningful value, and one that defaulted to
    /// version zero would be a stale proposal that looked deliberate.
    #[must_use]
    pub const fn empty(task_id: TaskId, expected_task_state_version: u64) -> Self {
        Self {
            task_id,
            expected_task_state_version,
            status: None,
            completed: None,
            current: None,
            blocked: None,
            active_files: None,
            active_symbols: None,
            unresolved: None,
            current_plan_ref: None,
            title: None,
        }
    }

    /// Parse a model's `task.update` arguments.
    ///
    /// # Errors
    ///
    /// Returns [`ProposalRejection::ContractField`],
    /// [`ProposalRejection::EmbeddedPlan`], or
    /// [`ProposalRejection::UnknownField`] for a proposal that reaches outside
    /// execution state, naming the offending field rather than dropping it.
    pub fn parse(arguments: &str) -> Result<Self, ProposalRejection> {
        let value: serde_json::Value =
            serde_json::from_str(arguments).map_err(|e| ProposalRejection::Malformed {
                detail: e.to_string(),
            })?;
        let object = value
            .as_object()
            .ok_or_else(|| ProposalRejection::Malformed {
                detail: "the arguments are not an object".to_owned(),
            })?;

        // Checked in this order so the most specific complaint wins: a proposal
        // carrying `objective` is refused for naming the contract, not for
        // naming something serde does not know about.
        for key in object.keys() {
            if CONTRACT_FIELDS.contains(&key.as_str()) {
                return Err(ProposalRejection::ContractField { field: key.clone() });
            }
            if PLAN_BODY_FIELDS.contains(&key.as_str()) {
                return Err(ProposalRejection::EmbeddedPlan { field: key.clone() });
            }
        }

        serde_json::from_value(value).map_err(|e| {
            let message = e.to_string();
            // serde's `deny_unknown_fields` message names the field; hoisting it
            // into a typed rejection keeps "avoid forcing the model to parse
            // free-form error prose" true for this path too.
            match message
                .strip_prefix("unknown field `")
                .and_then(|rest| rest.split('`').next())
            {
                Some(field) => ProposalRejection::UnknownField {
                    field: field.to_owned(),
                },
                None => ProposalRejection::Malformed { detail: message },
            }
        })
    }

    /// Check the proposal against the state it claims to be updating.
    ///
    /// # Errors
    ///
    /// Returns [`ProposalRejection::WrongTask`],
    /// [`ProposalRejection::StaleVersion`], or
    /// [`ProposalRejection::InvalidTransition`].
    pub fn validate(&self, current: &TaskState) -> Result<(), ProposalRejection> {
        self.validate_against(current, &[])
    }

    /// Check the proposal, given the plan versions that exist for this task.
    ///
    /// Fourth rejection rule: a proposal must not advance `current_plan_ref` to
    /// a plan version that does not exist. `known_plans` is what the host says
    /// exists; an empty slice means no plan has been recorded, which is every
    /// task while the host keeps no plan store, as it does not yet, so any plan
    /// reference is refused and told why.
    ///
    /// # Errors
    ///
    /// As [`TaskStateProposal::validate`], plus
    /// [`ProposalRejection::UnknownPlanVersion`].
    pub fn validate_against(
        &self,
        current: &TaskState,
        known_plans: &[TaskPlanRef],
    ) -> Result<(), ProposalRejection> {
        if let Some(plan) = self.current_plan_ref {
            if plan.task_id != current.task_id {
                return Err(ProposalRejection::WrongTask {
                    proposed: plan.task_id,
                    actual: current.task_id,
                });
            }
            if !known_plans.contains(&plan) {
                return Err(ProposalRejection::UnknownPlanVersion {
                    version: plan.version,
                });
            }
        }
        if self.task_id != current.task_id {
            return Err(ProposalRejection::WrongTask {
                proposed: self.task_id,
                actual: current.task_id,
            });
        }
        if self.expected_task_state_version != current.version {
            return Err(ProposalRejection::StaleVersion {
                expected: self.expected_task_state_version,
                actual: current.version,
            });
        }
        if let Some(status) = self.status {
            check_transition(current.status, status)?;
        }
        Ok(())
    }

    /// The state this proposal produces, given `current`.
    ///
    /// Call [`TaskStateProposal::validate`] first; this applies the change and
    /// does not re-check it, so that the caller decides what to do about a
    /// rejection rather than discovering it half way through a commit.
    ///
    /// # Errors
    ///
    /// Returns whatever [`TaskStateProposal::validate`] returns, because
    /// applying an unvalidated proposal is never right.
    pub fn apply(
        &self,
        current: &TaskState,
        source_event: EventId,
        now: Timestamp,
    ) -> Result<TaskState, ProposalRejection> {
        self.apply_against(current, &[], source_event, now)
    }

    /// Apply the proposal, given the plan versions that exist.
    ///
    /// # Errors
    ///
    /// As [`TaskStateProposal::validate_against`].
    pub fn apply_against(
        &self,
        current: &TaskState,
        known_plans: &[TaskPlanRef],
        source_event: EventId,
        now: Timestamp,
    ) -> Result<TaskState, ProposalRejection> {
        self.validate_against(current, known_plans)?;

        let mut next = current.clone();
        next.version = current.version + 1;
        next.updated_at = now;
        next.source_events.push(source_event);

        if let Some(status) = self.status {
            next.status = status;
        }
        if let Some(plan) = self.current_plan_ref {
            next.current_plan_ref = Some(plan);
        }
        for (field, target) in [
            (self.completed.as_ref(), &mut next.completed),
            (self.current.as_ref(), &mut next.current),
            (self.blocked.as_ref(), &mut next.blocked),
            (self.active_files.as_ref(), &mut next.active_files),
            (self.active_symbols.as_ref(), &mut next.active_symbols),
            (self.unresolved.as_ref(), &mut next.unresolved),
        ] {
            if let Some(value) = field {
                target.clone_from(value);
            }
        }
        Ok(next)
    }

    /// Which fields this proposal would change, given `current`.
    ///
    /// What the `task.state.updated` payload carries
    /// (`TaskStateField`).
    ///
    /// # Errors
    ///
    /// As [`TaskStateProposal::apply`].
    pub fn changed_fields(
        &self,
        current: &TaskState,
    ) -> Result<Vec<TaskStateField>, ProposalRejection> {
        // A dry run: the source event is never recorded, so it needs no
        // identity of its own and must not consume one.
        let next = self.apply(
            current,
            oath_core::event::NewEvent::UNASSIGNED,
            current.updated_at,
        )?;
        Ok(current.changed_fields(&next))
    }
}

/// Whether a lifecycle move is one the runtime performs on a model's word.
///
/// **Provisional.** No document gives a `TaskStatus` transition table; closes
/// the *states* and says nothing about the edges. Two rules are derivable from
/// what the suite does say, and this build implements those and nothing more:
///
/// * a terminal state is terminal ([`TaskStatus::is_terminal`]), so a completed,
///   failed, or cancelled task does not resume because a model said so;
/// * `CREATED` is the state a task is recorded in before it is queued, so
///   nothing moves *into* it — a model proposing it is proposing to un-start the
///   work.
///
/// Everything else is permitted. Inventing a fuller table would be deciding
/// scheduler semantics that does not have.
fn check_transition(from: TaskStatus, to: TaskStatus) -> Result<(), ProposalRejection> {
    if from == to {
        return Ok(());
    }
    if from.is_terminal() {
        return Err(ProposalRejection::InvalidTransition {
            detail: format!("{from:?} is terminal; a task does not leave it on a model's word"),
        });
    }
    if to == TaskStatus::Created {
        return Err(ProposalRejection::InvalidTransition {
            detail: "CREATED is where a task is recorded, not somewhere it returns to".to_owned(),
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use oath_core::ids::TaskId;

    fn state() -> TaskState {
        let mut state = TaskState::initial(TaskId::generate(), Timestamp::UNIX_EPOCH);
        state.status = TaskStatus::Running;
        state.version = 4;
        state
    }

    fn proposal(state: &TaskState) -> TaskStateProposal {
        TaskStateProposal::empty(state.task_id, state.version)
    }

    #[test]
    fn a_proposal_naming_a_contract_field_is_rejected_by_name() {
        // Rejected rather than partially applied, and the model is told
        // what it did wrong rather than having the field silently dropped.
        for field in [
            "objective",
            "deliverable",
            "success_criteria",
            "initial_constraints",
            "contract_version",
        ] {
            let arguments = format!(
                r#"{{"task_id":"{}","expected_task_state_version":1,"{field}":"anything"}}"#,
                TaskId::generate()
            );
            let error = TaskStateProposal::parse(&arguments).unwrap_err();
            assert_eq!(
                error,
                ProposalRejection::ContractField {
                    field: field.to_owned()
                },
                "{field} must be refused as a contract field"
            );
        }
    }

    #[test]
    fn a_proposal_embedding_a_plan_is_rejected() {
        // 14 rule 2, "a plan has one home".
        let arguments = format!(
            r#"{{"task_id":"{}","expected_task_state_version":1,"steps":[]}}"#,
            TaskId::generate()
        );
        assert_eq!(
            TaskStateProposal::parse(&arguments).unwrap_err(),
            ProposalRejection::EmbeddedPlan {
                field: "steps".to_owned()
            }
        );
    }

    #[test]
    fn a_plan_reference_to_a_version_that_does_not_exist_is_refused() {
        // 14 rule 4, enforced as the rule rather than as a missing field. A
        // proposal *may* change the plan reference; it may not point at a
        // version nobody recorded.
        let state = state();
        let mut moving = proposal(&state);
        moving.current_plan_ref = Some(TaskPlanRef {
            task_id: state.task_id,
            version: 4,
        });
        assert_eq!(
            moving.validate(&state).unwrap_err(),
            ProposalRejection::UnknownPlanVersion { version: 4 }
        );
    }

    #[test]
    fn a_plan_reference_to_a_version_that_exists_is_accepted() {
        let state = state();
        let plan = TaskPlanRef {
            task_id: state.task_id,
            version: 2,
        };
        let mut moving = proposal(&state);
        moving.current_plan_ref = Some(plan);
        moving.validate_against(&state, &[plan]).unwrap();

        let next = moving
            .apply_against(&state, &[plan], EventId::generate(), Timestamp::UNIX_EPOCH)
            .unwrap();
        assert_eq!(next.current_plan_ref, Some(plan));
        assert_eq!(
            state.changed_fields(&next),
            vec![TaskStateField::CurrentPlanRef]
        );
    }

    #[test]
    fn an_unknown_field_is_named_rather_than_ignored() {
        let arguments = format!(
            r#"{{"task_id":"{}","expected_task_state_version":1,"vibes":"good"}}"#,
            TaskId::generate()
        );
        assert_eq!(
            TaskStateProposal::parse(&arguments).unwrap_err(),
            ProposalRejection::UnknownField {
                field: "vibes".to_owned()
            }
        );
    }

    #[test]
    fn a_well_formed_proposal_parses() {
        let task_id = TaskId::generate();
        let arguments = format!(
            r#"{{"task_id":"{task_id}","expected_task_state_version":4,
                 "status":"RUNNING","current":["reading the test"],
                 "unresolved":["which formatter?"]}}"#
        );
        let parsed = TaskStateProposal::parse(&arguments).unwrap();
        assert_eq!(parsed.task_id, task_id);
        assert_eq!(parsed.status, Some(TaskStatus::Running));
        assert_eq!(
            parsed.current.as_deref(),
            Some(&["reading the test".to_owned()][..])
        );
        assert_eq!(parsed.completed, None, "an absent field leaves state alone");
    }

    #[test]
    fn a_stale_proposal_is_a_concurrency_failure() {
        // Late model output must not overwrite newer execution state.
        let state = state();
        let mut late = proposal(&state);
        late.expected_task_state_version = state.version - 1;
        assert_eq!(
            late.validate(&state).unwrap_err(),
            ProposalRejection::StaleVersion {
                expected: state.version - 1,
                actual: state.version
            }
        );
    }

    #[test]
    fn a_proposal_for_another_task_is_refused() {
        let state = state();
        let mut wrong = proposal(&state);
        wrong.task_id = TaskId::generate();
        assert!(matches!(
            wrong.validate(&state).unwrap_err(),
            ProposalRejection::WrongTask { .. }
        ));
    }

    #[test]
    fn a_terminal_task_does_not_resume_because_a_model_said_so() {
        let mut finished = state();
        finished.status = TaskStatus::Completed;
        let mut resurrect = proposal(&finished);
        resurrect.status = Some(TaskStatus::Running);
        assert!(matches!(
            resurrect.validate(&finished).unwrap_err(),
            ProposalRejection::InvalidTransition { .. }
        ));
    }

    #[test]
    fn a_task_does_not_return_to_created() {
        let state = state();
        let mut restart = proposal(&state);
        restart.status = Some(TaskStatus::Created);
        assert!(matches!(
            restart.validate(&state).unwrap_err(),
            ProposalRejection::InvalidTransition { .. }
        ));
    }

    #[test]
    fn applying_advances_the_state_version_and_not_the_contract() {
        let state = state();
        let mut update = proposal(&state);
        update.status = Some(TaskStatus::Blocked);
        update.blocked = Some(vec!["waiting on review".into()]);

        let event = EventId::generate();
        let next = update.apply(&state, event, Timestamp::UNIX_EPOCH).unwrap();
        assert_eq!(next.version, state.version + 1);
        assert_eq!(next.status, TaskStatus::Blocked);
        assert_eq!(next.blocked, vec!["waiting on review".to_owned()]);
        assert!(next.source_events.contains(&event));
        // The record it produces has no contract field to have changed.
        assert_eq!(next.task_id, state.task_id);
    }

    #[test]
    fn a_proposal_cannot_name_the_deliverable_reference() {
        // The host sets `deliverable_ref` after it has validated a structured
        // value. A model that could set it could declare its own deliverable
        // without producing one.
        let arguments = format!(
            r#"{{"task_id":"{}","expected_task_state_version":1,"deliverable_ref":"{}"}}"#,
            TaskId::generate(),
            oath_core::ids::ArtifactId::generate()
        );
        assert!(matches!(
            TaskStateProposal::parse(&arguments).unwrap_err(),
            ProposalRejection::UnknownField { .. } | ProposalRejection::Malformed { .. }
        ));
    }

    #[test]
    fn applying_a_proposal_keeps_the_deliverable_it_did_not_touch() {
        let mut state = state();
        state.deliverable_ref = Some(oath_core::ids::ArtifactId::generate());
        let mut update = proposal(&state);
        update.status = Some(TaskStatus::Completed);
        let next = update
            .apply(&state, EventId::generate(), Timestamp::UNIX_EPOCH)
            .unwrap();
        assert_eq!(next.deliverable_ref, state.deliverable_ref);
    }

    #[test]
    fn an_absent_field_is_left_alone_rather_than_cleared() {
        let mut state = state();
        state.current = vec!["already in progress".into()];
        let mut update = proposal(&state);
        update.unresolved = Some(vec!["a new question".into()]);

        let next = update
            .apply(&state, EventId::generate(), Timestamp::UNIX_EPOCH)
            .unwrap();
        assert_eq!(next.current, vec!["already in progress".to_owned()]);
        assert_eq!(next.unresolved, vec!["a new question".to_owned()]);
    }

    #[test]
    fn the_changed_field_list_matches_what_was_applied() {
        let state = state();
        let mut update = proposal(&state);
        update.status = Some(TaskStatus::Waiting);
        update.active_files = Some(vec!["src/lib.rs".into()]);
        assert_eq!(
            update.changed_fields(&state).unwrap(),
            vec![TaskStateField::Status, TaskStateField::ActiveFiles]
        );
    }

    #[test]
    fn applying_refuses_an_invalid_proposal_rather_than_half_applying_it() {
        let state = state();
        let mut stale = proposal(&state);
        stale.expected_task_state_version = 1;
        stale.current = Some(vec!["would have been written".into()]);
        assert!(
            stale
                .apply(&state, EventId::generate(), Timestamp::UNIX_EPOCH)
                .is_err()
        );
    }
}

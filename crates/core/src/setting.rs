//! A change of a person's settings that an agent proposed.
//!
//! An agent may say how oath could be set up and never set it up so. What it
//! says is recorded as a [`SettingProposal`], shown to its person in the
//! host's words, and applied by them: by a yes to that one change, where it
//! gives nobody anything, or by a command they type. The record holds which
//! settings it is of and never a value: what would change, its words and what
//! undoes it are artifacts.

use serde::{Deserialize, Serialize};

use crate::Timestamp;
use crate::artifact::ContentDigest;
use crate::ids::{AgentId, ArtifactId, SessionId, SettingProposalId, TaskId};

/// How far a proposed change reaches.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum SettingReach {
    /// The session it was proposed in, and no file.
    Session,
    /// Every session from now on, by a file of the person's.
    FromNowOn,
}

/// What its person does to apply one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum SettingNeeds {
    /// Says yes to what they were shown.
    Yes,
    /// Applies it by their own hand: a command they type, or an edit.
    Hand,
}

/// Where a proposal is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum SettingProposalStatus {
    /// Its person has not answered.
    Waiting,
    /// They applied it.
    Applied,
    /// They applied it, and undid it since.
    Undone,
    /// It will not be applied.
    Dismissed,
}

impl SettingProposalStatus {
    /// Every status, for exhaustive vocabulary checks.
    #[must_use]
    pub const fn all() -> &'static [Self] {
        &[Self::Waiting, Self::Applied, Self::Undone, Self::Dismissed]
    }

    /// Whether a proposal may go from here to `next`.
    #[must_use]
    pub const fn may_become(self, next: Self) -> bool {
        matches!(
            (self, next),
            (Self::Waiting, Self::Applied | Self::Dismissed) | (Self::Applied, Self::Undone)
        )
    }
}

/// Why a proposal will not be applied.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum SettingDismissal {
    /// Its person said no.
    SaidNo,
    /// Another of the same session took its place.
    Replaced,
    /// Nobody answered it in the time one is kept, or too many waited.
    Lapsed,
    /// Its person's files say it already.
    MadeElsewhere,
}

/// How its person applied or undid one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum SettingAct {
    /// By a yes to what a client showed them.
    Yes,
    /// By a command they typed at a terminal.
    Command,
}

/// What is being done to a proposal's change as its files are written.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum SettingDoing {
    /// It is being applied.
    Applying,
    /// It is being undone.
    Undoing,
}

/// One change proposed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schemars", derive(schemars::JsonSchema))]
pub struct SettingProposal {
    /// Stable identity.
    pub id: SettingProposalId,
    /// What its person calls it by: a small number of its own in this store.
    pub number: u32,
    /// The session it was proposed in.
    pub session_id: SessionId,
    /// The root task it was proposed in.
    pub task_id: TaskId,
    /// The agent that proposed it.
    pub agent_id: AgentId,
    /// The settings it is of, each by its key, and none of their values.
    pub keys: Vec<String>,
    /// How far it reaches.
    pub reach: SettingReach,
    /// What applying it takes.
    pub needs: SettingNeeds,
    /// Where it is.
    pub status: SettingProposalStatus,
    /// The change itself, with the agent's reason and what its person is shown.
    pub change_ref: ArtifactId,
    /// The digest of what its person is shown, which a yes names, so that it is
    /// to that and nothing else.
    pub shown: ContentDigest,
    /// What undoes it, once it was applied.
    pub undo_ref: Option<ArtifactId>,
    /// What is being written of it, from before the first file is until it is
    /// settled: a host that died in between left some of them written.
    pub begun_ref: Option<ArtifactId>,
    /// When it was proposed.
    pub proposed_at: Timestamp,
    /// When it was applied, undone or dismissed, the last of them.
    pub settled_at: Option<Timestamp>,
}

#[cfg(test)]
mod tests {
    use super::*;

    // One is applied or let go of once, and only one applied is undone.
    #[test]
    fn a_proposal_is_settled_once_and_only_an_applied_one_is_undone() {
        use SettingProposalStatus as S;
        let may: Vec<(S, S)> = S::all()
            .iter()
            .flat_map(|from| S::all().iter().map(move |to| (*from, *to)))
            .filter(|(from, to)| from.may_become(*to))
            .collect();
        assert_eq!(
            may,
            [
                (S::Waiting, S::Applied),
                (S::Waiting, S::Dismissed),
                (S::Applied, S::Undone)
            ]
        );
    }
}

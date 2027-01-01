//! The changes of their settings that a person's agents proposed, as a client asks of them and
//! answers them: one projection of the runtime's, for the daemon's two methods and for a command
//! that runs a host of its own.

use oath_core::ids::PrincipalId;
use oath_runtime::SessionRuntime;

use crate::error::DaemonError;

/// What a person's agents proposed of their settings, as `params` asks.
///
/// # Errors
///
/// For one there is none of, and one that no longer fits their files.
pub fn asked(
    runtime: &dyn SessionRuntime,
    by: PrincipalId,
    params: &oath_protocol::command::SettingProposalsParams,
) -> Result<oath_protocol::command::SettingProposalsResult, DaemonError> {
    use oath_core::setting::SettingProposalStatus as Status;
    use oath_protocol::dto::{SettingNeeds, SettingProposalEntry, SettingProposalShown};
    let all = runtime.setting_proposals(params.session_id, params.waiting)?;
    let Some(number) = params.proposal else {
        return Ok(oath_protocol::command::SettingProposalsResult {
            proposals: all.iter().map(SettingProposalEntry::from).collect(),
            shown: None,
        });
    };
    let one = all.iter().find(|one| one.number == number).ok_or_else(|| {
        DaemonError::Runtime(oath_runtime::RuntimeError::NotFound(format!(
            "proposal {number}"
        )))
    })?;
    let shown = match one.status {
        Status::Waiting => {
            let looked = runtime.look_at_proposal(by, number)?;
            Some(SettingProposalShown {
                digest: looked.shown.digest(),
                needs: looked.shown.needs.into(),
                lines: looked.shown.lines,
                words: looked.shown.words,
                reason: looked.shown.reason,
                beside: looked.shown.beside,
                changed: looked.changed,
                type_out: looked.shown.typed,
                undoing: false,
            })
        }
        Status::Applied => {
            let undoing = runtime.look_at_undoing(number)?;
            Some(SettingProposalShown {
                lines: undoing.lines,
                words: Vec::new(),
                reason: String::new(),
                beside: Vec::new(),
                needs: SettingNeeds::Yes,
                changed: false,
                type_out: None,
                undoing: true,
                digest: undoing.digest,
            })
        }
        Status::Undone | Status::Dismissed => None,
    };
    Ok(oath_protocol::command::SettingProposalsResult {
        proposals: vec![one.into()],
        shown,
    })
}

/// Do what `by` answered to a proposal, from the client `via`.
///
/// # Errors
///
/// Why nothing was done: one that would do something else by now than was shown among them.
pub fn answered(
    runtime: &dyn SessionRuntime,
    by: PrincipalId,
    params: &oath_protocol::command::SettingAnswerParams,
    via: Option<String>,
) -> Result<oath_protocol::command::SettingAnswerResult, DaemonError> {
    use oath_core::setting::SettingAct;
    use oath_protocol::command::SettingAnswer;
    let number = params.proposal;
    let shown = || {
        params
            .shown
            .as_ref()
            .map(ToString::to_string)
            .ok_or_else(|| {
                DaemonError::Runtime(oath_runtime::RuntimeError::Refused(
                    "an answer names the digest of what was shown".to_owned(),
                ))
            })
    };
    let settled = match params.answer {
        SettingAnswer::Yes => {
            Some(runtime.apply_proposal(by, number, &shown()?, SettingAct::Yes, via)?)
        }
        SettingAnswer::ByHand => {
            Some(runtime.apply_proposal(by, number, &shown()?, SettingAct::Command, via)?)
        }
        SettingAnswer::Undo => Some(runtime.undo_proposal(by, number, &shown()?, via)?),
        SettingAnswer::No => {
            runtime.refuse_proposal(number)?;
            None
        }
    };
    let proposal = runtime
        .setting_proposals(None, false)?
        .iter()
        .find(|one| one.number == number)
        .map(oath_protocol::dto::SettingProposalEntry::from)
        .ok_or_else(|| {
            DaemonError::Runtime(oath_runtime::RuntimeError::NotFound(format!(
                "proposal {number}"
            )))
        })?;
    let (taken_up, notices, left, servers) = settled.map_or_else(
        || (false, Vec::new(), Vec::new(), Vec::new()),
        |settled| {
            let servers = settled.servers.into_iter().map(server).collect();
            (settled.taken_up, settled.notices, settled.left, servers)
        },
    );
    let directories = (!servers.is_empty()).then(|| {
        let shown = |path: Option<std::path::PathBuf>| path.map(|path| path.display().to_string());
        oath_protocol::dto::ConfigDirectories {
            config_person: shown(oath_runtime::extensions::ExtensionDirectories::host().user),
            state: shown(
                oath_runtime::accounts::StateDirectory::host()
                    .ok()
                    .map(|state| state.root().to_owned()),
            ),
            ..oath_protocol::dto::ConfigDirectories::default()
        }
    });
    Ok(oath_protocol::command::SettingAnswerResult {
        proposal,
        taken_up,
        notices,
        left,
        servers,
        directories,
    })
}

/// A deployment as a client is told of it: where its key is, and never anything of that.
fn server(of: oath_runtime::session::proposals::Server) -> oath_protocol::dto::SettingServer {
    use oath_protocol::dto::SettingServerKey as Key;
    use oath_runtime::first_run::KeySource;
    let (binding, key, said) = match of.key {
        None => (None, Key::NoneNeeded, None),
        Some((binding, source)) => {
            let (key, said) = match source {
                KeySource::Found(_) => (Key::Kept, None),
                KeySource::Nowhere(_) => (Key::Wanted, None),
                KeySource::Account { account, state } => (
                    Key::SignedInTo,
                    Some(format!("the account `{account}` is {state}")),
                ),
                KeySource::Session => (Key::SignedInTo, None),
                KeySource::Workload(state) => (Key::SignedInTo, Some(state)),
                KeySource::Refused(why) => (Key::Unread, Some(why)),
            };
            (Some(binding), key, said)
        }
    };
    oath_protocol::dto::SettingServer {
        deployment: of.deployment,
        goes_to: of.goes_to,
        binding,
        key,
        said,
    }
}

/// What came of asking each deployment an applied proposal is of something, as `by`.
///
/// # Errors
///
/// For one that is not applied, and the store's.
pub async fn checked(
    runtime: &dyn SessionRuntime,
    by: PrincipalId,
    params: &oath_protocol::command::SettingCheckParams,
) -> Result<oath_protocol::command::SettingCheckResult, DaemonError> {
    let checks = runtime
        .check_proposal(by, params.proposal)
        .await?
        .into_iter()
        .map(|one| oath_protocol::command::SettingCheckEntry {
            deployment: one.deployment,
            answered: one.answer.is_ok(),
            said: one.answer.unwrap_or_else(|why| why),
        })
        .collect();
    Ok(oath_protocol::command::SettingCheckResult { checks })
}

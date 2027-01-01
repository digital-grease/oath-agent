//! Identifiers a person types: whole, by their short form, or `last`.
//!
//! Every command that takes a session takes its full identity, its UUID
//! alone, `last` (the newest session by last activity in the current
//! folder), or six or more of its UUID's trailing hexadecimal digits with
//! or without `session_`; an approval and an operation take the same, but
//! `last`. A reference is resolved once, before the command runs, against
//! what the command can list: a session against `session.list`, an
//! approval against the pending approvals of the sessions it can list, an
//! operation against `oath operation list`'s answer. One that names more
//! than one is refused with each it names; one that names none is refused.
//! A whole identity is sent as written, resolved against nothing, so an
//! approval no longer pending, or a session no listing shows, is named in
//! full and answered by the host. The command line sends the full
//! identity: the protocol is unchanged.
//!
//! [`Ref`] is the shared resolver. A grant resolves against `grant.list`'s
//! live grants and a rule against `policy.rules`' rules in force, each
//! through the daemon serving or in process through the function it
//! answers.

use std::fmt;
use std::str::FromStr;
use std::sync::OnceLock;

use oath_core::Timestamp;
use oath_core::ids::{
    ApprovalRequestId, GrantId, OperationId, PolicyRuleId, ProgramTaskId, SessionId, TypedId,
    WrittenId, short_form, unminted,
};
use oath_protocol::command::{
    GrantListParams, PolicyRulesParams, Request, Response, SessionListParams, SessionListResult,
};
use oath_protocol::dto::SessionSummary;
use oath_protocol::transport::Endpoint;

use crate::{Cli, CliError, Command};

/// A kind of identifier a person may name by its short form.
pub(crate) trait Referable: TypedId + fmt::Debug + Send + Sync + 'static {
    /// What a person calls one.
    const NOUN: &'static str;
    /// Whether `last` names one: the newest by last activity in the
    /// current folder.
    const LAST: bool = false;
}

impl Referable for SessionId {
    const NOUN: &'static str = "session";
    const LAST: bool = true;
}

impl Referable for ApprovalRequestId {
    const NOUN: &'static str = "approval";
}

impl Referable for OperationId {
    const NOUN: &'static str = "operation";
}

impl Referable for GrantId {
    const NOUN: &'static str = "grant";
}

impl Referable for ProgramTaskId {
    const NOUN: &'static str = "agent program's task";
}

impl Referable for PolicyRuleId {
    const NOUN: &'static str = "rule";
}

/// How a reference was written.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Written {
    /// An identity, whole or by trailing digits.
    Id(WrittenId),
    /// `last`.
    Last,
}

/// An identifier as a person wrote it on the command line, and the one it
/// names once resolved.
#[derive(Debug, Clone)]
pub(crate) struct Ref<T> {
    written: String,
    how: Written,
    resolved: OnceLock<T>,
}

/// A session reference.
pub(crate) type SessionRef = Ref<SessionId>;

impl<T: Referable> FromStr for Ref<T> {
    type Err = String;

    fn from_str(written: &str) -> Result<Self, Self::Err> {
        let how = if T::LAST && written.trim() == "last" {
            Written::Last
        } else {
            Written::Id(WrittenId::parse::<T>(written).ok_or_else(|| {
                format!(
                    "{written:?} names no {noun}: write its identity, or {min} or more of the \
                     last hexadecimal digits of its UUID{last}",
                    noun = T::NOUN,
                    min = oath_core::ids::MIN_TRAILING_DIGITS,
                    last = if T::LAST { ", or `last`" } else { "" },
                )
            })?)
        };
        let resolved = OnceLock::new();
        if let Written::Id(id) = &how
            && let Some(whole) = id.whole::<T>()
        {
            let _ = resolved.set(whole);
        }
        Ok(Self {
            written: written.trim().to_owned(),
            how,
            resolved,
        })
    }
}

impl<T: Referable> Ref<T> {
    /// The identifier it names.
    ///
    /// Read only after [`resolve_all`] has resolved every reference of the
    /// command; one left unresolved names the nil UUID, which no host
    /// holds, so a reference a resolution missed is refused by the host as
    /// unknown rather than taken for another (fail closed).
    pub(crate) fn id(&self) -> T {
        self.resolved.get().copied().unwrap_or_else(unminted)
    }

    /// Whether naming it needs a listing: it is not a whole identity.
    fn unresolved(&self) -> bool {
        self.resolved.get().is_none()
    }

    /// Resolve it among `candidates`, the listing of what the command can
    /// name; `here` are those of the current folder, for `last`.
    fn resolve(&self, candidates: &[Candidate<T>]) -> Result<(), CliError> {
        if !self.unresolved() {
            return Ok(());
        }
        let id = match &self.how {
            Written::Last => candidates
                .iter()
                .filter(|candidate| candidate.here)
                .max_by_key(|candidate| candidate.last_activity)
                .map(|candidate| candidate.id)
                .ok_or_else(|| {
                    CliError::Unresolved(format!(
                        "`last` names no {}: none has worked in this folder (`oath session \
                         list --all` lists every folder's)",
                        T::NOUN
                    ))
                })?,
            Written::Id(written) => {
                let matching: Vec<&Candidate<T>> = candidates
                    .iter()
                    .filter(|candidate| written.matches(&candidate.id))
                    .collect();
                match matching.as_slice() {
                    [one] => one.id,
                    [] => {
                        return Err(CliError::Unresolved(format!(
                            "{:?} names no {} this command can list",
                            self.written,
                            T::NOUN
                        )));
                    }
                    several => {
                        let mut said = format!(
                            "{:?} names {} {}s; write more of the digits of the one you \
                             mean, or its whole identity:",
                            self.written,
                            several.len(),
                            T::NOUN
                        );
                        for candidate in several {
                            said.push_str(&format!(
                                "\n  {}  {}",
                                candidate.id,
                                oath_core::text::reveal(&candidate.about)
                            ));
                        }
                        return Err(CliError::Unresolved(said));
                    }
                }
            }
        };
        let _ = self.resolved.set(id);
        Ok(())
    }
}

impl<T: Referable> fmt::Display for Ref<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.resolved.get() {
            Some(id) => write!(f, "{id}"),
            None => f.write_str(&self.written),
        }
    }
}

/// Something a reference may name, as a listing gives it.
#[derive(Debug, Clone)]
pub(crate) struct Candidate<T> {
    /// Its identity.
    pub(crate) id: T,
    /// What a refusal listing it says of it: a session's folder and
    /// objective, an approval's session and question.
    pub(crate) about: String,
    /// Its last activity, which `last` takes the newest of.
    pub(crate) last_activity: Timestamp,
    /// Whether it works in the current folder, where `last` looks.
    pub(crate) here: bool,
}

/// A session's candidate from its summary.
fn session_candidate(summary: &SessionSummary, here: bool) -> Candidate<SessionId> {
    Candidate {
        id: summary.session_id,
        about: format!(
            "{}  {}",
            summary.workspace.as_deref().unwrap_or("-"),
            summary.called().map_or_else(
                || "(no title)".to_owned(),
                |o| oath_tui::render::cut(o, oath_tui::render::LISTED_OBJECTIVE)
            )
        ),
        last_activity: summary.updated_at,
        here,
    }
}

/// The current folder, canonical as roots are judged, as text; `None`
/// where it cannot be read.
pub(crate) fn current_folder() -> Option<String> {
    std::env::current_dir()
        .ok()
        .and_then(|dir| std::fs::canonicalize(dir).ok())
        .and_then(|dir| dir.to_str().map(str::to_owned))
}

/// The sessions `params` lists, through the daemon serving or from the
/// store, by the one listing both give (`oath_daemon::listing`).
pub(crate) fn list_sessions(
    cli: &Cli,
    remote: Option<&Endpoint>,
    params: SessionListParams,
) -> Result<Vec<SessionSummary>, CliError> {
    Ok(list_some(cli, remote, params)?.0)
}

/// How many sessions are asked for at once: an answer is one frame, which has a
/// longest, and a person may have any number of sessions.
const AT_ONCE: u32 = 500;

/// The same, and whether there are more than `params` asks for.
pub(crate) fn list_some(
    cli: &Cli,
    remote: Option<&Endpoint>,
    mut params: SessionListParams,
) -> Result<(Vec<SessionSummary>, bool), CliError> {
    let most = params.limit.unwrap_or(oath_daemon::listing::DEFAULT_LIMIT);
    let mut sessions = Vec::new();
    loop {
        let so_far = u32::try_from(sessions.len()).unwrap_or(u32::MAX);
        params.limit = Some(most.saturating_sub(so_far).min(AT_ONCE));
        let mut listed = list_part(cli, remote, params.clone())?;
        // A daemon of an earlier build has no cursor to give, and gives as many as it is asked for at once.
        let is_cut = usize::try_from(AT_ONCE).is_ok_and(|all| listed.sessions.len() == all);
        if listed.next_cursor.is_none() && params.cursor.is_none() && is_cut && most > AT_ONCE {
            params.limit = Some(most);
            listed = list_part(cli, remote, params.clone())?;
        }
        let none = listed.sessions.is_empty();
        sessions.extend(listed.sessions);
        let more = listed.next_cursor.is_some();
        if !more || none || sessions.len() >= usize::try_from(most).unwrap_or(usize::MAX) {
            return Ok((sessions, more));
        }
        params.cursor = listed.next_cursor;
    }
}

/// One answer's worth of them.
fn list_part(
    cli: &Cli,
    remote: Option<&Endpoint>,
    params: SessionListParams,
) -> Result<SessionListResult, CliError> {
    match remote {
        Some(endpoint) => {
            match crate::block_on_client(endpoint, |client| async move {
                client.call(Request::SessionList(params)).await
            })? {
                Response::SessionList(listed) => Ok(listed),
                other => Err(CliError::UnexpectedResponse {
                    method: other.method().as_str(),
                }),
            }
        }
        None => {
            let db = std::sync::Arc::new(crate::open_database(cli)?);
            let events = oath_store::SqliteEventStore::new(
                std::sync::Arc::clone(&db),
                std::sync::Arc::new(oath_core::event::UpcasterRegistry::builtin()),
            );
            Ok(oath_daemon::listing::sessions(&db, &events, &params)?)
        }
    }
}

/// Every session a reference may name: every folder's, archived ones
/// among them, and which are the current folder's.
fn session_candidates(
    cli: &Cli,
    remote: Option<&Endpoint>,
) -> Result<Vec<Candidate<SessionId>>, CliError> {
    let every = SessionListParams {
        limit: Some(u32::MAX),
        archived: true,
        ..SessionListParams::default()
    };
    let here: std::collections::HashSet<SessionId> = match current_folder() {
        Some(folder) => list_sessions(
            cli,
            remote,
            SessionListParams {
                limit: Some(u32::MAX),
                workspace: Some(folder),
                ..SessionListParams::default()
            },
        )?
        .iter()
        .map(|summary| summary.session_id)
        .collect(),
        None => std::collections::HashSet::new(),
    };
    Ok(list_sessions(cli, remote, every)?
        .iter()
        .map(|summary| session_candidate(summary, here.contains(&summary.session_id)))
        .collect())
}

/// Every open session the command can list, newest first.
pub(crate) fn open_sessions(
    cli: &Cli,
    remote: Option<&Endpoint>,
) -> Result<Vec<SessionId>, CliError> {
    let open = SessionListParams {
        limit: Some(u32::MAX),
        open: true,
        ..SessionListParams::default()
    };
    Ok(list_sessions(cli, remote, open)?
        .iter()
        .map(|session| session.session_id)
        .collect())
}

/// Each of `sessions` as the daemon on `endpoint` shows it, those it shows.
pub(crate) fn snapshots(
    endpoint: &Endpoint,
    sessions: Vec<SessionId>,
) -> Result<Vec<oath_protocol::dto::SessionSnapshot>, CliError> {
    let endpoint = endpoint.clone();
    crate::block_on_multi(async move {
        let (client, _events) =
            oath_protocol::client::Client::connect(&endpoint, "oath", Vec::new()).await?;
        let mut snapshots = Vec::new();
        for session_id in sessions {
            let attached = client
                .call(Request::SessionAttach(
                    oath_protocol::command::SessionAttachParams {
                        session_id,
                        cursor: None,
                    },
                ))
                .await;
            let _ = client
                .call(Request::SessionDetach(
                    oath_protocol::command::SessionDetachParams { session_id },
                ))
                .await;
            if let Ok(Response::SessionAttach(result)) = attached {
                snapshots.push(result.snapshot);
            }
        }
        client.close().await;
        Ok::<_, CliError>(snapshots)
    })
}

/// The agent programs' tasks of the sessions the command can list that have not
/// ended, or whose result nobody has read.
fn program_task_candidates(
    cli: &Cli,
    remote: Option<&Endpoint>,
) -> Result<Vec<Candidate<ProgramTaskId>>, CliError> {
    Ok(crate::agents::workers(cli, remote, None)?
        .iter()
        .flat_map(|found| {
            found.tasks.iter().map(|task| Candidate {
                id: task.program_task_id,
                about: format!(
                    "session {}: {}: {}",
                    short_form(&found.session),
                    task.program,
                    task.objective
                ),
                last_activity: Timestamp::UNIX_EPOCH,
                here: false,
            })
        })
        .collect())
}

/// The pending approvals of the sessions the command can list, each read
/// from its session's snapshot through the daemon serving, or from the
/// store.
fn approval_candidates(
    cli: &Cli,
    remote: Option<&Endpoint>,
) -> Result<Vec<Candidate<ApprovalRequestId>>, CliError> {
    let sessions = open_sessions(cli, remote)?;
    let mut candidates = Vec::new();
    match remote {
        Some(endpoint) => {
            let snapshots = snapshots(endpoint, sessions)?;
            for snapshot in snapshots {
                for pending in &snapshot.pending_approvals {
                    candidates.push(Candidate {
                        id: pending.approval_id,
                        about: format!(
                            "session {}: {} on {}",
                            short_form(&snapshot.session.session_id),
                            pending.capability,
                            pending.resource
                        ),
                        last_activity: pending.created_at,
                        here: false,
                    });
                }
            }
        }
        None => {
            let db = crate::open_database(cli)?;
            let reader = db.reader().map_err(CliError::Store)?;
            for session in &sessions {
                for pending in
                    oath_store::repository::approval::list_pending_for_session(&reader, *session)
                        .map_err(CliError::Store)?
                {
                    candidates.push(Candidate {
                        id: pending.id,
                        about: format!("session {}: {}", short_form(session), pending.reason),
                        last_activity: pending.created_at,
                        here: false,
                    });
                }
            }
        }
    }
    Ok(candidates)
}

/// The operations whose outcome is unknown, as `oath operation list` reads
/// them: from the store, which a serving daemon does not stop.
fn operation_candidates(cli: &Cli) -> Result<Vec<Candidate<OperationId>>, CliError> {
    Ok(crate::unknown_operations(cli, None)?
        .into_iter()
        .map(|operation| Candidate {
            id: operation.operation_id,
            about: oath_runtime::interruption::described(
                operation.tool.as_deref().unwrap_or(&operation.kind),
                operation.target.as_deref(),
            ),
            last_activity: operation.started_at.unwrap_or(Timestamp::UNIX_EPOCH),
            here: false,
        })
        .collect())
}

/// Ask the host, through the daemon serving or in process as the local
/// user, one of a person's listings about authority.
fn authority_listing(
    cli: &Cli,
    remote: Option<&Endpoint>,
    request: Request,
) -> Result<Response, CliError> {
    match remote {
        Some(endpoint) => {
            crate::block_on_client(endpoint, |client| async move { client.call(request).await })
        }
        None => {
            let db = std::sync::Arc::new(crate::open_database(cli)?);
            let clock: std::sync::Arc<dyn oath_core::time::Clock> =
                std::sync::Arc::new(oath_core::time::SystemClock);
            let writer = std::sync::Arc::new(oath_store::EventWriter::new(
                std::sync::Arc::clone(&db),
                std::sync::Arc::clone(&clock),
                16,
            ));
            let authority = oath_runtime::host_commands::HostAuthority::new(db, writer, clock);
            Ok(oath_daemon::answer_authority_request(
                &authority,
                Some(oath_core::principal::LOCAL_USER),
                Some("oath".to_owned()),
                request,
            )?)
        }
    }
}

/// The live grants held with the person's authority, as `oath grant list`
/// lists them.
fn grant_candidates(
    cli: &Cli,
    remote: Option<&Endpoint>,
) -> Result<Vec<Candidate<GrantId>>, CliError> {
    match authority_listing(cli, remote, Request::GrantList(GrantListParams::default()))? {
        Response::GrantList(listed) => Ok(listed
            .grants
            .iter()
            .map(|grant| Candidate {
                id: grant.grant_id,
                about: format!("{} on {}", grant.capability, grant.resource),
                last_activity: grant.created_at,
                here: false,
            })
            .collect()),
        other => Err(CliError::UnexpectedResponse {
            method: other.method().as_str(),
        }),
    }
}

/// The rules in force that speak for the person, as `oath policy rules`
/// lists them: a withdrawn rule is named by its whole identity.
fn rule_candidates(
    cli: &Cli,
    remote: Option<&Endpoint>,
) -> Result<Vec<Candidate<PolicyRuleId>>, CliError> {
    match authority_listing(
        cli,
        remote,
        Request::PolicyRules(PolicyRulesParams::default()),
    )? {
        Response::PolicyRules(listed) => Ok(listed
            .rules
            .iter()
            .map(|rule| Candidate {
                id: rule.rule_id,
                about: format!("{} on {}", rule.subject, rule.resource),
                last_activity: rule.created_at,
                here: false,
            })
            .collect()),
        other => Err(CliError::UnexpectedResponse {
            method: other.method().as_str(),
        }),
    }
}

/// Resolve every reference `command` carries, listing only what a
/// reference that is not whole needs (the module's documentation).
///
/// # Errors
///
/// [`CliError::Unresolved`] for a reference that names none or more than
/// one, and whatever the listing it needs fails with.
pub(crate) fn resolve_all(
    cli: &Cli,
    command: &Command,
    remote: Option<&Endpoint>,
) -> Result<(), CliError> {
    let references = crate::references_of(command);
    if references.sessions.iter().any(|r| r.unresolved()) {
        let candidates = session_candidates(cli, remote)?;
        for reference in &references.sessions {
            reference.resolve(&candidates)?;
        }
    }
    if references.approvals.iter().any(|r| r.unresolved()) {
        let candidates = approval_candidates(cli, remote)?;
        for reference in &references.approvals {
            reference.resolve(&candidates)?;
        }
    }
    if references.operations.iter().any(|r| r.unresolved()) {
        let candidates = operation_candidates(cli)?;
        for reference in &references.operations {
            reference.resolve(&candidates)?;
        }
    }
    if references.grants.iter().any(|r| r.unresolved()) {
        let candidates = grant_candidates(cli, remote)?;
        for reference in &references.grants {
            reference.resolve(&candidates)?;
        }
    }
    if references.program_tasks.iter().any(|r| r.unresolved()) {
        let candidates = program_task_candidates(cli, remote)?;
        for reference in &references.program_tasks {
            reference.resolve(&candidates)?;
        }
    }
    if references.rules.iter().any(|r| r.unresolved()) {
        let candidates = rule_candidates(cli, remote)?;
        for reference in &references.rules {
            reference.resolve(&candidates)?;
        }
    }
    Ok(())
}

/// The references one command carries, by kind.
#[derive(Debug, Default)]
pub(crate) struct References<'a> {
    pub(crate) sessions: Vec<&'a SessionRef>,
    pub(crate) approvals: Vec<&'a Ref<ApprovalRequestId>>,
    pub(crate) operations: Vec<&'a Ref<OperationId>>,
    pub(crate) grants: Vec<&'a Ref<GrantId>>,
    pub(crate) rules: Vec<&'a Ref<PolicyRuleId>>,
    pub(crate) program_tasks: Vec<&'a Ref<ProgramTaskId>>,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn session(
        low: u32,
        folder: &str,
        objective: &str,
        at: i64,
        here: bool,
    ) -> Candidate<SessionId> {
        Candidate {
            id: format!("session_01920000-0000-7000-8000-0000{low:08x}")
                .parse()
                .unwrap(),
            about: format!("{folder}  {objective}"),
            last_activity: Timestamp::from_unix_nanos(i128::from(at) * 1_000_000_000).unwrap(),
            here,
        }
    }

    // Six or more trailing digits name the one session they match.
    #[test]
    fn an_unambiguous_suffix_resolves_to_its_session() {
        let candidates = [
            session(0x4f2a_1c9b, "/a", "one", 1, true),
            session(0x77aa_1c9b, "/b", "two", 2, false),
        ];
        let reference: SessionRef = "4f2a1c9b".parse().unwrap();
        reference.resolve(&candidates).unwrap();
        assert_eq!(reference.id(), candidates[0].id);
    }

    // A reference naming two is refused, listing both with their folders and
    // objectives, and neither is taken; one naming none is refused.
    #[test]
    fn an_ambiguous_suffix_is_refused_naming_each_it_matches() {
        let candidates = [
            session(0x4f2a_1c9b, "/a", "first objective", 1, true),
            session(0x772a_1c9b, "/b", "second objective", 2, false),
        ];
        let reference: SessionRef = "2a1c9b".parse().unwrap();
        let refused = reference.resolve(&candidates).unwrap_err().to_string();
        assert!(refused.contains("names 2 sessions"), "{refused}");
        assert!(
            refused.contains("first objective") && refused.contains("/b"),
            "{refused}"
        );
        assert_eq!(reference.id(), unminted::<SessionId>());
        let none: SessionRef = "ffffff".parse().unwrap();
        assert!(none.resolve(&candidates).is_err());
        assert_eq!(none.id(), unminted::<SessionId>());
    }

    // `last` is the newest session by last activity in the current folder,
    // never another folder's however recent.
    #[test]
    fn last_names_the_newest_session_by_activity_in_the_folder() {
        let candidates = [
            session(0x1111_1111, "/here", "older", 10, true),
            session(0x2222_2222, "/here", "newer", 20, true),
            session(0x3333_3333, "/there", "newest elsewhere", 30, false),
        ];
        let reference: SessionRef = "last".parse().unwrap();
        reference.resolve(&candidates).unwrap();
        assert_eq!(reference.id(), candidates[1].id);
        let nowhere: SessionRef = "last".parse().unwrap();
        assert!(nowhere.resolve(&candidates[2..]).is_err());
        assert!("last".parse::<Ref<ApprovalRequestId>>().is_err());
    }

    // A whole identity is sent as written, resolved against nothing: an
    // approval no longer pending is named in full.
    #[test]
    fn a_whole_identity_needs_no_listing() {
        let id = ApprovalRequestId::generate();
        let reference: Ref<ApprovalRequestId> = id.to_string().parse().unwrap();
        assert!(!reference.unresolved());
        reference.resolve(&[]).unwrap();
        assert_eq!(reference.id(), id);
    }
}

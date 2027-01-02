//! The authoritative host service.
//!
//! # Ownership
//!
//! The daemon owns the client protocol endpoint, the canonical database writer,
//! credential store access, the inference broker, global provider health and
//! quota, the capability and grant service, the integration gateway, plugin host
//! coordination, the session registry, worker supervision, global scheduling,
//! and the artifact catalog and store.
//!
//! Of these, this crate builds the ones that have something of its own to hold:
//! the endpoint ([`server`]), the writer and the artifact store (opened here
//! and handed to the runtime), the session registry and worker supervision
//! ([`registry`]), and the attach projection ([`snapshot`]). The rest are named
//! for what they would govern. The daemon also mines the person's sessions on a
//! schedule ([`MiningSchedule`]) and tells its clients when drafts wait. A
//! client attaches by the snapshot and replays what it missed from its cursor.
//! The daemon serves a client's sign-in and decline, and resumes the turns a
//! sign-in lets go on, whether it heard of the sign-in or found it by its poll.
//! Each connection holds the sessions it has attached where its requests read
//! them, and `artifact.get` answers it only an artifact one of them names, any
//! other as one the host does not hold. The host lock makes the data directory
//! its user's alone before anything is made in it, refusing a link or another
//! user's and tightening one open to others ([`hold_host_lock`]), and
//! `oath doctor` takes it as the directory is found
//! ([`hold_host_lock_as_found`]).
//!
//! A question is joined to its call: [`snapshot::pending_approval`], the one
//! projection of a question from the store, with what its call sends read from
//! its operation's `tool.call.requested`, serves the snapshot, `oath session
//! show` and `approval.inspect` ([`inspect::approval`]), and the
//! `approval.requested` frame joins the same arguments as it is projected, live
//! and in a replay. Both carry what each answer reaches, the standing rule's
//! scope read by `oath_execution::approval::standing_scope`, the function the
//! approval desk makes the rule by.
//!
//! The daemon answers `integration.tools.accept` beside the other extension
//! methods, lists each tool held back with what it was and what it is, and puts
//! in a session's snapshot the tools its agents selected that are held back
//! ([`snapshot::held_back_tools`]). It answers `instructions.show`, an
//! instruction file as the host read it ([`inspect::instruction`]), and
//! `instructions.accept` of one file at the digest shown, and names a held-back
//! file's hidden characters from the content the host kept. It serves undo
//! ([`undo`]): `session.restore_points`, a session's history as undo sees it,
//! and `session.undo`, a restore's plan and the restore made at its digest,
//! each the identified person's, a plan and a restore run on a blocking thread
//! and a restore through the session's worker; the same functions answer `oath
//! session restore-points`, `undo` and `redo` in process. A person's publish
//! says in its answer whether it waited behind a scan, a restore or another
//! publish of its folder.
//!
//! It serves `config.inspect` with what the host read at its start,
//! [`DaemonConfig::configuration`], through [`config_inspect_result`], the one
//! projection `oath config show` uses in process too.
//!
//! It serves `daemon.stop`, an act on the host by its user, answered with what
//! it ends before the wind-down begins; a stop, by `daemon.stop` or a signal,
//! interrupts each running root turn at its next safe boundary rather than
//! cancelling it ([`STOP_GRACE`]), and the failpoint `daemon.stop_requested`
//! lies between the answer and the first interruption. The host lock is
//! [`host_lock`]'s and holds a record of its holder, its pid, start time,
//! executable and heartbeat, read before it is written over
//! ([`HostLock::previous`], for the recovery); [`environment`] is the daemon's
//! fixed environment, which `oath daemon run` and every starter apply;
//! [`service`] is the user service's file; and a socket path too long for
//! `sun_path` is refused before anything of a start ([`check_endpoint`]).
//!
//! It watches what the start read ([`Daemon::watching`]): every
//! [`DaemonConfig::watch_every`] and whenever a client's `config.inspect` asks,
//! the daemon looks again ([`Daemon::look_again`]), `config.inspect` marking
//! each file changed, appeared or disappeared since, and tells every attached
//! client of each change once, `daemon.configuration_changed`, a notice as
//! `daemon.stopping` is, naming the files and whether the oath on disk is the
//! one running ([`HostRecord::executable_replaced`]). Nothing of it is taken
//! up by itself: a client's `config.reload` answers with each value that is
//! another than what the daemon holds, and, naming the digest of exactly
//! those, has it hold them ([`RELOAD_TO_APPLY`]), every attached client told;
//! another oath needs another daemon, [`RESTART_TO_APPLY`]. Its log, at [`config::log_path`], is `oath daemon
//! run`'s, opened before anything else it does.
//!
//! It runs the person's notifier, `[notify] command`,
//! while serving ([`Daemon::notify_with`]): once per question raised and once
//! per root turn's end, with the fixed environment ([`environment::fixed`]) and
//! none of the variables kept for credential bindings; the snapshot's usage says
//! whether its total has a price.
//!
//! It gives `session.list` its objectives and its sessions that cannot be read,
//! through [`listing::sessions`], the one listing `oath session list` gives in
//! process too, each session's `updated_at` its last activity.
//!
//! It serves `policy.rules`, `grant.list` and `policy.rule.revoke` through
//! [`standing`], projecting what `oath_runtime::standing` finds onto the
//! protocol's summaries, a resource in a folder named by its directory; `oath
//! policy` and `oath grant` answer in process through the same function.
//!
//! It gives the recovery at its start the host lock's previous heartbeat
//! ([`HostLock::previous`]), keeps its clock by `oath_runtime::host_clock`, and
//! names a session whose interrupted task it held for its person in the listing
//! and the snapshot, `SessionSummary::held`, as
//! `oath_runtime::interruption::held_now` reads it.
//!
//! The holder of a lock taken as found may cut the record it found
//! ([`HostLock::clear_found`]), as `oath restore` does once its stores are in
//! place: the record was the heartbeat of whatever host last ran there, not of
//! the host that ran the restored turns. A lock writing its own record refuses.
//!
//! # Why this is a library with no binary
//!
//! There is **one** installed executable with subcommands: the separate
//! `apps/*` crates are development and build boundaries, not a requirement to
//! install several unrelated executables.
//!
//! So the daemon's wiring lives here and is reached through a subcommand of the
//! single `oath` binary in `apps/cli`, rather than shipping a second
//! user-facing program.
//!
//! # What a client can and cannot do through it
//!
//! A frontend does not own canonical state. Every command here reads or asks;
//! none of them hands a client a writable handle on anything. A client that
//! disconnects loses its subscription, and the attachments its reads were scoped
//! by, and nothing else, which the tests check by closing a client and
//! reopening it.

#![forbid(unsafe_code)]

pub mod config;
pub mod configuration;
pub mod environment;
pub mod error;
pub mod host_lock;
pub mod inspect;
pub mod listing;
mod processes;
pub mod proposals;
pub mod registry;
pub mod server;
pub mod service;
pub mod snapshot;
pub mod standing;
pub mod undo;
pub mod watching;

pub use config::{
    DEFAULT_GRANT_SWEEP, DEFAULT_IDLE_CONSOLIDATION, DEFAULT_MINING_CHECK, DaemonConfig,
};
pub use configuration::config_inspect_result;
pub use error::{DaemonError, DaemonResult};
pub use host_lock::{
    HostLock, HostRecord, HostRole, InheritedLife, hold_host_lock, hold_host_lock_as_found,
};
pub use registry::{SessionRegistry, SessionWorker, WorkerStatus};
pub use server::{
    Daemon, MiningSchedule, RELOAD_TO_APPLY, RESTART_TO_APPLY, SHUTDOWN_EVENT, STOP_GRACE,
    Shutdown, answer_authority_request, answer_extension_fetch, answer_extension_request,
    answer_memory_request, check_endpoint, restart_result,
};

/// What became of a file a person gave, as the protocol says it.
#[must_use]
pub fn given_file(
    given: oath_runtime::given::Given,
) -> oath_protocol::command::SessionGiveFileResult {
    use oath_protocol::command::SessionGiveFileResult as Said;
    use oath_runtime::given::{GIVEN, Given};
    match given {
        Given::Held {
            file,
            described,
            bytes,
            ..
        } => Said::Held {
            uri: format!("{GIVEN}{}", file.artifact_id),
            name: file.name,
            described,
            bytes,
        },
        Given::Seen {
            name,
            described,
            bytes,
        } => Said::Seen {
            name,
            described,
            bytes,
        },
        Given::Locked => Said::Locked,
        Given::Secret(why) => Said::Secret { why },
    }
}

/// What goes with a person's words, as the runtime takes it.
#[must_use]
pub fn given_attachments(
    attachments: Vec<oath_protocol::command::PromptAttachment>,
) -> Vec<oath_runtime::editor::Attachment> {
    attachments
        .into_iter()
        .map(|attachment| oath_runtime::editor::Attachment {
            uri: attachment.uri,
            media_type: attachment.media_type,
            text: attachment.text,
        })
        .collect()
}

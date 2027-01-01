//! Named failpoints, for the fault injection matrix.
//!
//! A failpoint is a name at a point in the host's code. A test starts the
//! real `oath` binary, built with the `fault-injection` feature, with
//! `OATH_FAILPOINT` naming one point, and the process acts there:
//!
//! ```text
//! OATH_FAILPOINT=<name>[#<hit>][=<action>]
//! ```
//!
//! - `<hit>` is which time the point is reached that acts, from 1, the
//!   first by default; an error acts from that hit on, as a full disk keeps
//!   refusing every write once it is full;
//! - `<action>` is `abort`, the default: the process ends at once, with no
//!   destructor, flush or rollback, leaving its state as `kill -9` would;
//!   or, at a point that can return one, an error: `error`, `full` (a full
//!   disk) or `readonly` (a read-only file system).
//!
//! One more action is a test's own and is never set by the variable:
//! `call`, which runs a function the test arms at a point in its own
//! process with `call_at`, before the point does anything else, so a
//! test can act between two steps of the host deterministically, as
//! swapping a directory for a link between a file tool's resolution and
//! its use. A point may name a subject for the function, `failpoint!("name", at = subject)`,
//! a path or another name the test can tell its own reach by, since the points are reached by
//! every test running in the process.
//!
//! A point is written with [`failpoint!`](crate::failpoint!), which expands to nothing unless
//! the crate using it is built with its own `fault-injection` feature, each
//! of which enables this crate's. A release build has neither the points
//! nor the variable. Before it aborts, a point says on standard error that it was reached, so
//! that a test can tell a row that passed from a point that was never reached.

/// Every point the host has, with where it is: the matrix drives each
/// (`apps/cli/tests/fault_matrix.rs`, which checks this list against the
/// code and against its own rows).
pub const POINTS: &[(&str, &str)] = &[
    (
        "account.renewed",
        "a plan's access renewed by the issuer, the account not yet written",
    ),
    (
        "cloud_identity.exchanged",
        "an identity token exchanged for access, the access not yet written",
    ),
    (
        "mcp_session.renewed",
        "a remote MCP server's session renewed by its issuer, the session not yet written",
    ),
    (
        "integration.account_changing",
        "a remote MCP server's sign-in as another account kept, the withdrawal of the answers \
         given for it not yet committed",
    ),
    (
        "sign_in.waiting",
        "a turn's wait on its person's sign-in committed, its held calls never sent",
    ),
    (
        "turn.tool_requested",
        "a model's call recorded, nothing of it run",
    ),
    (
        "turn.operation_authorized",
        "a call authorized, `operation.started` not committed",
    ),
    (
        "turn.operation_started",
        "a call started, not marked dispatched",
    ),
    (
        "turn.operation_dispatched",
        "a call marked dispatched, its effect not sent",
    ),
    (
        "inference.calling",
        "a model invocation recorded started, no answer",
    ),
    (
        "mcp.response_received",
        "an MCP service answered, its answer not recorded",
    ),
    (
        "patch.written",
        "a patch's file written, its outcome not recorded",
    ),
    (
        "exec.stopped",
        "a command past its timeout or cancelled, its sandbox ended and its pipes read on, its output and its end not recorded",
    ),
    (
        "file.resolved",
        "a file tool's path resolved through handles and not yet used: read, written, created, removed, renamed or searched, a patch's mark committed before its write",
    ),
    (
        "isolation.listed",
        "a host walk of a folder has listed and judged an entry and not yet opened it",
    ),
    (
        "publish.journal_opened",
        "a publish's journal open, no file written: an abort, or a full disk undoing the publish",
    ),
    (
        "publish.file_written",
        "a publish's file written, its journal open",
    ),
    (
        "agents.admitting",
        "a child's view made, its admission not committed",
    ),
    (
        "remote.recorded",
        "a remote task recorded, its send not marked dispatched",
    ),
    (
        "remote.response_received",
        "a remote agent answered a send, its answer not recorded",
    ),
    (
        "remote.state_received",
        "a followed remote task's state read, not recorded",
    ),
    (
        "remote.answer_taken",
        "a remote agent took an answer to its question, not recorded",
    ),
    (
        "remote.cancel_answered",
        "a remote agent asked to cancel, its answer not recorded",
    ),
    (
        "delivery.sent",
        "a telemetry batch accepted by its destination, the watermark not moved",
    ),
    (
        "programs.admitting",
        "a copy of the project made for an agent program's task, the task not yet recorded",
    ),
    (
        "programs.admitted",
        "an agent program's task recorded, its program not yet set to work",
    ),
    (
        "programs.told",
        "words for an agent program recorded, the program not yet given them",
    ),
    (
        "programs.ending",
        "an agent program's task over, its end and its change set not recorded",
    ),
    ("messages.sending", "a message not yet committed"),
    (
        "messages.sent",
        "a message committed, its call's outcome not recorded",
    ),
    (
        "memory.curated",
        "a curation committed, the records it implies not written",
    ),
    (
        "artifact.temporary_written",
        "an artifact's temporary written, not renamed: an abort, or a full disk refusing the artifact",
    ),
    (
        "artifact.renamed",
        "an artifact's blob renamed into place, its directory not yet synced",
    ),
    (
        "artifact.directory_synced",
        "a directory an artifact's blob was renamed into synced, or its new shard's parent",
    ),
    (
        "artifact.blob_stored",
        "an artifact's blob in place and durable, its catalog row not committed: an abort, or a full disk refusing the artifact",
    ),
    (
        "promote.written",
        "a promotion's file written, its promotion not recorded",
    ),
    (
        "session.deleted",
        "a session's deletion committed, its artifacts' content not yet removed",
    ),
    (
        "deletion.content_removed",
        "a session's deletion committed and its content removed, its evaluation copies not yet forgotten",
    ),
    (
        "evaluation.files_forgotten",
        "a deleted session's evaluation files removed or rewritten, its rows not yet removed",
    ),
    (
        "session.forked",
        "a fork's session committed, its root's grants not yet made",
    ),
    (
        "session.archived",
        "a session's archive committed, what it held not yet ended",
    ),
    (
        "settings.begun",
        "a change of a person's settings recorded as about to be written, no file yet",
    ),
    (
        "settings.between_files",
        "one file of a change of a person's settings written, the next not yet",
    ),
    (
        "settings.written",
        "every file of a change of a person's settings written, that not yet recorded",
    ),
    (
        "turn.paused",
        "a turn that found its session paused, its wait not yet recorded",
    ),
    (
        "kernel.restart_interrupted",
        "an execution a person's kernel restart interrupted has ended, its outcome not recorded, the kernel neither saved nor ended",
    ),
    (
        "kernel.display_stored",
        "a display's representations stored as artifacts, its event not committed",
    ),
    (
        "kernel.namespace_discarded",
        "a person's clean restart of a running kernel, the namespace set aside and the kernel not yet ended",
    ),
    (
        "kernel_environment.installing",
        "a folder's packages installed in their staging directory, not yet in place nor recorded",
    ),
    (
        "kernel_environment.placed",
        "a folder's packages in place under their digest and their lock stored, the folder's record not committed",
    ),
    (
        "sdk.waiting_for_answer",
        "a call from an execution's code asked its person and waits inside the execution, nothing of it run",
    ),
    (
        "sdk.waiting_for_sign_in",
        "a call from an execution's code held for its person's sign-in, the hold committed, nothing of it sent",
    ),
    (
        "execution.output_stored",
        "an execution's output and traceback stored as artifacts, its outcome not committed",
    ),
    (
        "mcp.result_stored",
        "an MCP tool's result items or a resource's items stored as artifacts, the operation's outcome not committed",
    ),
    (
        "prompt.answer_stored",
        "a person's MCP prompt's answer stored as artifacts, the person's message not committed",
    ),
    (
        "collection.committed",
        "a host's collection of artifacts nothing references committed, their blobs not yet unlinked",
    ),
    (
        "drafts.case_saved",
        "an accepted draft's case kept, its acceptance not recorded",
    ),
    (
        "store.commit",
        "every ledger commit, the event writer's, before it commits: an abort, or a store error",
    ),
    (
        "sandbox.building",
        "a sandbox launched and its namespace's init held in its setup, before it asks to die with its parent",
    ),
    (
        "egress.connection_admitted",
        "a process's connection through its egress gateway admitted, nothing resolved or dialled",
    ),
    (
        "protected.quarantining",
        "a process's workspace walked again, a protected path it created found and not yet moved",
    ),
    (
        "restore_point.file_read",
        "a restore point's scan about to read a file, counted with the action call: no row",
    ),
    (
        "restore_point.stored",
        "a restore point's scan's content renamed into the restore store and synced, its batch's rows not committed",
    ),
    (
        "restore_point.closing",
        "a span's turn.waiting or turn.completed committed, its restore point's closing scan not recorded",
    ),
    (
        "git.ignore_asked",
        "host Git about to be asked whether a path is ignored, every ignore file it reads for the path judged on its handle, its answer not read",
    ),
    (
        "restore.exchange_probed",
        "a restore's staging directory made, its probe renamed with RENAME_NOREPLACE, nothing archived or written: an abort, or an error standing for a filesystem that refuses the flag",
    ),
    (
        "restore.temporary_written",
        "a restore's new.<n> or a rollback's back.<n> partly written at mode 0000, not synced: an abort, or a full disk",
    ),
    (
        "restore.resolved",
        "a restore's path about to be moved away to its old.<n>, or a path standing empty about to be placed, its new entry whole",
    ),
    (
        "restore.moved_away",
        "a restore's path moved away to its old.<n>, to be judged, its new entry not placed",
    ),
    (
        "restore.file_written",
        "a restore's path written, a file placed with its old.<n> not yet unlinked, a removal done or a directory's mode set, its journal open",
    ),
    (
        "restore.rolling_back",
        "a restore's journal ROLLING_BACK committed, no rollback write made",
    ),
    (
        "restore.rollback_moved_away",
        "a rollback's path, the restore's entry, moved away to its undone.<n>, its back.<n> not yet placed",
    ),
    (
        "restore.rollback_written",
        "a rollback's path put back, its undone.<n> not yet unlinked, a removal done or a directory's mode given back",
    ),
    (
        "restore.journal_opened",
        "a restore's journal committed with its workspace.restore.started, its session not archived, nothing written: an abort, or a full disk",
    ),
    (
        "restore.archiving",
        "an undo's archive about to commit its session.archived, nothing it holds ended: an error standing for the store refusing it",
    ),
    (
        "restore.archived",
        "a restore's session.archived committed, what it held being ended, its own restore point not taken",
    ),
    (
        "restore.folder_settled",
        "recovery's folder half of a restore done and its outcome recorded on the journal, its completion or rollback not committed",
    ),
    (
        "restore.forking",
        "a restore's every path written and its own restore point closed, its completion and an undo's fork not committed",
    ),
    (
        "restore_point.expiring",
        "an expiry pass's rows committed with its workspace.restore_point.expired, the blobs whose rows went not yet unlinked",
    ),
    (
        "daemon.stop_requested",
        "a client's daemon.stop answered and written, the wind-down's first interruption not begun",
    ),
    (
        "kernel.idle_saved",
        "an idle kernel's namespace saved and recorded, the kernel not yet ended",
    ),
    (
        "store.migration_copied",
        "a store with migrations to apply copied whole to its backups, the first migration not begun",
    ),
    (
        "store.migration_applied",
        "a store's migration committed, the next not begun, its subject the migration's name",
    ),
    (
        "backup.stores_copied",
        "a backup's stores copied, no artifact's content placed and no manifest written",
    ),
    (
        "restore.renaming",
        "a restore's stores staged, migrated and holding its store.restored, nothing of the \
         data directory moved",
    ),
    (
        "restore.recorded",
        "a restore's stores renamed into place holding its store.restored, the host lock's \
         record of the host before not yet cleared",
    ),
];

/// Every action a point can take: the four `OATH_FAILPOINT` sets, and `call`,
/// which only a test in its own process arms (`call_at`, compiled under `fault-injection`).
pub const ACTIONS: &[&str] = &["abort", "error", "full", "readonly", "call"];

/// What a point does when it acts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
    /// End the process at once.
    Abort,
    /// Return an error, at a point that can.
    Fail(Injected),
}

/// The error a point returns.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Injected {
    /// An error with no more said.
    Error,
    /// The disk is full.
    Full,
    /// The file system is read-only.
    ReadOnly,
}

impl Injected {
    /// As an I/O error, of the kind the operating system would give.
    #[must_use]
    pub fn io_error(self, point: &str) -> std::io::Error {
        let kind = match self {
            Self::Error => std::io::ErrorKind::Other,
            Self::Full => std::io::ErrorKind::StorageFull,
            Self::ReadOnly => std::io::ErrorKind::ReadOnlyFilesystem,
        };
        // Saying what the system would say first, so a refusal carries the
        // disk's reason as a real one would.
        std::io::Error::new(kind, format!("{kind}, injected at failpoint {point}"))
    }
}

/// One point set for a run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Setting {
    /// The point's name.
    pub name: String,
    /// Which time it is reached that acts, from 1.
    pub hit: u64,
    /// What it does.
    pub action: Action,
}

/// Read `OATH_FAILPOINT`'s value. `None` for a value that names no point
/// or says something this build does not understand, which sets nothing.
#[must_use]
pub fn parse(value: &str) -> Option<Setting> {
    let (point, action) = match value.split_once('=') {
        Some((point, action)) => (point, action),
        None => (value, "abort"),
    };
    let (name, hit) = match point.split_once('#') {
        Some((name, hit)) => (name, hit.parse::<u64>().ok().filter(|hit| *hit > 0)?),
        None => (point, 1),
    };
    if name.is_empty() {
        return None;
    }
    let action = match action {
        "abort" => Action::Abort,
        "error" => Action::Fail(Injected::Error),
        "full" => Action::Fail(Injected::Full),
        "readonly" => Action::Fail(Injected::ReadOnly),
        _ => return None,
    };
    Some(Setting {
        name: name.to_owned(),
        hit,
        action,
    })
}

// A point says it was reached on standard error, written and unbuffered
// before the process ends: a log line could still be in a buffer when it
// aborts, and the test reads this line to know the row ran.
#[cfg(feature = "fault-injection")]
#[allow(clippy::print_stderr)]
mod armed {
    use std::sync::OnceLock;
    use std::sync::atomic::{AtomicU64, Ordering};

    use super::{Action, Injected, Setting, parse};

    static SETTING: OnceLock<Option<Setting>> = OnceLock::new();
    static HITS: AtomicU64 = AtomicU64::new(0);

    fn setting() -> Option<&'static Setting> {
        SETTING
            .get_or_init(|| {
                std::env::var("OATH_FAILPOINT")
                    .ok()
                    .and_then(|value| parse(&value))
            })
            .as_ref()
    }

    /// Reach `name`: act if it is the point set and this is the hit that
    /// acts. An abort does not return; an error is returned for the point
    /// to give.
    #[must_use]
    pub fn fire(name: &'static str) -> Option<Injected> {
        let setting = setting()?;
        if setting.name != name {
            return None;
        }
        let hit = HITS.fetch_add(1, Ordering::SeqCst) + 1;
        let acts = match setting.action {
            Action::Abort => hit == setting.hit,
            Action::Fail(_) => hit >= setting.hit,
        };
        if !acts {
            return None;
        }
        match setting.action {
            Action::Abort => abort_now(name),
            Action::Fail(injected) => {
                if hit == setting.hit {
                    eprintln!("oath: failpoint {name} reached; failing");
                }
                Some(injected)
            }
        }
    }

    /// Whether `name` is the point set for this run, whatever its hit or
    /// action, without reaching it: for a point that must prepare the state
    /// it is reached in, as `sandbox.building` holds a sandbox's setup open
    /// before it aborts.
    #[must_use]
    pub fn is_set(name: &'static str) -> bool {
        setting().is_some_and(|setting| setting.name == name)
    }

    /// Reach `name` at a point that can only abort: any action set there
    /// aborts.
    pub fn abort_at(name: &'static str) {
        if fire(name).is_some() {
            abort_now(name);
        }
    }

    fn abort_now(name: &str) -> ! {
        eprintln!("oath: failpoint {name} reached; aborting");
        std::process::abort()
    }
}

#[cfg(feature = "fault-injection")]
pub use armed::{abort_at, fire, is_set};

// The action `call`: a function a test arms at a point, in its own process, run
// when the point is reached and before anything else it does. Compiled under
// `fault-injection` alone, as every action is.
#[cfg(feature = "fault-injection")]
mod called {
    use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex, PoisonError};

    type Called = Arc<dyn Fn(&str) + Send + Sync>;

    static ARMED: Mutex<Vec<(u64, &'static str, Called)>> = Mutex::new(Vec::new());
    /// How many are armed, read before the lock so a point no test armed
    /// costs one load.
    static COUNT: AtomicUsize = AtomicUsize::new(0);
    static NEXT: AtomicU64 = AtomicU64::new(0);

    /// A function armed at a point, disarmed when this is dropped.
    #[must_use = "the function is disarmed when the guard is dropped"]
    #[derive(Debug)]
    pub struct CallGuard {
        id: u64,
    }

    impl Drop for CallGuard {
        fn drop(&mut self) {
            let mut armed = ARMED.lock().unwrap_or_else(PoisonError::into_inner);
            armed.retain(|(id, _, _)| *id != self.id);
            COUNT.store(armed.len(), Ordering::SeqCst);
        }
    }

    /// Arm `function` at the point `name`: each time any thread of this
    /// process reaches it, until the guard is dropped, `function` runs with
    /// the subject the point names, or `""` where it names none, before the
    /// point does anything else.
    ///
    /// # Panics
    ///
    /// When `name` is not among [`super::POINTS`]: a test arming a point
    /// that does not exist would pass without ever being reached.
    pub fn call_at(
        name: &'static str,
        function: impl Fn(&str) + Send + Sync + 'static,
    ) -> CallGuard {
        assert!(
            super::POINTS.iter().any(|(point, _)| *point == name),
            "no failpoint is named {name}"
        );
        let id = NEXT.fetch_add(1, Ordering::SeqCst);
        let mut armed = ARMED.lock().unwrap_or_else(PoisonError::into_inner);
        armed.push((id, name, Arc::new(function)));
        COUNT.store(armed.len(), Ordering::SeqCst);
        CallGuard { id }
    }

    /// Reach `name` for the action `call`: run every function armed at it,
    /// outside the lock, so a function may itself reach a point.
    pub fn call(name: &'static str, subject: &str) {
        if COUNT.load(Ordering::SeqCst) == 0 {
            return;
        }
        let due: Vec<Called> = ARMED
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .filter(|(_, point, _)| *point == name)
            .map(|(_, _, function)| Arc::clone(function))
            .collect();
        for function in due {
            function(subject);
        }
    }
}

#[cfg(feature = "fault-injection")]
pub use called::{CallGuard, call, call_at};

/// A named failpoint (see the module documentation).
///
/// `failpoint!("name")` ends the process there when the point is set.
/// `failpoint!("name", |injected| error)` also returns
/// `Err(error)` from the enclosing function when the point is set to fail.
/// Either may name a subject, `failpoint!("name", at = subject)` or
/// `failpoint!("name", at = subject, |injected| error)`, anything that is
/// `AsRef<str>`, which a function a test armed there with `call_at` is
/// given; every form runs such a function first. All expand to nothing
/// unless the crate that writes them is built with its `fault-injection`
/// feature, the subject unevaluated.
#[macro_export]
macro_rules! failpoint {
    ($name:literal) => {
        #[cfg(feature = "fault-injection")]
        {
            $crate::failpoint::call($name, "");
            $crate::failpoint::abort_at($name);
        }
    };
    ($name:literal, at = $subject:expr) => {
        #[cfg(feature = "fault-injection")]
        {
            $crate::failpoint::call($name, ::core::convert::AsRef::<str>::as_ref(&$subject));
            $crate::failpoint::abort_at($name);
        }
    };
    ($name:literal, at = $subject:expr, $error:expr) => {
        #[cfg(feature = "fault-injection")]
        {
            $crate::failpoint::call($name, ::core::convert::AsRef::<str>::as_ref(&$subject));
            if let ::core::option::Option::Some(injected) = $crate::failpoint::fire($name) {
                return ::core::result::Result::Err(($error)(injected));
            }
        }
    };
    ($name:literal, $error:expr) => {
        #[cfg(feature = "fault-injection")]
        {
            $crate::failpoint::call($name, "");
            if let ::core::option::Option::Some(injected) = $crate::failpoint::fire($name) {
                return ::core::result::Result::Err(($error)(injected));
            }
        }
    };
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_setting_names_its_point_its_hit_and_its_action() {
        assert_eq!(
            parse("turn.operation_started"),
            Some(Setting {
                name: "turn.operation_started".into(),
                hit: 1,
                action: Action::Abort,
            })
        );
        assert_eq!(
            parse("publish.file_written#2"),
            Some(Setting {
                name: "publish.file_written".into(),
                hit: 2,
                action: Action::Abort,
            })
        );
        assert_eq!(
            parse("store.commit#3=full"),
            Some(Setting {
                name: "store.commit".into(),
                hit: 3,
                action: Action::Fail(Injected::Full),
            })
        );
        assert_eq!(
            parse("store.commit=readonly").map(|s| s.action),
            Some(Action::Fail(Injected::ReadOnly))
        );
    }

    #[test]
    fn a_setting_this_build_does_not_understand_sets_nothing() {
        for value in ["", "#2", "x#0", "x#two", "x=explode"] {
            assert_eq!(parse(value), None, "{value:?}");
        }
    }

    // The variable sets each action but `call`, which only a test arms in its
    // own process with a function the variable cannot carry; `x=call` sets
    // nothing.
    #[test]
    fn the_variable_sets_every_action_but_call() {
        for action in ACTIONS {
            let set = parse(&format!("store.commit={action}"));
            assert_eq!(set.is_some(), *action != "call", "{action}");
        }
        assert_eq!(ACTIONS.last(), Some(&"call"));
    }

    #[test]
    fn an_injected_error_is_the_kind_the_system_would_give() {
        assert_eq!(
            Injected::Full.io_error("p").kind(),
            std::io::ErrorKind::StorageFull
        );
        assert_eq!(
            Injected::ReadOnly.io_error("p").kind(),
            std::io::ErrorKind::ReadOnlyFilesystem
        );
    }
}

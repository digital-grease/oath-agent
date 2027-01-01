//! The person's notifier, `[notify] command`.
//!
//! A serving daemon runs the person's own program once per question raised
//! on a session, an approval, the agent's question to its person or a
//! sign-in, and once per end of a turn of a session's root agent, so a
//! person away from the terminal learns the session wants them. The program
//! is given three more arguments: the kind, `waiting` or `finished`, the
//! session's short id, and one line saying what happened ("asks to allow
//! process.exec", "turn completed"), never a prompt's, an answer's or a
//! question's words.
//!
//! **It is the person's program, run as theirs, and nothing more.** It is
//! read from the system's and the person's `config.toml` alone, never a
//! project's ([`crate::settings`]); run without a shell, outside every
//! sandbox, with the daemon's fixed environment and none of the credential
//! variables a daemon keeps for its bindings, its standard input empty and its
//! output discarded; ended past [`NOTIFY_WAIT`]; a failure logged and never
//! retried. **A notifier answers nothing**: a question waits for a person
//! however long it waits, and nothing here reads the program's output or exit
//! beyond logging it.

use std::ffi::OsString;
use std::sync::Arc;

use oath_core::event::{DomainEvent, EventEnvelope};
use oath_core::ids::short_form;

/// How long the notifier may run before it is ended.
///
/// **Provisional**: a desktop notification is sent in well under a second; ten
/// seconds ends a program that hangs without holding a turn's end up, since it
/// runs beside the daemon's work.
pub const NOTIFY_WAIT: std::time::Duration = std::time::Duration::from_secs(10);

/// What a notice says the session wants.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NoticeKind {
    /// A question waits for the person.
    Waiting,
    /// A turn of the root agent ended.
    Finished,
}

impl NoticeKind {
    /// The kind as the program is given it.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Waiting => "waiting",
            Self::Finished => "finished",
        }
    }
}

/// One run of the notifier: its kind, the session's short id and its line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Notice {
    /// Its kind.
    pub kind: NoticeKind,
    /// The session's short id.
    pub session: String,
    /// One line, naming no content.
    pub line: String,
}

/// The notice an event of `session` whose payload is `payload` calls for,
/// `root_turn` saying whether a turn is one of its session's root agent;
/// `None` for any other event, a child's turn's end and an event of no
/// session among them.
#[must_use]
pub fn notice_of(
    session: Option<oath_core::ids::SessionId>,
    payload: &DomainEvent,
    root_turn: impl FnOnce(oath_core::ids::TurnId) -> bool,
) -> Option<Notice> {
    let session = short_form(&session?);
    let (kind, line) = match payload {
        DomainEvent::ApprovalRequested(asked) => (
            NoticeKind::Waiting,
            format!("asks to allow {}", asked.capability),
        ),
        DomainEvent::PersonQuestionAsked(_) => {
            (NoticeKind::Waiting, "asks you a question".to_owned())
        }
        DomainEvent::IntegrationSignInRequested(_) => {
            (NoticeKind::Waiting, "waits for you to sign in".to_owned())
        }
        DomainEvent::TurnCompleted(ended) if root_turn(ended.turn_id) => (
            NoticeKind::Finished,
            outcome_words(ended.outcome).to_owned(),
        ),
        _ => return None,
    };
    Some(Notice {
        kind,
        session,
        line,
    })
}

/// A turn's outcome as the notifier's line says it: the outcome alone, no
/// reason, since a reason may quote a provider's words.
const fn outcome_words(outcome: oath_core::session::LoopOutcome) -> &'static str {
    use oath_core::session::LoopOutcome as O;
    match outcome {
        O::TurnComplete | O::TaskComplete => "turn completed",
        O::Waiting => "turn waits",
        O::Cancelled => "turn cancelled",
        O::Failed => "turn failed",
        O::BudgetExhausted => "turn stopped at a budget",
        O::PolicyBlocked => "turn blocked by policy",
        O::Refused => "turn refused",
        O::Interrupted => "turn interrupted",
    }
}

/// The person's notifier, as a daemon runs it: whichever the host holds as there is something to
/// tell.
#[derive(Debug, Clone)]
pub struct Notifier {
    held: crate::held::Held,
    environment: Vec<(OsString, OsString)>,
    db: Arc<oath_store::Database>,
    wait: std::time::Duration,
}

impl Notifier {
    /// The notifier `settings` names, run with `environment` and judging a
    /// turn's agent from `db`; `None` where `settings` name no program.
    #[must_use]
    pub fn new(
        settings: &crate::settings::NotifySettings,
        environment: Vec<(OsString, OsString)>,
        db: Arc<oath_store::Database>,
    ) -> Option<Self> {
        settings.command.as_ref().filter(|c| !c.is_empty())?;
        let held = crate::held::Held::of(crate::held::Holding {
            notify: settings.clone(),
            ..Default::default()
        });
        Some(Self::following(held, environment, db))
    }

    /// The one `held` holds each time there is something to tell, or none while it holds none.
    #[must_use]
    pub const fn following(
        held: crate::held::Held,
        environment: Vec<(OsString, OsString)>,
        db: Arc<oath_store::Database>,
    ) -> Self {
        Self {
            held,
            environment,
            db,
            wait: NOTIFY_WAIT,
        }
    }

    /// The notifier ended past `wait` rather than [`NOTIFY_WAIT`], for a
    /// test that cannot wait ten seconds.
    #[must_use]
    pub const fn with_wait(mut self, wait: std::time::Duration) -> Self {
        self.wait = wait;
        self
    }

    /// Run the notifier for `event` if it calls for one, beside the
    /// caller's work.
    pub fn heard(&self, event: &EventEnvelope) {
        if self.held.now().notify.command.is_none() {
            return;
        }
        let db = Arc::clone(&self.db);
        let Some(notice) = notice_of(event.session_id, &event.payload, |turn_id| {
            root_turn(&db, turn_id)
        }) else {
            return;
        };
        let runner = self.clone();
        tokio::spawn(async move { runner.run(&notice).await });
    }

    /// Run the notifier for `notice` and wait for it, at most
    /// [`NOTIFY_WAIT`]; what became of it is logged, never retried.
    pub async fn run(&self, notice: &Notice) {
        let told = self.held.now();
        let command = told.notify.command.as_deref().unwrap_or_default();
        let Some((program, arguments)) = command.split_first() else {
            return;
        };
        let mut command = tokio::process::Command::new(program);
        command
            .args(arguments)
            .arg(notice.kind.as_str())
            .arg(&notice.session)
            .arg(&notice.line)
            .env_clear()
            .envs(self.environment.iter().map(|(k, v)| (k, v)))
            .current_dir("/")
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .kill_on_drop(true);
        let mut child = match command.spawn() {
            Ok(child) => child,
            Err(error) => {
                tracing::warn!(%error, "the notifier could not be started; it is not retried");
                return;
            }
        };
        match tokio::time::timeout(self.wait, child.wait()).await {
            Ok(Ok(status)) if status.success() => {}
            Ok(Ok(status)) => {
                tracing::warn!(%status, "the notifier failed; it is not retried");
            }
            Ok(Err(error)) => {
                tracing::warn!(%error, "the notifier could not be waited for");
            }
            Err(_) => {
                let _ = child.kill().await;
                tracing::warn!(
                    seconds = self.wait.as_secs_f64(),
                    "the notifier ran too long and was ended; it is not retried"
                );
            }
        }
    }
}

/// Whether `turn_id` is a turn of its session's root agent, as the store
/// records it; a turn that cannot be read is not, so no notice is sent for
/// what may be a child's.
fn root_turn(db: &oath_store::Database, turn_id: oath_core::ids::TurnId) -> bool {
    db.reader()
        .and_then(|reader| oath_store::repository::session::get_turn(&reader, turn_id))
        .ok()
        .flatten()
        .is_some_and(|turn| {
            turn.agent_id
                .is_none_or(|agent| agent == turn.root_agent_id)
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use oath_core::ids::{AgentId, PersonQuestionId, SessionId, TaskId, TurnId};

    // A question raised and a root turn's end each call for one notice, told
    // apart by their kind, its line naming no content; a child's turn's end,
    // and anything with no session, call for none.
    #[test]
    fn a_question_and_a_root_turns_end_each_notify_naming_no_content() {
        let id = SessionId::generate();
        let session = Some(id);
        let asked = DomainEvent::PersonQuestionAsked(oath_core::event::PersonQuestionAsked {
            question_id: PersonQuestionId::generate(),
            task_id: TaskId::generate(),
            agent_id: AgentId::generate(),
            question: "the secret plan".to_owned(),
            choices: vec!["keep it".to_owned()],
            place: None,
        });
        let notice = notice_of(session, &asked, |_| true).expect("a question notifies");
        assert_eq!(notice.kind, NoticeKind::Waiting);
        assert_eq!(notice.session, short_form(&id));
        assert!(
            !notice.line.contains("secret") && !notice.line.contains("keep"),
            "{}",
            notice.line
        );
        let ended = |turn| {
            DomainEvent::TurnCompleted(oath_core::event::TurnCompleted::plain(
                turn,
                oath_core::session::LoopOutcome::Failed,
            ))
        };
        let root = TurnId::generate();
        let child = TurnId::generate();
        let notice = notice_of(session, &ended(root), |turn| turn == root).expect("a root's end");
        assert_eq!(
            (notice.kind.as_str(), notice.line.as_str()),
            ("finished", "turn failed")
        );
        assert_eq!(notice_of(session, &ended(child), |turn| turn == root), None);
        assert_eq!(notice_of(None, &ended(root), |_| true), None);
        assert_eq!(
            notice_of(
                session,
                &DomainEvent::TurnStarted(oath_core::event::TurnStarted {
                    turn_id: root,
                    trigger_event_id: oath_core::ids::EventId::generate(),
                    intent: None,
                    budget_id: None,
                }),
                |_| true
            ),
            None
        );
    }

    // No program named, no notifier.
    #[test]
    fn a_notifier_is_made_only_where_a_program_is_named() {
        let dir = tempfile::tempdir().unwrap();
        let db = Arc::new(
            oath_store::Database::open(oath_store::DatabaseConfig::new(dir.path().join("s.db")))
                .unwrap(),
        );
        let none = crate::settings::NotifySettings::default();
        assert!(Notifier::new(&none, Vec::new(), Arc::clone(&db)).is_none());
        let empty = crate::settings::NotifySettings {
            bell: true,
            command: Some(Vec::new()),
        };
        assert!(Notifier::new(&empty, Vec::new(), Arc::clone(&db)).is_none());
        let named = crate::settings::NotifySettings {
            bell: false,
            command: Some(vec!["true".to_owned()]),
        };
        assert!(Notifier::new(&named, Vec::new(), db).is_some());
    }

    // `[notify]` is read from the system's and the person's file, a key not
    // read noticed, a wrong type setting the file aside, a command a program
    // and its arguments.
    #[test]
    fn notify_is_read_checked_and_its_wrong_values_set_the_file_aside() {
        let read = |text: &str| crate::instructions::parse_config_values(text);
        let (values, notices) = read(
            "schema_version = 1\n[notify]\nbell = true\ncommand = [\"notify-send\", \"--app-name=oath\"]\n",
        )
        .unwrap();
        assert!(notices.is_empty(), "{notices:?}");
        assert_eq!(values.notify.bell, Some(true));
        assert_eq!(
            values.notify.command.as_deref(),
            Some(&["notify-send".to_owned(), "--app-name=oath".to_owned()][..])
        );
        let (_, notices) = read("schema_version = 1\n[notify]\nbel = true\n").unwrap();
        assert_eq!(notices.len(), 1, "an unknown key is noticed");
        for wrong in [
            "bell = \"yes\"",
            "command = \"notify-send\"",
            "command = []",
            "command = [\"a\\nb\"]",
            "command = [1]",
        ] {
            assert!(
                read(&format!("schema_version = 1\n[notify]\n{wrong}\n")).is_err(),
                "{wrong}"
            );
        }
        let too_many: Vec<String> = (0..=crate::settings::MAX_NOTIFY_ARGUMENTS)
            .map(|n| format!("\"{n}\""))
            .collect();
        assert!(
            read(&format!(
                "schema_version = 1\n[notify]\ncommand = [{}]\n",
                too_many.join(", ")
            ))
            .is_err()
        );
        // The person's over the system's, key by key.
        let settings = crate::settings::DailySettings::default()
            .with_notify(&crate::settings::NotifyKeys {
                bell: Some(true),
                command: Some(vec!["a".to_owned()]),
            })
            .with_notify(&crate::settings::NotifyKeys {
                bell: None,
                command: Some(vec!["b".to_owned()]),
            });
        assert!(settings.notify.bell);
        assert_eq!(settings.notify.command, Some(vec!["b".to_owned()]));
    }
}

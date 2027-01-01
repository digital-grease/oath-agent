//! The changes of their settings that agents proposed to a person: made, shown, kept and let go.
//!
//! `Proposals::propose` is an agent's: it works a change out ([`crate::proposing`]), records it
//! and answers at once, and never waits: its person answers when they will, in whichever client.
//! What they are shown is worked out again each time they look ([`Proposals::look`]), over their
//! files as they are then, and an answer names the digest of what they were shown last: one
//! given to anything else applies nothing. A host has twenty that nobody answered, the oldest let go
//! first, and none longer than thirty days; and after a no a session proposes nothing more until
//! its person has written to it again.
//!
//! Applying and undoing are the session runtime's, which takes the change up
//! (`crate::session::proposals`).

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;

use oath_core::artifact::ArtifactKind;
use oath_core::authority::EvidenceAuthority;
use oath_core::event::{
    DomainEvent, EventEnvelope, NewEvent, SettingDismissed, SettingFileWritten, SettingProposed,
    StreamRef,
};
use oath_core::ids::{PrincipalId, SessionId};
use oath_core::inference::{ReasoningIntensity, Speed};
use oath_core::sensitivity::Sensitivity;
use oath_core::setting::{
    SettingAct, SettingDismissal, SettingDoing, SettingNeeds, SettingProposal,
    SettingProposalStatus, SettingReach,
};
use oath_core::time::Clock;
use oath_execution::CapabilityError;
use oath_execution::capability::CapabilityContext;
use oath_execution::swapping::{Swapped, swap_in};
use oath_inference::credential::CredentialResolver;
use oath_store::artifact::{ArtifactStore, PutRequest};
use oath_store::repository::setting_proposal as repository;
use oath_store::{Database, EventStore as _, EventWriter, SqliteEventStore, StateMutation};
use serde::{Deserialize, Serialize};

use crate::changing::{Judged, Routes, Sets, judge, leaves};
use crate::config::RuntimeConfig;
use crate::effective::{FileKind, Shared};
use crate::error::{RuntimeError, RuntimeResult};
use crate::layers::Layers;
use crate::other_files::{OtherJudged, OtherKind};
use crate::person_files::{self, Files, Which};
use crate::proposing::{self, Proposed, Shown};

/// The most that wait for an answer at once, over every session. **Provisional.**
pub const MOST_WAITING: usize = 20;

/// How long one waits. **Provisional**: nobody means to say yes to a month-old idea.
pub const WAITS_FOR: std::time::Duration = std::time::Duration::from_secs(30 * 24 * 60 * 60);

/// A proposal as it is kept: what the agent wrote and what its person was shown at first.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct Kept {
    proposed: Proposed,
    shown: Shown,
}

/// One value a change replaced, as its file writes it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Replaced {
    /// The file, by its name.
    pub file: String,
    /// Where in it; nowhere where it is the whole file that is another.
    pub path: Vec<String>,
    /// What it said; none where it said nothing.
    pub before: Option<String>,
    /// What it says since.
    pub after: Option<String>,
}

impl Replaced {
    /// Whether it is a whole file that is another.
    pub(crate) fn is_whole(&self) -> bool {
        self.path.is_empty()
    }

    /// The same the other way round.
    pub(crate) fn turned(&self) -> Self {
        Self {
            before: self.after.clone(),
            after: self.before.clone(),
            ..self.clone()
        }
    }
}

/// What undoes a change.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Undoes {
    /// What it replaced in the person's files.
    pub files: Vec<Replaced>,
    /// What the session had of its own, of one that reached it alone.
    #[serde(default)]
    pub session: SessionOwn,
}

/// What is to be written of a change, kept from before its first file is until it is settled.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct Plan {
    /// Whether it is applied or undone.
    pub doing: SettingDoing,
    /// Whose word it is.
    pub by: PrincipalId,
    /// How they gave it, of one applied.
    pub act: Option<SettingAct>,
    /// From which client.
    pub via: Option<String>,
    /// Each value, and what takes its place.
    pub parts: Vec<Replaced>,
    /// Each file, by its digest before and after.
    pub files: Vec<SettingFileWritten>,
    /// What undoes it, of one applied.
    pub undo_ref: Option<oath_core::ids::ArtifactId>,
}

/// What a session has of one thing: its own, or its host's. Written as what it is, since a nothing
/// within a something is read back as nothing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Has<T> {
    /// The host's.
    Hosts,
    /// This.
    Own(T),
}

impl<T> Has<T> {
    pub(crate) fn own(self) -> Option<T> {
        match self {
            Self::Hosts => None,
            Self::Own(of) => Some(of),
        }
    }
}

impl<T> From<Option<T>> for Has<T> {
    fn from(of: Option<T>) -> Self {
        of.map_or(Self::Hosts, Self::Own)
    }
}

/// What a session has of its own, each part none where a change leaves it alone.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct SessionOwn {
    /// How hard its turns think.
    pub reasoning: Option<Has<ReasoningIntensity>>,
    /// How fast its calls are served.
    pub speed: Option<Has<Speed>>,
}

/// The three files by their names.
pub(crate) const FILES: [(Which, &str); 3] = [
    (Which::Credentials, crate::first_run::CREDENTIALS_FILE),
    (Which::Models, crate::models::MODELS_FILE),
    (Which::Config, crate::first_run::CONFIG_FILE),
];

/// A change worked out over the files as they are.
#[derive(Debug, Clone)]
pub struct Looked {
    /// The proposal.
    pub proposal: SettingProposal,
    /// What its person is shown.
    pub shown: Shown,
    /// Whether it would do something else than when it was proposed.
    pub changed: bool,
    /// The files as they would be.
    pub(crate) files: Files,
    /// What the files say now.
    pub(crate) now: Layers,
    /// What the session would have of its own.
    pub(crate) session: SessionOwn,
}

/// A change worked out: the files as they would be, what they say now, what the session would
/// have, and what all of it would do.
struct Worked {
    files: Files,
    now: Layers,
    session: SessionOwn,
    judged: Judged,
    others: Vec<OtherJudged>,
}

impl Worked {
    /// Whether it does nothing: the files say so already.
    fn is_nothing(&self) -> bool {
        self.judged.changes.is_empty() && !self.files.others.iter().any(|one| one.changed())
    }
}

/// What holds them.
#[derive(Debug, Clone)]
pub struct Proposals {
    pub(crate) files: Shared,
    pub(crate) db: Arc<Database>,
    pub(crate) writer: Arc<EventWriter>,
    pub(crate) artifacts: Arc<dyn ArtifactStore>,
    pub(crate) clock: Arc<dyn Clock>,
    pub(crate) config: Arc<RuntimeConfig>,
    pub(crate) resolver: Arc<dyn CredentialResolver>,
}

fn refused(why: impl Into<String>) -> CapabilityError {
    CapabilityError::InvalidArguments { detail: why.into() }
}

impl Proposals {
    /// Where the person's files are.
    pub(crate) fn folder(&self) -> Option<PathBuf> {
        let files = self.config.config_files.as_ref()?;
        files.user.as_ref()?.parent().map(PathBuf::from)
    }

    /// What `proposed` would do over the files as they are, for work of `context`'s, or of nobody's.
    fn work_out(
        &self,
        proposed: &Proposed,
        whose: (PrincipalId, SessionId),
    ) -> Result<Worked, String> {
        let folder = self
            .folder()
            .ok_or_else(|| "this host reads no configuration files".to_owned())?;
        let (held, now, beside) = {
            let mut watch = self.files.lock();
            watch.look();
            let beside: Vec<(PathBuf, String)> = [FileKind::Integration, FileKind::Plugins]
                .into_iter()
                .flat_map(|kind| watch.latest_files(kind))
                .map(|(path, _, text)| (path, text))
                .collect();
            (Layers::held(&watch), Layers::now(&watch), beside)
        };
        let system = self.config.extension_directories.system.clone();
        let mut files = proposing::files_of(&now, folder, system.clone())?;
        if proposed.reach == proposing::Reach::Session {
            if !proposed.entries.is_empty() || proposed.file.is_some() {
                return Err(
                    "a server, a model, a sign-in or a file is every session's: leave out `reach`"
                        .to_owned(),
                );
            }
            let (session, judged) = self.of_the_session(whose.1, &proposed.changes)?;
            return Ok(Worked {
                files,
                now,
                session,
                judged,
                others: Vec::new(),
            });
        }
        proposing::put_into(&mut files, &now, proposed, self.config.themes)?;
        let others = (proposed.file.iter())
            .flat_map(|file| files.others.iter().map(move |one| (file.kind, one)))
            .filter(|(_, one)| one.changed())
            .map(|(kind, one)| crate::other_files::judged(kind, one))
            .collect();
        let would = proposing::with_files(&now, &files);
        let context = oath_execution::setting::SettingContext {
            principal_id: whose.0,
            session_id: Some(whose.1),
            task_id: None,
            workspace_id: None,
        };
        let permissions = crate::models::permissions(&self.db, context, false);
        // A policy it writes or takes away may be what says who is asked for a model.
        let policy = (proposed.file.iter())
            .filter(|file| file.kind == OtherKind::Policy)
            .flat_map(|_| &files.others)
            .find(|one| one.changed());
        let (ruled, permitted) = match policy {
            None => (false, permissions),
            Some(one) => {
                let rules = |text: &Option<String>| {
                    let text = text.as_deref().unwrap_or("schema_version = 1\n");
                    crate::policy_files::rules_of(&one.path, text)
                };
                let after = rules(&one.would)?;
                // One that reads as none now binds nobody.
                let before = rules(&one.before).unwrap_or_default();
                let at = std::fs::canonicalize(&one.path).unwrap_or_else(|_| one.path.clone());
                let instead = oath_execution::setting::Instead {
                    of: at.to_str(),
                    rules: &after,
                };
                (
                    before
                        .iter()
                        .chain(&after)
                        .any(|rule| rule.setting().is_some()),
                    crate::models::permissions_instead(&self.db, context, false, instead),
                )
            }
        };
        let asks = |permissions| {
            move |layers: &Layers| {
                crate::models::who_does_what(layers, &self.config, &self.resolver, permissions)
            }
        };
        let (before, after) = (asks(permissions), asks(permitted));
        // What the host would go by: this and what it holds, and nothing else that waits.
        let of_held = || -> Result<Layers, String> {
            let mut taken = proposing::files_of(&held, PathBuf::new(), system)?;
            for part in replaced(&now, &files) {
                if !part.is_whole() {
                    put_back(&mut taken, &part.turned())?;
                }
            }
            Ok(proposing::with_files(&held, &taken))
        };
        // One it holds that is no file it would read: it goes by this once all of them are taken up.
        let taken = of_held().unwrap_or_else(|_| would.clone());
        let texts: Vec<String> = beside.iter().map(|(_, text)| text.clone()).collect();
        let texts_after: Vec<String> = (beside.into_iter())
            .filter(|(path, _)| !files.others.iter().any(|one| one.path == *path))
            .map(|(_, text)| text)
            .chain(files.others.iter().filter_map(|one| one.would.clone()))
            .collect();
        let free = self
            .config
            .state_dir
            .as_deref()
            .and_then(|dir| self.config.disk_floor.free.available(dir).ok());
        let mut judged = judge(
            Sets {
                held: &held,
                taken: &taken,
                now: &now,
                would: &would,
                files: &texts,
                files_after: &texts_after,
            },
            Routes {
                before: &before,
                after: &after,
                ruled,
            },
            free,
        );
        if self.config.themes.is_none()
            && judged
                .changes
                .iter()
                .any(|one| one.key == "shell.theme" && one.would.is_some())
        {
            judged
                .unchecked
                .push("whether the theme `shell.theme` names is there".to_owned());
        }
        // Where the session it is asked in has its own, a file's says nothing to it.
        if let Ok(Some(session)) = self
            .db
            .reader()
            .and_then(|reader| oath_store::repository::session::get(&reader, whose.1))
        {
            for (key, has) in [
                ("turn.reasoning", session.reasoning.is_some()),
                ("deployment.speed", session.speed.is_some()),
            ] {
                if has && judged.changes.iter().any(|one| one.key == key) {
                    judged.not.push(format!(
                        "this session has its own of `{key}`, so it changes nothing here"
                    ));
                }
            }
        }
        Ok(Worked {
            files,
            now,
            session: SessionOwn::default(),
            judged,
            others,
        })
    }

    /// What `parts` would have the session `id` have of its own, and what that would do.
    fn of_the_session(
        &self,
        id: SessionId,
        parts: &[proposing::Part],
    ) -> Result<(SessionOwn, Judged), String> {
        let session = self
            .db
            .reader()
            .and_then(|reader| oath_store::repository::session::get(&reader, id))
            .map_err(|e| e.to_string())?
            .ok_or_else(|| "the session is gone".to_owned())?;
        let mut own = SessionOwn::default();
        let mut changes = Vec::new();
        for part in parts {
            let setting = crate::options::named(&part.key)
                .filter(|_| matches!(part.key.as_str(), "turn.reasoning" | "deployment.speed"))
                .ok_or_else(|| {
                    format!(
                        "a session has its own `turn.reasoning` and `deployment.speed`, and no \
                         `{}`: without `reach` it is a change from now on. Which model answers it \
                         is its person's to say, with `:pin` or `/pin`",
                        oath_core::text::reveal(&part.key)
                    )
                })?;
            let to = match (&part.to, part.unset) {
                (Some(serde_json::Value::String(word)), false) => Some(word.to_lowercase()),
                (None, true) => None,
                _ => return Err(format!("`{}` takes a word, or `unset`: true", part.key)),
            };
            let held = |word: Option<String>| word.map(toml::Value::String);
            let word_of = |value: serde_json::Value| value.as_str().map(str::to_lowercase);
            let wrong = || format!("`{}` takes {}", part.key, setting.takes.in_words());
            let read = to
                .as_ref()
                .map(|word| serde_json::Value::String(word.to_uppercase()));
            let was = if part.key == "turn.reasoning" {
                own.reasoning = Some(
                    read.map(serde_json::from_value)
                        .transpose()
                        .map_err(|_| wrong())?
                        .into(),
                );
                session.reasoning.map(|own| serde_json::json!(own.level))
            } else {
                own.speed = Some(
                    read.map(serde_json::from_value)
                        .transpose()
                        .map_err(|_| wrong())?
                        .into(),
                );
                session.speed.map(|own| serde_json::json!(own.speed))
            };
            let (was, would) = (held(was.and_then(word_of)), held(to));
            if was == would {
                continue;
            }
            changes.push(crate::changing::Changed {
                key: part.key.clone(),
                setting: Some(setting),
                of: None,
                whose: setting.change.of(was.as_ref(), would.as_ref(), None),
                held: was.clone(),
                now: was,
                would,
            });
        }
        let mut not = Vec::new();
        if own.speed == Some(Has::Hosts) {
            not.push(
                "it says no speed: this session's calls are then served as fast as each \
                 deployment's own `deployment.speed` says"
                    .to_owned(),
            );
        }
        let whose = changes
            .iter()
            .fold(crate::whose::Whose::Yes, |whose, one| whose.or(one.whose));
        Ok((
            own,
            Judged {
                changes,
                loses: Vec::new(),
                moves: Vec::new(),
                keys: Vec::new(),
                entries: Vec::new(),
                not,
                waits: Vec::new(),
                unchecked: Vec::new(),
                whose,
            },
        ))
    }

    /// Why the person's own hand is needed whatever the settings say: a file that may not be
    /// written, or lies where an agent works.
    fn by_hand(&self, files: &Files) -> Option<&'static str> {
        let folders: Vec<PathBuf> = (self.db.reader().ok())
            .and_then(|reader| oath_store::repository::workspace::root_paths(&reader).ok())
            .unwrap_or_default()
            .into_iter()
            .map(PathBuf::from)
            .collect();
        files
            .changes()
            .into_iter()
            .map(|(_, file)| &file.path)
            .chain((files.others.iter().filter(|one| one.changed())).map(|one| &one.path))
            .find_map(|path| proposing::may_write(path, &folders).err())
    }

    /// Record a change an agent proposes, for its person to answer: what the agent reads of it, at
    /// once.
    ///
    /// # Errors
    ///
    /// Why it is none, in words that say how one is; and that its person said no since they last
    /// wrote.
    pub(crate) fn propose(
        &self,
        by: &CapabilityContext,
        proposed: &Proposed,
    ) -> Result<(String, serde_json::Value), CapabilityError> {
        proposed.check().map_err(refused)?;
        let events =
            SqliteEventStore::from_writer(&self.writer).read_history(by.session_id, None, None)?;
        if let Some(at) = said_no_since_they_wrote(&events) {
            return Err(refused(format!(
                "your person said no to a proposal at {at} and has not written since: propose \
                 nothing more until they do"
            )));
        }
        let worked = self
            .work_out(proposed, (by.principal_id, by.session_id))
            .map_err(refused)?;
        if worked.is_nothing() {
            return Ok((
                "Nothing would change: their files say so already. `read` \"settings\" says what \
                 holds, and whether a file waits to be taken up."
                    .to_owned(),
                serde_json::json!({ "proposed": false }),
            ));
        }
        let Worked {
            files,
            judged,
            others,
            ..
        } = worked;
        let reader = self.db.reader()?;
        let number = repository::next_number(&reader)?;
        let keys = proposing::keys_of(&judged, &others);
        let waiting = repository::list(
            &reader,
            None,
            Some(SettingProposalStatus::Waiting),
            usize::MAX,
        )?;
        let reach = SettingReach::from(proposed.reach);
        let shown = proposing::shown(
            &judged,
            &others,
            number,
            reach,
            proposed.reason(),
            self.by_hand(&files),
        )
        .beside(
            (refused_before(&self.db, &events, &keys)?.into_iter())
                .chain(self.read_from_others(by, &events)?)
                .collect(),
        );
        let kept = serde_json::to_vec(&Kept {
            proposed: proposed.clone(),
            shown: shown.clone(),
        })
        .map_err(|e| refused(e.to_string()))?;
        let change = self.artifacts.put(
            &kept,
            PutRequest {
                sensitivity: Sensitivity::Sensitive,
                ..PutRequest::new(ArtifactKind::Blob, "application/json")
            },
        )?;
        drop(reader);
        let now = self.clock.now();
        let proposal = SettingProposal {
            id: self.writer.ids().next(),
            number,
            session_id: by.session_id,
            task_id: by.task_id,
            agent_id: by.agent_id,
            keys: keys.clone(),
            reach,
            needs: shown.needs,
            status: SettingProposalStatus::Waiting,
            change_ref: change.id,
            shown: shown.digest(),
            undo_ref: None,
            begun_ref: None,
            proposed_at: now,
            settled_at: None,
        };
        // Another of this session's gives way to it, and the oldest of any to the bound.
        let (own, theirs): (Vec<_>, Vec<_>) =
            (waiting.iter()).partition(|other| other.session_id == by.session_id);
        for other in own {
            self.let_go(other, SettingDismissal::Replaced)?;
        }
        // The latest proposed first.
        for other in theirs.into_iter().skip(MOST_WAITING - 1) {
            self.let_go(other, SettingDismissal::Lapsed)?;
        }
        self.writer.commit(
            NewEvent::builder(
                StreamRef::session(by.session_id),
                now,
                DomainEvent::SettingProposed(SettingProposed {
                    proposal_id: proposal.id,
                    number,
                    agent_id: by.agent_id,
                    keys,
                    reach,
                    needs: shown.needs,
                    change_ref: change.id,
                    shown: proposal.shown.clone(),
                }),
            )
            .principal(by.principal_id)
            .session(by.session_id)
            .task(by.task_id)
            .agent(by.agent_id)
            .build(),
            vec![StateMutation::InsertSettingProposal(Box::new(proposal))],
        )?;
        Ok((
            told_to_agent(&judged, &others, number, shown.needs),
            serde_json::json!({
                "proposed": true,
                "proposal": number,
                "needs": if shown.needs == SettingNeeds::Yes { "yes" } else { "hand" },
            }),
        ))
    }

    /// What others wrote that the session of `by` holds, as `events` show it, in lines for its person.
    fn read_from_others(
        &self,
        by: &CapabilityContext,
        events: &[EventEnvelope],
    ) -> Result<Vec<String>, oath_store::StoreError> {
        let reader = self.db.reader()?;
        let folder = oath_store::repository::workspace::get(&reader, by.workspace_id)?
            .and_then(|workspace| workspace.host_path);
        // One nobody can say of is not trusted.
        let trusted = folder.is_some_and(|folder| {
            crate::instructions::trusted(&self.db, self.clock.as_ref(), &folder).unwrap_or(false)
        });
        let from_elsewhere = |recalled: &oath_core::event::MemoryRecalled| {
            recalled.selected.iter().any(|id| {
                oath_store::repository::memory::get(&reader, *id)
                    .ok()
                    .flatten()
                    .is_none_or(|memory| {
                        matches!(
                            memory.authority,
                            EvidenceAuthority::ExternalSource
                                | EvidenceAuthority::ExternalAgentAssertion
                        )
                    })
            })
        };
        let events = events.iter().map(|event| &event.payload);
        Ok(crate::others_words::held(events, trusted, &from_elsewhere))
    }

    /// Let one go.
    pub(crate) fn let_go(
        &self,
        proposal: &SettingProposal,
        why: SettingDismissal,
    ) -> Result<(), oath_store::StoreError> {
        self.writer.commit(
            NewEvent::builder(
                StreamRef::session(proposal.session_id),
                self.clock.now(),
                DomainEvent::SettingDismissed(SettingDismissed {
                    proposal_id: proposal.id,
                    number: proposal.number,
                    why,
                }),
            )
            .session(proposal.session_id)
            .build(),
            vec![StateMutation::SettleSettingProposal {
                proposal_id: proposal.id,
                status: SettingProposalStatus::Dismissed,
                undo_ref: None,
            }],
        )?;
        Ok(())
    }

    /// Every one of `session`, or of any, the latest first; those that wait alone, or as many as
    /// are kept. One that waited too long is let go of first.
    ///
    /// # Errors
    ///
    /// The store's.
    pub fn list(
        &self,
        session: Option<SessionId>,
        waiting: bool,
    ) -> RuntimeResult<Vec<SettingProposal>> {
        let status = waiting.then_some(SettingProposalStatus::Waiting);
        let read = || -> RuntimeResult<Vec<SettingProposal>> {
            Ok(repository::list(
                &self.db.reader()?,
                session,
                status,
                usize::MAX,
            )?)
        };
        let now = self.clock.now();
        for old in read()?.iter().filter(|one| {
            one.status == SettingProposalStatus::Waiting
                && now.saturating_duration_since(one.proposed_at) > WAITS_FOR
        }) {
            self.let_go(old, SettingDismissal::Lapsed)?;
        }
        read()
    }

    /// Let go of each that waits whose change its person's files say by now: made in an editor, and
    /// taken up. What cannot be worked out any more goes on waiting, and says so when it is shown.
    pub(crate) fn let_go_of_made(&self) -> RuntimeResult<()> {
        for one in self.list(None, true)? {
            if let Err(why) = self.look(oath_core::principal::LOCAL_USER, one.number) {
                tracing::debug!(number = one.number, %why, "a proposal was looked at again");
            }
        }
        Ok(())
    }

    /// The one its person calls `number`.
    ///
    /// # Errors
    ///
    /// [`RuntimeError::NotFound`] where there is none.
    pub fn numbered(&self, number: u32) -> RuntimeResult<SettingProposal> {
        repository::numbered(&self.db.reader()?, number)?
            .ok_or_else(|| RuntimeError::NotFound(format!("proposal {number}")))
    }

    /// What one would do over the files as they are now, for its person to be shown.
    ///
    /// # Errors
    ///
    /// [`RuntimeError::Refused`] for one that no longer waits, and where it cannot be worked out any
    /// more, with why.
    pub fn look(&self, by: PrincipalId, number: u32) -> RuntimeResult<Looked> {
        let proposal = self.numbered(number)?;
        if proposal.status != SettingProposalStatus::Waiting {
            return Err(RuntimeError::Refused(format!(
                "proposal {number} was {}",
                match proposal.status {
                    SettingProposalStatus::Applied => "applied",
                    SettingProposalStatus::Undone => "applied, and undone since",
                    _ => "let go",
                }
            )));
        }
        let kept: Kept = serde_json::from_slice(&self.artifacts.get(proposal.change_ref)?)
            .map_err(|e| RuntimeError::Refused(format!("proposal {number} cannot be read: {e}")))?;
        let worked = self
            .work_out(&kept.proposed, (by, proposal.session_id))
            .map_err(|why| {
                RuntimeError::Refused(format!(
                    "proposal {number} no longer fits your files: {why}"
                ))
            })?;
        if worked.is_nothing() {
            self.let_go(&proposal, SettingDismissal::MadeElsewhere)?;
            return Err(RuntimeError::Refused(format!(
                "your files say already what proposal {number} would have them say, so it is let go"
            )));
        }
        let Worked {
            files,
            now,
            session,
            judged,
            others,
        } = worked;
        let shown = proposing::shown(
            &judged,
            &others,
            number,
            proposal.reach,
            kept.proposed.reason(),
            self.by_hand(&files),
        )
        // What it had read by then, and not since.
        .beside(kept.shown.beside.clone());
        Ok(Looked {
            changed: shown != kept.shown,
            proposal,
            shown,
            files,
            now,
            session,
        })
    }

    /// Keep `undoes`, for its person to undo by.
    pub(crate) fn keep(&self, of: &impl Serialize) -> RuntimeResult<oath_core::ids::ArtifactId> {
        let bytes = serde_json::to_vec(of)
            .map_err(|e| RuntimeError::Refused(format!("what undoes it cannot be kept: {e}")))?;
        Ok(self
            .artifacts
            .put(
                &bytes,
                PutRequest {
                    sensitivity: Sensitivity::Sensitive,
                    ..PutRequest::new(ArtifactKind::Blob, "application/json")
                },
            )?
            .id)
    }

    /// What undoes `proposal`.
    pub(crate) fn undoes(&self, proposal: &SettingProposal) -> RuntimeResult<Undoes> {
        let of = proposal.undo_ref.ok_or_else(|| {
            RuntimeError::Refused(format!("proposal {} was not applied", proposal.number))
        })?;
        serde_json::from_slice(&self.artifacts.get(of)?)
            .map_err(|e| RuntimeError::Refused(format!("what undoes it cannot be read: {e}")))
    }
}

/// What a person is told of a turn that failed first after a change of their settings an agent
/// proposed: which change, and how to undo it. `None` where a turn has answered since, or none
/// was applied.
pub(crate) fn failed_after(db: &Database, turn: oath_core::ids::TurnId) -> Option<String> {
    let reader = db.reader().ok()?;
    let turn = oath_store::repository::session::get_turn(&reader, turn).ok()??;
    let change = repository::applied_just_before(&reader, &turn).ok()??;
    let keys: Vec<String> = change.keys.iter().map(|key| format!("`{key}`")).collect();
    Some(format!(
        "no turn has answered since you applied proposal {number}, of {}: if that is why, `oath \
         proposal undo {number}` puts it back",
        keys.join(", "),
        number = change.number
    ))
}

/// What the file `one` is of says at its place now.
pub(crate) fn said_at(files: &mut Files, one: &Replaced) -> Option<String> {
    if one.is_whole() {
        // One that cannot be read says neither what it did nor what it was to.
        return files
            .other(&one.file)
            .map_or_else(|why| Some(format!("({why})")), |other| other.would.clone());
    }
    let (which, _) = FILES.into_iter().find(|(_, name)| *name == one.file)?;
    let file = files.file(which).ok()?;
    person_files::held(file, &one.path).map(|value| value.to_string())
}

/// Have the file `one` is of say what it said before at its place.
pub(crate) fn put_back(files: &mut Files, one: &Replaced) -> Result<(), String> {
    if one.is_whole() {
        files.other(&one.file)?.would.clone_from(&one.before);
        return Ok(());
    }
    let (which, _) = FILES
        .into_iter()
        .find(|(_, name)| *name == one.file)
        .ok_or_else(|| format!("there is no file {}", one.file))?;
    let item = one
        .before
        .as_deref()
        .map(proposing::item_written)
        .transpose()?;
    let goes = item.is_none();
    let file = files.file_mut(which)?;
    person_files::put(file.doc.as_table_mut(), &one.path, item);
    // A table that was made for it goes with it, where nobody wrote anything else there.
    if goes
        && let [table, _] = one.path.as_slice()
        && file
            .doc
            .get(table)
            .and_then(toml_edit::Item::as_table)
            .is_some_and(|table| {
                let said = table.decor().prefix().and_then(|prefix| prefix.as_str());
                table.is_empty() && said.is_none_or(|said| said.trim().is_empty())
            })
    {
        file.doc.remove(table);
    }
    Ok(())
}

/// What an agent is told in the host's words of what became of a change it proposed; `None` for
/// anything else.
#[must_use]
pub fn what_became(payload: &DomainEvent) -> Option<String> {
    let of = |keys: &[String]| {
        let keys: Vec<String> = keys.iter().map(|key| format!("`{key}`")).collect();
        keys.join(", ")
    };
    let waits = "; their files say it, and oath goes by it once they take the file up";
    Some(match payload {
        DomainEvent::SettingApplied(applied) => format!(
            "[Your person applied proposal {}: {}{}.]",
            applied.number,
            of(&applied.keys),
            if applied.taken_up {
                ", from the next turn on"
            } else {
                waits
            }
        ),
        DomainEvent::SettingUndone(undone) => format!(
            "[Your person undid proposal {}: {}{}.]",
            undone.number,
            of(&undone.keys),
            if undone.taken_up {
                " is as it was"
            } else {
                waits
            }
        ),
        DomainEvent::SettingChecked(checked) => format!(
            "[`{}`, which proposal {} is of, {}.]",
            checked.deployment,
            checked.number,
            if checked.answered {
                "was asked something and answers"
            } else {
                "was asked something and does not answer: your person was told why"
            }
        ),
        DomainEvent::SettingDismissed(dismissed) => match dismissed.why {
            SettingDismissal::SaidNo => format!(
                "[Your person said no to proposal {}. Propose nothing like it unless they ask.]",
                dismissed.number
            ),
            SettingDismissal::MadeElsewhere => format!(
                "[Your person's files say what proposal {} would have had them say.]",
                dismissed.number
            ),
            SettingDismissal::Lapsed => format!(
                "[Proposal {} was let go: nobody answered it.]",
                dismissed.number
            ),
            SettingDismissal::Replaced => return None,
        },
        _ => return None,
    })
}

/// That a session's person, by its `events`, said no before to a change of any of `keys`: the latest
/// time they did.
fn refused_before(
    db: &Database,
    events: &[EventEnvelope],
    keys: &[String],
) -> Result<Option<String>, oath_store::StoreError> {
    for event in events.iter().rev() {
        let DomainEvent::SettingDismissed(dismissed) = &event.payload else {
            continue;
        };
        if dismissed.why != SettingDismissal::SaidNo {
            continue;
        }
        let of_the_same = repository::get(&db.reader()?, dismissed.proposal_id)?
            .is_some_and(|one| one.keys.iter().any(|key| keys.contains(key)));
        if of_the_same {
            let at: String = event.recorded_at.to_string().chars().take(16).collect();
            return Ok(Some(format!(
                "You said no to proposal {}, of the same, at {}.",
                dismissed.number,
                at.replace('T', " ")
            )));
        }
    }
    Ok(None)
}

/// When a session's person said no to a proposal of its, by its `events`, where they have not written
/// since.
fn said_no_since_they_wrote(events: &[EventEnvelope]) -> Option<String> {
    events
        .iter()
        .rev()
        .find_map(|event| match &event.payload {
            DomainEvent::UserMessageReceived(_)
            | DomainEvent::TurnMessageReceived(_)
            | DomainEvent::PersonQuestionAnswered(_) => Some(None),
            DomainEvent::SettingDismissed(dismissed)
                if dismissed.why == SettingDismissal::SaidNo =>
            {
                Some(Some(event.recorded_at.to_string()))
            }
            _ => None,
        })
        .flatten()
}

/// What an agent is told of the proposal it made: what its person is asked, as it may be shown.
fn told_to_agent(
    judged: &Judged,
    others: &[OtherJudged],
    number: u32,
    needs: SettingNeeds,
) -> String {
    let mut text = match needs {
        SettingNeeds::Yes => format!(
            "Your person is shown this as proposal {number}, to apply by a yes. Go on: you hear \
             what they said in a later turn, and nothing has changed until then.\n"
        ),
        SettingNeeds::Hand => format!(
            "Your person is shown this as proposal {number}. Only they can apply it, by \
             `oath proposal apply {number}` in a terminal: tell them so, and why. Nothing has \
             changed until they do.\n"
        ),
    };
    for line in proposing::changes_said(judged, true) {
        text.push_str(&line);
        text.push('\n');
    }
    let notes = others.iter().flat_map(|one| &one.notes);
    for line in (others
        .iter()
        .map(|one| format!("  the file `{}`", one.name)))
    .chain(proposing::consequences(judged, true))
    .chain(notes.map(|note| format!("  Note: {note}.")))
    {
        text.push_str(&line);
        text.push('\n');
    }
    text
}

/// What `files` would have them say that `now` does not: leaf by leaf in the three a setting is in, and
/// every other whole.
pub(crate) fn replaced(now: &Layers, files: &Files) -> Vec<Replaced> {
    let would = &proposing::with_files(now, files);
    let texts = |layers: &Layers, which: Which| match which {
        Which::Config => layers.person.config.clone(),
        Which::Models => layers.person.models.clone(),
        Which::Credentials => layers.person.credentials.clone(),
    };
    let mut out = Vec::new();
    for (which, name) in FILES {
        let of = |text: Option<String>| -> BTreeMap<Vec<String>, toml::Value> {
            text.as_deref().and_then(leaves).unwrap_or_default()
        };
        let (before, after) = (of(texts(now, which)), of(texts(would, which)));
        let paths: std::collections::BTreeSet<&Vec<String>> =
            before.keys().chain(after.keys()).collect();
        out.extend(
            paths
                .into_iter()
                .filter(|path| before.get(*path) != after.get(*path))
                .map(|path| Replaced {
                    file: name.to_owned(),
                    path: path.clone(),
                    before: before.get(path).map(ToString::to_string),
                    after: after.get(path).map(ToString::to_string),
                }),
        );
    }
    out.extend(
        (files.others.iter().filter(|one| one.changed())).map(|one| Replaced {
            file: one.name.clone(),
            path: Vec::new(),
            before: one.before.clone(),
            after: one.would.clone(),
        }),
    );
    out
}

/// What each file of `files` that changed says before and after, by its digest.
pub(crate) fn digests(files: &Files) -> Vec<SettingFileWritten> {
    let digest = |text: &str| oath_store::artifact::content_digest(text.as_bytes());
    files
        .changes()
        .into_iter()
        .map(|(which, file)| SettingFileWritten {
            name: (FILES.iter().find(|(one, _)| *one == which))
                .map_or("", |(_, name)| *name)
                .to_owned(),
            before: file.before.as_deref().map(digest),
            after: Some(digest(&file.text())),
        })
        .chain(
            (files.others.iter().filter(|one| one.changed())).map(|one| SettingFileWritten {
                name: one.name.clone(),
                before: one.before.as_deref().map(digest),
                after: one.would.as_deref().map(digest),
            }),
        )
        .collect()
}

/// Why files were not written.
#[derive(Debug)]
pub(crate) struct Unwritten {
    /// In words for their person.
    pub why: String,
    /// Whether some of them say the new all the same, and could not be put back.
    pub half: bool,
}

/// Write every file of `files` that changed, all of them or none: what others name first as a
/// change is applied, and last as it is undone, so that no file names what is not there.
///
/// # Errors
///
/// Why none was: one saved by its person since it was read, or one that could not be written.
pub(crate) fn write(files: &Files, doing: SettingDoing) -> Result<(), Unwritten> {
    let mut changes: Vec<(&std::path::Path, Option<&str>, Option<String>)> = files
        .changes()
        .into_iter()
        .map(|(_, file)| (&*file.path, file.before.as_deref(), Some(file.text())))
        .chain(
            (files.others.iter().filter(|one| one.changed()))
                .map(|one| (&*one.path, one.before.as_deref(), one.would.clone())),
        )
        .collect();
    if doing == SettingDoing::Undoing {
        changes.reverse();
    }
    let mut done: Vec<(&std::path::Path, Option<&str>, Option<String>)> = Vec::new();
    for (path, before, text) in changes {
        if !done.is_empty() {
            oath_core::failpoint!("settings.between_files");
        }
        let said = match swap_in(path, before, text.as_deref()) {
            Ok(Swapped::Done) => None,
            Ok(Swapped::ChangedMeanwhile) => Some(format!(
                "{} was changed since you were shown what it says",
                path.display()
            )),
            Err(e) => Some(format!("{} could not be written: {e}", path.display())),
        };
        if let Some(why) = said {
            for (path, before, after) in done.into_iter().rev() {
                let left = match swap_in(path, after.as_deref(), before) {
                    Ok(Swapped::Done) => continue,
                    Ok(Swapped::ChangedMeanwhile) => "it was changed since".to_owned(),
                    Err(e) => e.to_string(),
                };
                return Err(Unwritten {
                    why: format!(
                        "{why}; and {} says the new already, and could not be put back: {left}. \
                         oath tries again when it next starts",
                        path.display()
                    ),
                    half: true,
                });
            }
            return Err(Unwritten {
                why: format!("{why}, so nothing was changed"),
                half: false,
            });
        }
        done.push((path, before, text));
    }
    Ok(())
}

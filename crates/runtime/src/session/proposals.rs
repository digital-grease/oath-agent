//! A person's answer to a change of their settings that an agent proposed: applied, let go of, or
//! undone.
//!
//! Applying is its person's act and nobody else's: a yes to what a client showed them, or a command
//! they typed, each naming the digest of what they were shown last. The files are swapped in
//! ([`oath_execution::swapping`]), each only where it says what the change was worked out from,
//! and the change is taken up as itself: whatever else waits in a file goes on waiting. What a turn
//! began with it ends by. What is to be written is recorded before the first file is, so that a host
//! that dies in between leaves what the next start finishes, where the files are as they were
//! left, or puts back. What undoes it is kept with it: the values it replaced, one by one, so that
//! what its person wrote since stays as they wrote it.

use std::path::{Path, PathBuf};

use oath_core::event::{
    DomainEvent, NewEvent, SettingApplied, SettingBegun, SettingStopped, SettingUndone, StreamRef,
};
use oath_core::ids::{ArtifactId, PrincipalId};
use oath_core::setting::{
    SettingAct, SettingDismissal, SettingDoing, SettingNeeds, SettingProposal,
    SettingProposalStatus,
};
use oath_store::StateMutation;

use super::InProcessSessionRuntime;
use crate::error::{RuntimeError, RuntimeResult};
use crate::layers::Layers;
use crate::person_files::Files;
use crate::proposals::{
    FILES, Looked, Plan, Proposals, Replaced, SessionOwn, Undoes, digests, put_back, replaced,
    said_at, write,
};
use crate::proposing;

/// What applying or undoing one came to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Settled {
    /// The proposal.
    pub number: u32,
    /// The settings it was of.
    pub keys: Vec<String>,
    /// Whether the host goes by it from the next turn on.
    pub taken_up: bool,
    /// What taking it up warned about, and why it was not where it was not.
    pub notices: Vec<String>,
    /// What was left as its person has made it since, of an undoing.
    pub left: Vec<String>,
    /// The deployments it made, or whose address or sign-in it changed.
    pub servers: Vec<Server>,
}

/// A deployment a change made, or whose address or sign-in it changed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Server {
    /// Its name.
    pub deployment: String,
    /// The host its requests go to, or its provider's name where that is its own.
    pub goes_to: String,
    /// The way it signs in, and where that keeps its key; none for one asked without.
    pub key: Option<(String, crate::first_run::KeySource)>,
}

/// What came of asking a deployment something.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Checked {
    /// The deployment.
    pub deployment: String,
    /// What it answered, or why it did not, in its person's words.
    pub answer: Result<String, String>,
}

/// What undoing one would do, for its person to be shown.
#[derive(Debug, Clone)]
pub struct Undoing {
    /// The proposal.
    pub proposal: SettingProposal,
    /// Each line, in the host's words.
    pub lines: Vec<String>,
    /// The digest of them, which undoing names.
    pub digest: oath_core::artifact::ContentDigest,
    files: Files,
    now: Layers,
    left: Vec<String>,
}

impl InProcessSessionRuntime {
    /// What holds the changes proposed to this host's person, where it reads their files.
    #[must_use]
    pub fn proposals(&self) -> Option<Proposals> {
        Some(Proposals {
            files: self.config.own_files.clone()?,
            db: std::sync::Arc::clone(&self.db),
            writer: std::sync::Arc::clone(&self.writer),
            artifacts: std::sync::Arc::clone(&self.artifacts),
            clock: std::sync::Arc::clone(&self.clock),
            config: std::sync::Arc::clone(&self.config),
            resolver: std::sync::Arc::clone(&self.resolver),
        })
    }

    pub(super) fn own_proposals(&self) -> RuntimeResult<Proposals> {
        self.proposals().ok_or_else(|| {
            RuntimeError::Refused("this host reads no configuration files".to_owned())
        })
    }

    /// Apply proposal `number` as `by`, who was shown what `shown` is the digest of.
    pub(super) fn apply_proposed(
        &self,
        by: PrincipalId,
        number: u32,
        shown: &str,
        act: SettingAct,
        via: Option<String>,
    ) -> RuntimeResult<Settled> {
        let proposals = self.own_proposals()?;
        let _one = self
            .proposing
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        // One left half written is settled before it is answered again.
        self.settle_begun_changes()?;
        let looked = proposals.look(by, number)?;
        if looked.shown.digest().to_string() != shown {
            return Err(RuntimeError::Refused(format!(
                "proposal {number} would do something else by now than you were shown: look at it \
                 again"
            )));
        }
        if act == SettingAct::Yes && looked.shown.needs == SettingNeeds::Hand {
            return Err(RuntimeError::Refused(format!(
                "proposal {number} is yours to apply by hand: `oath proposal apply {number}`"
            )));
        }
        let Looked {
            proposal,
            files,
            now,
            session,
            ..
        } = looked;
        let undoes = Undoes {
            files: replaced(&now, &files),
            session: self.put_on_session(by, &proposal, session)?,
        };
        let plan = Plan {
            doing: SettingDoing::Applying,
            by,
            act: Some(act),
            via,
            files: digests(&files),
            undo_ref: Some(proposals.keep(&undoes)?),
            parts: undoes.files,
        };
        self.write_as_planned(&proposals, &proposal, &plan, &files)?;
        let (taken_up, mut notices) = self.take_up_parts(&proposals, &plan.parts);
        notices.extend(missing(&plan.parts));
        let servers = self.servers_of(&proposals, &plan.parts);
        self.record_done(&proposal, plan, taken_up)?;
        Ok(Settled {
            number,
            keys: proposal.keys,
            taken_up,
            notices,
            left: Vec::new(),
            servers,
        })
    }

    /// The deployments `parts` make, or whose address or sign-in they change, as the files are.
    fn servers_of(&self, proposals: &Proposals, parts: &[Replaced]) -> Vec<Server> {
        let deployments = {
            let mut watch = proposals.files.lock();
            watch.look();
            Layers::now(&watch).entries(crate::effective::FileKind::Models, "deployments")
        };
        let changed: std::collections::BTreeSet<&str> = parts
            .iter()
            .filter_map(|part| match part.path.as_slice() {
                [table, name, key, ..]
                    if (table == "deployments"
                        && ["endpoint", "provider", "provider_model", "credential"]
                            .contains(&key.as_str()))
                        || table == "credentials" =>
                {
                    Some(name.as_str())
                }
                _ => None,
            })
            .collect();
        let mut keys: Option<Vec<crate::first_run::KeyStatus>> = None;
        deployments
            .iter()
            .filter_map(|(name, (entry, _))| {
                let word = |key: &str| entry.get(key).and_then(toml::Value::as_str);
                let binding = word("credential");
                (changed.contains(name.as_str()) || binding.is_some_and(|b| changed.contains(b)))
                    .then(|| Server {
                        deployment: name.clone(),
                        goes_to: word("endpoint").map_or_else(
                            || word("provider").unwrap_or("its provider").to_owned(),
                            crate::changing::host_of,
                        ),
                        key: binding.map(|binding| {
                            let keys = keys.get_or_insert_with(|| {
                                crate::first_run::key_status(&self.config.extension_directories).0
                            });
                            let source = (keys.iter().find(|one| one.binding == binding))
                                .map_or_else(
                                    || {
                                        crate::first_run::KeySource::Refused(
                                            "no file says where it is".to_owned(),
                                        )
                                    },
                                    |one| one.source.clone(),
                                );
                            (binding.to_owned(), source)
                        }),
                    })
            })
            .collect()
    }

    /// Ask each deployment that proposal `number` made or changed something, as `by`, to see that it
    /// answers; and tell its session whether it did.
    pub(super) async fn check_proposed(
        &self,
        by: PrincipalId,
        number: u32,
    ) -> RuntimeResult<Vec<Checked>> {
        let proposals = self.own_proposals()?;
        let proposal = proposals.numbered(number)?;
        if proposal.status != SettingProposalStatus::Applied {
            return Err(RuntimeError::Refused(format!(
                "proposal {number} is not applied, so there is nothing of it to ask"
            )));
        }
        let parts = proposals.undoes(&proposal)?.files;
        let mut out = Vec::new();
        for server in self.servers_of(&proposals, &parts) {
            let name = server.deployment;
            let answer = match self.probe(by, &name).await {
                Ok(probed) => Ok(probed
                    .report
                    .checks
                    .iter()
                    .find(|check| check.name == "basic")
                    .map(|check| check.detail.clone())
                    .unwrap_or_default()),
                Err(error) => Err(crate::first_run::probe_failure(
                    &error,
                    &name,
                    &name,
                    &server.goes_to,
                )),
            };
            self.writer.commit(
                NewEvent::builder(
                    StreamRef::session(proposal.session_id),
                    self.clock.now(),
                    DomainEvent::SettingChecked(oath_core::event::SettingChecked {
                        proposal_id: proposal.id,
                        number,
                        deployment: name.clone(),
                        answered: answer.is_ok(),
                    }),
                )
                .principal(by)
                .session(proposal.session_id)
                .build(),
                Vec::new(),
            )?;
            out.push(Checked {
                deployment: name,
                answer,
            });
        }
        Ok(out)
    }

    /// Give the session of `proposal` what `own` says of its own, and what it had instead.
    fn put_on_session(
        &self,
        by: PrincipalId,
        proposal: &SettingProposal,
        own: SessionOwn,
    ) -> RuntimeResult<SessionOwn> {
        if own == SessionOwn::default() {
            return Ok(own);
        }
        let session =
            oath_store::repository::session::get(&self.db.reader()?, proposal.session_id)?
                .ok_or(RuntimeError::SessionNotFound(proposal.session_id))?;
        let acts = crate::host_commands::HostAuthority::new(
            std::sync::Arc::clone(&self.db),
            std::sync::Arc::clone(&self.writer),
            std::sync::Arc::clone(&self.clock),
        );
        let mut had = SessionOwn::default();
        if let Some(level) = own.reasoning {
            acts.set_reasoning(by, session.id, level.own())?;
            had.reasoning = Some(session.reasoning.map(|own| own.level).into());
        }
        if let Some(speed) = own.speed {
            acts.set_speed(by, session.id, speed.own())?;
            had.speed = Some(session.speed.map(|own| own.speed).into());
        }
        Ok(had)
    }

    /// Let proposal `number` go: its person said no.
    pub(super) fn refuse_proposed(&self, number: u32) -> RuntimeResult<()> {
        let proposals = self.own_proposals()?;
        let proposal = proposals.numbered(number)?;
        if proposal.status != SettingProposalStatus::Waiting {
            return Err(RuntimeError::Refused(format!(
                "proposal {number} waits for no answer"
            )));
        }
        proposals.let_go(&proposal, SettingDismissal::SaidNo)?;
        Ok(())
    }

    /// What undoing proposal `number` would do, over the files as they are.
    pub(super) fn undoing_of(&self, number: u32) -> RuntimeResult<Undoing> {
        let proposals = self.own_proposals()?;
        let proposal = proposals.numbered(number)?;
        if proposal.status != SettingProposalStatus::Applied {
            return Err(RuntimeError::Refused(format!(
                "proposal {number} is not applied, so there is nothing to undo"
            )));
        }
        let undoes = proposals.undoes(&proposal)?;
        let (now, mut files) = self.files_now(&proposals)?;
        let mut lines = vec![format!("Undoing proposal {number}:")];
        let mut left = Vec::new();
        for one in &undoes.files {
            if one.is_whole() {
                let name = &one.file;
                if said_at(&mut files, one) != one.after {
                    lines.push(format!("  `{name}` is as you made it since, and stays so."));
                    left.push(name.clone());
                    continue;
                }
                lines.push(match (&one.before, &one.after) {
                    (None, _) => format!("  `{name}` is taken away: there was none."),
                    (Some(_), None) => format!("  `{name}` is there again, as it was."),
                    _ => format!("  `{name}` says what it said before."),
                });
                put_back(&mut files, one).map_err(RuntimeError::Refused)?;
                continue;
            }
            let (key, says) = (one.path.join("."), |value: &Option<String>| {
                let shown = value.as_deref().unwrap_or("not set");
                oath_core::text::reveal(shown).into_owned()
            });
            let is = said_at(&mut files, one);
            if is != one.after {
                lines.push(format!(
                    "  `{key}` is {} since, which you made it, and stays so (it was {}).",
                    says(&is),
                    says(&one.before)
                ));
                left.push(key);
                continue;
            }
            lines.push(format!("  `{key}`: {} -> {}", says(&is), says(&one.before)));
            put_back(&mut files, one).map_err(RuntimeError::Refused)?;
        }
        if undoes.session.reasoning.is_some() {
            lines.push("  This session thinks as hard as it did before.".to_owned());
        }
        if undoes.session.speed.is_some() {
            lines.push("  This session's calls are served as fast as they were before.".to_owned());
        }
        for (which, _) in FILES {
            if let Some(why) = files.refusal(which) {
                return Err(RuntimeError::Refused(format!(
                    "oath would not read your files as undoing it would leave them: {why}"
                )));
            }
        }
        let digest = oath_store::artifact::content_digest(lines.join("\n").as_bytes());
        Ok(Undoing {
            proposal,
            lines,
            digest,
            files,
            now,
            left,
        })
    }

    /// Undo proposal `number` as `by`, who was shown what `shown` is the digest of.
    pub(super) fn undo_proposed(
        &self,
        by: PrincipalId,
        number: u32,
        shown: &str,
        via: Option<String>,
    ) -> RuntimeResult<Settled> {
        let proposals = self.own_proposals()?;
        let _one = self
            .proposing
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        self.settle_begun_changes()?;
        let undoing = self.undoing_of(number)?;
        if undoing.digest.to_string() != shown {
            return Err(RuntimeError::Refused(format!(
                "undoing proposal {number} would do something else by now than you were shown: \
                 look at it again"
            )));
        }
        let Undoing {
            proposal,
            files,
            now,
            left,
            ..
        } = undoing;
        let undoes = proposals.undoes(&proposal)?;
        let plan = Plan {
            doing: SettingDoing::Undoing,
            by,
            act: None,
            via,
            parts: replaced(&now, &files),
            files: digests(&files),
            undo_ref: None,
        };
        self.write_as_planned(&proposals, &proposal, &plan, &files)?;
        self.put_on_session(by, &proposal, undoes.session)?;
        let (taken_up, notices) = self.take_up_parts(&proposals, &plan.parts);
        self.record_done(&proposal, plan, taken_up)?;
        Ok(Settled {
            number,
            keys: proposal.keys,
            taken_up,
            notices,
            left,
            servers: Vec::new(),
        })
    }

    /// What the person's files say now, and the files themselves, to be changed.
    fn files_now(&self, proposals: &Proposals) -> RuntimeResult<(Layers, Files)> {
        let now = {
            let mut watch = proposals.files.lock();
            watch.look();
            Layers::now(&watch)
        };
        let folder = (self.config.config_files.as_ref())
            .and_then(|files| files.user.as_ref()?.parent().map(PathBuf::from))
            .ok_or_else(|| {
                RuntimeError::Refused("this host reads no configuration files".to_owned())
            })?;
        let system = self.config.extension_directories.system.clone();
        let files = proposing::files_of(&now, folder, system).map_err(RuntimeError::Refused)?;
        Ok((now, files))
    }

    /// Write `files` as `plan` says of `proposal`, that recorded first.
    fn write_as_planned(
        &self,
        proposals: &Proposals,
        proposal: &SettingProposal,
        plan: &Plan,
        files: &Files,
    ) -> RuntimeResult<()> {
        if plan.files.is_empty() {
            return Ok(());
        }
        let plan_ref = proposals.keep(plan)?;
        self.record_step(
            proposal,
            plan,
            DomainEvent::SettingBegun(SettingBegun {
                proposal_id: proposal.id,
                number: proposal.number,
                doing: plan.doing,
                plan_ref,
            }),
            Some(plan_ref),
        )?;
        oath_core::failpoint!("settings.begun");
        let wrote = write(files, plan.doing);
        oath_core::failpoint!("settings.written");
        match wrote {
            Ok(()) => Ok(()),
            Err(left) => {
                if !left.half {
                    self.record_stopped(proposal, plan)?;
                }
                Err(RuntimeError::Refused(left.why))
            }
        }
    }

    fn record_step(
        &self,
        proposal: &SettingProposal,
        plan: &Plan,
        event: DomainEvent,
        begun_ref: Option<ArtifactId>,
    ) -> RuntimeResult<()> {
        self.writer.commit(
            NewEvent::builder(
                StreamRef::session(proposal.session_id),
                self.clock.now(),
                event,
            )
            .principal(plan.by)
            .session(proposal.session_id)
            .build(),
            vec![StateMutation::BeginSettingProposal {
                proposal_id: proposal.id,
                begun_ref,
            }],
        )?;
        Ok(())
    }

    fn record_stopped(&self, proposal: &SettingProposal, plan: &Plan) -> RuntimeResult<()> {
        let stopped = DomainEvent::SettingStopped(SettingStopped {
            proposal_id: proposal.id,
            number: proposal.number,
            doing: plan.doing,
        });
        self.record_step(proposal, plan, stopped, None)
    }

    /// Record that `proposal` is applied or undone, as `plan` had it.
    fn record_done(
        &self,
        proposal: &SettingProposal,
        plan: Plan,
        taken_up: bool,
    ) -> RuntimeResult<()> {
        let (proposal_id, number, keys) = (proposal.id, proposal.number, proposal.keys.clone());
        let (event, status) = match (plan.doing, plan.undo_ref) {
            (SettingDoing::Applying, Some(undo_ref)) => (
                DomainEvent::SettingApplied(SettingApplied {
                    proposal_id,
                    number,
                    keys,
                    by: plan.act.unwrap_or(SettingAct::Command),
                    via: plan.via,
                    files: plan.files,
                    undo_ref,
                    taken_up,
                }),
                SettingProposalStatus::Applied,
            ),
            _ => (
                DomainEvent::SettingUndone(SettingUndone {
                    proposal_id,
                    number,
                    keys,
                    via: plan.via,
                    files: plan.files,
                    taken_up,
                }),
                SettingProposalStatus::Undone,
            ),
        };
        self.writer.commit(
            NewEvent::builder(
                StreamRef::session(proposal.session_id),
                self.clock.now(),
                event,
            )
            .principal(plan.by)
            .session(proposal.session_id)
            .build(),
            vec![StateMutation::SettleSettingProposal {
                proposal_id,
                status,
                undo_ref: plan.undo_ref,
            }],
        )?;
        Ok(())
    }

    /// Settle each change a host died writing: finished where every value is as it was left, which
    /// is what its person said yes to; and put back where they have made one of them another since.
    ///
    /// What cannot be read or written is left for the next start and said in the log: a host starts by
    /// what its files say, whichever that is.
    ///
    /// # Errors
    ///
    /// The store's.
    pub(crate) fn settle_begun_changes(&self) -> RuntimeResult<()> {
        let Some(proposals) = self.proposals() else {
            return Ok(());
        };
        for proposal in oath_store::repository::setting_proposal::begun(&self.db.reader()?)? {
            let number = proposal.number;
            if let Err(why) = self.settle_begun(&proposals, &proposal) {
                if matches!(why, RuntimeError::Store(_)) {
                    return Err(why);
                }
                tracing::warn!(number, %why, "a change of settings is left half written");
            }
        }
        Ok(())
    }

    fn settle_begun(&self, proposals: &Proposals, proposal: &SettingProposal) -> RuntimeResult<()> {
        let Some(begun) = proposal.begun_ref else {
            return Ok(());
        };
        let plan: Plan = serde_json::from_slice(&self.artifacts.get(begun)?)
            .map_err(|e| RuntimeError::Refused(format!("what was begun cannot be read: {e}")))?;
        let (_, mut files) = self.files_now(proposals)?;
        let is: Vec<Option<String>> = (plan.parts.iter())
            .map(|part| said_at(&mut files, part))
            .collect();
        let of = |value: fn(&Replaced) -> &Option<String>| {
            (is.iter().zip(&plan.parts))
                .map(|(is, part)| is == value(part))
                .collect::<Vec<bool>>()
        };
        let (new, old) = (of(|part| &part.after), of(|part| &part.before));
        if new.iter().all(|new| *new) {
            // It was started by what they say.
            return self.record_done(proposal, plan, true);
        }
        if !new.contains(&true) {
            return self.record_stopped(proposal, &plan);
        }
        let finishes = new.iter().zip(&old).all(|(new, old)| *new || *old);
        for (part, new) in plan.parts.iter().zip(&new) {
            match (finishes, new) {
                (true, false) => put_back(&mut files, &part.turned()),
                (false, true) => put_back(&mut files, part),
                _ => Ok(()),
            }
            .map_err(RuntimeError::Refused)?;
        }
        if let Some(why) = FILES.iter().find_map(|(which, _)| files.refusal(*which)) {
            return Err(RuntimeError::Refused(why));
        }
        let doing = if finishes {
            plan.doing
        } else {
            SettingDoing::Undoing
        };
        write(&files, doing).map_err(|left| RuntimeError::Refused(left.why))?;
        let parts: Vec<Replaced> = if finishes {
            plan.parts.clone()
        } else {
            (plan.parts.iter().zip(&new))
                .filter(|(_, new)| **new)
                .map(|(part, _)| part.turned())
                .collect()
        };
        let (taken_up, notices) = self.take_up_parts(proposals, &parts);
        for notice in notices {
            tracing::warn!(number = proposal.number, %notice, "a change of settings was settled");
        }
        if finishes {
            self.record_done(proposal, plan, taken_up)
        } else {
            self.record_stopped(proposal, &plan)
        }
    }

    /// Go by `parts` of the person's files from the next turn on, and by nothing else that waits in
    /// them: whether the host does, and what that warned about, or why it does not. What was
    /// written stays written either way, and waits to be taken up like any other change.
    fn take_up_parts(&self, proposals: &Proposals, parts: &[Replaced]) -> (bool, Vec<String>) {
        if parts.is_empty() {
            return (true, Vec::new());
        }
        let taken = (|| -> RuntimeResult<Vec<String>> {
            let (whole, parts): (Vec<&Replaced>, Vec<&Replaced>) =
                parts.iter().partition(|part| part.is_whole());
            let all_whole = |told: Vec<String>| -> RuntimeResult<Vec<String>> {
                let mut told = told;
                for part in &whole {
                    told.extend(self.take_up_whole(proposals, part)?);
                }
                Ok(told)
            };
            if parts.is_empty() {
                return all_whole(Vec::new());
            }
            let mut watch = proposals.files.lock();
            let held = Layers::held(&watch);
            let folder = PathBuf::new();
            let mut files =
                proposing::files_of(&held, folder, None).map_err(RuntimeError::Configuration)?;
            for part in parts {
                put_back(&mut files, &part.turned()).map_err(RuntimeError::Configuration)?;
            }
            let would = proposing::with_files(&held, &files);
            let told = self.take_up_texts(&would)?;
            watch.look();
            watch.hold_texts(&would);
            drop(watch);
            // All of a change or none: where a file beside the settings is not taken up, they go back.
            all_whole(told).inspect_err(|_| {
                if let Err(also) = self.take_up_texts(&held) {
                    tracing::warn!(error = %also, "what was held before was not put back");
                    return;
                }
                proposals.files.lock().hold_texts(&held);
            })
        })();
        match taken {
            Ok(notices) => (true, notices),
            Err(why) => (
                false,
                vec![format!(
                    "your files say it, and oath does not go by it yet: {why}"
                )],
            ),
        }
    }
}

impl InProcessSessionRuntime {
    /// Go by what the one file of the person's that `part` is says now, and by every other as it is
    /// held: a rule, a profile and an integration from now on, and what is read each time it is used as
    /// it always is.
    fn take_up_whole(&self, proposals: &Proposals, part: &Replaced) -> RuntimeResult<Vec<String>> {
        let folder = proposals.folder().ok_or_else(|| {
            RuntimeError::Refused("this host reads no configuration files".to_owned())
        })?;
        let path = folder.join(&part.file);
        let mut told = Vec::new();
        match part.file.split('/').next() {
            Some("policies" | "profiles" | "integrations") => {
                let notices = self.roots.take_one(&path)?;
                told.extend(notices.policy);
                told.extend(notices.extensions);
            }
            Some("harness.toml") => self.take_up_harness()?,
            _ => {}
        }
        let mut watch = proposals.files.lock();
        watch.look();
        watch.hold_file(&path, part.after.as_deref());
        Ok(told)
    }
}

/// What `parts` name that is not there, for their person to be told once they applied them: a program,
/// or a folder. Nobody looked before, since whoever proposed them chose where that would be.
fn missing(parts: &[Replaced]) -> Vec<String> {
    use crate::options::Takes;
    let there = |program: &str| {
        let is = |path: &Path| path.is_file();
        if program.contains('/') {
            is(Path::new(program))
        } else {
            std::env::var_os("PATH")
                .is_some_and(|all| std::env::split_paths(&all).any(|dir| is(&dir.join(program))))
        }
    };
    let mut out = Vec::new();
    let mut program = |name: &str, of: &str| {
        if !there(name) {
            out.push(format!(
                "there is no program `{}`, which `{of}` names",
                oath_core::text::reveal(name)
            ));
        }
    };
    let first = |value: &toml::Value| -> Option<String> {
        let value = value
            .as_array()
            .and_then(|all| all.first())
            .unwrap_or(value);
        let word = value.as_str()?.split_whitespace().next()?;
        Some(word.to_owned())
    };
    for part in parts {
        let Some(after) = &part.after else { continue };
        if part.is_whole() {
            let table: toml::Table = toml::from_str(after).unwrap_or_default();
            for key in ["command", "executable"] {
                if let Some(name) = table.get(key).and_then(first) {
                    program(&name, &part.file);
                }
            }
            continue;
        }
        let key = part.path.join(".");
        let names_one = crate::options::named(&key).is_some_and(|row| {
            matches!(row.takes, Takes::Program) || row.key == "browser.executable"
        });
        let value = toml::from_str::<toml::Table>(&format!("v = {after}")).ok();
        if names_one && let Some(name) = value.as_ref().and_then(|v| first(v.get("v")?)) {
            program(&name, &key);
        }
    }
    out
}

/// Where the texts a host is to go by are laid, and gone once it does.
pub(super) struct Laid(PathBuf);

impl Laid {
    /// `layers`' texts in a folder of `state`'s own, as a start finds them.
    pub(super) fn of(state: &Path, layers: &Layers) -> std::io::Result<Self> {
        use std::os::unix::fs::{DirBuilderExt as _, OpenOptionsExt as _};
        let at = state.join(format!("taking-{}", oath_core::ids::EventId::generate()));
        let laid = Self(at);
        for (dir, texts) in [("person", &layers.person), ("system", &layers.system)] {
            let dir = laid.0.join(dir);
            std::fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(&dir)?;
            for (name, text) in [
                (crate::first_run::CONFIG_FILE, &texts.config),
                (crate::models::MODELS_FILE, &texts.models),
                (crate::first_run::CREDENTIALS_FILE, &texts.credentials),
            ] {
                if let Some(text) = text {
                    let mut file = std::fs::OpenOptions::new()
                        .create_new(true)
                        .write(true)
                        .mode(0o600)
                        .open(dir.join(name))?;
                    std::io::Write::write_all(&mut file, text.as_bytes())?;
                }
            }
        }
        Ok(laid)
    }

    /// The folder of the person's, or the machine's.
    pub(super) fn folder(&self, system: bool) -> PathBuf {
        self.0.join(if system { "system" } else { "person" })
    }
}

impl Drop for Laid {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

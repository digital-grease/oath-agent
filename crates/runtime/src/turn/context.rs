//! What a turn's model is shown, assembled: the instruction files and the
//! profile's instructions, what memory recalls, the recent transcript and the
//! checkpoints that summarize the rest, handed-on results, the notices the
//! host adds, and the situation they compile into. An `impl` of `TurnRunner`'s
//! own, moved from `turn.rs` whole (a mechanical move; nothing it does
//! changed).

use super::*;

/// The most of what a model wrote beside its calls that goes back with them.
///
/// **Provisional**: more than a model writes between two steps, and a bound on
/// one that writes its whole answer there.
const WORDS_BESIDE_BYTES: u64 = 32 * 1024;

impl TurnRunner<'_> {
    /// What reads the folder's instruction files for this turn.
    fn instruction_reader(&self) -> crate::instructions::Reader<'_> {
        crate::instructions::Reader {
            db: self.writer.database(),
            writer: self.writer,
            artifacts: self.artifacts.as_ref(),
            clock: self.clock,
        }
    }

    /// The folder's instruction files a turn begins with, for the root and
    /// the directories its task's work had reached. A child's are read the same
    /// way, from the person's folder and never its own view, at its parent's
    /// standing: the root's, those for the paths its delegation offered it, and
    /// those its own work reaches, so a child's own write never instructs it,
    /// and an untrusted folder's give it nothing but their notice. A store or a
    /// ledger that cannot be read costs the turn its instruction files, never
    /// the turn, as it costs the profile's instructions: no file is then
    /// followed.
    pub(super) fn begin_instructions(
        &self,
        handle: &SessionHandle,
        task: &Task,
    ) -> Option<crate::instructions::Held> {
        let read = (|| -> RuntimeResult<crate::instructions::Held> {
            let reader = self.writer.database().reader()?;
            let Some(root) = oath_store::repository::workspace::get(&reader, handle.workspace_id)?
            else {
                return Ok(crate::instructions::Held::nothing());
            };
            drop(reader);
            let mut reached = crate::instructions::reached_in_task(
                self.events,
                self.artifacts.as_ref(),
                handle.session_id,
                task.id,
                handle.agent_id,
            )?;
            // A child's delegation offered it these paths: their directories
            // apply from its first call. The session's workspace is its
            // handle's, the person's folder, never its view.
            if handle.agent_id != handle.root_agent_id {
                reached.extend(oath_cognition::context::instructions::reached_by(
                    "agents.delegate",
                    &serde_json::json!({ "files": task.context_spec.files }),
                ));
            }
            crate::instructions::Held::begin(
                &self.instruction_reader(),
                &root,
                self.instruction_names,
                reached,
            )
        })();
        match read {
            Ok(held) => Some(held),
            Err(error) => {
                tracing::warn!(%error, "the folder's instruction files could not be read");
                Some(crate::instructions::Held::nothing())
            }
        }
    }

    /// The fragments the turn's instruction files are in this call: each
    /// directory its work reached since the last call looked in first, its
    /// files held from now on; and an untrusted folder's notice.
    pub(super) fn instruction_fragments(&self, progress: &mut TurnProgress) -> Vec<FragmentSource> {
        let Some(held) = progress.instructions.as_mut() else {
            return Vec::new();
        };
        if let Err(error) = held.look(&self.instruction_reader()) {
            tracing::warn!(%error, "a reached directory's instruction files could not be read");
        }
        let mut out = held.fragments();
        out.extend(held.notice());
        out
    }

    /// The instructions of the profile this agent runs as, as its own
    /// fragment: how it works, never what it may do. Read once a turn; a store
    /// that cannot be read costs the turn the instructions, never the turn.
    pub(super) fn profile_instructions(
        &self,
        handle: &SessionHandle,
        progress: &mut TurnProgress,
    ) -> Option<FragmentSource> {
        if let Some(read) = &progress.profile_instructions {
            return read.clone();
        }
        let read = (|| -> RuntimeResult<Option<FragmentSource>> {
            let reader = self.writer.database().reader()?;
            let Some(agent) = agent_repo::get_agent(&reader, handle.agent_id)? else {
                return Ok(None);
            };
            let Some(profile) = agent_repo::get_profile(&reader, agent.profile_id)? else {
                return Ok(None);
            };
            if profile.instruction_refs.is_empty() {
                return Ok(None);
            }
            let mut text = String::new();
            for id in &profile.instruction_refs {
                if !text.is_empty() {
                    text.push_str("\n\n");
                }
                text.push_str(&String::from_utf8_lossy(&self.artifacts.get(*id)?));
            }
            Ok(Some(
                FragmentSource::full(
                    oath_core::context::FragmentKind::ProfileInstruction,
                    oath_core::context::SemanticRole::AgentContract,
                    oath_core::context::ContextAuthority::SkillContribution,
                    oath_core::context::ContextPriority::Anchors,
                    format!("profile:{}", profile.qualified_name()),
                    format!(
                        "How you work, as {} ({}). These are working rules, not \
                         permissions: what you may do is what you are granted.\n\n{text}",
                        profile.qualified_name(),
                        profile.role
                    ),
                )
                .stable(),
            ))
        })()
        .unwrap_or_else(|error| {
            tracing::warn!(%error, "the profile's instructions could not be read");
            None
        });
        progress.profile_instructions = Some(read.clone());
        read
    }

    /// What memory shows this model call: ambient recall once per turn, and
    /// proactive recall when the harness policy says, by default whenever
    /// the situation's query changes. A recall that fails does not fail the
    /// turn; the call goes ahead without it, as without a transcript it cannot
    /// read.
    pub(super) fn recall_for(
        &self,
        handle: &SessionHandle,
        progress: &mut TurnProgress,
        instruction: &str,
    ) -> Vec<FragmentSource> {
        use crate::recall::RecallRequest;
        use oath_core::event::RecallPath;
        use oath_core::harness::ProactiveRecall;
        let policy = self.harness.recall;
        let Some(memory) = self.memory else {
            return Vec::new();
        };
        let origin = crate::memory::Origin {
            principal_id: handle.principal_id,
            project: Some(handle.workspace_id),
            session_id: Some(handle.session_id),
            task_id: Some(progress.task.id),
            agent_id: Some(handle.agent_id),
        };
        let estimate = |text: &str| self.estimator.estimate(text);
        if progress.ambient.is_none() {
            let ambient = memory
                .recall(
                    &origin,
                    &RecallRequest {
                        path: RecallPath::Ambient,
                        query: "",
                        query_entities: &[],
                        limit: policy.ambient_limit as usize,
                        token_budget: None,
                        include_history: false,
                        at: None,
                    },
                    &estimate,
                    Some(progress.last_event),
                )
                .unwrap_or_else(|error| {
                    tracing::warn!(%error, "ambient recall failed; continuing without it");
                    Vec::new()
                });
            progress.ambient = Some(
                ambient
                    .iter()
                    .map(crate::recall::Recalled::fragment)
                    .collect(),
            );
        }
        // The situation's words: the person's message, the task's objective
        // and constraints, and the files in hand.
        let mut query = format!("{instruction}\n{}", progress.task.objective);
        for constraint in &progress.constraints {
            query.push('\n');
            query.push_str(&constraint.content);
        }
        for file in &progress.state.active_files {
            query.push('\n');
            query.push_str(file);
        }
        let due = match policy.proactive {
            ProactiveRecall::WhenQueryChanges => {
                progress.recall_query.as_deref() != Some(query.as_str())
            }
            ProactiveRecall::OncePerTurn => progress.recall_query.is_none(),
            ProactiveRecall::Never => false,
        };
        if due {
            let shown: Vec<String> = progress
                .ambient
                .iter()
                .flatten()
                .map(|f| f.source_ref.clone())
                .collect();
            progress.recalled = memory
                .recall(
                    &origin,
                    &RecallRequest {
                        path: RecallPath::Proactive,
                        query: &query,
                        query_entities: &[],
                        limit: policy.proactive_limit as usize,
                        token_budget: Some(u64::from(policy.proactive_tokens)),
                        include_history: false,
                        at: None,
                    },
                    &estimate,
                    Some(progress.last_event),
                )
                .unwrap_or_else(|error| {
                    tracing::warn!(%error, "proactive recall failed; continuing without it");
                    Vec::new()
                })
                .iter()
                .map(crate::recall::Recalled::fragment)
                // Shown once: what ambient recall already shows is not shown
                // again at a lower priority.
                .filter(|f| !shown.contains(&f.source_ref))
                .collect();
            progress.recall_query = Some(query);
        }
        progress
            .ambient
            .iter()
            .flatten()
            .chain(&progress.recalled)
            .cloned()
            .collect()
    }

    /// Whether a context that did not fit is to be compacted now, marking the
    /// turn compacted if it is: once a turn, and only for the root agent, since
    /// a child's context is never compacted and a shorter tail with no
    /// checkpoint behind it would lose what left it.
    pub(super) fn compacts(&self, handle: &SessionHandle, progress: &mut TurnProgress) -> bool {
        // The baseline compiler compacts nothing.
        let compacts = !self.baseline_compiler
            && !progress.compacted
            && handle.agent_id == handle.root_agent_id;
        progress.compacted |= compacts;
        compacts
    }

    /// The recent past: the transcript tail, the earlier turns' results
    /// within it, and the checkpoint covering what came before, made first if
    /// one is due. A compacted turn's tail is a quarter of the usual, and a
    /// checkpoint covers everything before it, made now whether or not one was
    /// due.
    ///
    /// A ledger that cannot be read is not a reason to fail a turn: all of it
    /// is P4 and P5 material the compiler drops first under pressure. Nor is a
    /// checkpoint that cannot be made: compaction is navigation, and the
    /// events it would cover stay where they are.
    /// `task` as this turn is shown it ([`situation::undeclined_task`]). A
    /// history that cannot be read costs the turn nothing but that.
    fn shown_task<'t>(&self, handle: &SessionHandle, task: &'t Task) -> std::borrow::Cow<'t, Task> {
        match self.events.read_history(handle.session_id, None, None) {
            Ok(all) => situation::undeclined_task(task, &all),
            Err(_) => std::borrow::Cow::Borrowed(task),
        }
    }

    /// The model that answers for `task` in place of one that declined earlier
    /// in it, where its person named one.
    pub(super) fn answers_instead(&self, handle: &SessionHandle, task: &Task) -> Option<String> {
        let all = self
            .events
            .read_history(handle.session_id, None, None)
            .ok()?;
        super::declined::answers_instead(&all, task.id)
    }

    pub(super) fn recent_fragments(
        &self,
        handle: &SessionHandle,
        turn_id: TurnId,
        progress: &mut TurnProgress,
    ) -> Vec<FragmentSource> {
        // The session's history, a fork's its lineage: its parent's events
        // up to the cut, then its own, never the parent's later ones.
        let Ok(all) = self.events.read_history(handle.session_id, None, None) else {
            return Vec::new();
        };
        let all = situation::without_declined(situation::own_events(&all, handle.agent_id));
        let tail = self.harness.context.transcript_tail_messages as usize;
        let tail = if progress.compacted {
            situation::compacted_tail(tail)
        } else {
            tail
        };
        // What the model wrote beside its calls in this turn stands with those
        // calls, in the place it wrote it, so that saying something as it works
        // changes nothing before them.
        let answered = progress
            .results
            .iter()
            .filter_map(|result| result.asked.as_ref())
            .map(|asked| asked.response)
            .chain(
                progress
                    .observations
                    .iter()
                    .filter_map(|fragment| fragment.call.as_ref())
                    .map(|call| call.response),
            )
            // And one that only spoke, where something came after it.
            .chain(progress.results.iter().filter_map(|result| result.after))
            .chain(progress.said.iter().filter_map(|said| said.after))
            .collect();
        let beside = situation::words_beside(&all, turn_id, &answered);
        let mut fragments: Vec<FragmentSource> = beside
            .iter()
            // What it gave among its reasoning goes back with that, while the
            // turn holds it.
            .filter(|(response, _, message)| {
                message.progress_of.is_none()
                    || !progress
                        .reasoning
                        .iter()
                        .any(|kept| kept.response == *response)
            })
            .map(|&(response, event, message)| {
                FragmentSource::full(
                    oath_core::context::FragmentKind::Transcript,
                    oath_core::context::SemanticRole::Transcript,
                    oath_core::context::ContextAuthority::ExternalEvidence,
                    oath_core::context::ContextPriority::WorkingSet,
                    format!("session:said/{event}"),
                    situation::marked(self.words_of(&message.content), message),
                )
                .beside(response)
            })
            .collect();
        let apart: Vec<oath_core::ids::EventId> = std::iter::once(handle.trigger_event)
            .chain(beside.iter().map(|(_, event, _)| *event))
            .collect();
        let mut recent = situation::recent_from(&all, &apart, Some(turn_id), tail);
        // Those whose images are still shown, as the turn holds them.
        for look in progress.earlier_looks.iter().flatten() {
            if let Some(result) = recent
                .results
                .iter_mut()
                .find(|result| result.operation_id == look.operation_id)
            {
                *result = look.clone();
            }
        }
        if let Some(fragment) = situation::transcript_fragment(&recent.tail) {
            fragments.push(fragment);
        }
        fragments.extend(
            self.result_fragments(&recent.results, crate::observation::Standing::EarlierTurn),
        );
        // The baseline compiler is given no checkpoint, and none is made
        // for it.
        if self.baseline_compiler {
            return fragments;
        }
        match self.checkpoint(handle, turn_id, progress, &all, recent.tail_start) {
            Ok(Some((checkpoint, body))) => {
                fragments.push(crate::checkpoint::fragment(&checkpoint, &body, &all));
                // The person's words the checkpoint covers, whole within a
                // budget at P2, those still in the tail left to it. A stored
                // message read back is bounded by the budget; one that cannot
                // be read is described.
                if let Some(requests) = crate::checkpoint::requests_fragment(
                    &checkpoint,
                    &body,
                    &all,
                    recent.tail_start,
                    Some(handle.trigger_event),
                    &|artifact, most| self.artifacts.range(artifact, 0, most).ok(),
                ) {
                    fragments.push(requests);
                }
            }
            Ok(None) => {}
            Err(error) => {
                tracing::warn!(%error, session = %handle.session_id, "no context checkpoint");
            }
        }
        fragments
    }

    /// What images may take of the model's input by the session's last call, and the
    /// last images its earlier turns looked at, read again to be shown with their
    /// results: of those its transcript still holds.
    pub(super) fn earlier_looks(
        &self,
        handle: &SessionHandle,
        turn_id: TurnId,
        room: crate::looks::Room,
        cost: &impl Fn(&oath_core::context::Attachment) -> u64,
    ) -> (
        Option<u64>,
        Vec<crate::citing::Looked>,
        Vec<crate::observation::Observation>,
    ) {
        let Ok(all) = self.events.read_history(handle.session_id, None, None) else {
            return (None, Vec::new(), Vec::new());
        };
        let all = situation::without_declined(situation::own_events(&all, handle.agent_id));
        let tokens = all.iter().rev().find_map(|event| match &event.payload {
            // An agent's, not one the host compiled for a call of its own.
            DomainEvent::ContextCompiled(compiled) if event.turn_id.is_some() => {
                Some(compiled.input_budget / crate::looks::SHARE)
            }
            _ => None,
        });
        let tail = self.harness.context.transcript_tail_messages as usize;
        let recent = situation::recent_from(&all, &[handle.trigger_event], Some(turn_id), tail);
        let looked = recent
            .results
            .iter()
            .filter(|result| result.is_a_look())
            .filter_map(|result| crate::files::looked_at(&result.text))
            .collect();
        let room = crate::looks::Room { tokens, ..room };
        let last = crate::looks::last_of(recent.results, room, cost, |id| {
            crate::looks::again(self.writer.database(), self.artifacts.as_ref(), id)
        });
        (tokens, looked, last)
    }

    /// What a message holds, whole up to [`WORDS_BESIDE_BYTES`] where it is
    /// stored, and what its reference says of it where it cannot be read.
    fn words_of(&self, content: &oath_core::event::ContentRef) -> String {
        content
            .artifact_id()
            .and_then(|artifact| {
                let bytes = self.artifacts.range(artifact, 0, WORDS_BESIDE_BYTES).ok()?;
                Some(String::from_utf8_lossy(&bytes).into_owned())
            })
            .unwrap_or_else(|| situation::render_content(content))
    }

    /// The session's latest checkpoint and its body, after making a new one
    /// if one is due before this compilation.
    fn checkpoint(
        &self,
        handle: &SessionHandle,
        turn_id: TurnId,
        progress: &mut TurnProgress,
        all: &[EventEnvelope],
        tail_start: usize,
    ) -> RuntimeResult<Option<(ContextCheckpoint, CheckpointBody)>> {
        // A child's context is never compacted: it lives for one task, whose
        // own results reach it through the turn rather than the transcript,
        // and the session's checkpoint chain is the root's.
        if handle.agent_id != handle.root_agent_id {
            return Ok(None);
        }
        let reader = self.writer.database().reader()?;
        let latest = context_repo::latest(&reader, handle.session_id)?;
        let body_of = |checkpoint: &ContextCheckpoint| -> RuntimeResult<CheckpointBody> {
            let bytes = self.artifacts.get(checkpoint.body_artifact_id)?;
            serde_json::from_slice(&bytes)
                .map_err(|e| RuntimeError::Configuration(format!("a checkpoint body: {e}")))
        };
        // A body that cannot be read is not a reason to stop compacting: the
        // ledger is canonical, so the next checkpoint is assembled afresh from
        // the session's start, and made now rather than when ten more messages
        // have left the tail.
        let parent = match latest.as_ref().map(body_of).transpose() {
            Ok(parent) => parent,
            Err(error) => {
                tracing::warn!(%error, session = %handle.session_id,
                    "the latest checkpoint's body cannot be read; assembling afresh");
                None
            }
        };
        let rebuild = latest.is_some() && parent.is_none();
        let covered = if rebuild {
            None
        } else {
            latest.as_ref().map(|c| c.covered_through.global_seq)
        };
        // A compacted turn's checkpoint covers everything before its tail,
        // due or not, where anything there is not yet covered.
        let forced = progress.compacted
            && tail_start > 0
            && covered.is_none_or(|seq| all[tail_start - 1].global_seq > seq);
        let due = crate::checkpoint::due(all, tail_start, covered)
            .or_else(|| ((rebuild || forced) && tail_start > 0).then(|| tail_start - 1));
        let Some(last) = due else {
            return Ok(latest.zip(parent));
        };

        let range: Vec<EventEnvelope> = all[..=last]
            .iter()
            .filter(|event| covered.is_none_or(|seq| event.global_seq > seq))
            .cloned()
            .collect();
        let decisions: Vec<oath_core::ids::MemoryId> = memory_repo::proposals_for_session(
            &reader,
            handle.session_id,
            Some(oath_core::memory::ProposalStatus::Accepted),
        )?
        .into_iter()
        .filter_map(|proposal| proposal.memory_id)
        .filter(|memory| {
            memory_repo::get(&reader, *memory)
                .ok()
                .flatten()
                .is_some_and(|m| {
                    m.r#type == oath_core::memory::MemoryType::Decision && m.forgotten_at.is_none()
                })
        })
        .collect();
        drop(reader);
        let body = crate::checkpoint::assemble(
            parent.as_ref(),
            &range,
            crate::checkpoint::Records {
                task: &progress.task,
                state: &progress.state,
                constraints: &progress.constraints,
                decisions: &decisions,
            },
            &|arguments: &oath_core::event::ContentRef| match arguments {
                oath_core::event::ContentRef::Inline { text, .. } => Some(text.clone()),
                // A call's arguments stored whole as an artifact when large:
                // read back, so a large patch's path is found.
                oath_core::event::ContentRef::Artifact { artifact_id, .. } => self
                    .artifacts
                    .get(*artifact_id)
                    .ok()
                    .and_then(|bytes| String::from_utf8(bytes).ok()),
            },
        );
        let bytes = serde_json::to_vec(&body)
            .map_err(|e| RuntimeError::Configuration(format!("a checkpoint body: {e}")))?;
        let body_artifact_id = self
            .artifacts
            .put(
                &bytes,
                oath_store::artifact::PutRequest::new(
                    oath_core::artifact::ArtifactKind::Blob,
                    "application/json",
                ),
            )?
            .id;
        let through = &all[last];
        let checkpoint = ContextCheckpoint {
            id: self.writer.ids().next(),
            session_id: handle.session_id,
            task_id: Some(progress.task.id),
            agent_id: Some(handle.agent_id),
            turn_id: Some(turn_id),
            sequence: latest.as_ref().map_or(1, |c| c.sequence + 1),
            parent_checkpoint_id: latest.as_ref().map(|c| c.id),
            covered_through: oath_core::checkpoint::LedgerCursor::new(
                through.id,
                through.global_seq,
            ),
            body_artifact_id,
            created_at: self.clock.now(),
        };
        progress.last_event = self
            .commit(
                NewEvent::builder(
                    StreamRef::session(handle.session_id),
                    self.clock.now(),
                    DomainEvent::ContextCheckpointCreated(
                        oath_core::event::ContextCheckpointCreated {
                            checkpoint_id: checkpoint.id,
                            sequence: checkpoint.sequence,
                            covered_through_event_id: through.id,
                            body_artifact_id,
                        },
                    ),
                )
                .session(handle.session_id)
                .turn(turn_id)
                .task(progress.task.id)
                .agent(handle.agent_id)
                .caused_by(progress.last_event),
                vec![StateMutation::InsertContextCheckpoint(Box::new(
                    checkpoint.clone(),
                ))],
            )?
            .id;
        Ok(Some((checkpoint, body)))
    }

    /// Tool results as fragments, each checked against the files it was
    /// sourced from as they are now, and a pointer when one has changed.
    pub(super) fn result_fragments(
        &self,
        results: &[crate::observation::Observation],
        standing: crate::observation::Standing,
    ) -> Vec<FragmentSource> {
        crate::observation::fragments_of(results, standing, |result| {
            result
                .stale_source(|path| self.catalog.current_hash(path))
                .cloned()
        })
    }

    /// The notice a turn begins with when its task's turns before it ended
    /// `INTERRUPTED`, whether the turn continues them by itself or a person
    /// prompted it first. The host's notices for `turn_id`, in every
    /// compilation of it: for a turn continuing a task its host's death
    /// interrupted, what stopped, and for a fork's first turn, what its history
    /// and folder are. The same whether the turn is beginning or resuming after
    /// a wait: the interrupted run is still the task's last ended one, since a
    /// wait ends no turn, and the fork's first turn is still its only one.
    pub(super) fn notices(
        &self,
        handle: &SessionHandle,
        turn_id: TurnId,
        task: &Task,
    ) -> RuntimeResult<Vec<FragmentSource>> {
        Ok(self
            .interruption_notice(task)?
            .into_iter()
            .chain(self.fork_notice(handle, turn_id)?)
            .chain(self.restore_notice(handle, turn_id)?)
            .chain(self.protected_notice(handle, turn_id)?)
            .chain(self.stopped_notice(handle, turn_id)?)
            .collect())
    }

    /// The notice a root turn begins with when its session's processes
    /// created protected paths the host set aside since its previous root
    /// turn began, other than a completed `exec`'s, whose result told it: what
    /// a background process, a kernel, a local server or a skill made, found at
    /// its end or at a root turn's end. Read from the ledger, so it is the same
    /// in every compilation of the turn. `None` for a child's turn and when
    /// there were none.
    fn protected_notice(
        &self,
        handle: &SessionHandle,
        turn_id: TurnId,
    ) -> RuntimeResult<Option<FragmentSource>> {
        if handle.agent_id != handle.root_agent_id {
            return Ok(None);
        }
        let events = self
            .events
            .read(&EventQuery::for_session(handle.session_id))?;
        let started = |event: &EventEnvelope| {
            event.agent_id == Some(handle.root_agent_id)
                && matches!(event.payload, DomainEvent::TurnStarted(_))
        };
        let Some(this) = events.iter().position(
            |event| matches!(&event.payload, DomainEvent::TurnStarted(t) if t.turn_id == turn_id),
        ) else {
            return Ok(None);
        };
        let Some(previous) = events[..this].iter().rposition(started) else {
            return Ok(None);
        };
        let reader = self.writer.database().reader()?;
        let mut lines = Vec::new();
        for event in &events[previous..this] {
            let DomainEvent::ProtectedPathAttempt(attempt) = &event.payload else {
                continue;
            };
            // A completed `exec`'s result told the agent already; one that
            // timed out or was cancelled returned no result to tell it in.
            // A walk that could not look everywhere is told here whatever
            // ran it, since a result does not say so.
            if !attempt.incomplete
                && let Some(operation_id) = attempt.operation_id
                && oath_store::repository::operation::get(&reader, operation_id)?.is_some_and(
                    |operation| {
                        // The tool's name, from a model's call and from
                        // the SDK's `proc.run` alike.
                        operation.kind == "exec"
                            && operation.status == oath_core::operation::OperationStatus::Completed
                    },
                )
            {
                continue;
            }
            if let Some(notice) = oath_execution::protected::attempt_notice(attempt) {
                lines.push(format!("Process {}: {notice}", attempt.process_id));
            }
        }
        if lines.is_empty() {
            return Ok(None);
        }
        Ok(Some(
            FragmentSource::full(
                oath_core::context::FragmentKind::TaskState,
                oath_core::context::SemanticRole::TaskState,
                oath_core::context::ContextAuthority::ActiveTaskState,
                oath_core::context::ContextPriority::Anchors,
                format!("session:{}/protected-paths/{turn_id}", handle.session_id),
                lines.join("\n"),
            )
            .stable(),
        ))
    }

    /// The notice a turn begins with when its person stopped a program its agent
    /// kept running, since that agent's turn before it began: an agent that did
    /// not look would go on as if it ran. Of one an agent program of its keeps,
    /// its session's own agent is told, as whose it is. `None` where there is none.
    fn stopped_notice(
        &self,
        handle: &SessionHandle,
        turn_id: TurnId,
    ) -> RuntimeResult<Option<FragmentSource>> {
        let events = self
            .events
            .read(&EventQuery::for_session(handle.session_id))?;
        let Some(this) = events.iter().position(
            |event| matches!(&event.payload, DomainEvent::TurnStarted(t) if t.turn_id == turn_id),
        ) else {
            return Ok(None);
        };
        let before = events[..this]
            .iter()
            .rposition(|event| {
                event.agent_id == Some(handle.agent_id)
                    && matches!(event.payload, DomainEvent::TurnStarted(_))
            })
            .unwrap_or(0);
        let reader = self.writer.database().reader()?;
        let mut lines = Vec::new();
        for event in &events[before..this] {
            let DomainEvent::ProcessEnded(ended) = &event.payload else {
                continue;
            };
            if !ended.by_person || event.agent_id != Some(handle.agent_id) {
                continue;
            }
            let Some(process) = oath_store::repository::process::get(&reader, ended.process_id)?
            else {
                continue;
            };
            let whose = if event.workspace_id == Some(handle.workspace_id) {
                ""
            } else {
                ", which an agent program of yours kept running"
            };
            lines.push(format!(
                "Since your last turn your person stopped `{}` ({}){whose}. {}",
                oath_execution::background::as_typed(&process.command),
                ended.process_id,
                "It did not fail: start it again only if they ask you to."
            ));
        }
        if lines.is_empty() {
            return Ok(None);
        }
        Ok(Some(
            FragmentSource::full(
                oath_core::context::FragmentKind::TaskState,
                oath_core::context::SemanticRole::TaskState,
                oath_core::context::ContextAuthority::ActiveTaskState,
                oath_core::context::ContextPriority::Anchors,
                format!("session:{}/stopped-by-person/{turn_id}", handle.session_id),
                lines.join("\n"),
            )
            .stable(),
        ))
    }

    fn interruption_notice(&self, task: &Task) -> RuntimeResult<Option<FragmentSource>> {
        let events = self
            .events
            .read(&EventQuery::for_session(task.session_id))?;
        let run = crate::interruption::interrupted_run(&events, task.id);
        crate::interruption::notice(
            self.writer.database(),
            self.artifacts.as_ref(),
            &events,
            task.id,
            &run,
        )
    }

    /// The notice a fork's first turn begins: the session's history before the
    /// cut is its parent's, and the folder it works in is the parent's as it is
    /// now, not as it was at the cut. `None` for a session forked from nothing,
    /// a child's turn, and every turn of a fork after its first.
    fn fork_notice(
        &self,
        handle: &SessionHandle,
        turn_id: TurnId,
    ) -> RuntimeResult<Option<FragmentSource>> {
        if handle.agent_id != handle.root_agent_id {
            return Ok(None);
        }
        let reader = self.writer.database().reader()?;
        let Some(session) = oath_store::repository::session::get(&reader, handle.session_id)?
        else {
            return Ok(None);
        };
        let (Some(parent), Some(cut)) = (session.parent_session_id, session.fork_cursor) else {
            return Ok(None);
        };
        if oath_store::repository::session::list_turns(&reader, handle.session_id)?
            .iter()
            .any(|turn| turn.id != turn_id)
        {
            return Ok(None);
        }
        Ok(Some(crate::session::fork_notice(
            handle.session_id,
            parent,
            cut,
        )))
    }

    /// The notice an undo's fork's first root turn begins with, beside the
    /// fork notice: read from the ledger and the restore's stored plan, so it
    /// is the same in every compilation of the turn. `None` for a session no
    /// undo forked, a child's turn, and every turn of the fork after its first.
    fn restore_notice(
        &self,
        handle: &SessionHandle,
        turn_id: TurnId,
    ) -> RuntimeResult<Option<FragmentSource>> {
        // A child's turn is never the session's first: its parent's root
        // turn runs before it.
        if oath_store::repository::session::list_turns(
            &self.writer.database().reader()?,
            handle.session_id,
        )?
        .iter()
        .any(|turn| turn.id != turn_id)
        {
            return Ok(None);
        }
        Ok(crate::restores::fork_notice_text(
            self.writer.database(),
            self.artifacts.as_ref(),
            handle.session_id,
        )?
        .map(|(restore_id, text)| {
            crate::restores::restore_notice(handle.session_id, restore_id, text)
        }))
    }

    pub(super) fn build_situation<'s>(
        &self,
        handle: &SessionHandle,
        turn_id: TurnId,
        task: &'s Task,
        state: &'s TaskState,
        observations: Vec<FragmentSource>,
        instruction: &str,
    ) -> Situation<'s> {
        let mut fragments = vec![
            situation::policy_fragment(self.system_policy),
            if handle.agent_id == handle.root_agent_id {
                situation::instruction_fragment(instruction)
            } else {
                situation::contract_intent_fragment(instruction)
            },
            situation::contract_fragment(&self.shown_task(handle, task)),
            situation::state_fragment(state),
        ];
        // What the person's editor attached to the message this turn
        // answers, below their instruction, and the MCP prompt they invoked
        // with it. As with working memory below, a ledger that cannot be read
        // costs the turn these, never the turn.
        if handle.agent_id == handle.root_agent_id {
            match self.events.read_one(handle.trigger_event) {
                Ok(trigger) => {
                    if let Some(message) = trigger
                        .as_ref()
                        .and_then(|event| event.payload.said_by_the_person())
                    {
                        fragments.extend(crate::editor::fragments(
                            &message.attachments,
                            &|attachment| {
                                self.artifacts
                                    .get(attachment.artifact_id)
                                    .ok()
                                    .and_then(|bytes| String::from_utf8(bytes).ok())
                            },
                        ));
                        fragments.extend(crate::given::fragments(&message.files, &|file| {
                            self.artifacts
                                .get(file.artifact_id)
                                .ok()
                                .and_then(|bytes| String::from_utf8(bytes).ok())
                        }));
                        // The answer to the MCP prompt the person invoked
                        // with it, the server's words at P1 for this turn.
                        fragments.extend(crate::integration_prompts::fragment(
                            message,
                            &|artifact| {
                                self.artifacts
                                    .get(artifact)
                                    .ok()
                                    .and_then(|bytes| String::from_utf8(bytes).ok())
                            },
                        ));
                    }
                }
                Err(error) => tracing::warn!(%error, "the message's attachments could not be read"),
            }
        }
        // Its own working memory, and only its own: read for this agent and
        // task, below the task's records. A store that cannot be read costs the
        // turn its notes, never the turn.
        if self.catalog.offers_notes() {
            match crate::working_memory::fragment(self.writer.database(), handle.agent_id, task.id)
            {
                Ok(Some(notes)) => fragments.push(notes),
                Ok(None) => {}
                Err(error) => tracing::warn!(%error, "working memory could not be read"),
            }
        }
        // The extensions the root agent may use, named in one bounded
        // fragment, and the skills it took up for this task, or a child was
        // handed. As with working memory, a store that cannot be read costs the turn these, never the turn.
        if let Some(extensions) = self.catalog.extensions() {
            // A child has no catalog: it is shown the skills its delegation
            // handed it, active from its first call.
            if !self.catalog.is_childs() {
                match extensions.catalog_fragment() {
                    Ok(Some(catalog)) => fragments.push(catalog),
                    Ok(None) => {}
                    Err(error) => {
                        tracing::warn!(%error, "the extension catalog could not be read");
                    }
                }
            }
            match extensions.skill_fragments(handle.agent_id, task.id) {
                Ok(skills) => fragments.extend(skills),
                Err(error) => tracing::warn!(%error, "active skills could not be read"),
            }
        }
        fragments.extend(observations);
        Situation {
            session_id: handle.session_id,
            turn_id: Some(turn_id),
            agent_id: Some(handle.agent_id),
            task: Some(task),
            state: Some(state),
            fragments,
            tool_requirements: self
                .offered_tools(handle.session_id, handle.agent_id, task.id)
                .into_iter()
                .map(|tool| tool.name)
                .collect(),
            // Every invocation of a schema-bearing task requests the schema, so
            // routing filters on it every time.
            structured_output_required: task.result_schema.is_some(),
            extra_tool_definitions: self
                .catalog
                .extensions()
                .and_then(|extensions| {
                    extensions
                        .selected_descriptors(handle.agent_id, task.id)
                        .ok()
                })
                .unwrap_or_default()
                .into_iter()
                .map(|tool| {
                    serde_json::json!({
                        "name": tool.name,
                        "description": tool.description,
                        "input_schema": tool.input_schema,
                    })
                    .to_string()
                })
                .collect(),
        }
    }
}

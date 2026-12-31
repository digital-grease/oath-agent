//! A session's agent programs: a task given to one, set to work, spoken to,
//! taken up again and ended, and what this host does for it as it works.

use std::path::PathBuf;
use std::sync::Arc;

use oath_core::agent::{AgentMessage, MessageReference, MessageType};
use oath_core::capability::CapabilityGrant;
use oath_core::event::{DomainEvent, ProgramTaskExtended};
use oath_core::ids::{AgentMessageId, EventId, ProgramTaskId, TurnId};
use oath_core::program_agent::{ProgramGoesOn, ProgramLimits, ProgramTask, ProgramTaskEnding};
use oath_core::workspace::Workspace;
use oath_execution::program_agent::known;
use oath_execution::program_agent::sign_in::ProgramSignInRecord;
use oath_execution::program_agent::task::{Hidden, own_skills};
use oath_execution::sandbox::shared::Shared;
use oath_execution::{
    Authorization, CapabilityContext, CapabilityError, DispatchMark, WorkspaceRoot,
};
use oath_extensions::acp::Block;
use oath_store::repository::{
    agent as agent_repo, agent_message, extension as extension_repo, program_task as program_repo,
    task as task_repo, workspace as workspace_repo,
};

use super::InProcessSessionRuntime;
use crate::agents::as_capability_error;
use crate::error::{RuntimeError, RuntimeResult};
use crate::extensions::ToolResult;
use crate::messages::MessageRequest;
use crate::program_calls::{Heard, Parts, ProgramCalls};
use crate::program_tasks::{Asked, Ending, ProgramTarget, Programs};
use crate::program_worker::{
    First, GO_ON, HOST_STOPPED, Hearing, NO_ANSWER, Offers, Places, Told, Worker, goes_on_later,
};

/// A task a program is at work on, as [`InProcessSessionRuntime::program_calls`]
/// is told of it.
pub struct ProgramAtWork {
    /// The task, started in its view.
    pub task: ProgramTask,
    /// The turn it was delegated in.
    pub delegated_in: TurnId,
    /// Its start, which what it has done here is caused by.
    pub started: EventId,
    /// What its commands share with one another.
    pub shared: Shared,
    /// Whether it could be given a search of its own and has not been.
    pub could_search: bool,
    /// The shape its result is to have, where its delegation gave one.
    pub details: Option<serde_json::Value>,
    /// Who hears its report, and that it may search.
    pub heard: Arc<dyn Heard>,
}

impl std::fmt::Debug for ProgramAtWork {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProgramAtWork")
            .field("task", &self.task.id)
            .finish_non_exhaustive()
    }
}

impl InProcessSessionRuntime {
    /// What this host does for the agent program at work on `at_work`: its
    /// commands, what it may read, what it was handed, and its report.
    ///
    /// # Errors
    ///
    /// Returns the store's error, and [`RuntimeError::Configuration`] for a
    /// task that has no view or whose program is no longer configured.
    pub fn program_calls(&self, at_work: ProgramAtWork) -> RuntimeResult<ProgramCalls> {
        let task = at_work.task;
        let missing = |what: &str| {
            RuntimeError::Configuration(format!("agent program's task {} has no {what}", task.id))
        };
        let reader = self.db.reader()?;
        let identity = self.identity(task.session_id)?;
        let program = extension_repo::get_program_agent(&reader, task.integration_id)?
            .ok_or_else(|| missing("program"))?;
        let extension =
            extension_repo::get(&reader, task.integration_id)?.ok_or_else(|| missing("program"))?;
        let delegated_by = task_repo::get(&reader, task.task_id)?
            .and_then(|local| local.parent_task_id)
            .ok_or_else(|| missing("task it was delegated from"))?;
        let view = task
            .workspace_id
            .map(|id| workspace_repo::get(&reader, id))
            .transpose()?
            .flatten()
            .ok_or_else(|| missing("view"))?;
        let workspaces = self.workspaces.as_ref().ok_or_else(|| {
            RuntimeError::Configuration("this host makes no views, so runs no programs".to_owned())
        })?;
        let folder = workspaces.directory(&view);
        let extensions = self
            .roots
            .get(identity.workspace_id)?
            .extensions
            .as_ref()
            .map(|extensions| extensions.for_session(identity.session_id));
        let integrations: Arc<dyn oath_execution::capability::integration::IntegrationCapability> =
            Arc::new(
                oath_execution::capability::integration::BrokeredIntegration::new(Arc::new(
                    crate::required_checks::policy_broker(
                        &self.db,
                        &self.writer,
                        &self.clock,
                        &self.config.required_checks,
                    ),
                )),
            );
        let catalog = self
            .catalog_in_view(
                WorkspaceRoot::open(&folder)?,
                &view,
                super::Shares::Programs(at_work.shared),
                extensions.as_ref(),
                self.roots.directories().classified(identity.workspace_id),
            )
            // Held to what a child is: what it was handed is all it has.
            .for_child(view.mode)
            .for_program(Arc::clone(&integrations), task.integration_id);
        Ok(ProgramCalls::new(Parts {
            db: Arc::clone(&self.db),
            writer: Arc::clone(&self.writer),
            clock: Arc::clone(&self.clock),
            artifacts: Arc::clone(&self.artifacts),
            approvals: self.approval_desk(),
            waits: Arc::clone(&self.waits),
            catalog,
            integrations,
            principal_id: identity.principal_id,
            workspace_id: identity.workspace_id,
            delegated_by,
            delegated_in: at_work.delegated_in,
            started: std::sync::Mutex::new(at_work.started),
            keeps_private: oath_core::extension::keeps_private(
                extension.source,
                program.config.data,
            ),
            name: program.name,
            commands: program.config.commands,
            memory: self.memory_in_effect().is_some(),
            searches_itself: at_work.could_search,
            could_search: at_work.could_search.into(),
            view: folder,
            details: at_work.details,
            heard: at_work.heard,
            left: self.left_of(
                task.session_id,
                task.requested_by_agent_id,
                at_work.delegated_in,
            ),
            task,
        }))
    }

    /// What says how much is left of what `turn`, of `agent` in `session`, may cost and have
    /// models write.
    fn left_of(
        &self,
        session: oath_core::ids::SessionId,
        agent: oath_core::ids::AgentId,
        turn: TurnId,
    ) -> crate::program_calls::TurnLeft {
        use oath_store::EventStore as _;
        let (db, writer) = (Arc::clone(&self.db), Arc::clone(&self.writer));
        let config = self.config.clone();
        Box::new(move || {
            let intent = db
                .reader()
                .and_then(|reader| oath_store::repository::session::get_turn(&reader, turn))
                .ok()
                .flatten()
                .and_then(|turn| turn.intent)
                .unwrap_or(config.intent);
            let most = config.limits_for(intent).resources;
            if most.max_cost_micros.is_none() && most.max_output_tokens.is_none() {
                return crate::program_calls::Left::default();
            }
            // One that cannot be counted is held to nothing more.
            let spent = oath_store::SqliteEventStore::from_writer(&writer)
                .read(&oath_store::EventQuery::for_session(session))
                .and_then(|all| crate::agents::turn_spend(&db, &all, agent, turn))
                .map_or((u64::MAX, u64::MAX), |spent| {
                    (spent.cost_micros, spent.output_tokens)
                });
            crate::program_calls::Left {
                cost_micros: most
                    .max_cost_micros
                    .map(|most| most.saturating_sub(spent.0)),
                output_tokens: most
                    .max_output_tokens
                    .map(|most| most.saturating_sub(spent.1)),
            }
        })
    }

    /// What the program's `task`, which works in `view`, is given of what the
    /// agent that delegates it holds ([`crate::program_tasks::grants`]).
    ///
    /// # Errors
    ///
    /// Returns the store's error.
    pub fn program_grants(
        &self,
        task: &ProgramTask,
        view: &Workspace,
    ) -> RuntimeResult<Vec<CapabilityGrant>> {
        crate::program_tasks::grants(&self.writer, self.clock.now(), task, view)
    }

    /// The records of programs' tasks, and what they are made with.
    pub(crate) fn program_records(&self) -> RuntimeResult<Programs> {
        let workspaces = self.workspaces.as_ref().ok_or_else(|| {
            RuntimeError::Configuration("this host makes no views, so runs no programs".to_owned())
        })?;
        Ok(Programs {
            db: Arc::clone(&self.db),
            writer: Arc::clone(&self.writer),
            artifacts: Arc::clone(&self.artifacts),
            clock: Arc::clone(&self.clock),
            workspaces: Arc::clone(workspaces),
            moved: Arc::clone(&self.messages_sent),
        })
    }

    /// Whether this host gives tasks to agent programs at all.
    pub(crate) fn runs_programs(&self) -> bool {
        self.config.program_agents.is_some()
            && self.config.state_dir.is_some()
            && self.workspaces.is_some()
            && self.config.runs(oath_core::eval::Subsystem::Subagents)
    }

    /// Whether an agent of `session_id` has anything to do with agent programs:
    /// one takes part, or holds a task of the session's.
    pub(crate) fn has_programs(&self, session_id: oath_core::ids::SessionId) -> bool {
        crate::program_tasks::taking_part(&self.db).is_ok_and(|programs| !programs.is_empty())
            || self.db.reader().is_ok_and(|reader| {
                program_repo::for_session(&reader, session_id)
                    .is_ok_and(|tasks| tasks.iter().any(|task| task.ended_at.is_none()))
            })
    }

    /// The agent programs that take part now, each with what it was last seen
    /// to offer.
    pub(crate) fn programs_taking_part(&self) -> RuntimeResult<Vec<(ProgramTarget, Offers)>> {
        Ok(crate::program_tasks::taking_part(&self.db)?
            .into_iter()
            .map(|program| {
                let offers = self.program_offers(&program.agent.name);
                (program, offers)
            })
            .collect())
    }

    /// What `request` asks, resolved, if it could be set to work here now.
    ///
    /// # Errors
    ///
    /// Returns [`CapabilityError::InvalidArguments`] saying what stops it.
    pub(crate) fn resolve_program(
        &self,
        context: &CapabilityContext,
        request: crate::program_tasks::DelegateProgramRequest,
    ) -> Result<Asked, CapabilityError> {
        let asked = crate::program_tasks::resolve(&self.db, context, request)?;
        self.could_start(&asked.target)?;
        if let Some(earlier) = &asked.earlier {
            self.still_kept(&asked.target, earlier)?;
        }
        Ok(asked)
    }

    /// Whether the conversation `earlier` was held in is still kept, to be gone
    /// on in.
    fn still_kept(
        &self,
        target: &ProgramTarget,
        earlier: &ProgramTask,
    ) -> Result<(), CapabilityError> {
        let gone = || {
            cannot(format!(
                "the conversation of task {} is no longer kept, so nothing goes on in it; \
                 delegate anew, handing on its change set in `inputs`",
                earlier.id
            ))
        };
        let (first, conversation) = chain(&self.db, earlier).map_err(as_capability_error)?;
        let conversation = conversation.ok_or_else(gone)?;
        let Some(how) = known::Conversations::of(&target.agent.config) else {
            return Err(cannot(format!(
                "nothing goes on from task {}: {}",
                earlier.id,
                crate::program_worker::NOT_KEPT
            )));
        };
        let place = self
            .program_folder()
            .ok_or_else(gone)?
            .join(first.to_string())
            .join(CONVERSATION);
        oath_execution::program_agent::kept::KeptConversation::at(&place)
            .ok()
            .and_then(|kept| kept.ready(&how, &conversation).ok())
            .ok_or_else(gone)
    }

    /// Whether `target` could be started here now: it is where it should be,
    /// and its person is signed in to it.
    ///
    /// # Errors
    ///
    /// Returns [`CapabilityError::InvalidArguments`] saying what is missing, for
    /// its person to put right.
    pub(crate) fn could_start(&self, target: &ProgramTarget) -> Result<(), CapabilityError> {
        let cannot = |why: String| CapabilityError::InvalidArguments { detail: why };
        let config = &target.agent.config;
        let name = &target.agent.name;
        let programs = self
            .config
            .program_agents
            .as_ref()
            .filter(|_| self.runs_programs())
            .ok_or_else(|| cannot("this host gives no task to agent programs".to_owned()))?;
        known::Program::find(config, programs.home.as_deref())
            .map_err(|error| cannot(error.to_string()))?;
        let Some(way) = known::Way::of(config) else {
            return Ok(());
        };
        let missing = oath_execution::program_agent::start::missing_keyring_programs();
        if way.keyring && !missing.is_empty() {
            return Err(cannot(format!(
                "{name} needs {}, which this system does not have",
                missing.join(" and ")
            )));
        }
        let signed_in = programs
            .sign_ins
            .read::<ProgramSignInRecord>(name)
            .map_err(|error| cannot(format!("{name}'s sign-in could not be read: {error}")))?
            .is_some_and(|record| record.tokens.is_some());
        if !signed_in {
            return Err(cannot(format!(
                "{name} is not signed in: its person signs in with `oath agents sign-in {name}`"
            )));
        }
        Ok(())
    }

    /// What the programs that take part were last seen to offer, by name: for
    /// a delegation to name a model before one starts.
    pub(crate) fn program_offers(&self, name: &str) -> Offers {
        self.program_folder()
            .map(|folder| Offers::read(&offers_file(&folder, name)))
            .unwrap_or_default()
    }

    /// Where programs' tasks keep what outlives a run.
    fn program_folder(&self) -> Option<PathBuf> {
        self.config
            .state_dir
            .as_ref()
            .map(|state| state.join(PROGRAM_TASKS))
    }

    /// Give `asked` to its program under `authorization`: admitted, recorded
    /// and set to work.
    ///
    /// # Errors
    ///
    /// Returns [`CapabilityError::InvalidArguments`] naming the check that
    /// refused, and why it could not be set to work.
    pub(crate) async fn delegate_program(
        &self,
        authorization: &Authorization,
        asked: &Asked,
        extensions: Option<&crate::extensions::ExtensionHost>,
        mark: &mut dyn DispatchMark,
    ) -> Result<ToolResult, CapabilityError> {
        oath_execution::capability::integration::require_program_delegation(authorization)?;
        let context = *authorization.context();
        self.could_start(&asked.target)?;
        let records = self.program_records().map_err(as_capability_error)?;
        let handed = crate::handed::resolve(
            extensions,
            &oath_core::task::ContextSpec {
                skills: asked.request.skills.clone(),
                tools: asked.request.tools.clone(),
                ..oath_core::task::ContextSpec::default()
            },
        )?;
        self.check_files(&context, asked)?;
        mark.dispatched(Vec::new())?;
        // The view is a copy of the folder, made on a thread that may wait.
        let given = {
            let (records, asked) = (records.clone(), asked.clone());
            tokio::task::spawn_blocking(move || records.admit(&context, &asked, &handed))
                .await
                .map_err(|error| CapabilityError::ProcessFailed {
                    detail: format!("the task could not be admitted: {error}"),
                })??
        };
        // Admitted, and nothing of it started.
        oath_core::failpoint!("programs.admitted");
        if let Err(error) = self.set_to_work(&given, GO_ON).await {
            let why = format!("it could not be set to work: {error}");
            records
                .end(
                    &given,
                    Ending::plain(ProgramTaskEnding::NotStarted, why.clone()),
                    None,
                )
                .map_err(as_capability_error)?;
            return Err(CapabilityError::ProcessFailed { detail: why });
        }
        let name = &asked.target.agent.name;
        let minutes = given.limits.wall_time_ms.div_ceil(60_000);
        // A hook may be the project's own safeguard, so its absence is said.
        let not_run = match given.workspace_id {
            Some(view) => oath_store::repository::workspace::get(&self.db.reader()?, view)?
                .map(|view| records.not_run(&asked.target.agent.config, &view))
                .unwrap_or_default(),
            None => Vec::new(),
        };
        let not_run = if not_run.is_empty() {
            String::new()
        } else {
            format!(
                " This project sets {} for {name}, which this host starts none of, since it \
                 would run beside the program's sign-in: where one of them is a check, have it \
                 run another way.",
                not_run.join(", ")
            )
        };
        Ok(ToolResult {
            observation: format!(
                "{name} was given task {} as {}, and works on it beside you for at most \
                 {minutes} minute(s), less what it waits for answers. Go on with your own work, or \
                 wait for it with agents.join; it may ask you something, which ends the wait. \
                 What it reports is its assertion, which this host has not verified; what it \
                 changed, this host reads itself.{not_run}",
                given.id,
                word(&given.role),
            ),
            value: serde_json::json!({
                "program_task_id": given.id,
                "task_id": given.task_id,
                "program": name,
                "role": given.role,
                "limits": given.limits,
            }),
            state: Vec::new(),
            artifacts: Vec::new(),
            taints: Vec::new(),
        })
    }

    /// Refuse a delegation that names a file that is not there, or one that
    /// looks like it holds a secret, before anything is made for it. Where a
    /// change set is laid in the view, a file may be there by it.
    fn check_files(
        &self,
        context: &CapabilityContext,
        asked: &Asked,
    ) -> Result<(), CapabilityError> {
        let refused = |detail: String| Err(CapabilityError::InvalidArguments { detail });
        if asked.request.files.is_empty() {
            return Ok(());
        }
        let secrets = self
            .roots
            .directories()
            .classified(context.workspace_id)
            .secrets()
            .rules();
        let root = self
            .roots
            .get(context.workspace_id)
            .map_err(as_capability_error)?;
        for path in &asked.request.files {
            if secrets.is_secret(path) {
                return refused(format!(
                    "`{path}` looks like it holds a secret, which no program is shown"
                ));
            }
            let there = oath_execution::isolation::read_project_file(root.root.path(), path, 0);
            if matches!(there, Ok(oath_execution::isolation::Bounded::Absent))
                && asked.request.inputs.is_empty()
                && asked.earlier.is_none()
            {
                return refused(format!("there is no file `{path}` in the workspace"));
            }
        }
        Ok(())
    }

    /// Set a worker to work on `given`, unless one is: on its contract where it
    /// never ran, and otherwise from where it was, told `stopped` of what had
    /// stopped it.
    async fn set_to_work(&self, given: &ProgramTask, stopped: &str) -> RuntimeResult<()> {
        // One at a time, so that two who find it stopped do not both start it.
        let _taking = self.programs.taking().await;
        if self.programs.has(given.id) {
            return Ok(());
        }
        let missing = |what: &str| {
            RuntimeError::Configuration(format!("agent program's task {} has no {what}", given.id))
        };
        let records = self.program_records()?;
        let host = self
            .config
            .program_agents
            .clone()
            .ok_or_else(|| missing("host that runs programs"))?;
        let identity = self.identity(given.session_id)?;
        let reader = self.db.reader()?;
        let agent = extension_repo::get_program_agent(&reader, given.integration_id)?
            .ok_or_else(|| missing("program"))?;
        let extension = extension_repo::get(&reader, given.integration_id)?
            .ok_or_else(|| missing("program"))?;
        if !agent.takes_part(&extension) {
            return Err(RuntimeError::Refused(format!(
                "{} takes part no longer: its configuration changed since a person enabled it, or \
                 they disabled it",
                agent.name
            )));
        }
        let view = given
            .workspace_id
            .map(|id| workspace_repo::get(&reader, id))
            .transpose()?
            .flatten()
            .ok_or_else(|| missing("view"))?;
        let folder = records.workspaces.directory(&view);
        drop(reader);
        // Never begun afresh in an empty one: what it had done was there.
        if !folder.is_dir() {
            return Err(RuntimeError::Refused(
                "the files it worked in are no longer here, so it cannot be gone on with; give \
                 the task again as a new one"
                    .to_owned(),
            ));
        }
        let (first, conversation) = chain(&self.db, given)?;

        let own = self
            .program_folder()
            .ok_or_else(|| missing("folder of its own"))?;
        let place = own.join(first.to_string());
        for folder in [&own, &place, &host.runtime] {
            private_folder(folder).map_err(of_the_host)?;
        }
        let classified = self.roots.directories().classified(identity.workspace_id);
        let secrets = classified.secrets().rules();
        let root = self.roots.get(identity.workspace_id)?;
        let trusted = crate::instructions::trusted(
            &self.db,
            self.clock.as_ref(),
            &root.root.path().to_string_lossy(),
        )?;
        let shared = Shared::make(
            self.supervisor
                .backend()
                .launcher()
                .ok_or_else(|| missing("sandbox its commands could share"))?,
            place.join("tmp"),
        )
        .await
        .map_err(of_the_host)?
        // What its own sandbox hides of the project, no command takes away.
        .holding(Hidden::from(&agent.config, trusted).names())
        .showing(
            own_skills(
                &agent.config,
                host.home.as_deref(),
                &secrets,
                &place.join("own"),
            )
            .map_err(of_the_host)?
            .into_iter()
            .collect(),
        );
        let hearing = Hearing::new(&records, given);
        let calls = self.program_calls(ProgramAtWork {
            delegated_in: self.last_turn_of(given)?,
            // Its own start is recorded before it calls anything.
            started: self.delegated_at(given)?,
            shared,
            could_search: known::known(agent.config.program).is_some(),
            details: records.contract(given)?.result_schema,
            heard: Arc::new(hearing.ear.clone()),
            task: given.clone(),
        })?;
        let skills = match root
            .extensions
            .as_ref()
            .map(|extensions| extensions.for_session(identity.session_id))
        {
            Some(extensions) => {
                extensions.active_skills(given.requested_by_agent_id, given.task_id)?
            }
            None => Vec::new(),
        };
        let finds_skills = known::known(agent.config.program).is_some();
        let first_words = if given.runs > 0 {
            First::GoOn(stopped.to_owned())
        } else {
            First::Contract(self.briefed(
                &records,
                given,
                &agent.config,
                &Beside {
                    view: &folder,
                    secrets: &secrets,
                    skills: if finds_skills { &[] } else { &skills },
                    keeps_private: oath_core::extension::keeps_private(
                        extension.source,
                        agent.config.data,
                    ),
                },
            )?)
        };
        let context = CapabilityContext {
            principal_id: identity.principal_id,
            agent_id: given.requested_by_agent_id,
            task_id: given.task_id,
            session_id: given.session_id,
            workspace_id: view.id,
            operation: None,
        };
        let search =
            known::known(agent.config.program).is_some() && self.may_search(given, &context)?;
        if search {
            calls.searches();
        }
        let worker = Worker {
            other_than: self.maker_model(&records, given)?,
            supervisor: Arc::clone(&self.supervisor),
            slots: self
                .programs
                .slots(given.integration_id, agent.config.max_running),
            places: Places {
                conversation: place.join(CONVERSATION),
                work: place,
                offers: offers_file(&own, &agent.name),
            },
            context,
            process_secrets: self.process_secrets(),
            name: agent.name,
            config: agent.config,
            search,
            skills: if finds_skills {
                skill_files(&skills)
            } else {
                Vec::new()
            },
            programs: records,
            host,
            calls,
            hearing,
            view: folder,
            trusted,
            secrets,
            protection: oath_execution::protected::Protection::classified(classified),
            conversation,
            not_before: given
                .pause
                .filter(|pause| goes_on_later(*pause))
                .and_then(|pause| pause.until),
            first: first_words,
            asking: Arc::default(),
            given: given.clone(),
        };
        self.programs.start(worker);
        // Paused as this was made ready, the session told only the workers it
        // had then.
        if self.session_status(given.session_id)? == oath_core::session::SessionStatus::Paused {
            self.programs.tell(
                given.id,
                Told::Pause(oath_core::program_agent::ProgramPauseReason::SessionPaused),
            );
        }
        Ok(())
    }

    /// The task `id`, if the caller gave it to a program in its session.
    fn own_program_task(
        &self,
        context: &CapabilityContext,
        id: ProgramTaskId,
    ) -> Result<ProgramTask, CapabilityError> {
        program_repo::get(&self.db.reader()?, id)?
            .filter(|task| {
                task.session_id == context.session_id
                    && task.requested_by_agent_id == context.agent_id
            })
            .ok_or_else(|| {
                cannot(format!(
                    "task {id} is not one you gave an agent program in this session"
                ))
            })
    }

    /// What a message to a program's task tells it, checked before anyone is
    /// asked about it.
    ///
    /// # Errors
    ///
    /// Returns [`CapabilityError::InvalidArguments`] saying what is wrong with
    /// it.
    pub(crate) fn check_tell(
        &self,
        context: &CapabilityContext,
        request: &MessageRequest,
    ) -> Result<ProgramWords, CapabilityError> {
        let refused = |detail: &str| Err(cannot(detail.to_owned()));
        let Some(id) = request
            .to_program_task
            .filter(|_| request.to.is_none() && request.to_remote_task.is_none())
        else {
            return refused(
                "a message names its recipient in one of `to`, `to_remote_task` and \
                 `to_program_task`",
            );
        };
        if let Some(reason) = crate::working_memory::screen(&request.body) {
            return Err(cannot(format!(
                "the message holds {reason}, so it was not sent"
            )));
        }
        if request.body.trim().is_empty() {
            return refused("a message has words");
        }
        if request.body.len() > AgentMessage::MAX_BODY_BYTES {
            return Err(cannot(format!(
                "a message body is at most {} bytes",
                AgentMessage::MAX_BODY_BYTES
            )));
        }
        if request.await_answer {
            return refused(
                "you do not wait for a program with `await_answer`: go on, or wait for it with \
                 agents.join, which its answer does not end",
            );
        }
        // What it could read of this session it reads by its own tools; what
        // else a reference names, it could not follow.
        let mut body = request.body.clone();
        for reference in &request.references {
            match reference {
                MessageReference::Artifact(artifact) => {
                    body.push_str(&format!(
                        "\n(artifact {artifact}, which your tool artifact_read reads)"
                    ));
                }
                _ => {
                    return refused(
                        "to a program's task point at artifacts alone: a result or a change set \
                         is handed to one in its delegation's `inputs`",
                    );
                }
            }
        }
        let given = self.own_program_task(context, id)?;
        if given.ended_at.is_some() {
            return Err(cannot(format!(
                "task {id} has ended; to have something put right in it, delegate again with \
                 `continues`: {id}"
            )));
        }
        let program = self.program_of(&given)?;
        if !program.agent.config.program.converses() {
            return Err(cannot(format!(
                "{} is run once with its task and is told nothing more",
                program.agent.name
            )));
        }
        if let Some(pause) = given.pause.filter(|pause| !pause.is_passing()) {
            return Err(cannot(format!(
                "{} Tell it what you want with `say` there.",
                crate::agents::paused_words(&given, &pause)
            )));
        }
        let asked = match (request.kind, request.in_reply_to) {
            (MessageType::Answer, question) => {
                let thread = agent_message::with_program_task(&self.db.reader()?, id)?;
                // What its person answered in words of their own is answered,
                // though no message says it is the answer.
                let by_its_person: Vec<AgentMessageId> = self
                    .program_records()
                    .and_then(|records| records.settled_questions(&given))
                    .map_err(as_capability_error)?
                    .into_iter()
                    .filter_map(|(question, answered)| answered.then_some(question))
                    .filter(|question| !thread.iter().any(|a| a.in_reply_to == Some(*question)))
                    .collect();
                let theirs = match question {
                    Some(question) => by_its_person.contains(&question),
                    // The answer to the last thing it asked, which has one.
                    None => thread
                        .iter()
                        .rev()
                        .find(|m| m.from_agent_id.is_none() && m.r#type == MessageType::Question)
                        .is_some_and(|last| by_its_person.contains(&last.id)),
                };
                if theirs {
                    return Err(cannot(format!(
                        "its person has answered that question of task {id}, and it went on; to \
                         tell it something else, send it as another kind of message"
                    )));
                }
                let open: Vec<&AgentMessage> = thread
                    .iter()
                    .filter(|m| {
                        m.from_agent_id.is_none()
                            && m.r#type == MessageType::Question
                            && !thread.iter().any(|a| a.in_reply_to == Some(m.id))
                            && !by_its_person.contains(&m.id)
                    })
                    .collect();
                let named = match (question, open.as_slice()) {
                    (Some(question), _) => {
                        open.iter().any(|m| m.id == question).then_some(question)
                    }
                    // One question open is the one an answer answers.
                    (None, [only]) => Some(only.id),
                    (None, _) => None,
                };
                Some(named.ok_or_else(|| {
                    cannot(if open.is_empty() {
                        format!("task {id} asked nothing that is unanswered")
                    } else {
                        format!(
                            "name the question you answer in `in_reply_to`: {}",
                            open.iter()
                                .map(|m| m.id.to_string())
                                .collect::<Vec<_>>()
                                .join(", ")
                        )
                    })
                })?)
            }
            (_, Some(_)) => return refused("only an ANSWER names a question in `in_reply_to`"),
            (_, None) => None,
        };
        if let Some(question) = asked
            && let Some(why) = self.programs.misfit(id, question, &request.body)
        {
            return Err(cannot(format!("that does not answer its question: {why}")));
        }
        Ok(ProgramWords {
            given,
            kind: request.kind,
            body,
            asked,
        })
    }

    /// The program `given` is for, which must take part still.
    fn program_of(&self, given: &ProgramTask) -> Result<ProgramTarget, CapabilityError> {
        crate::program_tasks::taking_part(&self.db)
            .map_err(as_capability_error)?
            .into_iter()
            .find(|program| program.extension.id == given.integration_id)
            .ok_or_else(|| {
                cannot(format!(
                    "the program at work on task {} takes part no longer: its person disabled \
                     it, or changed its configuration and has not enabled it since",
                    given.id
                ))
            })
    }

    /// Tell a program what `words` says, under `authorization`: recorded, then
    /// given to it.
    ///
    /// # Errors
    ///
    /// Returns [`CapabilityError`] for an authorization that does not cover
    /// giving it anything, and what stopped the words being recorded.
    pub(crate) async fn tell_program(
        &self,
        authorization: &Authorization,
        words: &ProgramWords,
        mark: &mut dyn DispatchMark,
    ) -> Result<ToolResult, CapabilityError> {
        oath_execution::capability::integration::require_program_delegation(authorization)?;
        mark.dispatched(Vec::new())?;
        let records = self.program_records().map_err(as_capability_error)?;
        let message = records
            .sent(
                &words.given,
                authorization.context(),
                words.kind,
                &words.body,
                words.asked,
            )
            .map_err(as_capability_error)?;
        oath_core::failpoint!("programs.told");
        let reached = self
            .deliver(&words.given)
            .await
            .map_err(as_capability_error)?;
        Ok(ToolResult {
            observation: format!(
                "sent {message} to task {}: {}",
                words.given.id,
                reached.words()
            ),
            value: serde_json::json!({
                "message_id": message,
                "program_task_id": words.given.id,
                "reached": reached,
            }),
            state: Vec::new(),
            artifacts: Vec::new(),
            taints: Vec::new(),
        })
    }

    /// See that what is recorded for `given`'s program reaches it: now, by
    /// taking it up where it is paused, or when its turn to work comes.
    async fn deliver(&self, given: &ProgramTask) -> RuntimeResult<Reached> {
        let records = self.program_records()?;
        let mut moved = self.messages_sent.subscribe();
        let latest = tokio::time::Instant::now() + DELIVERY;
        let mut told = false;
        loop {
            moved.mark_unchanged();
            let now = records.task(given.id)?;
            if records.unsaid(given)?.is_empty() {
                return Ok(Reached::Now);
            }
            if now.ended_at.is_some() {
                return Ok(Reached::Ended);
            }
            let Some(mut over) = self.programs.over(given.id) else {
                self.take_up(&now).await?;
                return Ok(Reached::TakenUp);
            };
            // Waiting for its turn, or for its plan: told when it starts.
            if !now.is_running() {
                return Ok(Reached::Later);
            }
            if !told {
                told = true;
                self.programs.tell(given.id, Told::Words);
            }
            tokio::select! {
                _ = moved.changed() => {}
                _ = over.wait_for(|over| *over) => {}
                () = tokio::time::sleep_until(latest) => return Ok(Reached::Later),
            }
        }
    }

    /// Take `given` up again from what paused it, or start it where it never
    /// ran. One that cannot be is ended, saying why, so that nobody waits for
    /// it.
    async fn take_up(&self, given: &ProgramTask) -> RuntimeResult<()> {
        use oath_core::program_agent::ProgramPauseReason as Reason;
        let stopped = match given.pause.map(|pause| pause.reason) {
            Some(Reason::HostStopped) => HOST_STOPPED.to_owned(),
            // Told anything since, it has what to go on with.
            Some(Reason::Question) if self.program_records()?.unsaid(given)?.is_empty() => {
                NO_ANSWER.to_owned()
            }
            _ => GO_ON.to_owned(),
        };
        let Err(error) = self.set_to_work(given, &stopped).await else {
            return Ok(());
        };
        self.program_records()?.end(
            given,
            Ending::plain(
                if given.runs == 0 {
                    ProgramTaskEnding::NotStarted
                } else {
                    ProgramTaskEnding::Failed
                },
                format!("it could not be set to work: {error}"),
            ),
            None,
        )?;
        Ok(())
    }

    /// What going on with a paused or running task comes to, checked before
    /// anyone is asked about it. A person `beyond` their own configuration's
    /// limits may go; an agent may not.
    ///
    /// # Errors
    ///
    /// Returns [`CapabilityError::InvalidArguments`] saying what it needs.
    pub(crate) fn check_going_on(
        &self,
        given: &ProgramTask,
        with: &GoingOn,
        beyond: bool,
    ) -> Result<ProgramTaskExtended, CapabilityError> {
        use oath_core::program_agent::ProgramPauseReason as Reason;
        let id = given.id;
        let refused = |detail: String| Err(cannot(detail));
        if given.ended_at.is_some() {
            return refused(format!(
                "task {id} has ended; to go on from it, delegate again with `continues`: {id}"
            ));
        }
        let program = self.program_of(given)?;
        let config = &program.agent.config;
        if with.model.is_some() || with.effort.is_some() {
            if given.is_running() {
                return refused(format!(
                    "task {id} is at work; its model is changed only while it is paused"
                ));
            }
            // Theirs to go past for one task, and nobody else's: a model pinned
            // is pinned with how hard it thinks, which its name may say.
            if let Some(pinned) = &config.model
                && !beyond
                && (with.effort.is_some() || with.model.as_ref() != Some(pinned))
            {
                return refused(format!(
                    "its person's configuration pins {}'s model to {pinned}, and its effort with \
                     it",
                    program.agent.name
                ));
            }
        }
        for (field, named) in [("model", &with.model), ("effort", &with.effort)] {
            if named
                .as_ref()
                .is_some_and(|n| n.is_empty() || n.len() > ProgramTask::MAX_NAMED_BYTES)
            {
                return refused(format!("`{field}` is not a name"));
            }
        }
        if let Some(say) = &with.say {
            if let Some(reason) = crate::working_memory::screen(say) {
                return refused(format!("what you say holds {reason}, so it was not sent"));
            }
            if say.trim().is_empty() || say.len() > AgentMessage::MAX_BODY_BYTES {
                return refused(format!(
                    "`say` is words, at most {} bytes",
                    AgentMessage::MAX_BODY_BYTES
                ));
            }
        }
        let more = with.more_tokens.is_some()
            || with.more_plan_percent.is_some()
            || with.more_past_plan_tokens.is_some()
            || with.more_cost.is_some();
        let pause = given.pause;
        match pause.map(|pause| pause.reason) {
            None if given.is_running() && with.more_time_ms.is_none() && !more => {
                return refused(format!(
                    "task {id} is at work; say what more it may use, or tell it something with \
                     agents.message"
                ));
            }
            Some(Reason::OutOfTime) if with.more_time_ms.is_none() => {
                return refused(format!(
                    "task {id} has used its time: say how much more in `more_time_ms`"
                ));
            }
            Some(Reason::BudgetSpent) if !more => {
                return refused(format!(
                    "task {id} has used what it may: say how much more in `more`"
                ));
            }
            _ => {}
        }
        let returns = pause
            .filter(|pause| pause.reason == Reason::PlanSpent)
            .and_then(|pause| pause.until)
            .filter(|until| *until > self.clock.now());
        if with.when_plan_returns && returns.is_none() {
            return refused(format!(
                "task {id} waits for no plan that is known to return; take it up now"
            ));
        }
        if let Some(until) = returns
            && !with.when_plan_returns
            && with.model.is_none()
            && !beyond
        {
            return refused(format!(
                "its plan has nothing left until {}: name another `model` whose limit is left, or \
                 pass `when_plan_returns` to have it go on by itself then",
                until.to_rfc3339()
            ));
        }
        Ok(ProgramTaskExtended {
            program_task_id: id,
            limits: with.of(given.limits, config, beyond)?,
            model: with.model.clone(),
            effort: with.effort.clone(),
            goes_on: pause.map(|_| {
                if with.when_plan_returns {
                    ProgramGoesOn::WhenItReturns
                } else {
                    ProgramGoesOn::Now
                }
            }),
        })
    }

    /// Go on with `given` as `extended` says, told `say`.
    async fn go_on_with(
        &self,
        given: &ProgramTask,
        extended: ProgramTaskExtended,
        caused_by: Option<EventId>,
    ) -> RuntimeResult<Reached> {
        let records = self.program_records()?;
        let later = extended.goes_on == Some(ProgramGoesOn::WhenItReturns);
        records.extended(given, extended, caused_by)?;
        // Heard by the worker it has; or, where that one is letting it go, by
        // the next, once that is done.
        let host = self.clone();
        let id = given.id;
        let heard = tokio::spawn(async move {
            loop {
                let now = records.task(id)?;
                if now.ended_at.is_some() {
                    return Ok(Some(Reached::Ended));
                }
                let Some(mut over) = host.programs.over(id) else {
                    host.take_up(&now).await?;
                    return Ok(None);
                };
                let (heard, hears) = tokio::sync::oneshot::channel();
                if host.programs.tell(id, Told::Extended(heard)) && hears.await.is_ok() {
                    host.programs.tell(id, Told::Words);
                    return Ok(None);
                }
                let _ = over.wait_for(|over| *over).await;
            }
        });
        match tokio::time::timeout(DELIVERY, heard).await {
            Ok(Ok(Ok(Some(ended)))) => return Ok(ended),
            Ok(Ok(Ok(None))) => {}
            Ok(Ok(Err(error))) => return Err(error),
            Ok(Err(error)) => {
                return Err(RuntimeError::Refused(format!(
                    "it could not be told: {error}"
                )));
            }
            // Still at it, by itself.
            Err(_) => return Ok(Reached::Later),
        }
        Ok(if later {
            Reached::Later
        } else if given.is_running() {
            Reached::Now
        } else {
            Reached::TakenUp
        })
    }

    /// Give a program's task more to go on with, or take it up again, for the
    /// agent `authorization` names.
    ///
    /// # Errors
    ///
    /// As [`Self::tell_program`].
    pub(crate) async fn restart_program(
        &self,
        authorization: &Authorization,
        given: &ProgramTask,
        with: &GoingOn,
        extended: ProgramTaskExtended,
        mark: &mut dyn DispatchMark,
    ) -> Result<ToolResult, CapabilityError> {
        oath_execution::capability::integration::require_program_delegation(authorization)?;
        mark.dispatched(Vec::new())?;
        let context = authorization.context();
        let records = self.program_records().map_err(as_capability_error)?;
        if let Some(say) = &with.say {
            records
                .sent(given, context, MessageType::Coordination, say, None)
                .map_err(as_capability_error)?;
        }
        let limits = extended.limits;
        let reached = self
            .go_on_with(
                given,
                extended,
                context.operation.map(|operation| operation.requested_by),
            )
            .await
            .map_err(as_capability_error)?;
        let how = match (reached, given.pause.and_then(|pause| pause.until)) {
            (Reached::Later, Some(until)) => format!(
                "it goes on by itself at {}, when its plan returns; nobody waits for it until then",
                until.to_rfc3339()
            ),
            (Reached::Now, _) => "it was told, and goes on".to_owned(),
            _ => "it is taken up where it was; wait for it with agents.join".to_owned(),
        };
        Ok(ToolResult {
            observation: format!("task {}: {how}.", given.id),
            value: serde_json::json!({
                "program_task_id": given.id,
                "limits": limits,
                "reached": reached,
            }),
            state: Vec::new(),
            artifacts: Vec::new(),
            taints: Vec::new(),
        })
    }

    /// The caller's own program's task `id`, for `agents.cancel` and
    /// `agents.restart`.
    pub(crate) fn callers_program_task(
        &self,
        context: &CapabilityContext,
        id: ProgramTaskId,
    ) -> Result<ProgramTask, CapabilityError> {
        self.own_program_task(context, id)
    }

    /// The task `id` a program has, where it is `by`'s to speak to: of a session
    /// of theirs that is active.
    fn persons_program_task(
        &self,
        by: oath_core::ids::PrincipalId,
        id: ProgramTaskId,
    ) -> RuntimeResult<ProgramTask> {
        let given = program_repo::get(&self.db.reader()?, id)?
            .ok_or_else(|| RuntimeError::Refused(format!("there is no program's task {id}")))?;
        self.persons_session(by, given.session_id, "speak to its programs in")?;
        if !self.runs_programs() {
            return Err(RuntimeError::Refused(
                "this host runs no agent programs".to_owned(),
            ));
        }
        self.refuse_unless_scheduled(given.session_id, "its programs do no work")?;
        self.refuse_while_restoring(given.session_id)?;
        Ok(given)
    }

    /// As a person, `by`, tell the program at work on `id` something themselves:
    /// recorded as their words, given to it, and the agent that delegated the
    /// task told that they did. One paused is taken up again with it.
    ///
    /// # Errors
    ///
    /// Returns [`RuntimeError::Refused`] saying why it was not told.
    pub async fn tell_program_as(
        &self,
        by: oath_core::ids::PrincipalId,
        id: ProgramTaskId,
        words: &str,
    ) -> RuntimeResult<Reached> {
        let refused = |why: String| Err(RuntimeError::Refused(why));
        let given = self.persons_program_task(by, id)?;
        let words = words.trim();
        if words.is_empty() {
            return refused("say something to it".to_owned());
        }
        if let Some(reason) = crate::working_memory::screen(words) {
            return refused(format!(
                "that holds {reason}, which would go to the program's vendor; say it without"
            ));
        }
        if given.ended_at.is_some() {
            return refused(format!(
                "task {id} has ended; ask the session's agent to have it gone on with"
            ));
        }
        let program = self.program_of(&given).map_err(said)?;
        if !program.agent.config.program.converses() {
            return refused(format!(
                "{} is run once with its task and is told nothing more",
                program.agent.name
            ));
        }
        if let Some(pause) = given.pause.filter(|pause| !pause.is_passing()) {
            return refused(persons_paused_words(&given, &pause));
        }
        self.program_records()?.told_by_person(&given, by, words)?;
        self.deliver(&given).await
    }

    /// As a person, `by`, have the program's task `id` go on, with whatever more
    /// it needs: their own configuration's limits are theirs to go past.
    ///
    /// # Errors
    ///
    /// Returns [`RuntimeError::Refused`] saying why it does not.
    pub async fn go_on_with_program_as(
        &self,
        by: oath_core::ids::PrincipalId,
        id: ProgramTaskId,
        with: &GoingOn,
    ) -> RuntimeResult<Reached> {
        let given = self.persons_program_task(by, id)?;
        let extended = self.check_going_on(&given, with, true).map_err(|error| {
            RuntimeError::Refused(match given.pause {
                Some(pause) if given.ended_at.is_none() => {
                    format!("{error}. {}", persons_paused_words(&given, &pause))
                }
                _ => error.to_string(),
            })
        })?;
        if let Some(say) = &with.say {
            self.program_records()?.told_by_person(&given, by, say)?;
        }
        self.go_on_with(&given, extended, None).await
    }

    /// As a person, `by`, end the program's task `id`, what it changed so far
    /// kept as a change set.
    ///
    /// # Errors
    ///
    /// Returns [`RuntimeError::Refused`] for another's, or one that would not
    /// stop.
    pub async fn end_program_as(
        &self,
        by: oath_core::ids::PrincipalId,
        id: ProgramTaskId,
    ) -> RuntimeResult<oath_core::agent::AgentResultStatus> {
        let given = program_repo::get(&self.db.reader()?, id)?
            .ok_or_else(|| RuntimeError::Refused(format!("there is no program's task {id}")))?;
        self.persons_session(by, given.session_id, "end its programs in")?;
        if given.ended_at.is_none() {
            self.end_program(&given, "its person cancelled it").await?;
        }
        agent_repo::result_for_program_task(&self.db.reader()?, id)?
            .map(|result| result.status)
            .ok_or_else(|| RuntimeError::NotFound(format!("task {id}'s result")))
    }

    /// End the caller's program's task, keeping what it changed.
    pub(crate) async fn cancel_program(
        &self,
        given: &ProgramTask,
        mark: &mut dyn DispatchMark,
    ) -> Result<ToolResult, CapabilityError> {
        mark.dispatched(Vec::new())?;
        let already = given.ended_at.is_some();
        if !already {
            self.end_program(given, "whoever gave it the task cancelled it")
                .await
                .map_err(as_capability_error)?;
        }
        let result = agent_repo::result_for_program_task(&self.db.reader()?, given.id)?;
        let status = result.as_ref().map(|result| result.status);
        Ok(ToolResult {
            observation: format!(
                "task {} {}; read what it left with agents.join, naming it.",
                given.id,
                match (already, status) {
                    (true, Some(status)) => format!("had ended already, {}", word(&status)),
                    _ => "is cancelled".to_owned(),
                }
            ),
            value: serde_json::json!({ "program_task_id": given.id, "status": status }),
            state: Vec::new(),
            artifacts: Vec::new(),
            taints: Vec::new(),
        })
    }

    /// End `given`, wherever it is, its program stopped first.
    pub(crate) async fn end_program(&self, given: &ProgramTask, why: &str) -> RuntimeResult<()> {
        if let Some(mut over) = self.programs.over(given.id) {
            self.programs.tell(given.id, Told::Cancel(why.to_owned()));
            if tokio::time::timeout(STOPPING, over.wait_for(|over| *over))
                .await
                .is_err()
            {
                return Err(RuntimeError::Refused(format!(
                    "task {}'s program has not stopped yet",
                    given.id
                )));
            }
        }
        let records = self.program_records()?;
        let now = records.task(given.id)?;
        if now.ended_at.is_none() {
            records.end(&now, Ending::plain(ProgramTaskEnding::Cancelled, why), None)?;
        }
        Ok(())
    }

    /// What the program at work on `given` is told first: its contract, and
    /// what is shown with it.
    fn briefed(
        &self,
        records: &Programs,
        given: &ProgramTask,
        config: &oath_core::program_agent::ProgramAgentConfig,
        beside: &Beside<'_>,
    ) -> RuntimeResult<Vec<Block>> {
        use oath_store::artifact::ArtifactCatalog as _;
        let Beside {
            view,
            secrets,
            skills,
            keeps_private,
        } = *beside;
        let task = records.contract(given)?;
        let words: Vec<(String, String)> = skills
            .iter()
            .map(|skill| (skill.name.clone(), skill.body.clone()))
            .collect();
        let mut text = crate::program_tasks::contract_words(
            &self.db,
            given,
            &task,
            &self.required_of_contract(&task),
            &words,
        )?;
        // One this host writes no agent file for is told what it is here first.
        if known::known(config.program).is_none() && config.program.converses() {
            text = format!(
                "{}\n\nThe task:\n\n{text}",
                oath_execution::program_agent::worker::briefing(given.role, config.commands)
            );
        }
        let mut blocks = vec![Block::Text(text)];
        let mut room = MAX_SHOWN_BYTES;
        // A picture or a document among the files it starts from is shown to
        // it, which its own file tools may not be able to do.
        for path in &task.context_spec.files {
            if secrets.is_secret(path) {
                continue;
            }
            if let Ok(oath_execution::isolation::Bounded::File {
                content: Some(content),
                ..
            }) = oath_execution::isolation::read_project_file(view, path, room)
                && let Some(block) = shown(&format!("file:///workspace/{path}"), &content, false)
            {
                room = room.saturating_sub(content.len() as u64);
                blocks.push(block);
            }
        }
        let catalog = oath_store::artifact::SqliteArtifactCatalog::new(Arc::clone(&self.db));
        for id in &task.context_spec.artifacts {
            let Some(record) = catalog.get(*id)? else {
                continue;
            };
            // Classed to stay on this host, or too large to say whole: it is
            // named in the contract, and read there where it may be.
            if (record.sensitivity > oath_core::sensitivity::Sensitivity::Normal && !keeps_private)
                || record.size > room
            {
                continue;
            }
            let content = self.artifacts.get(*id)?;
            if std::str::from_utf8(&content)
                .is_ok_and(|text| oath_cognition::memory::secret::screen(text).is_err())
            {
                continue;
            }
            if let Some(block) = shown(&format!("artifact:{id}"), &content, true) {
                room = room.saturating_sub(content.len() as u64);
                blocks.push(block);
            }
        }
        Ok(blocks)
    }

    /// Whose model made the change set `given` verifies, for a model of another
    /// family to be chosen; `None` for any other task, or where it cannot be
    /// told.
    fn maker_model(
        &self,
        records: &Programs,
        given: &ProgramTask,
    ) -> RuntimeResult<Option<String>> {
        if given.role != oath_core::agent::EpistemicRole::Verifier {
            return Ok(None);
        }
        match records.contract(given)?.context_spec.changesets().next() {
            Some(changeset) => crate::program_tasks::maker_family(&self.db, changeset),
            None => Ok(None),
        }
    }

    /// Whether the program at work on `given` may search the web by itself: a
    /// person said so for this task, or said so for good.
    fn may_search(&self, given: &ProgramTask, context: &CapabilityContext) -> RuntimeResult<bool> {
        use oath_core::event::DomainEvent;
        use oath_store::EventStore as _;
        let mut asked = Vec::new();
        for event in self.events.read(&oath_store::EventQuery {
            task_id: Some(given.task_id),
            ..oath_store::EventQuery::default()
        })? {
            match event.payload {
                DomainEvent::ToolCallRequested(call)
                    if call.tool_name == crate::tools::PROGRAM_SEARCH =>
                {
                    asked.push(call.operation_id);
                }
                DomainEvent::OperationCompleted(done) if asked.contains(&done.operation_id) => {
                    return Ok(true);
                }
                _ => {}
            }
        }
        use oath_execution::capability::integration::{
            BrokeredIntegration, IntegrationCapability as _,
        };
        Ok(
            BrokeredIntegration::new(Arc::new(crate::required_checks::policy_broker(
                &self.db,
                &self.writer,
                &self.clock,
                &self.config.required_checks,
            )))
            .authorize_program_search(context, given.integration_id)
            .is_ok(),
        )
    }

    /// The latest turn of the agent that delegated `given`.
    fn last_turn_of(&self, given: &ProgramTask) -> RuntimeResult<TurnId> {
        oath_store::repository::session::list_turns(&self.db.reader()?, given.session_id)?
            .into_iter()
            .rfind(|turn| {
                turn.agent_id.unwrap_or(turn.root_agent_id) == given.requested_by_agent_id
            })
            .map(|turn| turn.id)
            .ok_or_else(|| {
                RuntimeError::Refused(format!("task {} was delegated in no turn", given.id))
            })
    }

    /// The event that recorded `given`.
    fn delegated_at(&self, given: &ProgramTask) -> RuntimeResult<EventId> {
        use oath_store::EventStore as _;
        self.events
            .read(&oath_store::EventQuery::for_stream(
                oath_core::event::StreamRef::task(given.task_id),
            ))?
            .into_iter()
            .find(|event| {
                matches!(
                    event.payload,
                    oath_core::event::DomainEvent::ProgramTaskCreated(_)
                )
            })
            .map(|event| event.id)
            .ok_or_else(|| RuntimeError::Refused(format!("task {} was never recorded", given.id)))
    }
}

impl InProcessSessionRuntime {
    /// Wait until no program works on `id` in this process: it ended, or paused.
    pub async fn program_settled(&self, id: ProgramTaskId) {
        while let Some(mut over) = self.programs.over(id) {
            let _ = over.wait_for(|over| *over).await;
        }
    }

    /// Whether the session's root waits for an agent program at work here: for
    /// one its turn waits for, or, `executing`, for any, whose join says itself
    /// when it has what it waits for. Each that stopped for something now over
    /// is set to work first, and under a cancellation each is told to end.
    pub(super) async fn programs_at_work(
        &self,
        identity: &super::SessionIdentity,
        executing: bool,
        cancellation: &crate::turn::Cancellation,
    ) -> RuntimeResult<bool> {
        let session_id = identity.session_id;
        if !self.runs_programs() {
            return Ok(false);
        }
        let given = program_repo::for_session(&self.db.reader()?, session_id)?;
        if !given.iter().any(crate::agents::is_waited_for) {
            return Ok(false);
        }
        let waited_for = if executing {
            None
        } else {
            match self.waiting_turn(session_id)? {
                Some(turn) => Some(crate::messages::waited_for(&self.writer, &turn)?.programs),
                None => return Ok(false),
            }
        };
        let waited = |id: ProgramTaskId| waited_for.as_ref().is_none_or(|ids| ids.contains(&id));
        if !given
            .iter()
            .any(|task| crate::agents::is_waited_for(task) && waited(task.id))
        {
            return Ok(false);
        }
        if cancellation.is_cancelled() {
            for task in given.iter().filter(|task| self.programs.has(task.id)) {
                self.programs.tell(
                    task.id,
                    Told::Cancel("its delegator's turn was cancelled".to_owned()),
                );
            }
        } else {
            self.take_up_programs(session_id).await?;
        }
        Ok(program_repo::for_session(&self.db.reader()?, session_id)?
            .iter()
            .any(|task| {
                crate::agents::is_waited_for(task) && waited(task.id) && self.programs.has(task.id)
            }))
    }

    /// Set to work each of the session's programs that stopped for something
    /// now over: never begun, its host started again, its session resumed, or
    /// its question answered or answered by nobody any more. One paused for a
    /// decision waits for it.
    pub(super) async fn take_up_programs(
        &self,
        session_id: oath_core::ids::SessionId,
    ) -> RuntimeResult<()> {
        use oath_core::program_agent::ProgramPauseReason as Reason;
        if !self.runs_programs() {
            return Ok(());
        }
        let given = program_repo::for_session(&self.db.reader()?, session_id)?;
        for task in given.iter().filter(|task| {
            crate::agents::is_waited_for(task) && !task.is_running() && !self.programs.has(task.id)
        }) {
            let due = match task.pause.map(|pause| pause.reason) {
                Some(Reason::Question) => self.question_settled(task)?,
                _ => true,
            };
            if due {
                self.take_up(task).await?;
            }
        }
        Ok(())
    }

    /// Whether the session's root waits for agent programs a host's stop left
    /// paused, and a task its host's death interrupted would now be left to its
    /// person: down for too long, stopped too often in a row, or restored from a
    /// backup. It is then recorded as held, as such a task is.
    pub(super) fn holds_for_programs(
        &self,
        session_id: oath_core::ids::SessionId,
    ) -> RuntimeResult<bool> {
        use crate::interruption::{Continuation, latest_restore, of_programs, restored_before};
        use oath_store::EventStore as _;
        let Some(turn) = self.waiting_turn(session_id)? else {
            return Ok(false);
        };
        let waited = crate::messages::waited_for(&self.writer, &turn)?.programs;
        if waited.is_empty() {
            return Ok(false);
        }
        let given = program_repo::for_session(&self.db.reader()?, session_id)?;
        let stopped: Vec<&ProgramTask> = given
            .iter()
            .filter(|task| waited.contains(&task.id) && was_stopped(task))
            .collect();
        // One that never began waited for another to end, and stopped with it.
        let alive = given
            .iter()
            .filter(|task| was_stopped(task))
            .filter_map(|task| task.pause.map(|pause| pause.at))
            .max();
        let restored = match latest_restore(&self.events)? {
            None => None,
            restore => restored_before(
                &self
                    .events
                    .read(&oath_store::EventQuery::for_session(session_id))?,
                turn.id,
                restore,
            ),
        };
        for task in stopped {
            let stream = self.events.read(&oath_store::EventQuery::for_stream(
                oath_core::event::StreamRef::task(task.task_id),
            ))?;
            let mut stops = 0;
            let mut last = None;
            for event in stream.iter().rev() {
                match &event.payload {
                    DomainEvent::ProgramTaskPaused(paused)
                        if paused.pause.reason
                            == oath_core::program_agent::ProgramPauseReason::HostStopped =>
                    {
                        stops += 1;
                        last = last.or(Some(event.id));
                    }
                    DomainEvent::ProgramTaskPaused(_) => break,
                    _ => {}
                }
            }
            let (Some(last), Some(task_id)) = (last, turn.task_id) else {
                continue;
            };
            if let Continuation::Held {
                reason,
                down_seconds,
            } = of_programs(stops, alive, self.started_at, restored.is_some())
            {
                self.hold(
                    session_id,
                    oath_core::event::TaskContinuationHeld {
                        task_id,
                        turn_id: turn.id,
                        reason,
                        down_seconds,
                        in_a_row: stops,
                        backup_taken_at: restored.filter(|_| {
                            reason == oath_core::session::ContinuationHeldReason::Restored
                        }),
                    },
                    last,
                )?;
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// At host start: each agent program's task its predecessor left at work is
    /// paused where it was, as of when that host was last alive, or finished
    /// where it had given its report and been told nothing since. One with no
    /// conversation to take up is `LOST`, what it changed kept. One recorded
    /// and never begun waits to be, with the turn that delegated it. How long
    /// it worked before its host died counts against its time, as far as the
    /// host is known to have lived. Each change is caused by `cause`, the
    /// host's recovery. Returns how many it stopped.
    ///
    /// # Errors
    ///
    /// Returns [`RuntimeError::Store`] if the store fails.
    pub fn recover_programs(
        &self,
        cause: &oath_store::DeferredCause,
        alive: Option<oath_core::Timestamp>,
    ) -> RuntimeResult<usize> {
        use oath_core::program_agent::{ProgramPause, ProgramPauseReason, ProgramReport};
        let left = program_repo::unended(&self.db.reader()?)?;
        if self.workspaces.is_none() {
            return Ok(0);
        }
        let records = self.program_records()?;
        let mut stopped = 0;
        for task in left {
            // Its host stopped between ending its session and ending it.
            if self.session_is_over(task.session_id)? {
                stopped += usize::from(task.is_running());
                records.end(
                    &task,
                    Ending::plain(ProgramTaskEnding::Cancelled, "its session ended"),
                    cause.id()?,
                )?;
                continue;
            }
            if !task.is_running() {
                if task.started_at.is_none() && self.delegators_turn_is_over(&task)? {
                    records.end(
                        &task,
                        Ending::plain(
                            ProgramTaskEnding::Cancelled,
                            "its delegator's turn ended before it began",
                        ),
                        cause.id()?,
                    )?;
                }
                continue;
            }
            stopped += 1;
            let caused_by = cause.id()?;
            let used = ProgramReport::default();
            // One whose changes cannot be handed back was told to put them
            // right, so its report is not its result.
            let unmade = matches!(
                records.changes(&task),
                Err(oath_execution::isolation::WorkspaceError::Unpublishable { .. })
            );
            if let Some(report) = records.last_report(&task)?.filter(|_| !unmade) {
                records.end(
                    &task,
                    Ending {
                        report: Some(report),
                        note: None,
                        ..Ending::plain(ProgramTaskEnding::Finished, "")
                    },
                    caused_by,
                )?;
            } else if task.conversation_id.is_some() && self.keeps_conversations(&task)? {
                let pause = ProgramPause {
                    reason: ProgramPauseReason::HostStopped,
                    at: alive.unwrap_or_else(|| self.clock.now()),
                    until: None,
                    goes_on: None,
                };
                let worked = match alive {
                    Some(alive) => {
                        crate::program_time::worked_until(&self.db, &self.events, &task, alive)?
                    }
                    None => task.worked_ms,
                };
                records.paused(&task, pause, worked, &used, caused_by)?;
            } else {
                records.end(
                    &task,
                    Ending::plain(
                        ProgramTaskEnding::Lost,
                        "its host stopped before it had a conversation to take up",
                    ),
                    caused_by,
                )?;
            }
        }
        self.let_go_of_old_programs()?;
        Ok(stopped)
    }

    /// Whether the turn `task` was delegated in is over, and not to be gone on
    /// with as an interrupted one is.
    fn delegators_turn_is_over(&self, task: &ProgramTask) -> RuntimeResult<bool> {
        use oath_core::session::TurnStatus;
        let latest =
            oath_store::repository::session::list_turns(&self.db.reader()?, task.session_id)?
                .into_iter()
                .rfind(|turn| {
                    turn.agent_id.unwrap_or(turn.root_agent_id) == task.requested_by_agent_id
                });
        Ok(match latest.map(|turn| turn.status) {
            Some(TurnStatus::Running | TurnStatus::Waiting) => false,
            Some(TurnStatus::Failed) => self.interruption(task.session_id)?.is_none(),
            _ => true,
        })
    }

    /// Set to wait again each program whose person or delegator said it goes on
    /// by itself when its plan returns: at a daemon's start, which alone is
    /// there when that comes.
    ///
    /// # Errors
    ///
    /// Returns the store's error.
    pub async fn wait_for_plans(&self) -> RuntimeResult<()> {
        if !self.runs_programs() {
            return Ok(());
        }
        for task in program_repo::unended(&self.db.reader()?)? {
            if task.pause.is_some_and(goes_on_later)
                && !self.programs.has(task.id)
                && self.session_status(task.session_id)?
                    == oath_core::session::SessionStatus::Active
            {
                self.take_up(&task).await?;
            }
        }
        Ok(())
    }

    /// The session goes on after a pause, and its programs with it, whether or
    /// not a turn waits for them: each that was stopped with it, or was given its
    /// task as it stopped and never began, and each that waits for its plan.
    ///
    /// # Errors
    ///
    /// Returns the store's error.
    pub(super) async fn resume_programs(
        &self,
        session_id: oath_core::ids::SessionId,
    ) -> RuntimeResult<()> {
        use oath_core::program_agent::ProgramPauseReason as Reason;
        if !self.runs_programs() {
            return Ok(());
        }
        for task in program_repo::for_session(&self.db.reader()?, session_id)? {
            let due = task.ended_at.is_none()
                && !self.programs.has(task.id)
                && match task.pause {
                    Some(pause) => pause.reason == Reason::SessionPaused || goes_on_later(pause),
                    None => task.started_at.is_none(),
                };
            if due {
                self.take_up(&task).await?;
            }
        }
        Ok(())
    }

    /// Let go of the view and the conversation of each ended task nothing goes
    /// on from any more: those of a reader or a verifier at once but for its
    /// conversation, and otherwise once their program's `keep_days` are past, or
    /// what it changed was published or refused and its session has since had a
    /// whole turn that did not go on with it, or its session ended. What it changed stays, as its
    /// change set.
    pub(super) fn let_go_of_old_programs(&self) -> RuntimeResult<()> {
        use oath_core::session::TurnStatus;
        use oath_core::workspace::ChangeSetStatus;
        let Ok(records) = self.program_records() else {
            return Ok(());
        };
        let Some(folder) = self.program_folder() else {
            return Ok(());
        };
        let reader = self.db.reader()?;
        let now = self.clock.now();
        // A folder for each task that others may go on from, by its identity.
        let kept = std::fs::read_dir(&folder)
            .into_iter()
            .flatten()
            .flatten()
            .filter_map(|entry| entry.file_name().to_str()?.parse::<ProgramTaskId>().ok());
        for first in kept {
            // What a deleted session's left, or a restored store never had.
            let Some(mut task) = program_repo::get(&reader, first)? else {
                let _ = oath_execution::isolation::remove_whole(&folder.join(first.to_string()));
                continue;
            };
            while let Some(next) = program_repo::continued_by(&reader, task.id)? {
                task = next;
            }
            let Some(ended) = task.ended_at else {
                continue;
            };
            let days = extension_repo::get_program_agent(&reader, task.integration_id)?
                .map_or(crate::program_tasks::KEPT_DAYS, |agent| {
                    agent.config.keep_days
                });
            let past = now.saturating_duration_since(ended)
                >= std::time::Duration::from_secs(u64::from(days) * 24 * 60 * 60);
            let settled = || -> RuntimeResult<bool> {
                let Some(view) = task.workspace_id else {
                    return Ok(false);
                };
                let made = oath_store::repository::changeset::list_for_source(&reader, view)?;
                if made.is_empty()
                    || made.iter().any(|changeset| {
                        !matches!(
                            changeset.status,
                            ChangeSetStatus::Published | ChangeSetStatus::Rejected
                        )
                    })
                {
                    return Ok(false);
                }
                Ok(
                    oath_store::repository::session::list_turns(&reader, task.session_id)?
                        .iter()
                        .any(|turn| {
                            turn.agent_id.unwrap_or(turn.root_agent_id)
                                == task.requested_by_agent_id
                                && turn.started_at > ended
                                && !matches!(turn.status, TurnStatus::Running | TurnStatus::Waiting)
                        }),
                )
            };
            if past || self.session_is_over(task.session_id)? || settled()? {
                records.discard_view(&task, "nothing goes on from its program's task", None);
                self.forget_conversation(&task)?;
            }
        }
        Ok(())
    }

    /// Whether the conversation of `task`'s program is kept, to be taken up again.
    fn keeps_conversations(&self, task: &ProgramTask) -> RuntimeResult<bool> {
        Ok(
            extension_repo::get_program_agent(&self.db.reader()?, task.integration_id)?
                .is_some_and(|agent| known::Conversations::of(&agent.config).is_some()),
        )
    }

    /// Whether the session has ended, so that nothing works for it any more.
    fn session_is_over(&self, session_id: oath_core::ids::SessionId) -> RuntimeResult<bool> {
        use oath_core::session::SessionStatus;
        Ok(!matches!(
            self.session_status(session_id)?,
            SessionStatus::Created | SessionStatus::Active | SessionStatus::Paused
        ))
    }

    /// Whether what `task`'s program asked, paused for its answer, was answered
    /// or will not be.
    fn question_settled(&self, task: &ProgramTask) -> RuntimeResult<bool> {
        if !self.program_records()?.unsaid(task)?.is_empty() {
            return Ok(true);
        }
        let thread = agent_message::with_program_task(&self.db.reader()?, task.id)?;
        let mut open = thread.iter().filter(|m| {
            m.from_agent_id.is_none()
                && m.r#type == MessageType::Question
                && !thread
                    .iter()
                    .any(|a| a.in_reply_to == Some(m.id) && a.read_at.is_some())
        });
        // Settled once any is: what is still open is asked again if it matters.
        let Some(first) = open.next() else {
            return Ok(true);
        };
        for question in std::iter::once(first).chain(open) {
            if thread.iter().any(|a| a.in_reply_to == Some(question.id))
                || !crate::messages::program_question_open(&self.writer, task, question.id)?
            {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// End each program at work for a turn of the session's that has ended
    /// since it was set to work: a turn that ends takes what works for it with
    /// it. One paused is left, for its person or a later turn to go on with.
    pub(super) async fn end_programs_of_ended_turns(
        &self,
        session_id: oath_core::ids::SessionId,
    ) -> RuntimeResult<()> {
        for task in program_repo::for_session(&self.db.reader()?, session_id)? {
            let at_work = task.ended_at.is_none() && task.pause.is_none();
            let Some(since) = self.programs.since(task.id).filter(|_| at_work) else {
                continue;
            };
            let ended =
                oath_store::repository::session::list_turns(&self.db.reader()?, session_id)?
                    .into_iter()
                    .rfind(|turn| {
                        turn.agent_id.unwrap_or(turn.root_agent_id) == task.requested_by_agent_id
                    })
                    .and_then(|turn| turn.completed_at)
                    .is_some_and(|ended| ended >= since);
            if ended {
                self.end_program(&task, "its delegator's turn ended")
                    .await?;
            }
        }
        Ok(())
    }

    /// End each of the session's programs its turn goes on waiting for, its turn
    /// cancelled: at work, or stopped for something that is over by itself. One
    /// that waits for a decision goes on waiting for it.
    pub(super) async fn stop_programs_at_work(
        &self,
        session_id: oath_core::ids::SessionId,
        why: &str,
    ) -> RuntimeResult<()> {
        for task in program_repo::for_session(&self.db.reader()?, session_id)? {
            if crate::agents::is_waited_for(&task)
                && let Err(error) = self.end_program(&task, why).await
            {
                tracing::warn!(%error, task = %task.id, "a program did not stop with its turn");
            }
        }
        Ok(())
    }

    /// End every task the session gave an agent program, and let go of what was
    /// kept to go on from: nothing of an ended session does.
    pub(super) async fn end_programs_of(
        &self,
        session_id: oath_core::ids::SessionId,
        why: &str,
    ) -> RuntimeResult<()> {
        let given = program_repo::for_session(&self.db.reader()?, session_id)?;
        // One that will not stop keeps nothing else of the session: what is
        // left of it is ended when it does, or by the next host's start.
        for task in given.iter().filter(|task| task.ended_at.is_none()) {
            if let Err(error) = self.end_program(task, why).await {
                tracing::warn!(%error, task = %task.id, "a program did not stop with its session");
            }
        }
        if given.is_empty() || self.workspaces.is_none() {
            return Ok(());
        }
        let records = self.program_records()?;
        for task in &given {
            records.discard_view(task, why, None);
            self.forget_conversation(task)?;
        }
        Ok(())
    }

    /// Remove the folder `task`'s conversation is kept in, if it is there.
    fn forget_conversation(&self, task: &ProgramTask) -> RuntimeResult<()> {
        let Some(folder) = self.program_folder() else {
            return Ok(());
        };
        let (first, _) = chain(&self.db, task)?;
        if let Err(error) = oath_execution::isolation::remove_whole(&folder.join(first.to_string()))
        {
            tracing::warn!(%error, task = %task.id, "a program's conversation could not be removed");
        }
        Ok(())
    }

    /// Stop each of the session's programs where it is, its session paused.
    pub(super) fn pause_programs(&self, session_id: oath_core::ids::SessionId) {
        self.programs.tell_of(session_id, || {
            Told::Pause(oath_core::program_agent::ProgramPauseReason::SessionPaused)
        });
    }
}

/// Whether a host's stop left `task` where it is.
fn was_stopped(task: &ProgramTask) -> bool {
    task.ended_at.is_none()
        && task.pause.is_some_and(|pause| {
            pause.reason == oath_core::program_agent::ProgramPauseReason::HostStopped
        })
}

/// What an agent tells a program, checked.
#[derive(Debug, Clone)]
pub(crate) struct ProgramWords {
    /// The task it is at work on.
    pub(crate) given: ProgramTask,
    kind: MessageType,
    body: String,
    /// The question it answers.
    asked: Option<AgentMessageId>,
}

/// Where what a program was told is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum Reached {
    /// It has it, as it works.
    Now,
    /// It was taken up again, with it.
    TakenUp,
    /// It has it when it next listens, or starts.
    Later,
    /// It ended before it could be told.
    Ended,
}

impl Reached {
    /// Said to whoever told it.
    #[must_use]
    pub const fn words(self) -> &'static str {
        match self {
            Self::Now => "it has it, and goes on",
            Self::TakenUp => "it was paused, and is taken up again with it",
            Self::Later => "it has it as soon as it starts or listens again",
            Self::Ended => {
                "it had ended by then; to have something put right, delegate again with `continues`"
            }
        }
    }
}

/// What a program's task goes on with.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Deserialize)]
#[serde(default)]
pub struct GoingOn {
    /// How much longer it may work, in milliseconds.
    pub more_time_ms: Option<u64>,
    /// How many more tokens it may use.
    pub more_tokens: Option<u64>,
    /// How much more of its plan's window, in percent of it.
    pub more_plan_percent: Option<u32>,
    /// How many more tokens past its plan.
    pub more_past_plan_tokens: Option<u64>,
    /// How much more it may cost, by its own count of money.
    pub more_cost: Option<oath_core::program_agent::ProgramCost>,
    /// Another model, by the program's name for it.
    pub model: Option<String>,
    /// Another effort.
    pub effort: Option<String>,
    /// Whether it goes on by itself when its plan returns, rather than now.
    pub when_plan_returns: bool,
    /// What it is told.
    pub say: Option<String>,
}

impl GoingOn {
    /// What a task limited to `now` may use with this, each no more at a time
    /// than its person's `config` lets one task use, unless it is they who go
    /// `beyond` it.
    fn of(
        &self,
        now: ProgramLimits,
        config: &oath_core::program_agent::ProgramAgentConfig,
        beyond: bool,
    ) -> Result<ProgramLimits, CapabilityError> {
        let most = crate::program_tasks::most_of(config);
        let mut limits = now;
        if let Some(more) = self.more_time_ms {
            if more == 0 {
                return Err(cannot("`more_time_ms` is more than none".to_owned()));
            }
            let more = if beyond {
                more
            } else {
                more.min(most.wall_time_ms)
            };
            limits.wall_time_ms = now.wall_time_ms.saturating_add(more);
        }
        let add = |held: Option<u64>, more: Option<u64>, most: Option<u64>, what: &str| {
            let (Some(held), Some(more)) = (held, more) else {
                return Ok(held);
            };
            let sum = held.saturating_add(more);
            match most {
                Some(most) if sum > most && !beyond => Err(cannot(format!(
                    "its person's configuration lets one task use {most} {what}, and this one may \
                     use {held} already: only they can let it use more"
                ))),
                _ => Ok(Some(sum)),
            }
        };
        limits.tokens = add(now.tokens, self.more_tokens, most.tokens, "tokens")?;
        if let (Some(held), Some(more)) = (now.cost, self.more_cost) {
            if more.currency != held.currency {
                return Err(cannot(format!("its cost is limited in {}", held.currency)));
            }
            let sum = oath_core::program_agent::ProgramCost {
                micros: held.micros.saturating_add(more.micros),
                ..held
            };
            if let Some(most) = most.cost.filter(|most| sum.micros > most.micros && !beyond) {
                return Err(cannot(format!(
                    "its person's configuration lets one task cost {most}, and this one may cost \
                     {held} already: only they can let it cost more"
                )));
            }
            limits.cost = Some(sum);
        }
        limits.plan_percent = add(
            now.plan_percent.map(u64::from),
            self.more_plan_percent.map(u64::from),
            most.plan_percent.map(u64::from),
            "percent of a window of its plan",
        )?
        .and_then(|percent| u32::try_from(percent.min(100)).ok());
        limits.past_plan_tokens = add(
            now.past_plan_tokens,
            self.more_past_plan_tokens,
            most.past_plan_tokens,
            "tokens past its plan",
        )?;
        limits
            .validate()
            .map_err(|error| cannot(error.to_string()))?;
        Ok(limits)
    }
}

/// A refusal said to a person.
fn said(error: CapabilityError) -> RuntimeError {
    match error {
        CapabilityError::InvalidArguments { detail } => RuntimeError::Refused(detail),
        CapabilityError::Storage(error) => RuntimeError::Store(error),
        other => RuntimeError::Refused(other.to_string()),
    }
}

/// Where a program's paused `task` stands, said to its person, and what they
/// may do.
#[must_use]
pub fn persons_paused_words(
    task: &ProgramTask,
    pause: &oath_core::program_agent::ProgramPause,
) -> String {
    use oath_core::program_agent::ProgramPauseReason as Reason;
    let id = task.id;
    match pause.reason {
        Reason::PlanSpent => match pause.until {
            Some(until) if goes_on_later(*pause) => format!(
                "Its plan has nothing left; it goes on by itself at {}. To have it go on now: \
                 `oath agents resume {id} --model <another>`.",
                until.to_rfc3339()
            ),
            Some(until) => format!(
                "Its plan has nothing left until {}. To have it go on by itself then: `oath \
                 agents resume {id} --when-plan-returns`; now: `oath agents resume {id} --model \
                 <another>`.",
                until.to_rfc3339()
            ),
            None => {
                format!("Its plan has nothing left. When it does again: `oath agents resume {id}`.")
            }
        },
        Reason::OutOfTime => format!(
            "It has used its time. To give it more: `oath agents resume {id} --minutes <n>`."
        ),
        Reason::BudgetSpent => format!(
            "It has used what its task may. To give it more: `oath agents resume {id} --tokens \
             <n>`, `--plan-percent <n>` or `--past-plan-tokens <n>`."
        ),
        Reason::Question => format!(
            "It waits for an answer to its question. To answer it: `oath agents tell {id} \
             \"...\"`."
        ),
        Reason::HostStopped => {
            format!("Its host stopped as it worked. To have it go on: `oath agents resume {id}`.")
        }
        Reason::SessionPaused => "Its session is paused, and it goes on when that does.".to_owned(),
    }
}

fn cannot(detail: String) -> CapabilityError {
    CapabilityError::InvalidArguments { detail }
}

/// How long whoever tells a program something waits to hear that it has it.
/// **Provisional**: it is told within a turn in a moment, and between two in the
/// few seconds its plan is looked at.
const DELIVERY: std::time::Duration = std::time::Duration::from_secs(30);

/// How long a program is given to stop before whoever stopped it is told that
/// it has not. **Provisional**: letting it save, its last look at its plan and
/// reading its changes take some fifteen seconds at most.
pub(super) const STOPPING: std::time::Duration = std::time::Duration::from_secs(60);

/// Where programs' tasks keep what outlives a run, below the state directory:
/// a folder for each and those that continue it, its conversation, its
/// commands' `/tmp`, and what its programs were last seen to offer.
pub(crate) const PROGRAM_TASKS: &str = "program-tasks";

/// Where in its folder a task's conversation is kept.
const CONVERSATION: &str = "talk";

/// The most of files and artifacts shown to a program with its task, in bytes.
/// **Provisional**: a few pictures and a document; past it each is named, and
/// read where it is.
const MAX_SHOWN_BYTES: u64 = 16 * 1024 * 1024;

pub(crate) fn offers_file(folder: &std::path::Path, name: &str) -> PathBuf {
    folder.join(format!("{name}.offers.json"))
}

/// What this host could not do for a program, said to whoever asked.
fn of_the_host(error: std::io::Error) -> RuntimeError {
    RuntimeError::Refused(format!("this host could not make it ready: {error}"))
}

/// A folder of this host's own, made private where it is not there.
pub(crate) fn private_folder(path: &std::path::Path) -> std::io::Result<()> {
    use std::os::unix::fs::DirBuilderExt as _;
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(path)
}

/// The first task of the chain `given` goes on from, and the conversation they
/// are held in, if one was opened.
fn chain(
    db: &oath_store::Database,
    given: &ProgramTask,
) -> RuntimeResult<(oath_core::ids::ProgramTaskId, Option<String>)> {
    let reader = db.reader()?;
    let mut conversation = given.conversation_id.clone();
    let mut first = given.id;
    let mut earlier = given.continues;
    while let Some(id) = earlier {
        let task = oath_store::repository::program_task::get(&reader, id)?.ok_or_else(|| {
            RuntimeError::NotFound(format!("the task {id} that {} goes on from", given.id))
        })?;
        conversation = conversation.or(task.conversation_id);
        first = task.id;
        earlier = task.continues;
    }
    Ok((first, conversation))
}

/// `content` as a block of a prompt: a picture as one, a document as a file,
/// and words as a file where `words` says to show them.
fn shown(uri: &str, content: &[u8], words: bool) -> Option<Block> {
    if let Some(media_type) = oath_core::image::sniff(content) {
        return Some(Block::image(uri, media_type, content));
    }
    if content.starts_with(b"%PDF-") {
        return Some(Block::file(uri, "application/pdf", content));
    }
    (words && std::str::from_utf8(content).is_ok()).then(|| Block::file(uri, "text/plain", content))
}

/// What a program's first words are put together from, beside its contract.
struct Beside<'a> {
    /// The view it works in.
    view: &'a std::path::Path,
    /// What looks like it holds a secret, and is not shown.
    secrets: &'a oath_execution::secret_paths::SecretRules,
    /// The skills it is told in words: none for one that finds them itself.
    skills: &'a [crate::extensions::ActiveSkill],
    /// Whether what is classed to stay here may be shown to it.
    keeps_private: bool,
}

/// The files of `skills`, each below a folder a known program finds skills in:
/// words alone, since what one of them runs is run apart from the program, where
/// the skill's own folder is shown.
fn skill_files(skills: &[crate::extensions::ActiveSkill]) -> Vec<(String, Vec<u8>)> {
    skills
        .iter()
        .flat_map(|skill| {
            skill
                .package
                .files
                .iter()
                .filter(|(_, file)| file.mode & 0o111 == 0)
                .map(|(path, file)| (format!("skills/{}/{path}", skill.name), file.bytes.clone()))
        })
        .collect()
}

/// A wire word for a closed value.
fn word<T: serde::Serialize>(value: &T) -> String {
    serde_json::to_value(value)
        .ok()
        .and_then(|v| v.as_str().map(str::to_lowercase))
        .unwrap_or_default()
}

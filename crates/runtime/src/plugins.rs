//! Runtime plugins, run.
//!
//! Only the daemon runs plugins: it builds a [`PluginHost`] when it opens,
//! starts every plugin that takes part when it begins serving, and asks the
//! host to [`PluginHost::reconcile`] a plugin a person enables or disables,
//! which acts at once. An embedded command builds none.
//!
//! A plugin's start is one run, a [`PluginInstance`]: its package read back
//! from its installed copy at its installed digest, a grant minted to the
//! run under the rule its enabling created, and its process launched in a
//! sandbox of its own with no network, no workspace and its package read-only.
//! The run is recorded `STARTING` with `extension.plugin.started` in the commit
//! that registers its process and issues its grant, and `RUNNING`, naming the
//! interfaces agreed, once `initialize` agrees them.
//!
//! A crash, a hang past a deadline and a malformed answer are failures: the run
//! is marked `UNHEALTHY`, its process stopped, and a new one launched for the
//! same run after a delay that grows with each failure in a row. A plugin that
//! says it is unwell is marked `UNHEALTHY` and kept running, and marked
//! `RUNNING` when it says it is well. Nothing a plugin does reaches a commit or
//! a turn: the host's records of it are the only writes its failures cause. A
//! plugin that agrees no interface, or whose sandbox cannot be built, does not
//! recover by waiting, and its run is stopped with the failure.
//!
//! A stop asks the plugin to `shutdown`, closes its input, stops its process
//! if it has not exited after a grace, and records `extension.plugin.stopped`
//! with the run's grants revoked in the same commit. A host that died with a
//! run live leaves it to [`recover_plugins`].

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use oath_core::capability::{
    CapabilityGrant, DelegationPolicy, GrantIssuer, GrantLifetime, GrantStatus, GrantSubject,
    PolicySubject, PolicyTarget, ResourceScope,
};
use oath_core::event::{
    CapabilityGrantRevoked, DomainEvent, ExtensionPluginHealthChanged, ExtensionPluginStopped,
    NewEvent, StreamRef,
};
use oath_core::extension::{Extension, ExtensionClass};
use oath_core::ids::{ExtensionId, PluginInstanceId};
use oath_core::plugin::{ExportVisibility, PluginInstance, PluginInstanceStatus};
use oath_core::process::CommandLine;
use oath_core::time::Clock;
use oath_execution::background::{ChannelControl, Ending};
use oath_execution::python::provision::{ManagedPython, Runtime};
use oath_execution::python::skill_env::SkillEnvironments;
use oath_execution::sandbox::ExtensionMount;
use oath_execution::supervisor::{
    PLUGIN_ENVIRONMENT_TARGET, PLUGIN_PACKAGE_TARGET, PluginLaunch, PluginRun,
};
use oath_execution::{CapabilityError, PolicyVerdict, ProcessSupervisor, evaluate};
use oath_extensions::enablement::{history_read, plugin_rules};
use oath_extensions::mcp::stdio::StdioTransport;
use oath_extensions::plugin::{Launch, Plugin};
use oath_extensions::plugin_rpc::{Deadlines, PluginClient, PluginError};
use oath_store::repository::{
    extension as extension_repo, grant as grant_repo, plugin as plugin_repo, policy as policy_repo,
};
use oath_store::{Database, DeferredCause, EventWriter, StateMutation};

use crate::error::RuntimeResult;
use crate::plugin_delivery::{Deliverer, Delivery, DeliveryPacing, Tick};

/// How a plugin host paces a run.
///
/// Every number here is **provisional**, and each says why it was chosen.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Pacing {
    /// How often a running plugin is asked whether it is well: thirty
    /// seconds finds a hang well within a delivery's patience, and costs a
    /// well plugin one short answer a minute or two.
    pub health_interval: Duration,
    /// The delay before the first relaunch after a failure: a second, so a
    /// plugin that failed once is back almost at once.
    pub first_delay: Duration,
    /// The longest delay between relaunches: five minutes, so a plugin that
    /// fails at every start costs a process a few minutes rather than a
    /// loop, and one that recovers is back within them.
    pub max_delay: Duration,
    /// How long a run must stay up before its failures stop counting as a
    /// run of them: a minute, past any start-up that fails.
    pub steady_after: Duration,
    /// How long a plugin asked to stop has to exit before its process is
    /// stopped: five seconds, as long as a `shutdown` answer may take.
    pub exit_grace: Duration,
    /// How long it has to answer each request: the client's own
    /// provisional deadlines ([`oath_extensions::plugin_rpc`]).
    pub deadlines: Deadlines,
    /// How its telemetry is delivered.
    pub delivery: DeliveryPacing,
}

impl Default for Pacing {
    fn default() -> Self {
        Self {
            health_interval: Duration::from_secs(30),
            first_delay: Duration::from_secs(1),
            max_delay: Duration::from_secs(300),
            steady_after: Duration::from_secs(60),
            exit_grace: Duration::from_secs(5),
            deadlines: Deadlines::default(),
            delivery: DeliveryPacing::default(),
        }
    }
}

/// The longest failure kept on a run's record. **Provisional**: a sentence
/// in the host's words, as a plugin's own detail is cut.
pub const MAX_FAILURE_CHARS: usize = 500;

/// The plugins a daemon runs.
#[derive(Debug)]
pub struct PluginHost {
    db: Arc<Database>,
    writer: Arc<EventWriter>,
    clock: Arc<dyn Clock>,
    supervisor: Arc<ProcessSupervisor>,
    data_dir: PathBuf,
    pacing: Pacing,
    delivery: Option<Delivery>,
    runs: tokio::sync::Mutex<HashMap<ExtensionId, Running>>,
    /// Set once the host stops, under the `runs` lock: no run starts after,
    /// so none outlives the host that started it unstopped.
    stopping: std::sync::atomic::AtomicBool,
}

/// A run the host is supervising.
#[derive(Debug)]
struct Running {
    stop: tokio::sync::watch::Sender<Option<String>>,
    task: tokio::task::JoinHandle<()>,
}

/// What a plugin is launched from, read once per run.
#[derive(Debug, Clone)]
struct Prepared {
    extension: Extension,
    manifest: Plugin,
    command: CommandLine,
    package: ExtensionMount,
    environment: Option<ExtensionMount>,
    python_runtime: Option<PathBuf>,
}

/// What makes a running process's run `UNHEALTHY` without failing it: the
/// plugin's own word, its destination refusing sends, or no rule letting it
/// read the trace. Any one does; it is `RUNNING` again once none does.
#[derive(Debug, Default)]
struct Ailments {
    plugin: bool,
    destination: bool,
    withheld: bool,
}

impl Ailments {
    fn any(&self) -> bool {
        self.plugin || self.destination || self.withheld
    }
}

/// How one launched process of a run went.
enum Outcome {
    /// A stop was asked for, and done.
    Stopped,
    /// It failed, and the run tries again after a delay.
    Failed(String),
    /// It failed in a way waiting does not mend: the run stops.
    Fatal(String),
}

impl PluginHost {
    /// A host running plugins through `supervisor`, from the packages
    /// installed under `data_dir`, delivering their telemetry with
    /// `delivery`, or none.
    #[must_use]
    pub fn new(
        db: Arc<Database>,
        writer: Arc<EventWriter>,
        clock: Arc<dyn Clock>,
        supervisor: Arc<ProcessSupervisor>,
        data_dir: PathBuf,
        delivery: Option<Delivery>,
    ) -> Arc<Self> {
        Self::with_pacing(
            db,
            writer,
            clock,
            supervisor,
            data_dir,
            delivery,
            Pacing::default(),
        )
    }

    /// As [`Self::new`], paced by `pacing`.
    #[must_use]
    pub fn with_pacing(
        db: Arc<Database>,
        writer: Arc<EventWriter>,
        clock: Arc<dyn Clock>,
        supervisor: Arc<ProcessSupervisor>,
        data_dir: PathBuf,
        delivery: Option<Delivery>,
        pacing: Pacing,
    ) -> Arc<Self> {
        Arc::new(Self {
            db,
            writer,
            clock,
            supervisor,
            data_dir,
            pacing,
            delivery,
            runs: tokio::sync::Mutex::new(HashMap::new()),
            stopping: std::sync::atomic::AtomicBool::new(false),
        })
    }

    /// Start every plugin that takes part. Returns the plugins started.
    ///
    /// # Errors
    ///
    /// Returns the store's error if the extensions cannot be read.
    pub async fn start_enabled(self: &Arc<Self>) -> RuntimeResult<Vec<ExtensionId>> {
        let mut started = Vec::new();
        for record in extension_repo::list(&self.db.reader()?)? {
            if record.identity.class == ExtensionClass::RuntimePlugin
                && record.takes_part()
                && self.reconcile(record.id).await?
            {
                started.push(record.id);
            }
        }
        Ok(started)
    }

    /// Bring `extension_id`'s run into line with its record, now: a run that
    /// takes part is started, again if it was running, so a new grant is
    /// minted under the rule its enabling just created; one that does not is
    /// stopped. Returns whether a run is now live.
    ///
    /// # Errors
    ///
    /// Returns the store's error if its record or its rules cannot be read.
    pub async fn reconcile(self: &Arc<Self>, extension_id: ExtensionId) -> RuntimeResult<bool> {
        let mut runs = self.runs.lock().await;
        if self.stopping.load(std::sync::atomic::Ordering::SeqCst) {
            return Ok(false);
        }
        let record = extension_repo::get(&self.db.reader()?, extension_id)?;
        let takes_part = record
            .as_ref()
            .is_some_and(|r| r.identity.class == ExtensionClass::RuntimePlugin && r.takes_part());
        if let Some(running) = runs.remove(&extension_id) {
            let reason = if takes_part {
                "the plugin was enabled again"
            } else {
                "the plugin was disabled"
            };
            stop(running, reason).await;
        }
        let Some(record) = record.filter(|_| takes_part) else {
            return Ok(false);
        };
        match self.launch(record)? {
            Some(running) => {
                runs.insert(extension_id, running);
                Ok(true)
            }
            None => Ok(false),
        }
    }

    /// Stop every run, as its host stops, and start none after. Returns
    /// once each is recorded.
    pub async fn stop_all(&self) {
        let runs: Vec<Running> = {
            let mut held = self.runs.lock().await;
            self.stopping
                .store(true, std::sync::atomic::Ordering::SeqCst);
            held.drain().map(|(_, r)| r).collect()
        };
        for running in runs {
            stop(running, "its host stopped").await;
        }
    }

    /// The plugins with a live run, for a test or an inspection.
    pub async fn running(&self) -> Vec<ExtensionId> {
        let mut runs = self.runs.lock().await;
        runs.retain(|_, running| !running.task.is_finished());
        runs.keys().copied().collect()
    }

    /// Read `record`'s package, mint its run's grant and start supervising
    /// the run, or say in the log why it cannot run.
    fn launch(self: &Arc<Self>, record: Extension) -> RuntimeResult<Option<Running>> {
        let name = record.identity.qualified();
        let prepared = match self.prepare(record) {
            Ok(prepared) => prepared,
            Err(reason) => {
                tracing::warn!(plugin = %name, %reason, "an enabled plugin cannot run");
                return Ok(None);
            }
        };
        let instance = PluginInstance {
            id: self.writer.ids().next(),
            extension_id: prepared.extension.id,
            identity: prepared.manifest.identity.clone(),
            interfaces: Vec::new(),
            status: PluginInstanceStatus::Starting,
            process_id: None,
            started_at: self.clock.now(),
            ended_at: None,
            failure: None,
        };
        let Some(grant) = self.mint(&prepared.extension, instance.id)? else {
            tracing::warn!(plugin = %name,
                "no rule lets the plugin read its trace, so it does not run");
            return Ok(None);
        };
        let (stop_tx, stop_rx) = tokio::sync::watch::channel(None);
        let host = Arc::clone(self);
        let task =
            tokio::spawn(async move { host.supervise(prepared, instance, grant, stop_rx).await });
        Ok(Some(Running {
            stop: stop_tx,
            task,
        }))
    }

    /// What `record` runs: its installed copy, read back at its installed
    /// identity, and its launch within the sandbox.
    fn prepare(&self, extension: Extension) -> Result<Prepared, String> {
        let installed = extension
            .installed_identity
            .clone()
            .ok_or("it is not installed")?;
        let package_dir = oath_extensions::install::package_dir(&self.data_dir, &installed.digest);
        let package = oath_execution::package::read_package(
            &package_dir,
            oath_execution::package::PackageLimits::default(),
        )
        .map_err(|_| "its installed copy cannot be read".to_owned())?;
        let manifest =
            oath_extensions::plugin::read(&installed.name, &package, &installed.publisher)
                .map_err(|refusal| format!("its installed copy is refused: {refusal}"))?;
        // What runs is what was installed and enabled.
        if manifest.identity != installed {
            return Err("its installed copy does not read back as installed".into());
        }
        let package = ExtensionMount::package(PLUGIN_PACKAGE_TARGET, &package_dir);
        let (command, environment, python_runtime) = match &manifest.launch {
            Launch::Program { path, args } => (
                CommandLine {
                    program: format!("{PLUGIN_PACKAGE_TARGET}/{path}"),
                    args: args.clone(),
                },
                None,
                None,
            ),
            Launch::Python { module } => {
                // Each made again first, whole, when found linked to
                // `uv`'s cache; one that cannot be is not given.
                let runtime = ManagedPython::new(&self.data_dir)
                    .installed_own()
                    .map_err(|e| {
                        format!("the managed Python runtime could not be made again: {e}")
                    })?
                    .ok_or("the managed Python runtime is not installed")?;
                let digest = manifest
                    .environment_digest
                    .as_ref()
                    .ok_or("a Python plugin names no environment")?;
                let environment = SkillEnvironments::new(&self.data_dir)
                    .installed_own(digest)
                    .map_err(|e| format!("its environment could not be made again: {e}"))?
                    .ok_or("its environment is not installed")?;
                (
                    CommandLine {
                        program: format!("{PLUGIN_ENVIRONMENT_TARGET}/bin/python"),
                        args: Runtime::plugin_arguments(PLUGIN_PACKAGE_TARGET, module),
                    },
                    Some(ExtensionMount::environment(
                        PLUGIN_ENVIRONMENT_TARGET,
                        &environment.dir,
                    )),
                    Some(runtime.dir),
                )
            }
        };
        Ok(Prepared {
            extension,
            manifest,
            command,
            package,
            environment,
            python_runtime,
        })
    }

    /// The grant a run of `extension` holds to read its trace, minted under
    /// the rule its enabling created, or `None` when current policy does not
    /// allow it.
    fn mint(
        &self,
        extension: &Extension,
        instance_id: PluginInstanceId,
    ) -> RuntimeResult<Option<CapabilityGrant>> {
        // Its enabling's rule names the visibility the person chose; a
        // second enabling replaced the first's.
        let Some(scope) = plugin_rules(&self.db, extension.id)?
            .into_iter()
            .next_back()
            .and_then(|rule| match rule.matcher {
                oath_core::capability::PolicyMatcher::Capability {
                    resource: oath_core::capability::ResourceMatch::Scope { resource_scope },
                    ..
                } => Some(resource_scope),
                _ => None,
            })
        else {
            return Ok(None);
        };
        let Some((rule_id, constraints)) = allowed(&self.db, &scope)? else {
            return Ok(None);
        };
        Ok(Some(CapabilityGrant {
            id: self.writer.ids().next(),
            principal_id: oath_core::principal::LOCAL_USER,
            subject: GrantSubject::PluginInstance(instance_id),
            capability: history_read(),
            resource_scope: scope,
            constraints,
            issued_by: GrantIssuer::Policy { rule_id },
            reason: "minted at the plugin's start under the rule its enabling created".into(),
            parent_grant_id: None,
            lifetime: GrantLifetime::PersistentPolicyDerived,
            delegation_policy: DelegationPolicy::default(),
            created_at: self.clock.now(),
            expires_at: None,
            consumed_at: None,
            held_for_operation_id: None,
            status: GrantStatus::Active,
        }))
    }

    /// Supervise one run until it is stopped or cannot recover.
    async fn supervise(
        self: Arc<Self>,
        prepared: Prepared,
        mut instance: PluginInstance,
        grant: CapabilityGrant,
        mut stop_rx: tokio::sync::watch::Receiver<Option<String>>,
    ) {
        let name = prepared.manifest.identity.qualified();
        let mut first = Some(grant);
        let mut delay = self.pacing.first_delay;
        loop {
            let run = match first.take() {
                Some(grant) => PluginRun::New {
                    instance: instance.clone(),
                    grant: Box::new(grant),
                },
                None => PluginRun::Relaunch(instance.clone()),
            };
            let new = matches!(run, PluginRun::New { .. });
            let launched = self
                .supervisor
                .start_plugin(PluginLaunch {
                    run,
                    command: prepared.command.clone(),
                    cwd: PLUGIN_PACKAGE_TARGET.to_owned(),
                    package: prepared.package.clone(),
                    environment: prepared.environment.clone(),
                    python_runtime: prepared.python_runtime.clone(),
                })
                .await;
            let began = Instant::now();
            let outcome = match launched {
                // A new run refused before its commit has no run to mark; a
                // refused sandbox is recorded as `sandbox.denied` on the
                // extension's stream by the supervisor, a store's refusal
                // nowhere.
                Err(
                    error @ (CapabilityError::SandboxDenied { .. } | CapabilityError::Storage(_)),
                ) if new => {
                    tracing::warn!(plugin = %name, %error, "a plugin could not be launched");
                    return;
                }
                Err(CapabilityError::SandboxDenied { .. }) => {
                    Outcome::Fatal("the host cannot build its sandbox".into())
                }
                Err(error) => Outcome::Failed(format!("it could not be launched: {error}")),
                Ok(channelled) => {
                    instance.process_id = Some(channelled.process_id);
                    self.serve(&prepared, &mut instance, channelled, &mut stop_rx)
                        .await
                }
            };
            match outcome {
                Outcome::Stopped => return,
                Outcome::Fatal(failure) => {
                    let reason = stop_reason(&stop_rx).unwrap_or_else(|| failure.clone());
                    self.record_stopped(&mut instance, &reason, Some(failure), None);
                    return;
                }
                Outcome::Failed(failure) => {
                    if began.elapsed() >= self.pacing.steady_after {
                        delay = self.pacing.first_delay;
                    }
                    if instance.status != PluginInstanceStatus::Unhealthy
                        || instance.failure.as_deref() != Some(cut(&failure).as_str())
                    {
                        instance.status = PluginInstanceStatus::Unhealthy;
                        instance.failure = Some(cut(&failure));
                        self.record_health(&instance, &failure);
                    }
                    tokio::select! {
                        () = tokio::time::sleep(delay) => {}
                        _ = stop_rx.changed() => {
                            let reason = stop_reason(&stop_rx).unwrap_or_else(host_gone);
                            self.record_stopped(&mut instance, &reason, None, None);
                            return;
                        }
                    }
                    delay = (delay * 2).min(self.pacing.max_delay);
                }
            }
        }
    }

    /// Serve one launched process of a run until it fails or a stop is
    /// asked for.
    async fn serve(
        &self,
        prepared: &Prepared,
        instance: &mut PluginInstance,
        channelled: oath_execution::background::Channelled,
        stop_rx: &mut tokio::sync::watch::Receiver<Option<String>>,
    ) -> Outcome {
        let control = channelled.control;
        let transport = StdioTransport::new(channelled.stdout, channelled.stdin);
        let connected = tokio::select! {
            connected = PluginClient::connect_within(
                transport,
                &prepared.manifest.interfaces,
                self.pacing.deadlines,
            ) => connected,
            _ = stop_rx.changed() => {
                end_process(&control, Duration::ZERO).await;
                let reason = stop_reason(stop_rx).unwrap_or_else(host_gone);
                self.record_stopped(instance, &reason, None, None);
                return Outcome::Stopped;
            }
        };
        let client = match connected {
            Ok(client) => client,
            Err(error) => {
                end_process(&control, self.after(&error)).await;
                return match error {
                    PluginError::NoInterface => Outcome::Fatal(error.to_string()),
                    other => Outcome::Failed(failure_of(&other, control.ending())),
                };
            }
        };
        instance.interfaces = client.agreed().to_vec();
        instance.status = PluginInstanceStatus::Running;
        self.record_health(instance, "it agreed its interfaces");
        let mut ill = Ailments::default();
        let mut deliverer = self
            .delivery
            .as_ref()
            .map(|delivery| Deliverer::new(&prepared.extension, delivery, self.pacing.delivery))
            .filter(Deliverer::has_destination);
        let every = |period: Duration| {
            let mut timer = tokio::time::interval_at(tokio::time::Instant::now() + period, period);
            timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            timer
        };
        let mut health_timer = every(self.pacing.health_interval);
        let mut delivery_timer = every(self.pacing.delivery.interval);
        loop {
            tokio::select! {
                _ = stop_rx.changed() => {
                    // Asked, then told by its input closing; stopped if it
                    // does neither.
                    let _ = client.shutdown().await;
                    drop(client);
                    end_process(&control, self.pacing.exit_grace).await;
                    let reason = stop_reason(stop_rx).unwrap_or_else(host_gone);
                    self.record_stopped(instance, &reason, None, None);
                    return Outcome::Stopped;
                }
                ending = control.ended() => {
                    return Outcome::Failed(exited(ending));
                }
                _ = health_timer.tick() => {
                    match client.health().await {
                        Ok(health) => {
                            let (now, reason) = if health.healthy {
                                (false, "it says it is well again")
                            } else {
                                (true, "it says it is unwell")
                            };
                            if now != ill.plugin {
                                ill.plugin = now;
                                self.reconsider(instance, &ill, reason);
                            }
                        }
                        Err(error) => {
                            drop(client);
                            end_process(&control, self.after(&error)).await;
                            return Outcome::Failed(failure_of(&error, control.ending()));
                        }
                    }
                }
                _ = delivery_timer.tick(), if deliverer.is_some() => {
                    let (Some(delivery), Some(deliverer)) = (&self.delivery, deliverer.as_mut())
                    else {
                        continue;
                    };
                    // A plugin that says it is unwell is not asked to render;
                    // a batch it has rendered is still sent.
                    let tick = deliverer
                        .tick(&self.db, &self.writer, delivery, instance.id, &client, !ill.plugin)
                        .await;
                    // Any answer but a withholding was given under a grant
                    // that allows it.
                    if !matches!(tick, Tick::Withheld) && ill.withheld {
                        ill.withheld = false;
                        self.reconsider(instance, &ill, "a rule lets it read its trace again");
                    }
                    match tick {
                        Tick::Idle => {}
                        Tick::Delivered => {
                            if ill.destination {
                                ill.destination = false;
                                self.reconsider(
                                    instance,
                                    &ill,
                                    "its destination accepts its sends again",
                                );
                            }
                        }
                        Tick::Withheld => {
                            if !ill.withheld {
                                ill.withheld = true;
                                self.reconsider(instance, &ill, "no rule lets it read its trace now");
                            }
                        }
                        Tick::SendFailed { failures, error } => {
                            if failures >= self.pacing.delivery.failures_before_unhealthy
                                && !ill.destination
                            {
                                ill.destination = true;
                                let reason = format!(
                                    "its destination did not accept {failures} sends in a row: {error}"
                                );
                                self.reconsider(instance, &ill, &reason);
                            }
                        }
                        Tick::PluginFailed(error) => {
                            drop(client);
                            end_process(&control, self.after(&error)).await;
                            return Outcome::Failed(failure_of(&error, control.ending()));
                        }
                    }
                }
            }
        }
    }

    /// Record `instance`'s status once what ails it changes it, with
    /// `reason`.
    fn reconsider(&self, instance: &mut PluginInstance, ill: &Ailments, reason: &str) {
        let status = if ill.any() {
            PluginInstanceStatus::Unhealthy
        } else {
            PluginInstanceStatus::Running
        };
        if status == PluginInstanceStatus::Unhealthy {
            instance.failure = Some(cut(reason));
        }
        if status != instance.status {
            instance.status = status;
            self.record_health(instance, reason);
        }
    }

    /// How long to let a failed plugin's process end on its own before
    /// stopping it: a plugin whose output closed is most likely exiting, and
    /// is given its grace so its own end is what is recorded; one that hung
    /// or answered wrongly is still running, and is stopped at once.
    fn after(&self, error: &PluginError) -> Duration {
        match error {
            PluginError::Transport(_) => self.pacing.exit_grace,
            _ => Duration::ZERO,
        }
    }

    /// Record `instance`'s health as it now is.
    fn record_health(&self, instance: &PluginInstance, reason: &str) {
        let interfaces = if instance.status == PluginInstanceStatus::Running {
            instance.interfaces.clone()
        } else {
            Vec::new()
        };
        let committed = self.writer.commit(
            NewEvent::builder(
                StreamRef::extension(instance.extension_id),
                self.clock.now(),
                DomainEvent::ExtensionPluginHealthChanged(ExtensionPluginHealthChanged {
                    instance_id: instance.id,
                    status: instance.status,
                    interfaces,
                    reason: cut(reason),
                }),
            )
            .build(),
            vec![StateMutation::RecordPluginInstance(Box::new(
                instance.clone(),
            ))],
        );
        if let Err(error) = committed {
            tracing::warn!(%error, "a plugin's health could not be recorded");
        }
    }

    /// Record `instance` stopped, its grants revoked in the same commit.
    fn record_stopped(
        &self,
        instance: &mut PluginInstance,
        reason: &str,
        failure: Option<String>,
        cause: Option<oath_core::ids::EventId>,
    ) {
        if let Err(error) = stopped(
            &self.db,
            &self.writer,
            self.clock.as_ref(),
            instance,
            reason,
            failure,
            cause,
        ) {
            tracing::warn!(%error, "a plugin's stop could not be recorded");
        }
    }
}

/// Ask `running` to stop, and wait for it to be recorded.
async fn stop(running: Running, reason: &str) {
    let _ = running.stop.send(Some(reason.to_owned()));
    if let Err(error) = running.task.await {
        tracing::warn!(%error, "a plugin's supervision ended abnormally");
    }
}

/// Why a run stopped when no reason was sent: its host let go of it.
fn host_gone() -> String {
    "its host stopped".to_owned()
}

fn stop_reason(stop_rx: &tokio::sync::watch::Receiver<Option<String>>) -> Option<String> {
    stop_rx.borrow().clone()
}

/// End a run's process: wait `grace` for it to exit, then stop it.
async fn end_process(control: &ChannelControl, grace: Duration) {
    if tokio::time::timeout(grace, control.ended()).await.is_err() || control.ending().is_none() {
        control.stop();
        control.ended().await;
    }
}

/// A failure in the host's words: an exit, if the process ended, else what
/// the connection said.
fn failure_of(error: &PluginError, ending: Option<Ending>) -> String {
    match (error, ending) {
        (PluginError::Transport(_), Some(ending)) => exited(Some(ending)),
        _ => error.to_string(),
    }
}

fn exited(ending: Option<Ending>) -> String {
    match ending.and_then(|e| e.exit_code) {
        Some(code) => format!("it exited with code {code}"),
        None => "its process ended".into(),
    }
}

fn cut(text: &str) -> String {
    text.chars().take(MAX_FAILURE_CHARS).collect()
}

/// The rule that allows reading `scope` now, and its constraints, if one
/// does.
fn allowed(
    db: &Database,
    scope: &ResourceScope,
) -> RuntimeResult<
    Option<(
        oath_core::ids::PolicyRuleId,
        oath_core::capability::GrantConstraints,
    )>,
> {
    let capability = history_read();
    let mut rules = policy_repo::list_for_capability(&db.reader()?, &capability)?;
    rules.extend(oath_core::capability::built_in_rules(&capability));
    Ok(
        match evaluate(
            &rules,
            &PolicySubject {
                principal_id: oath_core::principal::LOCAL_USER,
                session_id: None,
                task_id: None,
                workspace_id: None,
                target: PolicyTarget::Capability {
                    capability: &capability,
                    resource_scope: scope,
                },
            },
        )
        .verdict
        {
            PolicyVerdict::Allow {
                rule_id,
                constraints,
            } => Some((rule_id, constraints)),
            _ => None,
        },
    )
}

/// What `instance_id` may see of its plugin's trace now: the visibility of a
/// grant it holds that current policy still allows, if any. A delivery asks
/// this before every batch, so a narrowed rule narrows the next one.
///
/// # Errors
///
/// Returns the store's error.
pub fn trace_visibility(
    db: &Database,
    instance_id: PluginInstanceId,
) -> RuntimeResult<Option<ExportVisibility>> {
    let capability = history_read();
    let grants = grant_repo::list_active_for_subject(
        &db.reader()?,
        GrantSubject::PluginInstance(instance_id),
    )?;
    for grant in grants {
        if grant.capability != capability {
            continue;
        }
        if let ResourceScope::Trace { visibility, .. } = grant.resource_scope
            && allowed(db, &grant.resource_scope)?.is_some()
        {
            return Ok(Some(visibility));
        }
    }
    Ok(None)
}

/// Commit `instance` stopped, with `extension.plugin.stopped`, and revoke
/// each grant it holds in the same commit.
fn stopped(
    db: &Database,
    writer: &EventWriter,
    clock: &dyn Clock,
    instance: &mut PluginInstance,
    reason: &str,
    failure: Option<String>,
    cause: Option<oath_core::ids::EventId>,
) -> RuntimeResult<()> {
    let now = clock.now();
    instance.status = PluginInstanceStatus::Stopped;
    instance.ended_at = Some(now);
    if let Some(failure) = failure {
        instance.failure = Some(cut(&failure));
    }
    let with_cause = |builder: oath_core::event::NewEventBuilder| match cause {
        Some(cause) => builder.caused_by(cause),
        None => builder,
    };
    let mut batch = vec![(
        with_cause(NewEvent::builder(
            StreamRef::extension(instance.extension_id),
            now,
            DomainEvent::ExtensionPluginStopped(ExtensionPluginStopped {
                instance_id: instance.id,
                reason: cut(reason),
            }),
        ))
        .build(),
        vec![StateMutation::RecordPluginInstance(Box::new(
            instance.clone(),
        ))],
    )];
    for grant in grant_repo::list_active_for_subject(
        &db.reader()?,
        GrantSubject::PluginInstance(instance.id),
    )? {
        batch.push((
            with_cause(NewEvent::builder(
                StreamRef::capability(grant.id),
                now,
                DomainEvent::CapabilityGrantRevoked(CapabilityGrantRevoked {
                    grant_id: grant.id,
                    reason: "the plugin's run it was minted for stopped".into(),
                }),
            ))
            .build(),
            vec![StateMutation::RevokeCapabilityGrant { grant_id: grant.id }],
        ));
    }
    writer.commit_all(batch)?;
    Ok(())
}

/// Stop every run a host that is no longer running left live: its process is
/// already ended `LOST` (step 4), and its grants are revoked in the commit that
/// stops it. Each change is caused by `cause`, the host's recovery. Returns the
/// runs stopped.
///
/// # Errors
///
/// Returns the store's error.
pub fn recover_plugins(
    db: &Database,
    writer: &EventWriter,
    clock: &dyn Clock,
    cause: &DeferredCause,
) -> RuntimeResult<Vec<PluginInstanceId>> {
    let mut ended = Vec::new();
    for mut instance in plugin_repo::list_live(&db.reader()?)? {
        stopped(
            db,
            writer,
            clock,
            &mut instance,
            "its host stopped while it ran",
            None,
            cause.id()?,
        )?;
        ended.push(instance.id);
    }
    Ok(ended)
}

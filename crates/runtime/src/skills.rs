//! Executable skills, as an agent meets them: the skill runtime manager.
//!
//! An installed skill's exports are tools of the catalog's search, named
//! `skill.<skill>.<export>`, and selected with `integrations.use` as an MCP
//! tool is. What runs is the version a person installed, from its copy under
//! the host's data directory, never what was found since.
//!
//! An invocation is one operation, authorized as `integration.skill.invoke`.
//! What the skill may do while it runs is the intersection of the caller's
//! grants with the skill's capability ceiling, minted as grants derived for
//! the invocation's `SkillInvocation` and revoked when it ends. Its sandbox's
//! view of the workspace is derived from those grants alone. Its calls back to
//! the host are the filesystem and artifact calls those grants cover, each run
//! as an ordinary operation of the calling agent, so a skill and a direct tool
//! meet one privilege system.
//!
//! A skill whose manifest declares `network` or `env` has each invocation
//! ask for them, joined to its authorization, per-process grants minted for its
//! runner's process, which runs through its own egress gateway; what it
//! returns, or says in failing, is scrubbed of what it holds. A child never
//! invokes one.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use oath_core::capability::{
    Capability, CapabilityGrant, DelegationPolicy, GrantIssuer, GrantLifetime, GrantStatus,
    GrantSubject, ResourceScope,
};
use oath_core::event::{
    CapabilityGrantIssued, CapabilityGrantRevoked, DomainEvent, NewEvent, StreamRef,
};
use oath_core::extension::{Extension, ExtensionClass, ExtensionSource};
use oath_core::ids::{ExtensionId, GrantId, OperationId};
use oath_core::process::CommandLine;
use oath_execution::DispatchMark;
use oath_execution::capability::integration::{IntegrationCapability, require_skill_invoke};
use oath_execution::capability::{Authorization, CapabilityContext};
use oath_execution::python::kernel::HostCallHandler;
use oath_execution::python::protocol::HostCallError;
use oath_execution::python::provision::{ManagedPython, Runtime};
use oath_execution::python::skill::{FailureKind, Invocation, invoke};
use oath_execution::python::skill_env::{
    Environment, SANDBOX_SKILL_ENVIRONMENT, SANDBOX_SKILL_PACKAGE, SkillEnvironments,
};
use oath_execution::sandbox::ExtensionMount;
use oath_execution::supervisor::Launch;
use oath_execution::{
    CapabilityBroker, CapabilityError, CapabilityRequest, CapabilityResult, ProcessSupervisor,
    SupportedCapabilities, WorkspaceAccess,
};
use oath_extensions::skill::{Export, Skill};
use oath_store::repository::{extension as extension_repo, grant as grant_repo};
use oath_store::{Database, StateMutation};

use crate::error::RuntimeResult;
use crate::extensions::{ExtensionHost, ToolResult};

/// How much of a result the agent is shown before the rest goes to an
/// artifact. **Provisional**, as an observation's bound.
const SHOWN_RESULT_BYTES: usize = 2048;

/// Where executable skills are run: the host's supervisor, where each
/// session's workspace is, and the data directory their copies and
/// environments are in.
#[derive(Debug, Clone)]
pub struct SkillLauncher {
    supervisor: Arc<ProcessSupervisor>,
    roots: crate::roots::RootDirectories,
    data_dir: PathBuf,
    artifacts: Arc<dyn oath_store::artifact::ArtifactStore>,
    /// Where a manifest's declared references are read at an invocation; `None`
    /// refuses every invocation of a skill that declares one.
    secrets: Option<Arc<dyn oath_execution::process_secrets::ProcessSecrets>>,
}

impl SkillLauncher {
    /// Skills run through `supervisor`, each over its session's root in
    /// `roots`, from what is installed under `data_dir`, keeping what is too
    /// large to show in `artifacts`.
    #[must_use]
    pub fn new(
        supervisor: Arc<ProcessSupervisor>,
        roots: crate::roots::RootDirectories,
        data_dir: PathBuf,
        artifacts: Arc<dyn oath_store::artifact::ArtifactStore>,
    ) -> Self {
        Self {
            supervisor,
            roots,
            data_dir,
            artifacts,
            secrets: None,
        }
    }

    /// The same, a manifest's declared references read through `secrets`: the
    /// bindings for processes a person declared.
    #[must_use]
    pub fn with_secrets(
        mut self,
        secrets: Arc<dyn oath_execution::process_secrets::ProcessSecrets>,
    ) -> Self {
        self.secrets = Some(secrets);
        self
    }
}

/// An executable skill a person installed that takes part: its record, the
/// skill as installed, and where its copy is.
#[derive(Debug, Clone)]
pub(crate) struct Installed {
    pub extension: Extension,
    pub skill: Skill,
    pub package_dir: PathBuf,
}

impl Installed {
    fn exports(&self) -> &[Export] {
        self.skill
            .manifest
            .as_ref()
            .map_or(&[], |m| m.exports.as_slice())
    }
}

/// What an invocation runs with from its caller: the answers to its host
/// calls, and the mark of its own operation's dispatch, recorded when its
/// runner is spawned. One object, since both write the caller's turn.
pub trait SkillCalls: HostCallHandler + DispatchMark {}

impl<T: HostCallHandler + DispatchMark> SkillCalls for T {}

/// An invocation of an export, authorized and ready to run.
#[derive(Debug, Clone)]
pub struct SkillCall {
    installed: Installed,
    export: Export,
    arguments: serde_json::Value,
}

/// Whether `capability` only reads: the last part of its name is `read`.
fn reads_only(capability: &Capability) -> bool {
    capability.to_string().ends_with(".read")
}

/// The capabilities a workspace view is derived.
const VIEW_READ: &str = "filesystem.read";
const VIEW_MUTATING: [&str; 4] = [
    "filesystem.write",
    "filesystem.create",
    "filesystem.delete",
    "filesystem.rename",
];

fn named(name: &str) -> Capability {
    name.parse().expect("a built-in capability name is valid")
}

fn invalid(detail: impl Into<String>) -> CapabilityError {
    CapabilityError::InvalidArguments {
        detail: detail.into(),
    }
}

fn unsupported(detail: impl Into<String>) -> CapabilityError {
    CapabilityError::UnsupportedOperation {
        detail: detail.into(),
    }
}

impl ExtensionHost {
    /// Run executable skills through `launcher` from now on.
    pub fn run_skills_with(&self, launcher: SkillLauncher) {
        *self
            .skills
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(launcher);
    }

    fn skill_launcher(&self) -> Option<SkillLauncher> {
        self.skills
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    /// Whether `location` lies in a skills directory this host reads.
    pub(crate) fn read_here(&self, location: &str) -> bool {
        let location = Path::new(location);
        [&self.directories.system, &self.directories.user]
            .into_iter()
            .flatten()
            .any(|dir| location.starts_with(dir.join("skills")))
    }

    /// The executable skills installed that take part now: a record that takes
    /// part, with an installed version whose copy reads back at its digest. A
    /// skill in a directory the host reads must be found there now; one
    /// installed from anywhere else runs from its copy. A project's runs only
    /// at the version enabled.
    pub(crate) fn installed_skills(&self) -> RuntimeResult<Vec<Installed>> {
        let Some(launcher) = self.skill_launcher() else {
            return Ok(Vec::new());
        };
        let supported: std::collections::BTreeSet<_> = SupportedCapabilities::this_build()
            .capabilities()
            .cloned()
            .collect();
        let found: std::collections::BTreeSet<ExtensionId> =
            self.records().iter().map(|(_, record)| record.id).collect();
        let mut out = Vec::new();
        for record in extension_repo::list(&self.db.reader()?)? {
            let Some(installed) = record.installed_identity.clone() else {
                continue;
            };
            if record.identity.class != ExtensionClass::ExecutableSkill || !record.takes_part() {
                continue;
            }
            let present = found.contains(&record.id)
                || (record.source == ExtensionSource::User && !self.read_here(&record.location));
            if !present
                || (record.source == ExtensionSource::Project && installed != record.identity)
            {
                continue;
            }
            let package_dir =
                oath_extensions::install::package_dir(&launcher.data_dir, &installed.digest);
            let read = oath_execution::package::read_package(
                &package_dir,
                oath_execution::package::PackageLimits::default(),
            )
            .ok()
            .and_then(|package| {
                oath_extensions::skill::read(
                    &installed.name,
                    &package,
                    &installed.publisher,
                    &supported,
                )
                .ok()
            });
            match read {
                Some(skill) if skill.identity == installed => out.push(Installed {
                    extension: record,
                    skill,
                    package_dir,
                }),
                _ => tracing::warn!(skill = %installed.name,
                    "an installed skill's copy does not read back as installed; not offered"),
            }
        }
        Ok(out)
    }

    /// The installed skill offering `local_name`, and its export.
    pub(crate) fn offering_export(
        &self,
        local_name: &str,
    ) -> CapabilityResult<(Installed, Export)> {
        let installed = self
            .installed_skills()
            .map_err(|e| CapabilityError::ProcessFailed {
                detail: e.to_string(),
            })?;
        installed
            .into_iter()
            .find_map(|skill| {
                let export = skill
                    .exports()
                    .iter()
                    .find(|e| e.local_name == local_name)
                    .cloned()?;
                Some((skill, export))
            })
            .ok_or_else(|| CapabilityError::NotFound {
                detail: "no installed skill offers that tool; search for it".to_owned(),
            })
    }

    /// The extension whose tool `local_name` is: an MCP tool's integration,
    /// or an executable skill's, for a question about its call.
    #[must_use]
    pub fn extension_of(&self, local_name: &str) -> Option<ExtensionId> {
        if local_name.starts_with("skill.") {
            return self
                .offering_export(local_name)
                .ok()
                .map(|(installed, _)| installed.extension.id);
        }
        if local_name.starts_with("mcp.") {
            let reader = self.db.reader().ok()?;
            return extension_repo::find_tool(&reader, local_name)
                .ok()
                .flatten()
                .map(|tool| tool.extension_id);
        }
        None
    }

    /// How an interrupted invocation of `local_name` is recovered: retried
    /// safely when everything its skill's ceiling allows only reads, since the
    /// intersection is within the ceiling; ambiguous otherwise, or for a skill
    /// not found.
    #[must_use]
    pub fn skill_recovery_of(&self, local_name: &str) -> oath_core::operation::RecoveryStrategy {
        let reads = self
            .offering_export(local_name)
            .is_ok_and(|(_, export)| export.capability_ceiling.iter().all(reads_only));
        if reads {
            oath_core::operation::RecoveryStrategy::SafeRetry
        } else {
            oath_core::operation::RecoveryStrategy::NonIdempotentAmbiguous
        }
    }

    /// Authorize an invocation of the selected export `local_name` with
    /// `arguments`, checked against its input schema first.
    ///
    /// # Errors
    ///
    /// Returns [`CapabilityError`] for an export not selected or no longer
    /// offered, arguments its schema refuses, or authority's refusal.
    pub fn prepare_skill(
        &self,
        capability: &dyn IntegrationCapability,
        context: &CapabilityContext,
        local_name: &str,
        arguments: &str,
        child: bool,
    ) -> CapabilityResult<(Authorization, SkillCall)> {
        let selected =
            extension_repo::selections(&self.db.reader()?, context.agent_id, context.task_id)?
                .iter()
                .any(|s| s.local_name == local_name);
        if !selected {
            return Err(CapabilityError::NotFound {
                detail: "select the tool with integrations.use before calling it".to_owned(),
            });
        }
        let (installed, export) = self.offering_export(local_name)?;
        let arguments: serde_json::Value =
            serde_json::from_str(arguments).map_err(|_| invalid("the arguments are not JSON"))?;
        if !arguments.is_object() {
            return Err(invalid("an export's arguments are a JSON object"));
        }
        use oath_inference::validation::SchemaValidator as _;
        oath_inference::validation::JsonSchemaValidator::new()
            .validate(&export.input_schema, &arguments)
            .map_err(|e| {
                invalid(format!(
                    "the arguments do not match the export's schema: {e}"
                ))
            })?;
        // A runner whose manifest declares network or secrets is launched
        // under its own grants, asked for each invocation, which only a root
        // agent asks for: a child's invocation of one is refused before
        // anything is asked, as its delegation refuses handing one.
        let declared = installed
            .skill
            .manifest
            .as_ref()
            .map(|m| m.declared.clone())
            .unwrap_or_default();
        if child && !declared.is_empty() {
            return Err(unsupported(child_invocation_refused(local_name)));
        }
        // A child's, over the export its delegation handed it alone; a root's,
        // over its session's workspace.
        let mut authorization = if child {
            capability.authorize_skill_invoke_item(context, installed.extension.id, &export.name)?
        } else {
            capability.authorize_skill_invoke(context)?
        };
        if !declared.is_empty() {
            authorization = authorization.joined(capability.authorize_launch(
                context,
                installed.extension.id,
                &declared,
            )?)?;
        }
        Ok((
            authorization,
            SkillCall {
                installed,
                export,
                arguments,
            },
        ))
    }

    /// Run an authorized invocation: mint its intersection, run its export in a
    /// sandbox of its own, answer its host calls through `calls` within the
    /// intersection, and revoke the intersection when it ends.
    ///
    /// # Errors
    ///
    /// Returns [`CapabilityError`] naming the failure, typed, with a traceback
    /// stored as an artifact, never shown, and pushed onto `kept` whatever the
    /// failure, so the failed operation's outcome declares it and the
    /// collection keeps it while its event does: named in the error's words
    /// alone, it was referenced by nothing.
    pub async fn invoke_skill(
        &self,
        authorization: &Authorization,
        call: SkillCall,
        calls: &mut dyn SkillCalls,
        cancel: Option<tokio::sync::watch::Receiver<bool>>,
        kept: &mut Vec<oath_core::ids::ArtifactId>,
    ) -> CapabilityResult<ToolResult> {
        require_skill_invoke(authorization)?;
        let context = *authorization.context();
        let operation_id = context
            .operation
            .map(|o| o.operation_id)
            .ok_or_else(|| unsupported("an invocation is an operation"))?;
        let launcher = self
            .skill_launcher()
            .ok_or_else(|| unsupported("this host runs no executable skill"))?;
        let identity = &call.installed.skill.identity;
        let install_again = || {
            format!(
                "the skill {} is not fully installed here; a person installs it with `oath \
                 extension install`",
                identity.qualified()
            )
        };
        let manifest = call
            .installed
            .skill
            .manifest
            .as_ref()
            .expect("an installed skill is executable");
        // The runtime and the skill's environment, each made again first,
        // whole, when found linked to `uv`'s cache; one that cannot be is
        // not given, and nothing runs.
        let owned = {
            let data_dir = launcher.data_dir.clone();
            let digest = manifest.environment_digest.clone();
            tokio::task::spawn_blocking(move || {
                Ok::<_, oath_execution::python::provision::ProvisionError>((
                    ManagedPython::new(&data_dir).installed_own()?,
                    SkillEnvironments::new(&data_dir).installed_own(&digest)?,
                ))
            })
            .await
        };
        let (runtime, environment) = match owned {
            Ok(Ok(owned)) => owned,
            Ok(Err(error)) => {
                return Err(skill_failed(
                    FailureKind::Dependency,
                    &format!("its environment could not be made again: {error}"),
                    None,
                ));
            }
            Err(error) => {
                return Err(skill_failed(
                    FailureKind::Dependency,
                    &format!("its environment could not be read: {error}"),
                    None,
                ));
            }
        };
        let runtime =
            runtime.ok_or_else(|| skill_failed(FailureKind::Dependency, &install_again(), None))?;
        let environment = environment
            .ok_or_else(|| skill_failed(FailureKind::Dependency, &install_again(), None))?;

        // What its runner holds of its own, as its manifest declared it and
        // this invocation's authorization granted it, read now; nothing for a
        // skill that declares nothing.
        let declared = manifest.declared.clone();
        let elevated = if declared.is_empty() {
            oath_execution::supervisor::Elevated::none()
        } else {
            oath_execution::capability::process::launch_elevation(
                authorization,
                call.installed.extension.id,
                launcher.secrets.as_deref(),
            )?
            .ok_or_else(|| {
                unsupported(format!(
                    "skill {} declares network or secrets, and this invocation holds no launch \
                     of its runner; nothing ran",
                    identity.qualified()
                ))
            })?
        };
        let intersection = self.mint_intersection(&context, operation_id, &call.export)?;
        // Boxed: an invocation's future is large, and the turn's would carry
        // it inline.
        let result = Box::pin(self.run_invocation(
            &launcher,
            &runtime,
            &environment,
            &context,
            &call,
            &intersection,
            calls,
            cancel,
            elevated,
            kept,
        ))
        .await;
        self.revoke_intersection(&context, &intersection);
        result
    }

    #[allow(clippy::too_many_arguments)]
    async fn run_invocation(
        &self,
        launcher: &SkillLauncher,
        runtime: &Runtime,
        environment: &Environment,
        context: &CapabilityContext,
        call: &SkillCall,
        intersection: &Intersection,
        calls: &mut dyn SkillCalls,
        cancel: Option<tokio::sync::watch::Receiver<bool>>,
        elevated: oath_execution::supervisor::Elevated,
        kept: &mut Vec<oath_core::ids::ArtifactId>,
    ) -> CapabilityResult<ToolResult> {
        let access = intersection.access();
        // What it returns or says in failing is scrubbed of what it holds,
        // as a process's output is.
        let scrubber = elevated.scrubber();
        let workspace_root = launcher.roots.path(context.workspace_id).ok_or_else(|| {
            CapabilityError::ProcessFailed {
                detail: "the session's workspace is not open on this host".to_owned(),
            }
        })?;
        let channelled = launcher
            .supervisor
            .start_extension(Launch {
                elevated,
                context,
                access,
                workspace_root: &workspace_root,
                cwd: match access {
                    WorkspaceAccess::Hidden => oath_execution::sandbox::HOME_TARGET.to_owned(),
                    _ => oath_execution::sandbox::WORKSPACE_TARGET.to_owned(),
                },
                command: CommandLine {
                    program: Environment::sandbox_interpreter(),
                    args: Runtime::skill_runner_arguments(),
                },
                timeout: Duration::MAX,
                cancel: None,
                python_runtime: Some(runtime.dir.clone()),
                extensions: vec![
                    ExtensionMount::package(SANDBOX_SKILL_PACKAGE, &call.installed.package_dir),
                    ExtensionMount::environment(SANDBOX_SKILL_ENVIRONMENT, &environment.dir),
                ],
                // The invocation's operation is dispatched when its runner
                // is spawned.
                dispatch: Some(&mut *calls),
                // Its root's classified paths bound read-only, no grant
                // asked: a skill runs with no more than its caller's
                // authority, and less.
                protection: oath_execution::protected::Protection::classified(
                    launcher.roots.classified(context.workspace_id),
                ),
            })
            .await?;
        let mut gate = Gate {
            db: &self.db,
            clock: self.clock.as_ref(),
            intersection,
            scrubber: &scrubber,
            inner: calls,
            denied: false,
        };
        let invoked = invoke(
            channelled,
            Invocation {
                invocation_id: context
                    .operation
                    .map(|o| o.operation_id.to_string())
                    .unwrap_or_default(),
                module: call.export.module.clone(),
                function: call.export.function.clone(),
                arguments: call.arguments.clone(),
            },
            oath_execution::python::skill::INVOCATION_TIMEOUT,
            cancel,
            &mut gate,
        )
        .await
        .map_err(|e| match e {
            // It never took the invocation: nothing ran.
            oath_execution::python::kernel::KernelError::DidNotStart(_) => {
                CapabilityError::ProcessFailed {
                    detail: format!("the skill's runner did not start: {e}"),
                }
            }
            // It was lost with the invocation in hand: what it did is not
            // known.
            other => CapabilityError::Interrupted {
                detail: format!(
                    "the skill's runner was lost during the invocation ({other}); what it did \
                     is not known"
                ),
            },
        })?;
        let writable = access == WorkspaceAccess::ReadWrite;
        let invoked = scrubbed(&scrubber, invoked);
        self.judge(launcher, context, call, invoked, gate.denied, kept)
            .map_err(|error| if writable { ambiguous(error) } else { error })
    }

    /// What an invocation's outcome means for its operation; a failure's
    /// traceback, stored, is pushed onto `kept`.
    fn judge(
        &self,
        launcher: &SkillLauncher,
        context: &CapabilityContext,
        call: &SkillCall,
        invoked: oath_execution::python::skill::Invoked,
        denied: bool,
        kept: &mut Vec<oath_core::ids::ArtifactId>,
    ) -> CapabilityResult<ToolResult> {
        let identity = &call.installed.skill.identity;
        let label = format!("{} {}", identity.qualified(), identity.digest);
        match invoked.outcome {
            Ok(value) => {
                use oath_inference::validation::SchemaValidator as _;
                if let Err(error) = oath_inference::validation::JsonSchemaValidator::new()
                    .validate(&call.export.output_schema, &value)
                {
                    return Err(skill_failed(
                        FailureKind::InvalidOutput,
                        &format!("what it returned does not match its output schema: {error}"),
                        None,
                    ));
                }
                self.succeeded(launcher, context, call, &label, value, invoked.host_calls)
            }
            Err(failure) => {
                let traceback = if failure.traceback.is_empty() {
                    None
                } else {
                    Some(launcher.artifacts.put(
                        failure.traceback.as_bytes(),
                        oath_store::artifact::PutRequest::new(
                            oath_core::artifact::ArtifactKind::Report,
                            "text/plain",
                        ),
                    )?)
                    .map(|a| a.id)
                };
                kept.extend(traceback);
                let refused = failure.kind == FailureKind::Runtime
                    && denied
                    && matches!(
                        failure.name.as_str(),
                        "CapabilityDenied" | "ApprovalRequired"
                    );
                let said = if failure.name.is_empty() {
                    failure.message.clone()
                } else {
                    format!("{}: {}", failure.name, failure.message)
                };
                Err(if refused {
                    CapabilityError::ProcessFailed {
                        detail: format!(
                            "skill {label} failed (CAPABILITY_DENIED): it asked the host for \
                             what its invocation does not hold: {said}{}",
                            stored(traceback)
                        ),
                    }
                } else {
                    skill_failed(failure.kind, &format!("skill {label}: {said}"), traceback)
                })
            }
        }
    }

    fn succeeded(
        &self,
        launcher: &SkillLauncher,
        context: &CapabilityContext,
        call: &SkillCall,
        label: &str,
        value: serde_json::Value,
        host_calls: u32,
    ) -> CapabilityResult<ToolResult> {
        let text = value.to_string();
        let mut artifacts = Vec::new();
        let shown = if text.len() > SHOWN_RESULT_BYTES {
            let stored = launcher.artifacts.put(
                text.as_bytes(),
                oath_store::artifact::PutRequest::new(
                    oath_core::artifact::ArtifactKind::Blob,
                    "application/json",
                ),
            )?;
            artifacts.push(stored.id);
            let mut end = SHOWN_RESULT_BYTES;
            while !text.is_char_boundary(end) {
                end -= 1;
            }
            format!("{}… (whole in artifact {})", &text[..end], stored.id)
        } else {
            text
        };
        let now = self.clock.now();
        let selected_at =
            extension_repo::selections(&self.db.reader()?, context.agent_id, context.task_id)?
                .into_iter()
                .find(|s| s.local_name == call.export.local_name)
                .map_or(now, |s| s.selected_at);
        Ok(ToolResult {
            observation: format!(
                "skill {label}, {}, returned ({host_calls} host call(s)): {shown}",
                call.export.local_name
            ),
            value: serde_json::json!({
                "skill": call.installed.skill.identity.qualified(),
                "version": call.installed.skill.identity.version,
                "digest": call.installed.skill.identity.digest.to_string(),
                "result": value,
            }),
            state: vec![StateMutation::RecordIntegrationSelection(Box::new(
                oath_core::extension::IntegrationSelection {
                    agent_id: context.agent_id,
                    task_id: context.task_id,
                    extension_id: call.installed.extension.id,
                    local_name: call.export.local_name.clone(),
                    selected_at,
                    last_used_at: now,
                },
            ))],
            artifacts,
            taints: Vec::new(),
        })
    }

    /// Mint the invocation's intersection: for each capability in the export's
    /// ceiling that the caller holds standing authority for over the session's
    /// workspace, a grant derived from the caller's stored one, held by the
    /// `SkillInvocation`, lasting the operation. A capability the caller holds
    /// only through a policy verdict, with no stored grant, or only once, is
    /// not passed on: the intersection is narrower, which fails closed.
    fn mint_intersection(
        &self,
        context: &CapabilityContext,
        operation_id: OperationId,
        export: &Export,
    ) -> CapabilityResult<Intersection> {
        let broker = crate::required_checks::policy_broker(
            &self.db,
            &self.writer,
            &self.clock,
            &self.required,
        );
        let workspace = ResourceScope::Workspace {
            workspace_id: context.workspace_id,
        };
        let now = self.clock.now();
        let caller = grant_repo::list_active_for_subject(
            &self.db.reader()?,
            oath_execution::holder::subject_of(&self.db, context)?,
        )?;
        let subject = GrantSubject::SkillInvocation(operation_id);
        let mut held = Vec::new();
        let mut batch = Vec::new();
        for capability in &export.capability_ceiling {
            let standing = broker.holds(&CapabilityRequest {
                principal_id: context.principal_id,
                agent_id: context.agent_id,
                task_id: context.task_id,
                session_id: Some(context.session_id),
                workspace_id: Some(context.workspace_id),
                capability: capability.clone(),
                resource_scope: workspace.clone(),
                operation: None,
                process: None,
                launching: None,
                publishing: None,
            });
            let parent = caller.iter().find(|g| {
                g.capability == *capability
                    && g.status == GrantStatus::Active
                    && g.expires_at.is_none_or(|at| at > now)
                    && g.lifetime != GrantLifetime::OneUse
                    && g.resource_scope.contains(&workspace)
            });
            let (true, Some(parent)) = (standing, parent) else {
                continue;
            };
            let grant = CapabilityGrant {
                id: self.writer.ids().next(),
                principal_id: parent.principal_id,
                subject,
                capability: capability.clone(),
                resource_scope: workspace.clone(),
                constraints: parent.constraints,
                issued_by: GrantIssuer::Delegation {
                    parent_grant_id: parent.id,
                },
                reason: "an executable skill's invocation: the caller's grant within the \
                         skill's ceiling"
                    .into(),
                parent_grant_id: Some(parent.id),
                lifetime: GrantLifetime::Operation,
                delegation_policy: DelegationPolicy::default(),
                created_at: now,
                expires_at: parent.expires_at,
                consumed_at: None,
                held_for_operation_id: None,
                status: GrantStatus::Active,
            };
            held.push((capability.clone(), grant.id));
            batch.push((
                NewEvent::builder(
                    StreamRef::capability(grant.id),
                    now,
                    DomainEvent::CapabilityGrantIssued(CapabilityGrantIssued::from(&grant)),
                )
                .principal(grant.principal_id)
                .session(context.session_id)
                .agent(context.agent_id)
                .build(),
                vec![StateMutation::InsertCapabilityGrant(Box::new(grant))],
            ));
        }
        if !batch.is_empty() {
            self.writer.commit_all(batch)?;
        }
        Ok(Intersection { held })
    }

    /// Revoke the intersection, as its operation ends. A record that fails
    /// to commit is logged: the grants then outlive an operation nothing can
    /// act for again.
    fn revoke_intersection(&self, context: &CapabilityContext, intersection: &Intersection) {
        if intersection.held.is_empty() {
            return;
        }
        let now = self.clock.now();
        let batch = intersection
            .held
            .iter()
            .map(|(_, grant_id)| {
                (
                    NewEvent::builder(
                        StreamRef::capability(*grant_id),
                        now,
                        DomainEvent::CapabilityGrantRevoked(CapabilityGrantRevoked {
                            grant_id: *grant_id,
                            reason: "its skill invocation ended".to_owned(),
                        }),
                    )
                    .principal(context.principal_id)
                    .session(context.session_id)
                    .agent(context.agent_id)
                    .build(),
                    vec![StateMutation::RevokeCapabilityGrant {
                        grant_id: *grant_id,
                    }],
                )
            })
            .collect();
        if let Err(error) = self.writer.commit_all(batch) {
            tracing::warn!(%error, "an invocation's grants could not be revoked");
        }
    }
}

/// The grants an invocation holds, by capability.
#[derive(Debug, Default)]
pub(crate) struct Intersection {
    held: Vec<(Capability, GrantId)>,
}

impl Intersection {
    fn holds(&self, capability: &Capability) -> Option<GrantId> {
        self.held
            .iter()
            .find(|(c, _)| c == capability)
            .map(|(_, id)| *id)
    }

    /// The workspace view the intersection gives the skill's sandbox.
    fn access(&self) -> WorkspaceAccess {
        if self.holds(&named(VIEW_READ)).is_none() {
            WorkspaceAccess::Hidden
        } else if VIEW_MUTATING
            .iter()
            .all(|name| self.holds(&named(name)).is_some())
        {
            WorkspaceAccess::ReadWrite
        } else {
            WorkspaceAccess::ReadOnly
        }
    }
}

/// The capabilities a skill's host call needs, or `None` for a call a skill
/// cannot make: a skill reaches the filesystem and artifacts only.
fn needed(service: &str, method: &str, arguments: &serde_json::Value) -> Option<Vec<Capability>> {
    Some(match (service, method) {
        ("fs", "read" | "search") => vec![named("filesystem.read")],
        ("fs", "patch") => {
            let request: oath_execution::capability::filesystem::PatchRequest =
                serde_json::from_value(arguments.clone()).ok()?;
            oath_execution::capability::filesystem::required_capabilities(&request.operations)
        }
        ("artifacts", "read" | "search") => vec![named("artifact.read")],
        _ => return None,
    })
}

/// A skill's host calls, within its intersection: a call the intersection
/// does not cover is refused here, and one it covers goes on to the caller's
/// handler, which runs it as an operation of the agent and decides it again.
/// A call whose arguments carry a value or stand-in its runner holds is
/// refused here too, before the handler records it.
struct Gate<'a> {
    db: &'a Database,
    clock: &'a dyn oath_core::time::Clock,
    intersection: &'a Intersection,
    /// What its runner holds of its own, values and stand-ins, which no
    /// record holds.
    scrubber: &'a oath_execution::scrub::Scrubber,
    inner: &'a mut dyn HostCallHandler,
    /// Whether a call was refused for want of authority, here or by the
    /// handler.
    denied: bool,
}

impl Gate<'_> {
    /// Whether the invocation's grant for `capability` is usable now: active,
    /// unexpired, and every grant it derives from too, by the one rule every
    /// check at use shares.
    fn live(&self, grant_id: GrantId) -> bool {
        crate::grants::stored_grant_is_live(self.db, grant_id, self.clock.now())
    }
}

#[async_trait::async_trait]
impl HostCallHandler for Gate<'_> {
    fn prints(&mut self, printing: oath_execution::capability::dispatch::Printing) {
        self.inner.prints(printing);
    }

    async fn call(
        &mut self,
        service: &str,
        method: &str,
        arguments: serde_json::Value,
        stop: tokio::sync::watch::Receiver<bool>,
    ) -> Result<serde_json::Value, HostCallError> {
        // The handler records a call's arguments with its operation, so a
        // call carrying a value or stand-in the runner holds is refused
        // whole: replacing it would change what the call does, a file
        // written with a marker for its credential.
        if carries(self.scrubber, &arguments) {
            return Err(HostCallError {
                kind: "invalid_arguments".to_owned(),
                message: format!(
                    "a skill's host call may not carry a secret's value or stand-in its runner \
                     holds, and `{service}.{method}`'s arguments do: nothing was done or recorded"
                ),
            });
        }
        let Some(needed) = needed(service, method, &arguments) else {
            return Err(HostCallError {
                kind: "unsupported".to_owned(),
                message: format!(
                    "a skill reaches the host's files and artifacts only, not `{service}.{method}`"
                ),
            });
        };
        let missing: Vec<String> = needed
            .iter()
            .filter(|c| !self.intersection.holds(c).is_some_and(|id| self.live(id)))
            .map(ToString::to_string)
            .collect();
        if !missing.is_empty() {
            self.denied = true;
            return Err(HostCallError {
                kind: "denied".to_owned(),
                message: format!(
                    "the invocation does not hold {}: the caller's grants within the skill's \
                     ceiling are all it holds",
                    missing.join(", ")
                ),
            });
        }
        let answer = self.inner.call(service, method, arguments, stop).await;
        if matches!(&answer, Err(e) if e.kind == "denied" || e.kind == "approval_required") {
            self.denied = true;
        }
        answer
    }
}

/// Whether `arguments` hold any form of a value or stand-in `scrubber`
/// holds: in their JSON text, which a record keeps, or in any string or key
/// of them as it is, which escaping in that text would hide.
fn carries(scrubber: &oath_execution::scrub::Scrubber, arguments: &serde_json::Value) -> bool {
    fn found(scrubber: &oath_execution::scrub::Scrubber, text: &str) -> bool {
        oath_execution::scrub::Scrubber::whole(scrubber, text.as_bytes()) != text.as_bytes()
    }
    fn within(scrubber: &oath_execution::scrub::Scrubber, value: &serde_json::Value) -> bool {
        match value {
            serde_json::Value::String(text) => found(scrubber, text),
            serde_json::Value::Array(items) => items.iter().any(|item| within(scrubber, item)),
            serde_json::Value::Object(fields) => fields
                .iter()
                .any(|(key, field)| found(scrubber, key) || within(scrubber, field)),
            _ => false,
        }
    }
    scrubber.is_active() && (found(scrubber, &arguments.to_string()) || within(scrubber, arguments))
}

/// An invocation's typed failure, as the operation records it.
fn skill_failed(
    kind: FailureKind,
    detail: &str,
    traceback: Option<oath_core::ids::ArtifactId>,
) -> CapabilityError {
    let name = match kind {
        FailureKind::Dependency => "DEPENDENCY",
        FailureKind::Runtime => "RUNTIME",
        FailureKind::InvalidOutput => "INVALID_OUTPUT",
        FailureKind::Timeout => "TIMEOUT",
        FailureKind::Cancelled => "CANCELLED",
    };
    match kind {
        FailureKind::Timeout => CapabilityError::Timeout {
            after_ms: u64::try_from(oath_execution::python::skill::INVOCATION_TIMEOUT.as_millis())
                .unwrap_or(u64::MAX),
            outcome: None,
        },
        // Stopped part way, as any cancelled process is: what it did is not
        // known.
        FailureKind::Cancelled => CapabilityError::Cancelled { outcome: None },
        _ => CapabilityError::ProcessFailed {
            detail: format!("the skill failed ({name}): {detail}{}", stored(traceback)),
        },
    }
}

/// A failure of a skill whose sandbox could write the workspace: whatever it
/// reported, it may have changed files before it stopped, so the failure is
/// not a promise that nothing happened. A definite failure becomes an
/// interrupted one; one already ambiguous stays.
fn ambiguous(error: CapabilityError) -> CapabilityError {
    match error {
        CapabilityError::ProcessFailed { detail } => CapabilityError::Interrupted {
            detail: format!(
                "{detail}; its sandbox could write the workspace, so what it changed before it \
                 stopped is not known"
            ),
        },
        other => other,
    }
}

fn stored(traceback: Option<oath_core::ids::ArtifactId>) -> String {
    traceback.map_or_else(String::new, |id| {
        format!("; its traceback is stored as artifact {id}")
    })
}

/// Why a child agent does not invoke `local_name`, an export of a skill
/// whose manifest declares network or secrets: each invocation asks for its
/// runner's own grants, which only a root agent asks for.
#[must_use]
pub fn child_invocation_refused(local_name: &str) -> String {
    format!(
        "`{local_name}` is an export of an executable skill whose manifest declares network or \
         secrets, which each invocation asks its person for, and a child agent never invokes \
         one: its root invokes it"
    )
}

/// `invoked` with every form of each value and stand-in `scrubber` holds
/// replaced in what it returned and in what its failure says. A result is
/// scrubbed as its JSON text, which a replacement keeps JSON; one that would no
/// longer parse is kept as the scrubbed text.
fn scrubbed(
    scrubber: &oath_execution::scrub::Scrubber,
    mut invoked: oath_execution::python::skill::Invoked,
) -> oath_execution::python::skill::Invoked {
    if !scrubber.is_active() {
        return invoked;
    }
    let text = |value: &str| {
        String::from_utf8_lossy(&oath_execution::scrub::Scrubber::whole(
            scrubber,
            value.as_bytes(),
        ))
        .into_owned()
    };
    invoked.outcome = match invoked.outcome {
        Ok(value) => {
            let scrubbed = text(&value.to_string());
            Ok(serde_json::from_str(&scrubbed).unwrap_or(serde_json::Value::String(scrubbed)))
        }
        Err(mut failure) => {
            failure.name = text(&failure.name);
            failure.message = text(&failure.message);
            failure.traceback = text(&failure.traceback);
            Err(failure)
        }
    };
    invoked
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_skill_reaches_the_filesystem_and_artifacts_only() {
        // A skill's host calls are the filesystem's and the artifacts', each
        // needing what a direct tool's call would.
        let none = serde_json::json!({});
        assert_eq!(
            needed("fs", "read", &none),
            Some(vec![named("filesystem.read")])
        );
        assert_eq!(
            needed("artifacts", "search", &none),
            Some(vec![named("artifact.read")])
        );
        assert_eq!(needed("proc", "run", &none), None);
        assert_eq!(
            needed("fs", "patch", &serde_json::json!("not a patch")),
            None
        );
        let create = serde_json::json!({"path": "new.txt", "operations": [
            {"op": "CREATE_FILE", "content": "x"}]});
        assert_eq!(
            needed("fs", "patch", &create),
            Some(vec![named("filesystem.create")])
        );
    }

    #[test]
    fn a_skill_stopped_part_way_is_never_a_definite_failure() {
        // A cancellation is ambiguous, and a failure of a skill that could
        // write the workspace is too; a timeout was already.
        assert!(matches!(
            skill_failed(FailureKind::Cancelled, "x", None),
            CapabilityError::Cancelled { .. }
        ));
        assert!(matches!(
            skill_failed(FailureKind::Timeout, "x", None),
            CapabilityError::Timeout { .. }
        ));
        let runtime = skill_failed(FailureKind::Runtime, "x", None);
        assert!(matches!(runtime, CapabilityError::ProcessFailed { .. }));
        assert!(matches!(
            ambiguous(runtime),
            CapabilityError::Interrupted { .. }
        ));
        assert!(matches!(
            ambiguous(CapabilityError::Cancelled { outcome: None }),
            CapabilityError::Cancelled { .. }
        ));
    }

    /// A handler that answers every call, so a refusal is the gate's.
    struct Answers;

    #[async_trait::async_trait]
    impl HostCallHandler for Answers {
        async fn call(
            &mut self,
            _service: &str,
            _method: &str,
            _arguments: serde_json::Value,
            _stop: tokio::sync::watch::Receiver<bool>,
        ) -> Result<serde_json::Value, HostCallError> {
            Ok(serde_json::json!("read"))
        }
    }

    /// A store holding the caller's `filesystem.read`, lasting until
    /// `expires_at`, and an invocation's grant derived from it.
    fn derived(
        expires_at: Option<oath_core::time::Timestamp>,
    ) -> (
        tempfile::TempDir,
        Arc<Database>,
        Arc<oath_store::EventWriter>,
        Arc<oath_core::time::FixedClock>,
        CapabilityGrant,
        Intersection,
    ) {
        use oath_core::capability::GrantConstraints;
        use oath_core::time::{Clock as _, FixedClock, Timestamp};
        let dir = tempfile::tempdir().unwrap();
        let db = Arc::new(
            Database::open(oath_store::DatabaseConfig::new(dir.path().join("state.db"))).unwrap(),
        );
        let clock = Arc::new(FixedClock::new(Timestamp::UNIX_EPOCH, 1_000_000));
        let writer = Arc::new(oath_store::EventWriter::new(
            Arc::clone(&db),
            clock.clone(),
            64,
        ));
        let grant = |subject, parent: Option<GrantId>, lifetime, expires_at| CapabilityGrant {
            id: writer.ids().next(),
            principal_id: oath_core::principal::LOCAL_USER,
            subject,
            capability: named("filesystem.read"),
            resource_scope: ResourceScope::Nothing,
            constraints: GrantConstraints::default(),
            issued_by: parent.map_or(
                GrantIssuer::Policy {
                    rule_id: oath_core::ids::PolicyRuleId::generate(),
                },
                |parent_grant_id| GrantIssuer::Delegation { parent_grant_id },
            ),
            reason: "a test".into(),
            parent_grant_id: parent,
            lifetime,
            delegation_policy: DelegationPolicy::default(),
            created_at: Timestamp::UNIX_EPOCH,
            expires_at,
            consumed_at: None,
            held_for_operation_id: None,
            status: GrantStatus::Active,
        };
        let caller = grant(
            GrantSubject::Agent(oath_core::ids::AgentId::generate()),
            None,
            if expires_at.is_some() {
                GrantLifetime::TimeLease
            } else {
                GrantLifetime::Session
            },
            expires_at,
        );
        let invocation = grant(
            GrantSubject::SkillInvocation(OperationId::generate()),
            Some(caller.id),
            GrantLifetime::Operation,
            None,
        );
        // The principal the grants name, recorded with the first.
        let mut principal = Some(StateMutation::InsertPrincipal(Box::new(
            oath_core::principal::Principal {
                id: oath_core::principal::LOCAL_USER,
                kind: oath_core::principal::PrincipalKind::User,
                display_name: None,
                tenant_scope: None,
                status: oath_core::principal::PrincipalStatus::Active,
                created_at: Timestamp::UNIX_EPOCH,
            },
        )));
        for stored in [&caller, &invocation] {
            writer
                .commit(
                    NewEvent::builder(
                        StreamRef::capability(stored.id),
                        clock.now(),
                        DomainEvent::CapabilityGrantIssued(CapabilityGrantIssued::from(stored)),
                    )
                    .build(),
                    principal
                        .take()
                        .into_iter()
                        .chain([StateMutation::InsertCapabilityGrant(Box::new(
                            stored.clone(),
                        ))])
                        .collect(),
                )
                .unwrap();
        }
        let intersection = Intersection {
            held: vec![(named("filesystem.read"), invocation.id)],
        };
        (dir, db, writer, clock, caller, intersection)
    }

    /// What the gate answers a skill's `fs.read`.
    async fn read_through(
        db: &Database,
        clock: &dyn oath_core::time::Clock,
        intersection: &Intersection,
    ) -> Result<serde_json::Value, HostCallError> {
        let mut inner = Answers;
        let scrubber = oath_execution::scrub::Scrubber::none();
        let mut gate = Gate {
            db,
            clock,
            intersection,
            scrubber: &scrubber,
            inner: &mut inner,
            denied: false,
        };
        let (_stop, stopped) = tokio::sync::watch::channel(false);
        let answer = gate
            .call("fs", "read", serde_json::json!({}), stopped)
            .await;
        assert_eq!(gate.denied, answer.is_err(), "{answer:?}");
        answer
    }

    // ("One rule for a grant's chain"): an invocation's grant is usable only
    // while the caller's grant it was derived from is, so a person revoking the
    // caller's grant, or its lease lapsing, refuses the skill's next call
    // though the invocation's own record is still ACTIVE.
    #[tokio::test]
    async fn a_skills_call_is_refused_once_the_grant_its_own_derives_from_is_revoked_or_lapsed() {
        use oath_core::time::{Clock as _, Timestamp};
        let (_dir, db, writer, clock, caller, intersection) = derived(None);
        assert!(
            read_through(&db, clock.as_ref(), &intersection)
                .await
                .is_ok()
        );
        writer
            .commit(
                NewEvent::builder(
                    StreamRef::capability(caller.id),
                    clock.now(),
                    DomainEvent::CapabilityGrantRevoked(oath_core::event::CapabilityGrantRevoked {
                        grant_id: caller.id,
                        reason: "a person withdrew it".into(),
                    }),
                )
                .build(),
                vec![StateMutation::RevokeCapabilityGrant {
                    grant_id: caller.id,
                }],
            )
            .unwrap();
        let refused = read_through(&db, clock.as_ref(), &intersection)
            .await
            .unwrap_err();
        assert_eq!(refused.kind, "denied", "revoked: {refused:?}");

        let lease = Timestamp::UNIX_EPOCH.saturating_add(Duration::from_secs(3_600));
        let (_dir, db, _writer, clock, _caller, intersection) = derived(Some(lease));
        assert!(
            read_through(&db, clock.as_ref(), &intersection)
                .await
                .is_ok()
        );
        clock.advance(Duration::from_secs(7_200));
        let refused = read_through(&db, clock.as_ref(), &intersection)
            .await
            .unwrap_err();
        assert_eq!(refused.kind, "denied", "lapsed: {refused:?}");
    }

    // A skill's runner holding a revealed value or a stand-in may not hand it
    // to the host in a call's arguments, which the caller's handler records
    // with its operation: the call is refused before the handler is reached, in
    // its JSON text or in a string escaping would hide, and a call carrying
    // neither goes on.
    #[tokio::test]
    async fn a_skills_host_call_carrying_a_value_or_stand_in_it_holds_is_refused_before_it_is_recorded()
     {
        struct Recorded(Vec<serde_json::Value>);

        #[async_trait::async_trait]
        impl HostCallHandler for Recorded {
            async fn call(
                &mut self,
                _service: &str,
                _method: &str,
                arguments: serde_json::Value,
                _stop: tokio::sync::watch::Receiver<bool>,
            ) -> Result<serde_json::Value, HostCallError> {
                self.0.push(arguments);
                Ok(serde_json::json!("done"))
            }
        }

        const REVEALED: &str = "npm_revealed\"value\\0123";
        const STAND_IN: &str = "oath_si_0123456789abcdef";
        let (_dir, db, _writer, clock, _caller, intersection) = derived(None);
        let scrubber =
            oath_execution::scrub::Scrubber::for_values([REVEALED.as_bytes(), STAND_IN.as_bytes()]);
        let mut inner = Recorded(Vec::new());
        let mut gate = Gate {
            db: &db,
            clock: clock.as_ref(),
            intersection: &intersection,
            scrubber: &scrubber,
            inner: &mut inner,
            denied: false,
        };
        let carrying = [
            ("fs", "read", serde_json::json!({ "path": STAND_IN })),
            (
                "fs",
                "search",
                serde_json::json!({ "query": format!("token {REVEALED}") }),
            ),
            (
                "fs",
                "patch",
                serde_json::json!({
                    "path": ".npmrc",
                    "operations": [{
                        "op": "CREATE_FILE",
                        "content": format!("//registry.npmjs.org/:_authToken={REVEALED}\n"),
                    }],
                }),
            ),
            ("artifacts", "search", serde_json::json!({ STAND_IN: 1 })),
        ];
        for (service, method, arguments) in carrying {
            let (_stop, stopped) = tokio::sync::watch::channel(false);
            let refused = gate
                .call(service, method, arguments, stopped)
                .await
                .unwrap_err();
            assert_eq!(refused.kind, "invalid_arguments", "{service}.{method}");
            assert!(!refused.message.contains(REVEALED));
            assert!(!refused.message.contains(STAND_IN));
        }
        assert!(!gate.denied, "carrying a value is not a want of authority");
        let (_stop, stopped) = tokio::sync::watch::channel(false);
        gate.call(
            "fs",
            "read",
            serde_json::json!({ "path": "notes.txt" }),
            stopped,
        )
        .await
        .unwrap();
        assert_eq!(inner.0, [serde_json::json!({ "path": "notes.txt" })]);
    }

    #[test]
    fn a_view_is_derived_from_the_intersection_alone() {
        let mut intersection = Intersection::default();
        assert_eq!(intersection.access(), WorkspaceAccess::Hidden);
        intersection
            .held
            .push((named("filesystem.read"), GrantId::generate()));
        assert_eq!(intersection.access(), WorkspaceAccess::ReadOnly);
        for name in VIEW_MUTATING {
            intersection.held.push((named(name), GrantId::generate()));
        }
        assert_eq!(intersection.access(), WorkspaceAccess::ReadWrite);
        assert!(reads_only(&named("artifact.read")));
        assert!(!reads_only(&named("filesystem.write")));
    }
}

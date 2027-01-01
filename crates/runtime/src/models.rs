//! The deployments a host routes to: declared, recorded, and built into the
//! one registry its router chooses from for every workload.
//!
//! ```text
//! /etc/oath/models.toml                 SYSTEM
//! $XDG_CONFIG_HOME/oath/models.toml     USER, replacing the system's by name
//! ```
//!
//! Read from the directories extensions and credential bindings are, and
//! never from a project's: a project can never declare a deployment or
//! change an endpoint. Configuring one is the consent to send a workspace's
//! content to it, and naming a memory workload the consent to send memory
//! there.
//!
//! The command line's flags remain, as a shorthand for one deployment of the
//! agent's and one of the curator's. A host given the agent's flags routes
//! the agent to that one and does not read `models.toml` for it.
//!
//! Every declared model and deployment is recorded when the host is built,
//! each found by its name, so a route decision names a record a later host
//! can read. A change is recorded again under the same identity, and a
//! deployment a file declared and no longer declares is kept, `UNAVAILABLE`.
//! A shorthand's records carry no configuration digest, and a host reading
//! the files leaves them as they are.

use std::path::Path;
use std::sync::Arc;

use oath_core::event::{
    DomainEvent, InferenceDeploymentRecorded, InferenceDeploymentUnavailable,
    InferenceModelRecorded, NewEvent, StreamRef,
};
use oath_core::inference::{
    CapabilityClaim, CapabilityClaimSource, ClaimSubject, CredentialSource, CredentialStatus,
    CredentialType, DeploymentDescriptor, DeploymentStatus, ModelConstraints, ModelDescriptor,
    ModelLifecycle, Pricing, ProviderKind, WorkloadClass, deployment_binding_target,
};
use oath_core::time::{Clock, Timestamp};
use oath_inference::access::Access;
use oath_inference::anthropic::{AnthropicAdapter, AnthropicDeployment};
use oath_inference::catalog::{ModelRegistry, RegisteredDeployment, constraints_of};
use oath_inference::compatible::{CompatibleAdapter, CompatibleDeployment};
use oath_inference::configuration::{
    self, Capabilities, Declarations, DeploymentDeclaration, MAX_MODELS_BYTES, ModelDeclaration,
};
use oath_inference::contract::ProviderAdapter;
use oath_inference::credential::{
    CredentialBinding, CredentialError, CredentialKind, CredentialResolver,
};
use oath_inference::google::{GoogleAdapter, GoogleDeployment};
use oath_inference::openai::{OpenaiAdapter, OpenaiDeployment};
use oath_inference::routing::{RoutingPermissions, RoutingPreferences};
use oath_inference::{ScriptFile, ScriptedModel};
use oath_store::repository::{catalog, credential};
use oath_store::{Database, EventWriter, StateMutation};

use crate::config::{ModelSource, RuntimeConfig};
use crate::error::{RuntimeError, RuntimeResult};

/// The file's name in each configuration directory.
pub const MODELS_FILE: &str = "models.toml";

/// The largest script a configured scripted deployment names.
/// **Provisional**: a script is a development fixture, and four megabytes
/// holds far more turns than any test writes.
pub const MAX_SCRIPT_BYTES: u64 = 4 * 1024 * 1024;

/// The shorthand's deployments, by role, each named for what it is.
const AGENT_SCRIPTED: &str = "scripted";
const AGENT_ANTHROPIC: &str = "anthropic";
const CURATOR_SCRIPTED: &str = "scripted-curator";
const CURATOR_ANTHROPIC: &str = "anthropic-curator";

/// What `directories`' `models.toml` files declare together: the system's,
/// then the person's in its place by name.
///
/// # Errors
///
/// Returns [`RuntimeError::Configuration`] naming the file for one that
/// cannot be read or is refused, and for declarations that do not hold
/// together.
pub fn read_declarations(
    directories: &oath_extensions::ExtensionDirectories,
) -> RuntimeResult<Declarations> {
    let read = |dir: Option<&Path>, layer| {
        dir.map(|dir| read_file(dir, layer))
            .transpose()
            .map(Option::unwrap_or_default)
    };
    let (system, system_text) = read(
        directories.system.as_deref(),
        oath_core::config_error::ConfigLayer::System,
    )?;
    let (user, user_text) = read(
        directories.user.as_deref(),
        oath_core::config_error::ConfigLayer::Person,
    )?;
    configuration::merge(system, user).map_err(|e| {
        // What the two files declare together is placed in the person's
        // file where it names the key, else the system's.
        let fault = e.fault().clone();
        let placed = [
            (
                directories.user.as_deref(),
                user_text,
                oath_core::config_error::ConfigLayer::Person,
            ),
            (
                directories.system.as_deref(),
                system_text,
                oath_core::config_error::ConfigLayer::System,
            ),
        ]
        .into_iter()
        .find_map(|(dir, text, layer)| {
            let dir = dir?;
            let text = text?;
            oath_core::config_error::locate(&text, &fault.key).map(|_| {
                oath_core::config_error::ConfigError::in_file(
                    &dir.join(MODELS_FILE),
                    Some(layer),
                    &text,
                    fault.clone(),
                )
            })
        });
        match placed {
            Some(error) => RuntimeError::Configuration(error.to_string()),
            None => RuntimeError::Configuration(format!("models.toml: {e}")),
        }
    })
}

/// The declarations in `dir`'s `models.toml`, of `layer`, and its text;
/// nothing for a file that is not there.
fn read_file(
    dir: &Path,
    layer: oath_core::config_error::ConfigLayer,
) -> RuntimeResult<(Declarations, Option<String>)> {
    check_file(&dir.join(MODELS_FILE), layer)
        .map_err(|error| RuntimeError::Configuration(error.to_string()))
}

/// The declarations the `models.toml` at `path`, of `layer`, holds, and its
/// text; nothing for a file that is not there. What refuses it is placed in
/// the file.
///
/// # Errors
///
/// The [`oath_core::config_error::ConfigError`] that refuses the host.
pub fn check_file(
    path: &Path,
    layer: oath_core::config_error::ConfigLayer,
) -> Result<(Declarations, Option<String>), oath_core::config_error::ConfigError> {
    use oath_core::config_error::{ConfigError, ConfigErrorKind};
    let text = match read_bounded(path, MAX_MODELS_BYTES) {
        Ok(Some(text)) => text,
        Ok(None) => return Ok((Declarations::default(), None)),
        Err(reason) => {
            let kind = if reason.starts_with("it is larger") {
                ConfigErrorKind::TooLarge
            } else {
                ConfigErrorKind::Syntax
            };
            return Err(ConfigError::of_file(path, Some(layer), kind, reason));
        }
    };
    match configuration::read(&text) {
        Ok(declarations) => Ok((declarations, Some(text))),
        Err(e) => Err(ConfigError::in_file(
            path,
            Some(layer),
            &text,
            e.fault().clone(),
        )),
    }
}

/// A file's text, `None` when it does not exist. A link is followed, as
/// the system's configuration commonly is one; a file over `max` bytes, or
/// not UTF-8, is refused.
fn read_bounded(path: &Path, max: u64) -> Result<Option<String>, String> {
    use std::io::Read as _;
    let file = match std::fs::File::open(path) {
        Ok(file) => file,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err("it cannot be read".to_owned()),
    };
    if !file.metadata().is_ok_and(|m| m.is_file()) {
        return Err("it is not a file".to_owned());
    }
    let mut bytes = Vec::new();
    file.take(max + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| "it cannot be read".to_owned())?;
    if bytes.len() as u64 > max {
        return Err(format!("it is larger than {max} bytes"));
    }
    String::from_utf8(bytes)
        .map(Some)
        .map_err(|_| "it is not UTF-8".to_owned())
}

/// The deployments `directories`' `credentials.toml` binds to a credential of
/// `kind`, by name: any such a binding is for, whichever binding it selects.
/// Whether the host keeps what that kind needs at all.
fn bound_by(
    kind: CredentialType,
    directories: &oath_extensions::ExtensionDirectories,
) -> std::collections::BTreeSet<String> {
    oath_extensions::discover_credentials(directories)
        .credentials
        .bindings
        .into_iter()
        .filter(|b| b.credential_type == kind)
        .filter_map(|b| match b.target {
            oath_extensions::credentials::BindingTarget::Deployment(name) => Some(name),
            _ => None,
        })
        .collect()
}

/// The deployments of `declarations` served on a ChatGPT plan, by name:
/// those whose own `credential` is a subscription binding for them. One that
/// also has a subscription binding but selects a key is billed per token, as
/// the router treats it.
#[must_use]
pub(crate) fn plan_deployments(
    declarations: &oath_inference::configuration::Declarations,
    directories: &oath_extensions::ExtensionDirectories,
) -> std::collections::BTreeSet<String> {
    let subscriptions: std::collections::BTreeMap<String, String> =
        oath_extensions::discover_credentials(directories)
            .credentials
            .bindings
            .into_iter()
            .filter(|b| b.credential_type == CredentialType::Subscription)
            .filter_map(|b| match b.target {
                oath_extensions::credentials::BindingTarget::Deployment(target) => {
                    Some((b.name, target))
                }
                _ => None,
            })
            .collect();
    declarations
        .deployments
        .iter()
        .filter(|d| {
            d.credential
                .as_ref()
                .and_then(|name| subscriptions.get(name))
                .is_some_and(|target| *target == d.name)
        })
        .map(|d| d.name.clone())
        .collect()
}

/// The directories whose files declare what `config` routes to; none where
/// it routes to no configured deployment.
fn declared_in(config: &RuntimeConfig) -> Option<&oath_extensions::ExtensionDirectories> {
    match &config.model {
        ModelSource::Declared(declared) => Some(&declared.directories),
        ModelSource::Configured => Some(&config.extension_directories),
        _ => None,
    }
}

/// `config`, given what the host keeps beside keys where it routes to a
/// deployment that needs it and was given none: its accounts for one on a plan
/// ([`with_host_accounts`]), and its cloud identities for one with no key.
pub(crate) fn with_host_credentials(config: RuntimeConfig) -> RuntimeConfig {
    with_host_cloud_identities(with_host_accounts(config))
}

fn with_host_cloud_identities(config: RuntimeConfig) -> RuntimeConfig {
    if config.cloud_identities.is_some()
        || declared_in(&config)
            .is_none_or(|dirs| bound_by(CredentialType::CloudIdentity, dirs).is_empty())
    {
        return config;
    }
    match crate::cloud_identity::CloudIdentities::host() {
        Ok(identities) => config.with_cloud_identities(identities),
        Err(error) => {
            tracing::warn!(%error, "no deployment with no key can be given access");
            config
        }
    }
}

/// `config`, given the host's accounts where it routes to a deployment on a
/// plan and was given none: as the host's keyring is read for a key, the
/// host's state directory is for an account.
fn with_host_accounts(config: RuntimeConfig) -> RuntimeConfig {
    if config.accounts.is_some()
        || declared_in(&config)
            .is_none_or(|dirs| bound_by(CredentialType::Subscription, dirs).is_empty())
    {
        return config;
    }
    match oath_execution::account::AccountStore::host() {
        Ok(store) => config.with_accounts(store),
        Err(error) => {
            tracing::warn!(%error, "no account a plan deployment names can be read");
            config
        }
    }
}

/// What a configuration's `models.toml` files declare: the host's own
/// directories', or another's for [`ModelSource::Declared`], held to its one
/// deployment when it names one.
///
/// # Errors
///
/// As [`read_declarations`], and [`RuntimeError::Configuration`] for a
/// deployment to hold to that no file declares.
pub(crate) fn configured_declarations(config: &RuntimeConfig) -> RuntimeResult<Declarations> {
    match &config.model {
        ModelSource::Declared(declared) => {
            let mut declarations = read_declarations(&declared.directories)?;
            if let Some(only) = &declared.only {
                declarations.deployments.retain(|d| &d.name == only);
                if declarations.deployments.is_empty() {
                    return Err(RuntimeError::Configuration(format!(
                        "no models.toml declares deployment `{only}`"
                    )));
                }
            }
            Ok(declarations)
        }
        _ => read_declarations(&config.extension_directories),
    }
}

/// What a host's one router chooses.
#[derive(Debug)]
pub(crate) struct Registries {
    /// Every deployment, the agent's and the curator's: what each serves is
    /// the router's hard filter.
    pub(crate) registry: ModelRegistry,
    /// Whether any deployment serves a memory workload, without which the
    /// rules curate alone.
    pub(crate) curates: bool,
    /// Whether any is named to write down what is said in a recording.
    pub(crate) transcribes: bool,
}

/// What a host routes to, whole, as one moment had it: its one router, for every agent's calls
/// and its own.
#[derive(Debug)]
pub(crate) struct Routed {
    /// The router.
    pub(crate) router: oath_inference::Router,
    /// Whether one of its deployments curates memory.
    pub(crate) curates: bool,
    /// Whether one of them writes down what is said in a recording.
    pub(crate) transcribes: bool,
}

/// The one place a host's models are held. A turn routes to the end by what it began with, and a
/// call of the host's own by what is held as it is made.
#[derive(Debug, Clone)]
pub(crate) struct Models(Arc<std::sync::RwLock<Arc<Routed>>>);

impl Models {
    /// A place that holds `loaded`.
    pub(crate) fn new(loaded: Registries) -> Self {
        let health = Arc::new(oath_inference::health::Health::new());
        Self(Arc::new(std::sync::RwLock::new(Arc::new(Routed::new(
            loaded, health,
        )))))
    }

    /// What is held now.
    pub(crate) fn now(&self) -> Arc<Routed> {
        Arc::clone(
            &self
                .0
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
        )
    }

    /// Hold `loaded` in place of it, keeping what this host has observed of each deployment.
    pub(crate) fn take(&self, loaded: Registries) {
        let mut held = self
            .0
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let health = Arc::clone(held.router.health());
        *held = Arc::new(Routed::new(loaded, health));
    }
}

impl Routed {
    fn new(loaded: Registries, health: Arc<oath_inference::health::Health>) -> Self {
        Self {
            router: oath_inference::Router::new(loaded.registry).with_health(health),
            curates: loaded.curates,
            transcribes: loaded.transcribes,
        }
    }
}

/// What policy permits routing to do for one invocation in `context`: each
/// setting evaluated under the restrictive merge, a `DENY` from any rule
/// deciding. Fallback parsing is asked only when a schema is required, the one
/// case it changes. Fails closed: policy that cannot be read permits nothing.
pub(crate) fn permissions(
    db: &Database,
    context: oath_execution::setting::SettingContext,
    schema_required: bool,
) -> RoutingPermissions {
    permissions_instead(
        db,
        context,
        schema_required,
        oath_execution::setting::Instead::default(),
    )
}

/// [`permissions`], by the rules there would be with `instead`.
pub(crate) fn permissions_instead(
    db: &Database,
    context: oath_execution::setting::SettingContext,
    schema_required: bool,
    instead: oath_execution::setting::Instead<'_>,
) -> RoutingPermissions {
    use oath_core::capability::PolicySetting;
    let permits = |setting: PolicySetting| {
        oath_execution::setting::permits_instead_or_not(db, setting, context, instead)
    };
    RoutingPermissions {
        structured_output_fallback: schema_required
            && permits(PolicySetting::StructuredOutputFallbackParsing),
        cloud: permits(PolicySetting::RoutingCloud),
        anthropic: permits(PolicySetting::ProviderAnthropic),
        openai: permits(PolicySetting::ProviderOpenai),
        google: permits(PolicySetting::ProviderGoogle),
        openai_compatible: permits(PolicySetting::ProviderOpenaiCompatible),
        degraded_fallback: permits(PolicySetting::RoutingDegradedFallback),
    }
}

/// One deployment planned: what declares it and how its adapter is built.
#[derive(Debug, Clone)]
struct Planned {
    model: ModelDeclaration,
    deployment: DeploymentDeclaration,
    /// Whether a file declared it, so its records carry its digest.
    from_file: bool,
    adapter: AdapterPlan,
}

#[derive(Debug, Clone)]
enum AdapterPlan {
    /// The shorthand's scripted model, its script given as text.
    Script(String),
    /// A configured scripted deployment, its script read from its path.
    ScriptFile,
    /// The shorthand's Anthropic deployment, as the flags built it.
    Anthropic(Box<AnthropicDeployment>),
    /// A configured live deployment, its binding read from the store.
    Configured,
}

/// What a planned deployment became: its records and its adapter.
#[derive(Clone)]
struct Built {
    model: ModelDescriptor,
    deployment: DeploymentDescriptor,
    adapter: Arc<dyn ProviderAdapter>,
    /// The binding its route decisions name: the stored one, or the
    /// shorthand's, minted by the flags as it was before bindings were
    /// stored and named by no record, so its deployment names none.
    decision_binding: Option<oath_core::ids::CredentialBindingId>,
    /// The account whose ChatGPT plan serves it, if one does.
    plan_account: Option<String>,
    /// Whether its credential is a cloud identity's, got again as it runs out.
    renewed_credential: bool,
    /// What it is reached with, where it takes anything.
    reached_by: Option<oath_inference::catalog::ReachedBy>,
}

/// Whether [`load`] would take what `config` names, as far as can be told without recording
/// anything: what is read before anything is held.
///
/// # Errors
///
/// As [`load`], for declarations that do not hold together or a curator that cannot curate.
pub(crate) fn judge(config: &RuntimeConfig) -> RuntimeResult<()> {
    let declared = match &config.model {
        ModelSource::Configured | ModelSource::Declared(_) => configured_declarations(config)?,
        _ => read_declarations(&config.extension_directories)?,
    };
    let curator = config
        .curator_deployment
        .as_deref()
        .filter(|_| config.curator.is_none());
    if let Some(name) = curator {
        let workloads = (declared.deployments.iter())
            .find(|deployment| deployment.name == name)
            .map(|deployment| deployment.workloads.as_slice());
        if let Some(why) = curator_refusal(name, workloads) {
            return Err(RuntimeError::Configuration(why));
        }
    }
    Ok(())
}

/// Record what `config` declares and build the registry over it.
///
/// # Errors
///
/// Returns [`RuntimeError::Configuration`] for a declaration that cannot be
/// honoured: a binding not declared for its deployment, a provider this
/// build has no adapter for, a script that cannot be read; and the store's
/// error if a record cannot be committed.
pub(crate) fn load(
    db: &Database,
    writer: &EventWriter,
    clock: &dyn Clock,
    config: &RuntimeConfig,
    resolver: &Arc<dyn CredentialResolver>,
) -> RuntimeResult<Registries> {
    let (agent, from_files, preferences, minimums, after_refusal) = match &config.model {
        ModelSource::Configured | ModelSource::Declared(_) => {
            let declarations = configured_declarations(config)?;
            let preferences = declarations.preferences();
            let minimums = declarations.minimum_quality();
            let after_refusal = declarations.after_refusal();
            (
                plan_declarations(declarations),
                true,
                preferences,
                minimums,
                after_refusal,
            )
        }
        shorthand => (
            vec![plan_shorthand(shorthand, Role::Agent)?],
            false,
            RoutingPreferences::default(),
            Vec::new(),
            std::collections::BTreeMap::new(),
        ),
    };
    let curator = match &config.curator {
        None => None,
        Some(ModelSource::Configured | ModelSource::Declared(_)) => {
            return Err(RuntimeError::Configuration(
                "the curator's deployments are declared in models.toml by the memory \
                 workloads they serve, not named apart"
                    .to_owned(),
            ));
        }
        Some(shorthand) => Some(plan_shorthand(shorthand, Role::Curator)?),
    };
    // `memory.curator`, unless the flags name a curator of their own: the
    // one deployment of the host's `models.toml` that curates, which must
    // declare a memory workload, since declaring one is the consent to send
    // memory to it.
    let named = config
        .curator_deployment
        .as_deref()
        .filter(|_| config.curator.is_none());
    let mut curator = curator;
    let mut curator_from_file = false;
    if let Some(name) = named {
        let declared = if from_files {
            agent
                .iter()
                .find(|p| p.deployment.name == name)
                .map(|p| p.deployment.clone())
        } else {
            let mut declarations = read_declarations(&config.extension_directories)?;
            declarations.deployments.retain(|d| d.name == name);
            let planned = plan_declarations(declarations).into_iter().next();
            let declared = planned.as_ref().map(|p| p.deployment.clone());
            curator = planned;
            curator_from_file = true;
            declared
        };
        if let Some(why) = curator_refusal(name, declared.as_ref().map(|d| d.workloads.as_slice()))
        {
            return Err(RuntimeError::Configuration(why));
        }
    }
    if let Some(curator) = &curator
        && let Some(clash) = agent.iter().find(|p| p.model.name == curator.model.name)
        && !same_model(&clash.model, &curator.model)
    {
        return Err(RuntimeError::Configuration(format!(
            "the agent's and the curator's flags name model `{}` with different limits; \
             a model has one",
            curator.model.name
        )));
    }

    let mut transport = None;
    let mut built_agent = Vec::new();
    for planned in &agent {
        built_agent.push(record_and_build(
            db,
            writer,
            clock,
            config,
            planned,
            resolver,
            &mut transport,
        )?);
    }
    let built_curator = curator
        .as_ref()
        .map(|planned| {
            record_and_build(db, writer, clock, config, planned, resolver, &mut transport)
        })
        .transpose()?;
    if from_files {
        mark_undeclared(db, writer, clock, &agent)?;
    }

    // With `memory.curator`, the memory workloads reach the deployment it
    // names and no other; one declared from the file for a host whose agent
    // the flags name serves the memory workloads alone, so no agent's turn
    // reaches it. A deployment left serving nothing is left out, since an
    // empty list means every agent workload.
    let restricted: Vec<Built> = built_agent
        .iter()
        .chain(&built_curator)
        .filter_map(|b| {
            let Some(name) = named else {
                return Some(b.clone());
            };
            let mut b = b.clone();
            let before = b.deployment.workloads.clone();
            if b.deployment.name == name {
                if curator_from_file && !from_files {
                    b.deployment.workloads.retain(|w| is_memory(*w));
                }
            } else {
                b.deployment.workloads.retain(|w| !is_memory(*w));
                if b.deployment.workloads.is_empty() && !before.is_empty() {
                    return None;
                }
            }
            Some(b)
        })
        .collect();
    let registry = |built: &[&Built]| {
        ModelRegistry::new(
            built
                .iter()
                .map(|b| {
                    let mut entry = RegisteredDeployment::new(
                        b.model.clone(),
                        b.deployment.clone(),
                        Arc::clone(&b.adapter),
                    );
                    if let Some(binding) = b.decision_binding {
                        entry = entry.with_credential_binding(binding);
                    }
                    if let Some(account) = &b.plan_account {
                        entry = entry.on_plan(account.clone());
                    }
                    if b.renewed_credential {
                        entry = entry.with_renewed_credential();
                    }
                    if let Some(by) = &b.reached_by {
                        entry = entry.reached_by(by.clone());
                    }
                    entry
                })
                .collect(),
        )
        .with_preferences(preferences)
        .with_minimum_quality(minimums.clone())
        .with_after_refusal(after_refusal.clone())
        .with_digest(catalog_digest(
            built,
            preferences,
            &minimums,
            &after_refusal,
        ))
    };
    // One registry for every workload: the curator's flags' deployment serves
    // the memory workloads alone, so no agent's turn reaches it, and a file's
    // deployments serve what each names.
    let all: Vec<&Built> = restricted.iter().collect();
    let curates = all.iter().any(|b| {
        b.deployment.serves(WorkloadClass::MemoryExtraction)
            || b.deployment.serves(WorkloadClass::MemoryConsolidation)
    });
    let transcribes = all
        .iter()
        .any(|b| b.deployment.serves(WorkloadClass::Transcription));
    Ok(Registries {
        registry: registry(&all),
        curates,
        transcribes,
    })
}

/// Who would do each kind of work by the files `layers` are, asked of the router itself: a
/// registry built of them as a start builds one, with nothing sent and nothing recorded but in a
/// store of its own, which is gone once it has answered. `permissions` is what policy lets the work
/// go to.
///
/// # Errors
///
/// Why it cannot be told: files no start would take, or a host with no folder of its own.
pub(crate) fn who_does_what(
    layers: &crate::layers::Layers,
    config: &RuntimeConfig,
    resolver: &Arc<dyn CredentialResolver>,
    permissions: RoutingPermissions,
) -> Result<crate::changing::Work, String> {
    /// A folder that is gone once this is.
    struct Gone(std::path::PathBuf);
    impl Drop for Gone {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
    use std::os::unix::fs::DirBuilderExt as _;
    let state = (config.state_dir.as_deref())
        .ok_or_else(|| "this host has no folder of its own".to_owned())?;
    let clock = oath_core::time::SystemClock;
    let at = state.join(format!("judging-{}", oath_core::ids::EventId::generate()));
    let made = |dir: &Path| {
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(dir)
            .map_err(|e| format!("what a change does cannot be worked out: {e}"))
    };
    made(&at)?;
    let gone = Gone(at.clone());
    for (dir, texts) in [("person", &layers.person), ("system", &layers.system)] {
        made(&at.join(dir))?;
        for (name, text) in [
            (MODELS_FILE, &texts.models),
            (crate::first_run::CREDENTIALS_FILE, &texts.credentials),
        ] {
            if let Some(text) = text {
                std::fs::write(at.join(dir).join(name), text)
                    .map_err(|e| format!("what a change does cannot be worked out: {e}"))?;
            }
        }
    }
    let directories = oath_extensions::ExtensionDirectories {
        system: Some(at.join("system")),
        user: Some(at.join("person")),
        project: false,
    };
    let curator = (crate::options::named("memory.curator"))
        .and_then(|setting| layers.values(setting).into_iter().next())
        .and_then(|value| value.value.as_str().map(str::to_owned));
    let mut config = config.clone();
    config.model = ModelSource::Declared(crate::config::DeclaredModels {
        directories: directories.clone(),
        only: None,
    });
    config.extension_directories = directories;
    config.curator = None;
    config.curator_deployment = curator;
    let told = |e: RuntimeError| e.to_string();
    if configured_declarations(&config).map_err(told)?.is_empty() {
        return Ok(Vec::new());
    }
    let db = Database::open(oath_store::DatabaseConfig::new(at.join("state.db")))
        .map_err(|e| e.to_string())?;
    let db = Arc::new(db);
    let writer = EventWriter::new(Arc::clone(&db), Arc::new(clock), 1);
    // The bindings its deployments name, as a start records them.
    oath_extensions::sync(
        &db,
        &writer,
        &clock,
        &oath_extensions::discover_credentials(&config.extension_directories),
        oath_core::principal::LOCAL_USER,
    )
    .map_err(|e| e.to_string())?;
    let registries = load(&db, &writer, &clock, &config, resolver).map_err(told)?;
    let router = oath_inference::Router::new(registries.registry);
    let out = oath_core::inference::WorkloadClass::ALL
        .into_iter()
        .filter_map(|work| {
            let (intent, demand) = asked_of(work, clock.now());
            let mut request = oath_inference::routing::RouteRequest::new(&intent, &demand);
            request.permissions = permissions;
            let id = oath_core::ids::RouteDecisionId::generate();
            // Where nobody may or can, nobody does it.
            let route = router.route(id, &request, clock.now()).ok()?.decision;
            let chosen = (router.registry().deployments().iter())
                .find(|entry| entry.id() == route.selected_deployment_id)?;
            Some((work, chosen.deployment.name.clone()))
        })
        .collect();
    drop(gone);
    Ok(out)
}

/// An ordinary piece of `work`, to ask a router whom it would give it to.
fn asked_of(
    work: WorkloadClass,
    now: Timestamp,
) -> (
    oath_core::inference::InferenceIntent,
    oath_core::context::ContextDemand,
) {
    use oath_core::inference::{InferenceIntent, InferenceRequirements, Modality};
    let session_id = oath_core::ids::SessionId::generate();
    let uses_tools = matches!(
        work,
        WorkloadClass::AgentForeground | WorkloadClass::AgentSubtask | WorkloadClass::Verification
    );
    let modalities = match work {
        WorkloadClass::VisionAnalysis => vec![Modality::Text, Modality::Image],
        WorkloadClass::Transcription => vec![Modality::Text, Modality::Audio],
        _ => vec![Modality::Text],
    };
    let intent = InferenceIntent {
        id: oath_core::ids::InferenceIntentId::generate(),
        workload_class: work,
        session_id,
        agent_id: None,
        task_id: None,
        budget_id: None,
        context_demand_id: None,
        requirements: InferenceRequirements {
            required_modalities: modalities.clone(),
            requires_tools: uses_tools,
            ..InferenceRequirements::default()
        },
        desired_reasoning: None,
        created_at: now,
    };
    let demand = oath_core::context::ContextDemand {
        id: oath_core::ids::ContextDemandId::generate(),
        session_id,
        turn_id: None,
        agent_id: None,
        task_id: None,
        mandatory_semantic_roles: Vec::new(),
        estimated_mandatory_tokens: 4_000,
        estimated_desired_tokens: 16_000,
        expected_output_tokens: 1_000,
        minimum_output_capacity: Some(1_000),
        modality_requirements: modalities,
        tool_requirements: if uses_tools {
            vec!["exec".to_owned()]
        } else {
            Vec::new()
        },
        structured_output_required: false,
        local_deployment_required: false,
        stable_prefix_fingerprint: None,
        cache_affinity_hint: None,
        created_at: now,
    };
    (intent, demand)
}

/// The digest of what a registry holds, as recorded, and the preferences it
/// chooses by: what every route decision over it read of the configuration.
fn catalog_digest(
    built: &[&Built],
    preferences: RoutingPreferences,
    minimums: &[oath_core::inference::WorkloadScore],
    after_refusal: &std::collections::BTreeMap<String, String>,
) -> String {
    let mut hasher = blake3::Hasher::new();
    for b in built {
        let records =
            serde_json::to_vec(&(&b.model, &b.deployment)).expect("catalog records serialize");
        hasher.update(&records);
        hasher.update(b"\n");
    }
    hasher.update(format!("{preferences:?}\n{minimums:?}\n{after_refusal:?}").as_bytes());
    format!("blake3:{}", hasher.finalize().to_hex())
}

/// Whether `workload` is one of memory's.
/// Why the deployment `name`, its workloads as declared where a `models.toml`
/// declares it, cannot curate: declaring a memory workload is the consent to
/// send memory to it.
pub(crate) fn curator_refusal(name: &str, workloads: Option<&[WorkloadClass]>) -> Option<String> {
    let Some(workloads) = workloads else {
        return Some(format!(
            "memory.curator names deployment `{name}`, which no models.toml declares"
        ));
    };
    (!workloads.iter().any(|w| is_memory(*w))).then(|| {
        format!(
            "memory.curator names deployment `{name}`, which declares no memory workload; add \
             MEMORY_EXTRACTION or MEMORY_CONSOLIDATION to its workloads in models.toml, the \
             consent to send memory to it"
        )
    })
}

const fn is_memory(workload: WorkloadClass) -> bool {
    matches!(
        workload,
        WorkloadClass::MemoryExtraction | WorkloadClass::MemoryConsolidation
    )
}

fn same_model(a: &ModelDeclaration, b: &ModelDeclaration) -> bool {
    a.context_limit == b.context_limit
        && a.output_limit == b.output_limit
        && a.modalities == b.modalities
}

fn plan_declarations(declarations: Declarations) -> Vec<Planned> {
    declarations
        .deployments
        .iter()
        .map(|deployment| Planned {
            model: declarations
                .model(&deployment.model)
                .expect("merge checked every deployment's model")
                .clone(),
            deployment: deployment.clone(),
            from_file: true,
            adapter: if deployment.provider == ProviderKind::Scripted {
                AdapterPlan::ScriptFile
            } else {
                AdapterPlan::Configured
            },
        })
        .collect()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Role {
    Agent,
    Curator,
}

/// The flags' one deployment, declared as a file would declare it, with
/// what its adapter can do as its deployment's claims.
fn plan_shorthand(source: &ModelSource, role: Role) -> RuntimeResult<Planned> {
    let workloads = match role {
        Role::Agent => Vec::new(),
        Role::Curator => vec![
            WorkloadClass::MemoryExtraction,
            WorkloadClass::MemoryConsolidation,
        ],
    };
    let (name, model_name, family, version, constraints, adapter, provider, provider_model) =
        match source {
            ModelSource::Scripted { script } => {
                let constraints = scripted(script)?.constraints();
                let name = match role {
                    Role::Agent => AGENT_SCRIPTED,
                    Role::Curator => CURATOR_SCRIPTED,
                };
                (
                    name,
                    name.to_owned(),
                    "scripted".to_owned(),
                    "1".to_owned(),
                    constraints,
                    AdapterPlan::Script(script.clone()),
                    ProviderKind::Scripted,
                    String::new(),
                )
            }
            ModelSource::Anthropic(deployment) => {
                if !oath_core::inference::valid_catalog_name(&deployment.model) {
                    return Err(RuntimeError::Configuration(format!(
                        "`{}` is not a model's name: it is lowercase letters, digits, `-`, \
                         `.` and `_`",
                        oath_core::text::reveal(&deployment.model)
                    )));
                }
                (
                    match role {
                        Role::Agent => AGENT_ANTHROPIC,
                        Role::Curator => CURATOR_ANTHROPIC,
                    },
                    deployment.model.clone(),
                    ProviderKind::Anthropic.config_name().to_owned(),
                    deployment.model.clone(),
                    deployment.constraints.clone(),
                    AdapterPlan::Anthropic(Box::new(deployment.clone())),
                    ProviderKind::Anthropic,
                    deployment.model.clone(),
                )
            }
            ModelSource::Configured | ModelSource::Declared(_) => {
                unreachable!("the caller reads the files instead")
            }
        };
    let endpoint = match &adapter {
        AdapterPlan::Anthropic(deployment) => deployment.endpoint.clone(),
        _ => "in-process".to_owned(),
    };
    Ok(Planned {
        model: ModelDeclaration {
            name: model_name.clone(),
            family,
            version,
            provider_agnostic_name: None,
            modalities: constraints.supported_modalities.clone(),
            context_limit: constraints.context_limit,
            output_limit: constraints.output_limit,
            lifecycle: ModelLifecycle::Active,
            capabilities: Capabilities::default(),
            quality: Vec::new(),
            after_refusal: None,
            digest: String::new(),
        },
        deployment: DeploymentDeclaration {
            name: name.to_owned(),
            model: model_name.clone(),
            provider,
            provider_model,
            endpoint,
            credential: None,
            script: None,
            region: None,
            service_tier: None,
            context_limit: None,
            slots: None,
            local_network: false,
            pricing: None,
            policy_tags: Vec::new(),
            workloads,
            capabilities: Capabilities {
                tools: Some(constraints.supports_tools),
                structured_output: Some(constraints.supports_structured_output),
                reasoning: Some(constraints.supported_reasoning.clone()),
                image_long_edge: constraints.image_long_edge,
            },
            timeout: None,
            first_event: None,
            stall: None,
            prompt_cache: configuration::PromptCache::default(),
            serving: oath_inference::serving::Serving::default(),
            request: serde_json::Map::new(),
            headers: std::collections::BTreeMap::new(),
            identify: false,
            workspace: None,
            thinking_shown: configuration::ThinkingShown::default(),
            connection: configuration::Connection::default(),
            digest: String::new(),
        },
        from_file: false,
        adapter,
    })
}

/// A deployment's stream bounds: what it declares, the adapters' defaults
/// otherwise.
///
/// A compatible server may be one's own: it reads a long prompt before it says
/// anything, for as long as it would be quiet later, and it answers at its own
/// pace, so only its going quiet ends its answer. A `timeout_seconds` its person
/// set ends any.
fn stream_bounds(declared: &DeploymentDeclaration) -> oath_inference::sse::StreamBounds {
    let default = oath_inference::sse::StreamBounds::default();
    let own = declared.provider == ProviderKind::OpenaiCompatible;
    let stall = declared.stall.unwrap_or(default.stall);
    oath_inference::sse::StreamBounds {
        first_event: declared
            .first_event
            .unwrap_or(if own { stall } else { default.first_event }),
        stall,
        stall_set: declared.stall.is_some(),
        longest: declared
            .timeout
            .or(if own { None } else { default.longest }),
    }
}

/// The scripted model a script describes, with the window and the schema
/// support it sets.
fn scripted(script: &str) -> RuntimeResult<ScriptedModel> {
    let file = ScriptFile::parse(script)
        .map_err(|e| RuntimeError::Configuration(format!("the model script is not valid: {e}")))?;
    let context_limit = file.context_limit;
    let structured_output = file.structured_output;
    let modalities = file.modalities.clone();
    let for_less = file.for_less_after_ms.map(std::time::Duration::from_millis);
    let model = ScriptedModel::new(file.into_turns()).for_less(for_less);
    let mut constraints = model.constraints();
    if let Some(context_limit) = context_limit {
        constraints.context_limit = context_limit;
    }
    if let Some(structured_output) = structured_output {
        constraints.supports_structured_output = structured_output;
    }
    if let Some(modalities) = modalities {
        constraints.supported_modalities = modalities;
    }
    Ok(model.with_constraints(constraints))
}

fn record_and_build(
    db: &Database,
    writer: &EventWriter,
    clock: &dyn Clock,
    config: &RuntimeConfig,
    planned: &Planned,
    resolver: &Arc<dyn CredentialResolver>,
    transport: &mut Option<Arc<oath_inference::http::HyperTransport>>,
) -> RuntimeResult<Built> {
    let binding = match &planned.deployment.credential {
        Some(name) => Some(stored_binding(db, &planned.deployment.name, name)?),
        None => None,
    };
    let plan_account = plan_account(planned, binding.as_ref(), config)?;
    let renewed_credential = cloud_identity(planned, binding.as_ref(), config)?.is_some();
    let model = record_model(db, writer, clock, planned)?;
    let deployment = record_deployment(
        db,
        writer,
        clock,
        planned,
        model.id,
        binding.as_ref().map(|b| b.id),
    )?;
    let deployment_claims = catalog::claims(
        &db.reader()?,
        ClaimSubject::Deployment {
            deployment_id: deployment.id,
        },
    )?;
    let constraints = constraints_of(&model, &deployment, &deployment_claims);
    let decision_binding = match &planned.adapter {
        AdapterPlan::Anthropic(shorthand) => Some(shorthand.binding.id),
        _ => deployment.credential_binding_id,
    };
    let reached_by = reached_by(planned, binding.as_ref(), resolver, config);
    let adapter = adapter(
        planned,
        &deployment,
        constraints,
        binding,
        resolver,
        config,
        transport,
    )?;
    Ok(Built {
        model,
        deployment,
        adapter,
        decision_binding,
        plan_account,
        renewed_credential,
        reached_by,
    })
}

/// What `planned` is reached with, by its `binding` or its flag's, and how what is there of it is read.
fn reached_by(
    planned: &Planned,
    binding: Option<&oath_core::inference::CredentialBinding>,
    resolver: &Arc<dyn CredentialResolver>,
    config: &RuntimeConfig,
) -> Option<oath_inference::catalog::ReachedBy> {
    use oath_inference::health::{CredentialNow, CredentialRead};
    let (name, kind, sources) = match (&planned.adapter, binding) {
        (AdapterPlan::Anthropic(shorthand), _) => (
            shorthand.binding.name.clone(),
            CredentialKind::ApiKey,
            shorthand.binding.sources.clone(),
        ),
        (_, Some(binding)) => (
            binding.name.clone(),
            match binding.credential_type {
                CredentialType::Subscription => CredentialKind::Subscription,
                CredentialType::CloudIdentity => CredentialKind::CloudIdentity,
                _ => CredentialKind::ApiKey,
            },
            binding.storage_ref.clone(),
        ),
        (_, None) => return None,
    };
    let now = match kind {
        CredentialKind::ApiKey => {
            let (resolver, name) = (Arc::clone(resolver), name.clone());
            // Of this host's life alone, so that what it gives says nothing of a key.
            let told_apart = std::hash::RandomState::new();
            Some(CredentialNow::new(move || {
                use std::hash::BuildHasher as _;
                match resolver.resolve(&name, &sources) {
                    Ok(key) => CredentialRead::There(told_apart.hash_one(key.expose_to_send())),
                    // One that its host could not ask of a keyring may be there.
                    Err(CredentialError::Missing { unread: true, .. }) => CredentialRead::Unread,
                    Err(CredentialError::Missing { .. } | CredentialError::NotFound { .. }) => {
                        CredentialRead::Absent
                    }
                    Err(CredentialError::Invalid { .. }) => CredentialRead::Unread,
                }
            }))
        }
        CredentialKind::Subscription => match (sources.as_slice(), &config.accounts) {
            ([CredentialSource::Account { account }], Some(store)) => {
                let (store, account) = (store.clone(), account.clone());
                Some(CredentialNow::new(move || match store.read(&account) {
                    Ok(Some(record))
                        if record.tokens.is_some()
                            && (record.scopes.iter())
                                .any(|scope| scope == crate::accounts::PLAN_SCOPE) =>
                    {
                        // One sign-in is as another: a refused one ends, which its record then says.
                        CredentialRead::There(1)
                    }
                    Ok(_) => CredentialRead::Absent,
                    Err(_) => CredentialRead::Unread,
                }))
            }
            _ => None,
        },
        // What vouches for it is asked as a call is made.
        _ => None,
    };
    Some(oath_inference::catalog::ReachedBy {
        binding: name,
        kind,
        now,
    })
}

/// The account whose ChatGPT plan serves `planned`, if its binding is a
/// subscription, once every rule a plan deployment keeps holds: it is OpenAI's,
/// at the plan's one endpoint, with no price, and the host was given its
/// accounts.
fn plan_account(
    planned: &Planned,
    binding: Option<&oath_core::inference::CredentialBinding>,
    config: &RuntimeConfig,
) -> RuntimeResult<Option<String>> {
    let Some(binding) = binding.filter(|b| b.credential_type == CredentialType::Subscription)
    else {
        return Ok(None);
    };
    let name = &planned.deployment.name;
    let refuse = |why: String| {
        Err(RuntimeError::Configuration(format!(
            "deployment `{name}` {why}"
        )))
    };
    let [CredentialSource::Account { account }] = binding.storage_ref.as_slice() else {
        return refuse("names a subscription that is not read from one account".to_owned());
    };
    if planned.deployment.provider != ProviderKind::Openai {
        return refuse(format!(
            "is of {}, and a ChatGPT plan serves an `openai` deployment only",
            planned.deployment.provider.config_name()
        ));
    }
    let endpoint = config.plan_issuer.responses_endpoint();
    if planned.deployment.endpoint != endpoint {
        return refuse(format!(
            "is on a ChatGPT plan, which is served at {endpoint} alone: its access is never sent \
             anywhere else"
        ));
    }
    if planned.deployment.pricing.is_some() {
        return refuse(
            "is on a ChatGPT plan and declares a price; a plan is not billed per token".to_owned(),
        );
    }
    if !planned.deployment.headers.is_empty() || planned.deployment.identify {
        return refuse(
            "is on a ChatGPT plan, which is asked as its account and carries neither `headers` \
             nor `identify`"
                .to_owned(),
        );
    }
    if config.accounts.is_none() {
        return refuse(format!(
            "is on the ChatGPT plan of account `{account}`, and this host keeps no accounts"
        ));
    }
    Ok(Some(account.clone()))
}

/// The access of `planned`'s cloud identity, if its binding is one, once every rule such a
/// deployment keeps holds: what an exchange gives goes to the provider it was made with and
/// nowhere else, a cloud's to that cloud's own addresses, and the host has somewhere to keep
/// it. What a program of the person's prints goes to the address the person wrote beside it.
fn cloud_identity(
    planned: &Planned,
    binding: Option<&oath_core::inference::CredentialBinding>,
    config: &RuntimeConfig,
) -> RuntimeResult<Option<Access>> {
    use oath_inference::places::{Cloud, cloud};
    let Some(binding) = binding.filter(|b| b.credential_type == CredentialType::CloudIdentity)
    else {
        return Ok(None);
    };
    let name = &planned.deployment.name;
    let refuse = |why: String| {
        Err(RuntimeError::Configuration(format!(
            "deployment `{name}` {why}"
        )))
    };
    let [source] = binding.storage_ref.as_slice() else {
        return refuse("names a cloud identity that is not read from one source".to_owned());
    };
    let Some(identities) = &config.cloud_identities else {
        return refuse(
            "has a `CLOUD_IDENTITY` credential, and this host has no state directory to keep \
             its access in"
                .to_owned(),
        );
    };
    let (provider, endpoint) = (planned.deployment.provider, &planned.deployment.endpoint);
    let endpoints = identities.endpoints();
    // Why a federation's access may not serve this deployment.
    let misplaced = |of: ProviderKind, to: &[String]| {
        if provider != of {
            Some(format!(
                "is of {}, and its credential is a federation with {}, whose access serves that \
                 provider's deployments only",
                provider.config_name(),
                of.config_name()
            ))
        } else if !to.contains(endpoint) {
            Some(format!(
                "has a `CLOUD_IDENTITY` credential, whose access is sent to {} alone, never \
                 anywhere else",
                to.join(" or ")
            ))
        } else {
            None
        }
    };
    match source {
        CredentialSource::AnthropicFederation { .. } => {
            let to = std::slice::from_ref(&endpoints.messages);
            if let Some(why) = misplaced(ProviderKind::Anthropic, to) {
                return refuse(why);
            }
        }
        CredentialSource::OpenaiFederation { .. } => {
            if let Some(why) = misplaced(ProviderKind::Openai, &endpoints.openai) {
                return refuse(why);
            }
        }
        CredentialSource::AccessCommand(_)
            if endpoint.starts_with("http://")
                && !oath_inference::http::is_this_machine(endpoint) =>
        {
            return refuse(
                "has access a program prints, which is sent by HTTPS, or to this machine: over \
                 plain HTTP whoever shares the network reads it"
                    .to_owned(),
            );
        }
        CredentialSource::GoogleCredentials { .. }
            if cloud(endpoint) != Some(Cloud::Google) && !endpoints.stands_for_google(endpoint) =>
        {
            return refuse(
                "has Google's credentials, whose access is sent to Google's own addresses for \
                 models alone: `aiplatform.googleapis.com`, those of its regions, and \
                 `claude.googleapis.com`"
                    .to_owned(),
            );
        }
        CredentialSource::AwsCommand(_) => {
            if !matches!(cloud(endpoint), Some(Cloud::Amazon(_))) {
                return refuse(
                    "has a session of Amazon's, which signs requests to Amazon's own addresses \
                     for models alone: `bedrock-runtime.<region>.amazonaws.com`, \
                     `bedrock-mantle.<region>.api.aws` and \
                     `aws-external-anthropic.<region>.api.aws`"
                        .to_owned(),
                );
            }
            return identities
                .sessions(&binding.name, source)
                .map(|sessions| Some(Access::signed(Arc::new(sessions))))
                .or_else(|why| refuse(format!("has a credential that signs nothing: {why}")));
        }
        _ => {}
    }
    identities
        .of(&binding.name, source)
        .map(|identity| Some(Access::tokens(Arc::new(identity))))
        .or_else(|why| refuse(format!("has a credential that gives no access: {why}")))
}

/// `binding`, a deployment's of `provider`, as an adapter names it.
fn named(
    binding: oath_core::inference::CredentialBinding,
    provider: ProviderKind,
) -> CredentialBinding {
    CredentialBinding {
        id: binding.id,
        name: binding.name,
        kind: match binding.credential_type {
            CredentialType::CloudIdentity => CredentialKind::CloudIdentity,
            CredentialType::Subscription => CredentialKind::Subscription,
            _ => CredentialKind::ApiKey,
        },
        provider: provider.config_name().to_owned(),
        sources: binding.storage_ref,
    }
}

/// Who calls for `planned`, by `binding`: its key, its cloud identity, or nobody where its
/// server asks nobody; and what each of its requests carries besides.
fn caller(
    planned: &Planned,
    binding: Option<&oath_core::inference::CredentialBinding>,
    config: &RuntimeConfig,
    resolver: &Arc<dyn CredentialResolver>,
) -> RuntimeResult<Access> {
    let access = match cloud_identity(planned, binding, config)? {
        Some(access) => access,
        None if binding.is_some() => Access::key(Arc::clone(resolver)),
        None => Access::nobody(),
    };
    Ok(access.with_headers(oath_inference::access::beside(&planned.deployment.headers)))
}

/// The identifier `planned`'s calls say their person by, where its person turned that on: 128
/// bits this machine made once, hashed, so it names nobody and is the same each time.
fn person(planned: &Planned, config: &RuntimeConfig) -> RuntimeResult<Option<String>> {
    if !planned.deployment.identify {
        return Ok(None);
    }
    let state = match (&config.accounts, &config.cloud_identities) {
        (Some(accounts), _) => Ok(accounts.state().clone()),
        (None, Some(identities)) => Ok(identities.store().state().clone()),
        (None, None) => oath_execution::account::StateDirectory::host().map_err(|e| e.to_string()),
    };
    state
        .and_then(|state| {
            state
                .host_id(crate::accounts::new_host_id)
                .map_err(|e| e.to_string())
        })
        .map(|id| {
            let mut name =
                blake3::derive_key("oath 2026-12-29 the person a call is for", id.as_bytes())
                    .iter()
                    .map(|byte| format!("{byte:02x}"))
                    .collect::<String>();
            name.truncate(32);
            Some(name)
        })
        .map_err(|why| {
            RuntimeError::Configuration(format!(
                "deployment `{}` says which person its calls are for, and this machine's \
                 identity cannot be kept: {why}",
                planned.deployment.name
            ))
        })
}

/// A deployment `models.toml` declares, ready to be probed: its records, as a host start records them, and
/// an adapter over
/// [`probing_constraints`](oath_inference::probe::probing_constraints), so that
/// every capability is sent for whatever is declared.
pub(crate) struct ProbeTarget {
    /// Its model's record.
    pub model: ModelDescriptor,
    /// Its record.
    pub deployment: DeploymentDescriptor,
    /// Its adapter, opened to everything a probe asks.
    pub adapter: Arc<dyn ProviderAdapter>,
}

/// The deployment `name`, as `config`'s `models.toml` files declare it.
///
/// # Errors
///
/// Returns [`RuntimeError::NotFound`] for a name no file declares, and
/// [`RuntimeError::Configuration`] for a host routing a shorthand's flags,
/// whose deployment is not a configured one, and for a declaration that
/// cannot be honoured, as a host start does.
pub(crate) fn probe_target(
    db: &Database,
    writer: &EventWriter,
    clock: &dyn Clock,
    config: &RuntimeConfig,
    resolver: &Arc<dyn CredentialResolver>,
    name: &str,
) -> RuntimeResult<ProbeTarget> {
    if !matches!(config.model, ModelSource::Configured) {
        return Err(RuntimeError::Configuration(
            "a probe reaches a deployment models.toml declares, not the flags' shorthand"
                .to_owned(),
        ));
    }
    let planned = plan_declarations(read_declarations(&config.extension_directories)?)
        .into_iter()
        .find(|planned| planned.deployment.name == name)
        .ok_or_else(|| RuntimeError::NotFound(format!("deployment `{name}` in models.toml")))?;
    let binding = match &planned.deployment.credential {
        Some(credential) => Some(stored_binding(db, &planned.deployment.name, credential)?),
        None => None,
    };
    plan_account(&planned, binding.as_ref(), config)?;
    cloud_identity(&planned, binding.as_ref(), config)?;
    let model = record_model(db, writer, clock, &planned)?;
    let deployment = record_deployment(
        db,
        writer,
        clock,
        &planned,
        model.id,
        binding.as_ref().map(|b| b.id),
    )?;
    let claims = catalog::claims(
        &db.reader()?,
        ClaimSubject::Deployment {
            deployment_id: deployment.id,
        },
    )?;
    let mut constraints = oath_inference::probe::probing_constraints(
        &constraints_of(&model, &deployment, &claims),
        deployment.provider,
    );
    // Shown what its model declares, not what an earlier finding narrowed
    // routing to: a deployment found once not to read an image is asked
    // again at every probe, so a later one that passes can restore `IMAGE`
    // ("where claimed"). One that declares no image is still never sent one.
    constraints
        .supported_modalities
        .clone_from(&model.modalities);
    let adapter = adapter(
        &planned,
        &deployment,
        constraints,
        binding,
        resolver,
        config,
        &mut None,
    )?;
    Ok(ProbeTarget {
        model,
        deployment,
        adapter,
    })
}

/// The stored binding a deployment's `credential` names, which must be one
/// `credentials.toml` declares for that deployment.
fn stored_binding(
    db: &Database,
    deployment: &str,
    name: &str,
) -> RuntimeResult<oath_core::inference::CredentialBinding> {
    let found = credential::find(&db.reader()?, name)?
        .filter(|b| b.status == CredentialStatus::Active)
        .ok_or_else(|| {
            RuntimeError::Configuration(format!(
                "deployment `{deployment}` names credential `{name}`, which credentials.toml \
                 does not declare"
            ))
        })?;
    if found.provider_or_integration != deployment_binding_target(deployment) {
        return Err(RuntimeError::Configuration(format!(
            "deployment `{deployment}` names credential `{name}`, which credentials.toml \
             declares for something else; a binding names the `deployment` it is for"
        )));
    }
    Ok(found)
}

fn record_model(
    db: &Database,
    writer: &EventWriter,
    clock: &dyn Clock,
    planned: &Planned,
) -> RuntimeResult<ModelDescriptor> {
    let declared = &planned.model;
    let stored = catalog::find_model(&db.reader()?, &declared.name)?;
    let id = stored
        .as_ref()
        .map_or_else(|| writer.ids().next(), |m| m.id);
    let subject = ClaimSubject::Model { model_id: id };
    let stored_declared: Vec<CapabilityClaim> = stored
        .as_ref()
        .map(|m| declared_of(&m.capability_claims))
        .unwrap_or_default();
    let model = ModelDescriptor {
        id,
        name: declared.name.clone(),
        family: declared.family.clone(),
        version: declared.version.clone(),
        provider_agnostic_name: declared.provider_agnostic_name.clone(),
        modalities: declared.modalities.clone(),
        context_limit: declared.context_limit,
        output_limit: declared.output_limit,
        capability_claims: keep_observed(
            declared.capabilities.claims(subject, clock.now()),
            &stored_declared,
        ),
        benchmark_scores: declared.quality.clone(),
        lifecycle_status: declared.lifecycle,
        config_digest: planned.from_file.then(|| declared.digest.clone()),
    };
    // Claims compare as a set: the store reads them back by capability.
    let unchanged = stored.as_ref().is_some_and(|stored| {
        let mut stored = stored.clone();
        stored.capability_claims = model.capability_claims.clone();
        stored == model && same_claims(&stored_declared, &model.capability_claims)
    });
    if !unchanged {
        writer.commit(
            NewEvent::builder(
                StreamRef::system(),
                clock.now(),
                DomainEvent::InferenceModelRecorded(InferenceModelRecorded {
                    model: model.clone(),
                }),
            )
            .build(),
            vec![StateMutation::RecordModel(Box::new(model.clone()))],
        )?;
    }
    // Read back, so the model the registry holds carries every claim the
    // store has of it.
    Ok(catalog::get_model(&db.reader()?, id)?.unwrap_or(model))
}

fn record_deployment(
    db: &Database,
    writer: &EventWriter,
    clock: &dyn Clock,
    planned: &Planned,
    model_id: oath_core::ids::ModelId,
    credential_binding_id: Option<oath_core::ids::CredentialBindingId>,
) -> RuntimeResult<DeploymentDescriptor> {
    let declared = &planned.deployment;
    let reader = db.reader()?;
    let stored = catalog::find_deployment(&reader, &declared.name)?;
    let id = stored
        .as_ref()
        .map_or_else(|| writer.ids().next(), |d| d.id);
    let subject = ClaimSubject::Deployment { deployment_id: id };
    let stored_declared = match &stored {
        Some(_) => declared_of(&catalog::claims(&reader, subject)?),
        None => Vec::new(),
    };
    drop(reader);
    let pricing = declared.pricing.as_ref().map(|p| {
        let mut pricing = Pricing {
            effective_from: p.effective_from.unwrap_or_else(|| clock.now()),
            input_micros_per_mtok: p.input_micros_per_mtok,
            output_micros_per_mtok: p.output_micros_per_mtok,
            cached_input_micros_per_mtok: p.cached_input_micros_per_mtok,
            cache_write_micros_per_mtok: p.cache_write_micros_per_mtok,
            lasting_cache_write_micros_per_mtok: p.lasting_cache_write_micros_per_mtok,
            reasoning_micros_per_mtok: p.reasoning_micros_per_mtok,
            sound_minute_micros: p.sound_minute_micros,
            search_thousand_micros: p.search_thousand_micros,
            long: p.long,
        };
        // A price the file does not date took effect when first recorded,
        // and stays dated so while it is unchanged.
        if p.effective_from.is_none()
            && let Some(before) = stored.as_ref().and_then(|d| d.pricing.as_ref())
            && same_prices(before, &pricing)
        {
            pricing.effective_from = before.effective_from;
        }
        pricing
    });
    let deployment = DeploymentDescriptor {
        id,
        name: declared.name.clone(),
        model_id,
        provider: declared.provider,
        provider_model: declared.provider_model.clone(),
        endpoint: declared.endpoint.clone(),
        region: declared.region.clone(),
        credential_binding_id,
        credential_pool_id: None,
        service_tier: declared.service_tier.clone(),
        context_override: declared.context_limit,
        slots: declared.slots,
        local_network: declared.local_network,
        pricing,
        // Where it is reached, as its address says, beside what the
        // operator declared.
        policy_tags: configuration::location(
            declared.provider,
            &declared.endpoint,
            declared.local_network,
        )
        .into_iter()
        .chain(declared.policy_tags.iter().copied())
        .collect(),
        workloads: declared.workloads.clone(),
        status: DeploymentStatus::Available,
        config_digest: planned.from_file.then(|| declared.digest.clone()),
    };
    let declared_claims = keep_observed(
        declared.capabilities.claims(subject, clock.now()),
        &stored_declared,
    );
    let unchanged =
        stored.as_ref() == Some(&deployment) && same_claims(&stored_declared, &declared_claims);
    if !unchanged {
        writer.commit(
            NewEvent::builder(
                StreamRef::system(),
                clock.now(),
                DomainEvent::InferenceDeploymentRecorded(InferenceDeploymentRecorded {
                    deployment: deployment.clone(),
                    declared_claims: declared_claims.clone(),
                }),
            )
            .build(),
            vec![StateMutation::RecordDeployment {
                deployment: Box::new(deployment.clone()),
                declared_claims,
            }],
        )?;
    }
    Ok(deployment)
}

fn same_prices(a: &Pricing, b: &Pricing) -> bool {
    Pricing {
        effective_from: b.effective_from,
        ..a.clone()
    } == *b
}

fn declared_of(claims: &[CapabilityClaim]) -> Vec<CapabilityClaim> {
    claims
        .iter()
        .filter(|c| c.source == CapabilityClaimSource::Declared)
        .cloned()
        .collect()
}

/// A claim declared as before keeps when it was first declared, so a host
/// that starts again records nothing.
fn keep_observed(
    mut claims: Vec<CapabilityClaim>,
    stored: &[CapabilityClaim],
) -> Vec<CapabilityClaim> {
    for claim in &mut claims {
        if let Some(before) = stored
            .iter()
            .find(|s| s.capability == claim.capability && s.value == claim.value)
        {
            claim.observed_at = before.observed_at;
        }
    }
    claims
}

fn same_claims(a: &[CapabilityClaim], b: &[CapabilityClaim]) -> bool {
    let key = |claims: &[CapabilityClaim]| {
        let mut keys: Vec<(String, String, Timestamp)> = claims
            .iter()
            .map(|c| (c.capability.clone(), c.value.to_string(), c.observed_at))
            .collect();
        keys.sort();
        keys
    };
    key(a) == key(b)
}

/// Mark `UNAVAILABLE` every deployment a file declared and no file declares
/// now. The shorthand's, which no file declared, are left as they are.
fn mark_undeclared(
    db: &Database,
    writer: &EventWriter,
    clock: &dyn Clock,
    declared: &[Planned],
) -> RuntimeResult<()> {
    let stored = catalog::list_deployments(&db.reader()?)?;
    for deployment in stored {
        if deployment.status == DeploymentStatus::Unavailable
            || deployment.config_digest.is_none()
            || declared
                .iter()
                .any(|p| p.deployment.name == deployment.name)
        {
            continue;
        }
        writer.commit(
            NewEvent::builder(
                StreamRef::system(),
                clock.now(),
                DomainEvent::InferenceDeploymentUnavailable(InferenceDeploymentUnavailable {
                    deployment_id: deployment.id,
                    name: deployment.name.clone(),
                }),
            )
            .build(),
            vec![StateMutation::MarkDeploymentUnavailable(deployment.id)],
        )?;
    }
    Ok(())
}

fn adapter(
    planned: &Planned,
    deployment: &DeploymentDescriptor,
    constraints: ModelConstraints,
    binding: Option<oath_core::inference::CredentialBinding>,
    resolver: &Arc<dyn CredentialResolver>,
    config: &RuntimeConfig,
    transport: &mut Option<Arc<oath_inference::http::HyperTransport>>,
) -> RuntimeResult<Arc<dyn ProviderAdapter>> {
    // A subscription serves an `openai` deployment alone; `plan_account`
    // refused any other before its record.
    if let Some(binding) = &binding
        && binding.credential_type == CredentialType::Subscription
        && deployment.provider != ProviderKind::Openai
    {
        return Err(RuntimeError::Configuration(format!(
            "deployment `{}` is not OpenAI's, and a ChatGPT plan serves OpenAI's alone",
            deployment.name
        )));
    }
    let mut https = || -> RuntimeResult<Arc<oath_inference::http::HyperTransport>> {
        if let Some(transport) = transport {
            return Ok(Arc::clone(transport));
        }
        let built = Arc::new(oath_inference::http::HyperTransport::new().map_err(|e| {
            RuntimeError::Configuration(format!("the HTTPS transport could not be built: {e}"))
        })?);
        *transport = Some(Arc::clone(&built));
        Ok(built)
    };
    match &planned.adapter {
        AdapterPlan::Script(script) => Ok(Arc::new(scripted(script)?)),
        AdapterPlan::ScriptFile => {
            let path = planned
                .deployment
                .script
                .as_deref()
                .expect("a scripted declaration names its script");
            let text = read_bounded(path, MAX_SCRIPT_BYTES)
                .and_then(|text| text.ok_or_else(|| "it does not exist".to_owned()))
                .map_err(|reason| {
                    RuntimeError::Configuration(format!(
                        "deployment `{}`'s script: {reason}",
                        deployment.name
                    ))
                })?;
            let file = ScriptFile::parse(&text).map_err(|e| {
                RuntimeError::Configuration(format!(
                    "deployment `{}`'s script is not valid: {e}",
                    deployment.name
                ))
            })?;
            if file.context_limit.is_some()
                || file.structured_output.is_some()
                || file.modalities.is_some()
            {
                return Err(RuntimeError::Configuration(format!(
                    "deployment `{}`'s script sets what models.toml declares; its window \
                     and capabilities are its model's and its deployment's",
                    deployment.name
                )));
            }
            let for_less = file.for_less_after_ms.map(std::time::Duration::from_millis);
            let model = ScriptedModel::new(file.into_turns()).for_less(for_less);
            Ok(Arc::new(model.with_constraints(constraints)))
        }
        AdapterPlan::Anthropic(shorthand) => Ok(Arc::new(AnthropicAdapter::new(
            (**shorthand).clone(),
            // The resolver is the host's: it reads the credential at the
            // moment of a call, and the loop that drives the adapter never
            // holds the material.
            Arc::clone(resolver),
            https()?,
        ))),
        // A model that takes sound alone is asked for its words, in its provider's own
        // form for that.
        AdapterPlan::Configured if planned.model.only_hears() => {
            use oath_inference::transcription::{TranscriptionAdapter, TranscriptionDeployment};
            if binding
                .as_ref()
                .is_some_and(|binding| binding.credential_type == CredentialType::Subscription)
                || deployment.provider == ProviderKind::Anthropic
            {
                return Err(RuntimeError::Configuration(format!(
                    "deployment `{}` writes down what is said, which OpenAI's API, Google's or a \
                     server of your own serves, and no plan",
                    deployment.name
                )));
            }
            let access = caller(planned, binding.as_ref(), config, resolver)?;
            Ok(Arc::new(TranscriptionAdapter::reached_by(
                TranscriptionDeployment {
                    provider: deployment.provider,
                    model: deployment.provider_model.clone(),
                    endpoint: deployment.endpoint.clone(),
                    constraints,
                    binding: binding.map(|binding| CredentialBinding {
                        id: binding.id,
                        name: binding.name,
                        kind: CredentialKind::ApiKey,
                        provider: deployment.provider.config_name().to_owned(),
                        sources: binding.storage_ref,
                    }),
                    timeout: planned
                        .deployment
                        .timeout
                        .unwrap_or(oath_inference::transcription::DEFAULT_TIMEOUT),
                    reach: if planned.deployment.local_network {
                        oath_inference::http::Reach::ThisNetwork { plain_http: true }
                    } else {
                        oath_inference::http::Reach::Anywhere
                    },
                },
                access,
                https()?,
            )))
        }
        AdapterPlan::Configured => match deployment.provider {
            ProviderKind::Anthropic => {
                let binding = binding.expect("a live deployment of Anthropic names its binding");
                let access = caller(planned, Some(&binding), config, resolver)?;
                let declared = AnthropicDeployment {
                    model: deployment.provider_model.clone(),
                    endpoint: deployment.endpoint.clone(),
                    constraints,
                    binding: named(binding, ProviderKind::Anthropic),
                    timeout: planned
                        .deployment
                        .timeout
                        .unwrap_or(oath_inference::anthropic::DEFAULT_TIMEOUT),
                };
                Ok(Arc::new(
                    AnthropicAdapter::reached_by(declared, access, https()?)
                        .in_workspace(planned.deployment.workspace.clone())
                        .with_stream_bounds(stream_bounds(&planned.deployment))
                        .with_prompt_cache(planned.deployment.prompt_cache)
                        .served_as(planned.deployment.serving)
                        .known_as(person(planned, config)?)
                        .with_thinking_shown(planned.deployment.thinking_shown),
                ))
            }
            ProviderKind::Openai => {
                let binding = binding.expect("a live deployment of OpenAI names its binding");
                if binding.credential_type == CredentialType::Subscription {
                    let [CredentialSource::Account { account }] = binding.storage_ref.as_slice()
                    else {
                        return Err(RuntimeError::Configuration(format!(
                            "deployment `{}` names a subscription that is not read from one \
                             account",
                            deployment.name
                        )));
                    };
                    let store = config.accounts.clone().ok_or_else(|| {
                        RuntimeError::Configuration(format!(
                            "deployment `{}` is on a ChatGPT plan, and this host keeps no \
                             accounts",
                            deployment.name
                        ))
                    })?;
                    let plan = &config.plan_issuer;
                    let issuer_transport: Arc<dyn oath_inference::http::HttpTransport> =
                        match &plan.transport {
                            Some(transport) => Arc::clone(transport),
                            None => https()?,
                        };
                    let clock: Arc<dyn Clock> = plan
                        .clock
                        .clone()
                        .unwrap_or_else(|| Arc::new(oath_core::time::SystemClock));
                    return Ok(Arc::new(
                        OpenaiAdapter::on_plan(
                            OpenaiDeployment {
                                model: deployment.provider_model.clone(),
                                endpoint: deployment.endpoint.clone(),
                                constraints,
                                binding: CredentialBinding {
                                    id: binding.id,
                                    name: binding.name,
                                    kind: CredentialKind::Subscription,
                                    provider: ProviderKind::Openai.config_name().to_owned(),
                                    sources: binding.storage_ref.clone(),
                                },
                                timeout: planned
                                    .deployment
                                    .timeout
                                    .unwrap_or(oath_inference::openai::DEFAULT_TIMEOUT),
                            },
                            Arc::new(crate::accounts::PlanAccount::new(
                                store,
                                account.clone(),
                                plan.issuer.clone(),
                                issuer_transport,
                                clock,
                            )),
                            https()?,
                        )
                        .with_stream_bounds(stream_bounds(&planned.deployment))
                        .with_prompt_cache(planned.deployment.prompt_cache)
                        .served_as(planned.deployment.serving)
                        .with_thinking_shown(planned.deployment.thinking_shown)
                        .connecting(planned.deployment.connection),
                    ));
                }
                let access = caller(planned, Some(&binding), config, resolver)?;
                Ok(Arc::new(
                    OpenaiAdapter::reached_by(
                        OpenaiDeployment {
                            model: deployment.provider_model.clone(),
                            endpoint: deployment.endpoint.clone(),
                            constraints,
                            binding: named(binding, ProviderKind::Openai),
                            timeout: planned
                                .deployment
                                .timeout
                                .unwrap_or(oath_inference::openai::DEFAULT_TIMEOUT),
                        },
                        access,
                        https()?,
                    )
                    .with_stream_bounds(stream_bounds(&planned.deployment))
                    .with_prompt_cache(planned.deployment.prompt_cache)
                    .served_as(planned.deployment.serving)
                    .known_as(person(planned, config)?)
                    .with_thinking_shown(planned.deployment.thinking_shown)
                    .connecting(planned.deployment.connection),
                ))
            }
            ProviderKind::Google => {
                let binding = binding.expect("a live deployment of Google names its binding");
                let access = caller(planned, Some(&binding), config, resolver)?;
                Ok(Arc::new(
                    GoogleAdapter::reached_by(
                        GoogleDeployment {
                            model: deployment.provider_model.clone(),
                            endpoint: deployment.endpoint.clone(),
                            constraints,
                            binding: named(binding, ProviderKind::Google),
                            timeout: planned
                                .deployment
                                .timeout
                                .unwrap_or(oath_inference::google::DEFAULT_TIMEOUT),
                        },
                        access,
                        https()?,
                    )
                    .with_stream_bounds(stream_bounds(&planned.deployment))
                    .with_thinking_shown(planned.deployment.thinking_shown)
                    .served_as(planned.deployment.serving),
                ))
            }
            ProviderKind::OpenaiCompatible => {
                let access = caller(planned, binding.as_ref(), config, resolver)?;
                let server = CompatibleDeployment {
                    model: deployment.provider_model.clone(),
                    endpoint: deployment.endpoint.clone(),
                    constraints,
                    // A server that asks for none names none.
                    binding: binding.map(|b| named(b, ProviderKind::OpenaiCompatible)),
                    timeout: planned
                        .deployment
                        .timeout
                        .unwrap_or(oath_inference::compatible::DEFAULT_TIMEOUT),
                    // Confined to this host's network where its operator
                    // said so, and then only may it use plain HTTP.
                    reach: if planned.deployment.local_network {
                        oath_inference::http::Reach::ThisNetwork { plain_http: true }
                    } else {
                        oath_inference::http::Reach::Anywhere
                    },
                    request: planned.deployment.request.clone(),
                };
                // The API a server is spoken to by is the one its endpoint names.
                let bounds = stream_bounds(&planned.deployment);
                if server.endpoint.ends_with("/responses") {
                    return Ok(Arc::new(
                        OpenaiAdapter::on_a_server(server, access, https()?)
                            .with_stream_bounds(bounds)
                            .with_thinking_shown(planned.deployment.thinking_shown),
                    ));
                }
                Ok(Arc::new(
                    CompatibleAdapter::reached_by(server, access, https()?)
                        .with_stream_bounds(bounds),
                ))
            }
            other => Err(RuntimeError::Configuration(format!(
                "deployment `{}` is of {}, which this build has no adapter for yet",
                deployment.name,
                other.config_name()
            ))),
        },
    }
}

/// Note where a call to `deployment` went, and where that changes where it
/// is, record it again, its location tag replaced and nothing else changed,
/// before the router reads it. A call that connected nowhere says nothing.
/// Recorded on the system's stream, as the deployment's records are.
///
/// # Errors
///
/// Returns the store's error, leaving where the host knows it to be as it
/// was, so that the next call to see the change records it.
pub(crate) fn record_place(
    writer: &EventWriter,
    now: oath_core::time::Timestamp,
    router: &oath_inference::Router,
    deployment: oath_core::ids::DeploymentId,
    reached: Option<oath_core::inference::PolicyTag>,
    caused_by: Option<oath_core::ids::EventId>,
) -> RuntimeResult<()> {
    let (Some(place), Some(entry)) = (reached, router.registry().get(deployment)) else {
        return Ok(());
    };
    router
        .health()
        .reached(deployment, place, entry.deployment.place(), |place| {
            let reader = writer.database().reader()?;
            let Some(mut stored) = catalog::get_deployment(&reader, deployment)? else {
                return Ok(());
            };
            let declared_claims = declared_of(&catalog::claims(
                &reader,
                ClaimSubject::Deployment {
                    deployment_id: deployment,
                },
            )?);
            drop(reader);
            stored.policy_tags = std::iter::once(place)
                .chain(
                    stored
                        .policy_tags
                        .iter()
                        .copied()
                        .filter(|t| !t.is_location()),
                )
                .collect();
            let mut builder = NewEvent::builder(
                StreamRef::system(),
                now,
                DomainEvent::InferenceDeploymentRecorded(InferenceDeploymentRecorded {
                    deployment: stored.clone(),
                    declared_claims: declared_claims.clone(),
                }),
            );
            if let Some(cause) = caused_by {
                builder = builder.caused_by(cause);
            }
            writer.commit(
                builder.build(),
                vec![StateMutation::RecordDeployment {
                    deployment: Box::new(stored),
                    declared_claims,
                }],
            )?;
            Ok::<(), RuntimeError>(())
        })?;
    Ok(())
}

/// Record a change of a deployment's health as
/// `inference.deployment.health.changed`, on the system's stream: health is the
/// host's, not any session's.
///
/// # Errors
///
/// Returns the store's error.
pub(crate) fn record_health(
    writer: &EventWriter,
    now: oath_core::time::Timestamp,
    changed: &oath_inference::health::Transition,
    caused_by: Option<oath_core::ids::EventId>,
) -> RuntimeResult<()> {
    let mut builder = NewEvent::builder(
        StreamRef::system(),
        now,
        DomainEvent::DeploymentHealthChanged(oath_core::event::DeploymentHealthChanged {
            deployment_id: changed.deployment_id,
            from: changed.from,
            to: changed.to,
            error_class: changed
                .error_class
                .map(oath_core::inference::RetryReason::from),
        }),
    );
    if let Some(cause) = caused_by {
        builder = builder.caused_by(cause);
    }
    writer.commit(builder.build(), Vec::new())?;
    Ok(())
}

/// What may be set of a session held to one model: what any deployment of it takes, since a turn is
/// routed among them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModelTakes {
    /// The model, by its configured name.
    pub model: String,
    /// The reasoning levels, lowest first.
    pub reasoning: Vec<oath_core::inference::ReasoningIntensity>,
    /// The speeds, slowest first; none where each deployment has the one.
    pub speeds: Vec<oath_core::inference::Speed>,
    /// Whose servers it is deployed with.
    pub providers: Vec<oath_core::inference::ProviderKind>,
}

/// What the deployments that may answer an agent are reached with.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AgentsAccess {
    /// Whether any deployment may answer one.
    pub any: bool,
    /// Whether one of them takes no credential, and is not held for having refused this host.
    pub without: bool,
    /// Each credential they take, in the order the deployments come.
    pub each: Vec<AccessEntry>,
}

/// One of them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccessEntry {
    /// Its binding's name.
    pub binding: String,
    /// What kind it is.
    pub kind: AccessKind,
    /// The deployments it is for, by name.
    pub deployments: Vec<String>,
    /// Whether it may be used.
    pub is: Standing,
}

/// What lets a deployment's calls in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AccessKind {
    /// A key.
    Key,
    /// A plan of an account a person signed in to.
    Plan,
    /// An identity something else vouches for.
    Identity,
}

/// Whether a credential may be used.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Standing {
    /// It is there, and nobody has refused it.
    Usable,
    /// There is none.
    Absent,
    /// Its provider refused it, and there has been no other since.
    Refused,
    /// This host could not read whether there is one.
    Unread,
}

/// What the deployments of `router` that may answer an agent are reached with, each as it is at `now`.
pub(crate) fn agents_access(
    router: &oath_inference::Router,
    now: oath_core::time::Timestamp,
) -> AgentsAccess {
    use oath_inference::health::CredentialRead;
    let mut access = AgentsAccess::default();
    for entry in router.registry().deployments() {
        if !entry.deployment.serves(WorkloadClass::AgentForeground) {
            continue;
        }
        access.any = true;
        let refused = router.health().is_signed_out(entry.id(), now);
        let Some(by) = &entry.reached_by else {
            access.without |= !refused;
            continue;
        };
        let is = match by
            .now
            .as_ref()
            .map(oath_inference::health::CredentialNow::read)
        {
            Some(CredentialRead::Absent) => Standing::Absent,
            _ if refused => Standing::Refused,
            Some(CredentialRead::Unread) => Standing::Unread,
            Some(CredentialRead::There(_)) | None => Standing::Usable,
        };
        match access.each.iter_mut().find(|one| one.binding == by.binding) {
            Some(known) => known.deployments.push(entry.deployment.name.clone()),
            None => access.each.push(AccessEntry {
                binding: by.binding.clone(),
                kind: match by.kind {
                    CredentialKind::Subscription => AccessKind::Plan,
                    CredentialKind::CloudIdentity => AccessKind::Identity,
                    _ => AccessKind::Key,
                },
                deployments: vec![entry.deployment.name.clone()],
                is,
            }),
        }
    }
    access
}

/// What each model `router` routes to takes, in the order it has them.
pub(crate) fn takes(router: &oath_inference::Router) -> Vec<ModelTakes> {
    use oath_core::inference::{ReasoningIntensity, Speed};
    let mut all: Vec<ModelTakes> = Vec::new();
    for entry in router.registry().deployments() {
        let at = all.iter().position(|one| one.model == entry.model.name);
        let at = at.unwrap_or_else(|| {
            all.push(ModelTakes {
                model: entry.model.name.clone(),
                reasoning: Vec::new(),
                speeds: Vec::new(),
                providers: Vec::new(),
            });
            all.len() - 1
        });
        let one = &mut all[at];
        let levels = entry.adapter.constraints().supported_reasoning;
        let speeds = entry.adapter.speeds();
        one.reasoning = (ReasoningIntensity::ALL.into_iter())
            .filter(|level| one.reasoning.contains(level) || levels.contains(level))
            .collect();
        one.speeds = (Speed::ALL.into_iter())
            .filter(|speed| one.speeds.contains(speed) || speeds.contains(speed))
            .collect();
        if !one.providers.contains(&entry.deployment.provider) {
            one.providers.push(entry.deployment.provider);
        }
    }
    all
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::layers::{Layers, Texts};

    /// Gives no key, and is asked for none: nothing is sent.
    #[derive(Debug)]
    struct Nobody;

    impl CredentialResolver for Nobody {
        fn resolve(
            &self,
            _name: &str,
            _sources: &[oath_core::inference::CredentialSource],
        ) -> Result<oath_core::secret::Secret, oath_inference::credential::CredentialError>
        {
            panic!("a key was asked for")
        }
    }

    // Who does which work is the router's own answer over files as they would be, with nothing
    // left behind of having asked.
    #[test]
    fn who_does_which_work_is_the_routers_answer_and_leaves_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let config = RuntimeConfig::new(dir.path().join("w"), ModelSource::Configured)
            .with_state_dir(dir.path());
        let model = |name: &str, quality: u32| {
            format!(
                "[models.{name}]\nfamily = \"{name}\"\nversion = \"1\"\ncontext_limit = 128000\n\
                 output_limit = 8192\ntools = true\n\
                 quality = {{ AGENT_FOREGROUND = {quality} }}\n\
                 [deployments.{name}]\nprovider = \"openai_compatible\"\nmodel = \"{name}\"\n\
                 provider_model = \"{name}\"\nendpoint = \"http://127.0.0.1:1/v1\"\n"
            )
        };
        let files = |home: u32, more: &str| Layers {
            person: Texts {
                models: Some(format!(
                    "schema_version = 1\n{}{}{more}",
                    model("work", 60),
                    model("home", home)
                )),
                ..Texts::default()
            },
            ..Layers::default()
        };
        let resolver: Arc<dyn CredentialResolver> = Arc::new(Nobody);
        let permits = RoutingPermissions::SILENCE;
        let of = |layers: &Layers, work: WorkloadClass| {
            who_does_what(layers, &config, &resolver, permits)
                .unwrap()
                .into_iter()
                .find(|(one, _)| *one == work)
                .map(|(_, name)| name)
        };
        let turn = WorkloadClass::AgentForeground;
        assert_eq!(of(&files(20, ""), turn).as_deref(), Some("work"));
        assert_eq!(of(&files(90, ""), turn).as_deref(), Some("home"));
        // Memory is curated by whoever is named to, and by nobody else.
        let curating = "workloads = [\"MEMORY_EXTRACTION\"]\n";
        assert_eq!(of(&files(20, ""), WorkloadClass::MemoryExtraction), None);
        assert_eq!(
            of(&files(90, curating), WorkloadClass::MemoryExtraction).as_deref(),
            Some("home")
        );
        assert_eq!(of(&files(90, curating), turn).as_deref(), Some("work"));
        assert!(who_does_what(&files(90, "nonsense = 1\n"), &config, &resolver, permits).is_err());
        // Where policy lets it go nowhere, nobody does it.
        let nobody = who_does_what(&files(90, ""), &config, &resolver, RoutingPermissions::NONE);
        assert_eq!(nobody, Ok(Vec::new()));
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 0);
    }
}
